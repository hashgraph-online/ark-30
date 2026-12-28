"""Materialize the standalone native crate from the reviewed source inventory."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REFERENCE = "sdk/adaptive-0.3/"
VERIFIER = "sdk/adaptive-0.4/"
SAMPLE = "starters/adaptive-0.3/sample/"
INVENTORY = ROOT / "qualification/adaptive-0.4/evidence/source.json"


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verified_sources():
    files = {}
    for name, expected in json.loads(INVENTORY.read_bytes()).items():
        src = ROOT / name
        require(src.resolve().is_relative_to(ROOT) and not src.is_symlink(), name)
        content = src.read_bytes()
        require(digest(content) == expected, f"unreviewed source: {name}")
        files[name] = content
    return files


def projection(files):
    # Execute the same projection used for Wasm, before packaging. The registry
    # archive contains plain Rust and never reads sibling paths at build time.
    with tempfile.TemporaryDirectory() as private:
        base = Path(private)
        for name in (VERIFIER + "build.rs", VERIFIER + "build/source.rs",
                     *(p for p in files if p.startswith(REFERENCE + "src/"))):
            dest = base / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(files[name])
        cwd = base / VERIFIER
        tool = base / "projection"
        subprocess.run(["rustc", "+1.88.0", "--edition=2024", "build.rs", "-o", tool],
                       cwd=cwd, check=True)
        subprocess.run([tool], cwd=cwd, env={"OUT_DIR": str(base)}, check=True)
        return {name: (base / name).read_text() for name in
                ("adaptive.rs", "signing.rs", "accounts.rs")}


def split_once(text, boundary):
    require(text.count(boundary) == 1, f"review source boundary: {boundary!r}")
    return text.split(boundary, 1)


def assemble(files):
    content = {}
    for name, raw in files.items():
        if name.startswith(REFERENCE):
            rel = name.removeprefix(REFERENCE)
            if rel.startswith(("src/", "config/", "tests/", "examples/")):
                content[rel] = raw
        if name.startswith(SAMPLE):
            content["tests/sample/" + name.removeprefix(SAMPLE)] = raw
    for name in ("LICENSE", "NOTICE"):
        content[name] = files[name]
    for name in ("Cargo.toml", "Cargo.lock", "README.md", "CHANGELOG.md"):
        manifest = HERE / (name + ".in" if name.startswith("Cargo.") else name)
        require(not manifest.is_symlink(), name)
        content[name] = manifest.read_bytes()

    generated = projection(files)
    # Retain the native issuer, storage and CLI modules. Use the exact verifier
    # bodies from 0.4, including its PQ checks before exposing any signing slot.
    header, _ = split_once(content["src/lib.rs"].decode(), "use anyhow::")
    content["src/lib.rs"] = (header + generated["adaptive.rs"]).encode()
    header, _ = split_once(content["src/host/signing.rs"].decode(), "use super::")
    content["src/host/signing.rs"] = (header + generated["signing.rs"]).encode()
    classical = files[VERIFIER + "src/classical.rs"].decode()
    before, after = split_once(classical, 'include!(concat!(env!("OUT_DIR"), "/accounts.rs"));')
    content["src/classical.rs"] = (before + generated["accounts.rs"] + after).encode()
    _, decoder = split_once(files[VERIFIER + "src/app.rs"].decode(), "impl Evidence {")
    content["src/app/evidence.rs"] += ("\nimpl Evidence {" + decoder).encode()

    # compat.rs and openssl.rs already run as standalone native test targets.
    tests = files[VERIFIER + "tests/dual_compat.rs"].decode()
    _, fixtures = split_once(tests, "mod openssl;\n")
    imports, _ = split_once(tests, "#[rustfmt::skip]")
    content["tests/dual_compat.rs"] = ('#![cfg(feature = "app")]\n' + imports + fixtures).encode()
    for name in ("dual.json", "dual-reversed.json"):
        content["tests/" + name] = files[VERIFIER + "tests/" + name]
    tests = files[VERIFIER + "tests/portable.rs"].decode()
    imports, _ = split_once(tests, "#[rustfmt::skip]")
    _, cases = split_once(tests, "mod compat;\n")
    # The registry provider has native entropy. The Wasm-only assertion about
    # unavailable ID generation belongs to the portable workspace alone.
    start, end = split_once(cases, "    assert!(Ark30Id::generate().is_err());\n")
    tests = '#![cfg(feature = "app")]\n' + imports.replace("Ark30Id, ", "") + start + end
    tests = tests.replace("../../adaptive-0.3/tests/", "").replace("../../../" + SAMPLE, "sample/")
    content["tests/portable.rs"] = tests.encode()
    return content


def prepare(dest):
    require(not dest.exists() and not dest.is_symlink(), "use a fresh staging directory")
    content = assemble(verified_sources())
    dest.mkdir(parents=True)
    for name, data in sorted(content.items()):
        path = dest / name
        require(path.resolve().is_relative_to(dest.resolve()), name)
        path.parent.mkdir(exist_ok=True, parents=True)
        with path.open("xb") as output:
            output.write(data)
    subprocess.run(["rustfmt", "+1.88.0", "--edition", "2024", "--config", "skip_children=true",
                    "src/lib.rs", "src/host/signing.rs", "src/classical.rs", "src/app/evidence.rs",
                    "tests/portable.rs", "tests/dual_compat.rs"], cwd=dest, check=True)
    print(f"Prepared {len(content)} files for hol-ark30-adaptive 0.4.0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    prepare(parser.parse_args().output.absolute())
