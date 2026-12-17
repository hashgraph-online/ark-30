"""Rebuild the isolated Adaptive packages from a checkout of hashgraph-online/ark-30."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

from check_licenses import APACHE, check_package, check_source

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "adaptive"
SPECS = SDK / "packaging"


def check(condition, path):
    if not condition:
        raise ValueError(f"Adaptive release input differs at {path}")


def candidates():
    specs = json.loads((SPECS / "candidates.json").read_bytes())
    check([s["version"] for s in specs] == ["0.1.2", "0.2.0-beta.1"], "versions")
    for spec in specs:
        check(spec["name"] == "hol-ark30-adaptive-" + spec["version"] + ".crate", "name")
        check(("invoice" in spec["features"]) == (spec["version"] == "0.2.0-beta.1"), "invoice")
        check(spec["files"]["LICENSE"] == {"source": "LICENSE", "sha256": APACHE}
              and spec["files"]["NOTICE"]["source"] == "NOTICE"
              and "LICENSE-HOL" not in spec["files"], "license inventory")
    return specs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--test", action="store_true")
    parser.add_argument("--output", type=Path, help="Retain both verified archives in a new local directory")
    args = parser.parse_args()
    check_source()
    specs = candidates()
    if args.output and args.output.exists():
        parser.error("Choose a new output directory")
    with tempfile.TemporaryDirectory(prefix="adaptive-public-") as tmp:
        base = Path(tmp).resolve()
        ready = []
        for spec in specs:
            source = base / spec["version"]
            for dest, reference in spec["files"].items():
                target = source / dest
                origin = SDK / reference["source"]
                check(origin.resolve().is_relative_to(SDK) and target.resolve().is_relative_to(source), dest)
                content = origin.read_bytes()
                if dest == "src/lib.rs" and "invoice" not in spec["features"]:
                    content = content.replace(b'#[cfg(feature = "invoice")]\npub mod host;\n', b"")
                check(sha256(content).hexdigest() == reference["sha256"], dest)
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as out:
                    out.write(content)

            def cargo(*args, cwd=source):
                extra = [] if args[0] == "fetch" else ["--target-dir", base / "target"]
                subprocess.run(["cargo", *args, "--locked", *extra], cwd=cwd, check=True)

            if not args.offline:
                cargo("fetch")
            cargo("package", "--quiet", "--offline")
            archive = base / "target/package" / spec["name"]
            actual = sha256(archive.read_bytes()).hexdigest()
            check(actual == spec["sha256"], spec["name"])
            with tarfile.open(archive) as crate:
                def contents(name):
                    return crate.extractfile(f"{archive.stem}/{name}").read()
                check_package(tomllib.loads(contents("Cargo.toml").decode())["package"],
                              contents("LICENSE"), contents("NOTICE"))
            print(spec["name"], actual, flush=True)
            ready.append(archive)
            if args.test:
                with tarfile.open(archive) as crate:
                    crate.extractall(base / "packages", filter="data")
                unpacked = base / "packages" / archive.stem
                cargo("test", "--offline", "--release", "--all-features", cwd=unpacked)
                cargo("clippy", "--offline", "--release", "--all-features", "--all-targets", cwd=unpacked)
                if "invoice" in spec["features"]:
                    cargo("run", "--offline", "--release", "--no-default-features", "--features",
                          "invoice", "--example", "invoice", cwd=unpacked)
                prefix = base / "installed" / spec["version"]
                subprocess.run(["cargo", "install", "--locked", "--offline", "--path", ".",
                                "--target-dir", base / "target", "--root", prefix], cwd=unpacked, check=True)
                binary = prefix / "bin/ark30-adaptive"
                version = subprocess.check_output([binary, "--version"], text=True).strip()
                check(version == "ark30-adaptive " + spec["version"], binary)
                subprocess.run([sys.executable, "-B", "tests/cli_workflow.py", binary, "--stdin"],
                               cwd=unpacked, check=True)
        if args.output:
            args.output.mkdir(parents=True)
            for archive in ready:
                shutil.copyfile(archive, args.output / archive.name)


if __name__ == "__main__":
    main()
