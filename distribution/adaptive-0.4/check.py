"""Check the exact native review archive. No publishing or registry credentials."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib

from prepare import HERE, ROOT, digest, prepare, require

NAME = "hol-ark30-adaptive"
VERSION = "0.4.0"
PREFIX = f"{NAME}-{VERSION}"
ARCHIVE = PREFIX + ".crate"
MSRV = "+1.88.0"
SQLITE = "+1.89.0"
INDEX = "registry+https://github.com/rust-lang/crates.io-index"


def check_lock(path):
    packages = tomllib.loads(path.read_text())["package"]
    known = set()
    for sdk in ("adaptive-0.3", "adaptive-0.4"):
        reviewed = ROOT / "sdk" / sdk / "Cargo.lock"
        for p in tomllib.loads(reviewed.read_text())["package"]:
            if p.get("source") == INDEX:
                known.add((p["name"], p["version"], p["checksum"]))
    for package in packages:
        if (package["name"], package["version"]) == (NAME, VERSION):
            require("source" not in package, "unexpected root")
            continue
        identity = (package["name"], package["version"], package.get("checksum"))
        require(package.get("source") == INDEX and identity in known,
                f"unreviewed dependency {identity[:2]}")
    return len(packages) - 1


def inspect(archive, stage):
    # Only the original manifest and Cargo's normalized manifest differ from
    # the prepared tree. No credentials, checkout metadata, binaries or links.
    expected = {p.relative_to(stage).as_posix(): p.read_bytes()
                for p in stage.rglob("*") if p.is_file()}
    expected["Cargo.toml.orig"] = expected.pop("Cargo.toml")
    with tarfile.open(archive) as package:
        remaining = set(expected) | {"Cargo.toml"}
        for member in package:
            name = member.name.removeprefix(PREFIX + "/")
            require(member.name == PREFIX + "/" + name and member.isfile() and name in remaining,
                    "unexpected archive member: " + member.name)
            remaining.remove(name)
            content = package.extractfile(member).read()
            if name != "Cargo.toml":
                require(content == expected[name], "member changed: " + name)
                continue
            manifest = tomllib.loads(content.decode())
            meta = manifest["package"]
            require((meta["name"], meta["version"], meta["license"], meta["build"]) ==
                    (NAME, VERSION, "Apache-2.0", False), "wrong crate coordinates or build hook")
            require(not {"patch", "replace", "workspace"} & manifest.keys(), "workspace override")
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                for dep in manifest.get(key, {}).values():
                    require("version" in dep and not {"path", "git", "registry"} & dep.keys(),
                            "non-registry dependency")
        require(not remaining, "missing members: " + str(sorted(remaining)))
    return len(expected) + 1


def cargo(cwd, target, *args, toolchain=MSRV, capture=False, extra=None):
    command = ["cargo", toolchain, *args]
    print(" ".join(command), flush=True)
    result = subprocess.run(command, cwd=cwd, check=True, text=True,
                            env=dict(os.environ, CARGO_TARGET_DIR=str(target), **(extra or {})),
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout


def test(cwd, target, toolchain, *options):
    log = cargo(cwd, target, "test", "--locked", "--offline", "--release", *options,
                toolchain=toolchain, capture=True)
    print(log, flush=True)
    suites = re.findall(r"test result: ok\. (\d+) passed; 0 failed; 0 ignored;", log)
    require(suites and len(suites) == log.count("test result:"), "ignored or failed test")
    return sum(map(int, suites))


def exercise(path, target, scratch):
    flags = ("--locked", "--offline")
    cargo(path, target, "fmt", "--all", "--", "--check")
    cargo(path, target, "clippy", *flags, "--all-targets", "--all-features", "--",
          "-D", "warnings", toolchain=SQLITE)
    cargo(path, target, "doc", *flags, "--all-features", "--no-deps", toolchain=SQLITE,
          extra={"RUSTDOCFLAGS": "-Dwarnings"})
    counts = {
        "default": test(path, target, MSRV),
        "minimal": test(path, target, MSRV, "--no-default-features"),
        "all": test(path, target, SQLITE, "--all-features"),
    }
    require(counts["all"] >= 72, "incomplete native tests")
    # Compile a separate consumer, including the exact README example.
    downstream = scratch / "consumer"
    downstream.mkdir()
    readme = (path / "README.md").read_text()
    source = readme.split("```rust\n", 1)[1].split("```", 1)[0]
    (downstream / "Cargo.toml").write_text(
        '[package]\nname = "review-consumer"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n'
        '[dependencies]\nark30-adaptive = { package = "hol-ark30-adaptive", '
        'version = "=0.4.0", path = "../' + PREFIX + '", default-features = false, features = ["app"] }\n'
    )
    (downstream / "Cargo.lock").write_bytes((path / "Cargo.lock").read_bytes())
    (downstream / "src").mkdir()
    (downstream / "src/main.rs").write_text(source + """
fn main() {
    let _ = verify;
    assert!(ark30_adaptive::app::ActionSpec::preview().digest().is_ok());
    assert_eq!(ark30_adaptive::PROTOCOL, "ARK-30/ADAPTIVE/1");
}
""")
    cargo(downstream, target, "run", "--offline")
    cargo(downstream, target, "check", *flags)

    root = scratch / "install"
    cargo(path, target, "install", *flags, "--path", ".", "--root", str(root))
    exe = root / "bin/ark30-adaptive"

    def cli(*args):
        result = json.loads(subprocess.check_output([exe, "--json", *args], cwd=path))
        require(result["ok"] and result["version"] == VERSION and
                result["protocol"] == "ARK-30/ADAPTIVE/1", "wrong CLI version or wire")
        return result

    require(cli("version")["data"]["package"] == NAME, "wrong CLI package")
    require(cli("demo")["code"] == "DemoCompleted", "CLI demo failed")
    for algorithm in ("ed25519", "ecdsa-secp256k1"):
        demo = cli("demo", "--from", "config/starter.json", "--algorithm", algorithm)
        require(demo["data"]["sequence"] == 9, "migration failed")
    pin = (path / "tests/sample/pin.txt").read_text().strip()
    verified = cli("app-verify", "--evidence", "tests/sample/evidence.json",
                   "--receipt", "tests/sample/receipt.json", "--pin", pin)
    require(verified["data"] == {"operation": "preview.queue", "sequence": 1, "historical": True,
                                "committed": False, "delivery": "unknown"}, "unexpected history")
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for the verified review files")
    parser.add_argument("--fetch", action="store_true", help="cache locked crates before offline checks")
    parser.add_argument("--previous-cli", type=Path, help="also exercise a 0.1.1 CLI upgrade")
    args = parser.parse_args()
    out = args.output.absolute()
    require(not out.exists() and not out.is_symlink(), "choose a fresh output directory")
    approved = (HERE / "SHA256SUMS").read_text()
    with tempfile.TemporaryDirectory(prefix="ark30-native-") as tmp:
        scratch = Path(tmp)
        target = scratch / "target"
        for index in (1, 2):
            stage = scratch / f"stage-{index}"
            prepare(stage)
            dependency_count = check_lock(stage / "Cargo.lock")
            if args.fetch and index == 1:
                cargo(stage, target, "fetch", "--locked", toolchain=SQLITE)
            cargo(stage, target, "package", "--offline", "--locked")
            archive = target / "package" / ARCHIVE
            data = archive.read_bytes()
            sha = digest(data)
            print(f"Build {index}: {sha}  {ARCHIVE}", flush=True)
            require(approved == f"{sha}  {ARCHIVE}\n", "archive differs from the review pin")
            members = inspect(archive, stage)
            if index == 1:
                with tarfile.open(archive) as crate:
                    crate.extractall(scratch, filter="data")
                # A fresh package operation must produce the second archive.
                archive.rename(scratch / ARCHIVE)
        results = exercise(scratch / PREFIX, target, scratch)
        if args.previous_cli:
            subprocess.run([sys.executable, "-B", HERE / "test_upgrade.py",
                            args.previous_cli.resolve(strict=True),
                            scratch / "install/bin/ark30-adaptive"], check=True)
        report = {
            "archive": ARCHIVE, "sha256": sha, "bytes": len(data), "members": members,
            "matchingBuilds": 2, "registryDependencies": dependency_count,
            "tests": results, "consumer": "passed", "install": "passed",
            "demo": "passed", "migrations": ["ed25519", "ecdsa-secp256k1"],
            "historicalReceipt": {"delivery": "unknown", "committed": False},
            "published": False,
        }
        out.mkdir(parents=True)
        (out / ARCHIVE).write_bytes(data)
        (out / "SHA256SUMS").write_text(approved)
        (out / "review.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
