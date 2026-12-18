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
STABLE = "0.1.1"
MAINTENANCE = "0.1.2"
BETA = "0.2.0-beta.1"


def check(condition, path):
    if not condition:
        raise ValueError(f"Adaptive release input differs at {path}")


def check_publication(version, package):
    """Only the isolated beta can be submitted, and only to crates.io."""
    check(version in (MAINTENANCE, BETA) and package["version"] == version
          and package["name"] == "hol-ark30-adaptive", "package identity")
    policy = package.get("publish")
    check(policy == ["crates-io"] if version == BETA else policy is False, "publication scope")


def candidates():
    specs = json.loads((SPECS / "candidates.json").read_bytes())
    check([s["version"] for s in specs] == [MAINTENANCE, BETA], "versions")
    check(tomllib.loads((SDK / "Cargo.toml").read_text())["package"].get("publish") is False,
          "workspace publication must stay disabled")
    for spec in specs:
        check(spec["name"] == "hol-ark30-adaptive-" + spec["version"] + ".crate", "name")
        check(("invoice" in spec["features"]) == (spec["version"] == BETA), "invoice")
        manifest = SPECS / (spec["version"] + ".toml")
        check(spec["files"]["Cargo.toml"]["source"] == "packaging/" + manifest.name, "manifest path")
        check_publication(spec["version"], tomllib.loads(manifest.read_text())["package"])
        check(spec["files"]["LICENSE"] == {"source": "LICENSE", "sha256": APACHE}
              and spec["files"]["NOTICE"]["source"] == "NOTICE"
              and "LICENSE-HOL" not in spec["files"], "license inventory")
    return specs


def beta_dry_run(spec, source, target):
    """Make Cargo build a fresh upload candidate. Never reuse the package target."""
    check(spec["version"] == BETA and not target.exists(), "beta dry run")
    check_publication(BETA, tomllib.loads((source / "Cargo.toml").read_text())["package"])
    subprocess.run(["cargo", "publish", "--dry-run", "--locked", "--registry", "crates-io",
                    "--target-dir", target], cwd=source, check=True)
    result = target / "package" / spec["name"]
    check(sha256(result.read_bytes()).hexdigest() == spec["sha256"], "beta dry-run bytes")
    print("Cargo dry run matched the isolated beta archive.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--test", action="store_true")
    parser.add_argument("--beta-dry-run", action="store_true",
                        help="Compare the crates.io dry run to the beta archive. Requires index access.")
    parser.add_argument("--output", type=Path, help="Retain both verified archives in a new local directory")
    args = parser.parse_args()
    if args.offline and args.beta_dry_run:
        parser.error("Cargo needs crates.io index access for --beta-dry-run")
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
                package = tomllib.loads(contents("Cargo.toml").decode())["package"]
                check_publication(spec["version"], package)
                check_package(package, contents("LICENSE"), contents("NOTICE"))
            if args.beta_dry_run and spec["version"] == BETA:
                beta_dry_run(spec, source, base / "dry-run")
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
