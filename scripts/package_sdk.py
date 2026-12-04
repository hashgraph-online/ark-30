#!/usr/bin/env python3
"""Package the HOL SDK and its locked registry dependencies into an offline Cargo source."""
import argparse
from graphlib import TopologicalSorter
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def packages():
    # The upstream forks retain independent manifests and upstream dev dependencies.
    for directory in ("signature-slh", "slh-dsa"):
        manifest = ROOT / "vendor" / directory / "Cargo.toml"
        package = tomllib.loads(manifest.read_text())["package"]
        yield manifest, package["name"], package["version"], True

    metadata = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
        cwd=ROOT,
    )
    sdk = {p["name"]: p for p in json.loads(metadata)["packages"]}
    graph = {name: {d["name"] for d in p["dependencies"] if d["name"] in sdk}
             for name, p in sdk.items()}
    for name in TopologicalSorter(graph).static_order():
        yield Path(sdk[name]["manifest_path"]), name, sdk[name]["version"], False


def add_archive(archive, sources):
    # Cargo directory sources authenticate both the registry archive and its files.
    with tarfile.open(archive, "r:gz") as crate:
        crate.extractall(sources, filter="data")
    package = sources / archive.stem
    files = {p.relative_to(package).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in package.rglob("*") if p.is_file()}
    checksum = {"files": files, "package": hashlib.sha256(archive.read_bytes()).hexdigest()}
    (package / ".cargo-checksum.json").write_text(json.dumps(checksum, sort_keys=True))


def copy_registry(source, destination):
    """Seed a fresh build with only the registry packages pinned in Cargo.lock."""
    for package in tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]:
        if "source" not in package:
            continue
        directory = source / f"{package['name']}-{package['version']}"
        checksum = json.loads((directory / ".cargo-checksum.json").read_bytes())
        if checksum["package"] != package["checksum"]:
            raise ValueError(f"Registry source differs from Cargo.lock: {directory.name}")
        shutil.copytree(directory, destination / directory.name)


def build_bundle(output, target, args):
    output.mkdir()
    sources = output / "sources"
    archives = output / "archives"
    archives.mkdir()
    config = output / ".cargo" / "config.toml"
    config.parent.mkdir()
    config.write_text('[source.crates-io]\nreplace-with = "sdk-bundle"\n\n'
                      '[source.sdk-bundle]\ndirectory = "sources"\n')
    if args.registry_source:
        copy_registry(args.registry_source, sources)
    else:
        vendor = ["cargo", "vendor", "--locked", "--versioned-dirs"]
        if args.offline:
            vendor.append("--offline")
        subprocess.run([*vendor, sources], cwd=ROOT, check=True)
    for manifest, name, version, upstream in packages():
        command = ["cargo", "package", "--manifest-path", manifest, "--target-dir", target,
                   "--config", config, "--offline", "--no-verify"]
        # Consumers use the SDK's locked dependency versions. The upstream
        # benchmark and test-only graphs have their own development lifecycle.
        command.append("--exclude-lockfile" if upstream else "--locked")
        if args.allow_dirty:
            command.append("--allow-dirty")
        subprocess.run(command, cwd=ROOT, check=True)
        archive = archives / f"{name}-{version}.crate"
        shutil.copyfile(target / "package" / archive.name, archive)
        add_archive(archive, sources)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new directory for the standalone bundle")
    parser.add_argument("--offline", action="store_true", help="vendor dependencies from Cargo's cache")
    parser.add_argument("--registry-source", type=Path,
                        help="use locked registry packages from an existing Cargo directory source")
    parser.add_argument("--allow-dirty", action="store_true", help="package uncommitted source changes")
    args = parser.parse_args()
    output = args.destination.resolve()
    if output.exists():
        parser.error(f"destination already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".hol-sdk-") as temp:
        stage = Path(temp) / "bundle"
        build_bundle(stage, Path(temp) / "target", args)
        stage.rename(output)
    print(f"Packaged {len(list((output / 'archives').glob('*.crate')))} crates in {output}")


if __name__ == "__main__":
    main()
