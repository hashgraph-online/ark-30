#!/usr/bin/env python3
"""Build a Rust 1.88 consumer, the examples and the CLI from an offline SDK bundle."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

from check_licenses import check_package


def check(bundle, work):
    sources = bundle / "sources"
    env = dict(os.environ, CARGO_HOME=str(work / "cargo-home"), CARGO_TARGET_DIR=str(work / "target"))
    cargo = ["cargo", "+1.88.0", "--config", bundle / ".cargo" / "config.toml", "--offline"]
    options = {"cwd": work, "env": env}

    packages = {}
    for archive in sorted((bundle / "archives").glob("*.crate")):
        directory = sources / archive.stem
        checksums = json.loads((directory / ".cargo-checksum.json").read_text())
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == checksums["package"], archive
        p = tomllib.loads((directory / "Cargo.toml").read_text())["package"]
        assert any("HOL" in a for a in p["authors"]), archive
        if p["name"] in {"hol-ark30-slh-dsa", "hol-ark30-signature-slh"}:
            assert p["license"] == "Apache-2.0 OR MIT", archive
            continue
        check_package(p, (directory / "LICENSE").read_bytes(), (directory / "NOTICE").read_bytes())
        if (directory / "LICENSE-HOL").exists():
            raise ValueError(f"Conflicting license in {archive}")
        if p["name"] == "hol-ark30-adaptive" and p["version"] == "0.2.0-beta.1" and p.get("publish") is not False:
            raise ValueError(f"Adaptive publication changed in {archive}")
        assert p["repository"] == "https://github.com/hashgraph-online/ark-30", archive
        packages[p["name"]] = p["version"]

    def package_dir(name):
        # A bundle may be under a workspace's dist/ or target/ directory.
        # Run its examples in an isolated copy so Cargo cannot inherit that
        # parent workspace or write build state back to the vendored sources.
        original = sources / f"{name}-{packages[name]}"
        isolated = work / "examples" / original.name
        if not isolated.exists():
            shutil.copytree(original, isolated)
        return isolated

    # Use plain version requirements. Even the signing fixture comes from the archive.
    (work / "Cargo.toml").write_text(
        '[package]\nname = "sdk-consumer"\nversion = "0.1.0"\nedition = "2024"\n'
        'rust-version = "1.88"\n\n[dependencies]\n' +
        "".join(f'{name} = "={version}"\n' for name, version in packages.items())
    )
    example = package_dir("ark30-chain") / "examples"
    src = work / "src"
    src.mkdir()
    shutil.copyfile(example / "verify.rs", src / "main.rs")
    shutil.copytree(example / "fixtures", src / "fixtures")
    metadata = json.loads(subprocess.check_output([*cargo, "metadata", "--format-version", "1"], **options))
    for p in metadata["packages"]:
        if p["name"] != "sdk-consumer":
            assert Path(p["manifest_path"]).is_relative_to(sources), p["manifest_path"]
    subprocess.run([*cargo, "run", "--release", "--locked"], **options, check=True)
    shutil.copyfile(package_dir("hol-ark30-adaptive") / "examples/authorize.rs", src / "main.rs")
    subprocess.run([*cargo, "run", "--release", "--locked"], **options, check=True)
    if packages["hol-ark30-adaptive"] == "0.2.0-beta.1":
        subprocess.run([*cargo, "run", "--release", "--locked", "--example", "invoice",
                        "--no-default-features", "--features", "invoice", "--manifest-path",
                        package_dir("hol-ark30-adaptive") / "Cargo.toml"], **options, check=True)

    # Each example's own manifest must supply its development dependencies.
    for name in ("ark30-chain", "ark30-client"):
        subprocess.run([*cargo, "build", "--release", "--locked", "--examples",
                        "--manifest-path", package_dir(name) / "Cargo.toml"], **options, check=True)

    output = subprocess.check_output([*cargo, "run", "--release", "--locked", "--example", "native_signers",
                                      "--manifest-path", package_dir("ark30-hedera") / "Cargo.toml"], **options)
    runs = [json.loads(line) for line in output.splitlines()]
    assert sorted(run["signer"] for run in runs) == ["ECDSA-secp256k1", "Ed25519"], runs
    assert len({run["transaction_id"] for run in runs}) == 2, runs
    assert all(run["altered_transaction_rejected"] and run["mismatched_key_rejected"]
               and run["network"] == "example:offline" and run["mirror"] is None for run in runs), runs

    install = work / "installed"
    subprocess.run([*cargo, "install", "--locked", "--root", install, "--version",
                    "=" + packages["ark30-cli"], "ark30-cli"], **options, check=True)
    binary = install / "bin" / ("ark.exe" if os.name == "nt" else "ark")
    version = json.loads(subprocess.check_output([binary, "--json", "version"], **options))["data"]
    lock = (package_dir("ark30-cli") / "Cargo.lock").read_bytes()
    assert version["lock_sha3_512"] == hashlib.sha3_512(lock).hexdigest()
    assert version["sdk_version"] == packages["ark30-cli"]
    print(f"Verified {len(packages)} HOL packages, adaptive authorization, Root and native signer examples, and ark {version['sdk_version']} with its packaged lockfile.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hol-sdk-consumer-") as temp:
        check(args.bundle.resolve(), Path(temp))
