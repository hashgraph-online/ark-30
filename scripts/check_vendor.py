#!/usr/bin/env python3
"""Verify original source/licensing and exact metadata-only vendor changes."""
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor"


def check():
    provenance = json.loads((VENDOR / "provenance.json").read_text())
    assert provenance["schema"] == 1
    expected = {("slh-dsa", "0.1.0", "slh-dsa"),
                ("signature", "2.3.0-pre.4", "signature-slh")}
    seen = set()
    total = 0
    for package in provenance["packages"]:
        identity = (package["original_name"], package["version"], package["directory"])
        assert identity in expected and identity not in seen
        seen.add(identity)
        directory = VENDOR / package["directory"]
        hashes = package["upstream_files"]
        assert "Cargo.toml" in hashes and "LICENSE-APACHE" in hashes and "LICENSE-MIT" in hashes
        actual = {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}
        assert actual == set(hashes) | {"Cargo.toml.upstream"}, identity
        for relative, digest in hashes.items():
            path = PurePosixPath(relative)
            assert not path.is_absolute() and ".." not in path.parts
            filename = "Cargo.toml.upstream" if relative == "Cargo.toml" else relative
            file = directory / filename
            assert not file.is_symlink()
            assert hashlib.sha256(file.read_bytes()).hexdigest() == digest, file
            total += 1
        manifest = (directory / "Cargo.toml.upstream").read_text()
        name = package["original_name"]
        local_name = {"signature": "hol-ark30-signature-slh", "slh-dsa": "hol-ark30-slh-dsa"}[name]
        manifest = manifest.replace('authors = ["RustCrypto Developers"]\n', '')
        manifest = manifest.replace(f'name = "{name}"\n', (
            f'name = "{local_name}"\n'
            'authors = ["RustCrypto Developers", "HOL (packaging)"]\n'
            'exclude = ["/Cargo.toml.orig", "/.cargo_vcs_info.json"]\n'
        ), 1)
        manifest = re.sub(r'^homepage = ".*"$', 'homepage = "https://hol.org"', manifest,
                          count=1, flags=re.MULTILINE)
        if name == "slh-dsa":
            old = '[dependencies.signature]\nversion = "2.3.0-pre.4"'
            assert manifest.count(old) == 1
            manifest = manifest.replace(old, '[dependencies.signature]\npackage = "hol-ark30-signature-slh"\npath = "../signature-slh"\nversion = "=2.3.0-pre.4"')
        assert (directory / "Cargo.toml").read_text() == manifest, identity
    assert seen == expected
    print(f"Verified {total} complete upstream files/licenses; two metadata-only manifest changes; no Rust source changes")


if __name__ == "__main__":
    check()
