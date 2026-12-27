"""Assemble a local offline demo or the exact qualification sources. No upload."""
import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
import json
from check_adaptive_040 import FILES, ROOT, check, require, sha


def package(kit, expected, destination, source):
    check(kit, expected, compare_source=source)
    if source:
        hashes = json.loads((kit / "source.json").read_bytes())
        folder = ROOT
        prefix = "ark30-source-0.4.0/"
    else:
        hashes = {name: sha((kit / name).read_bytes()) for name in FILES | {"SHA256SUMS"}}
        folder = kit
        prefix = "ark30-0.4.0/"
    with ZipFile(destination, "x") as archive:
        for name in sorted(hashes):
            data = (folder / name).read_bytes()
            require(sha(data) == hashes[name], f"changed input {name}")
            info = ZipInfo(prefix + name)
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data, compress_type=ZIP_DEFLATED, compresslevel=9)
    with ZipFile(destination) as archive:
        require(archive.namelist() == [prefix + n for n in sorted(hashes)], "zip inventory")
        for name, value in hashes.items():
            require(sha(archive.read(prefix + name)) == value, f"zip member mismatch {name}")
    print(sha(destination.read_bytes()), destination, len(hashes), "files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kit", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--expected", required=True, help="SHA-256 of the qualified SHA256SUMS")
    parser.add_argument("--source", action="store_true")
    args = parser.parse_args()
    package(args.kit, args.expected, args.destination, args.source)
