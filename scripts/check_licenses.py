"""Check HOL package licensing and reproduce the reviewed Cargo license inventory offline."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
REVIEW = ROOT / "qualification/adaptive/evidence/licenses.json"
LOCKS = ("Cargo.lock", "adaptive/packaging/0.1.2.lock", "adaptive/packaging/0.2.0-beta.1.lock",
         "qualification/adaptive/Cargo.lock")
# hashgraph-online/hol-guard LICENSE, Git blob b447376016c314574ee4d4b3d3ebd6eaf2972f07
APACHE = "51b88fd3e9e24edcdce1dd145a4fca2dcd12911407f00b06dfa6ff600f9733c1"


def require(ok, detail):
    if not ok:
        raise ValueError(f"License review required for {detail}")


def check_package(package, license_text, notice):
    """Check a normalized first-party Cargo package, including its actual notices."""
    name = package["name"]
    require(package.get("license") == "Apache-2.0" and "license-file" not in package, name)
    require(sha256(license_text).hexdigest() == APACHE, name + " LICENSE")
    require(notice == (ROOT / "NOTICE").read_bytes() and b"HOL (Hashgraph Online)" in notice, name + " NOTICE")


def check_source():
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]
    require(workspace["package"]["license"] == "Apache-2.0", "workspace")
    require(sha256((ROOT / "LICENSE").read_bytes()).hexdigest() == APACHE, "root LICENSE")
    for member in workspace["members"]:
        folder = ROOT / member
        pkg = tomllib.loads((folder / "Cargo.toml").read_text())["package"]
        require(pkg.get("license") == {"workspace": True}, member)
        check_package(dict(pkg, license=workspace["package"]["license"]),
                      (folder / "LICENSE").read_bytes(), (folder / "NOTICE").read_bytes())
    for path in [*sorted((ROOT / "adaptive/packaging").glob("*.toml")),
                 ROOT / "qualification/adaptive/Cargo.toml.in"]:
        pkg = tomllib.loads(path.read_text())["package"]
        require(pkg.get("license") == "Apache-2.0" and "license-file" not in pkg, path)
    require(not (ROOT / "adaptive/LICENSE-HOL").exists(), "conflicting Adaptive terms")
    nist = (ROOT / "vectors/NIST-NOTICE.txt").read_bytes()
    require(b"National Institute of Standards and Technology" in nist and
            nist == (ROOT / "crates/ark30-chain/examples/fixtures/NIST-NOTICE.txt").read_bytes(), "NIST fixtures")


def locked():
    versions, hashes = {}, {}
    for lock in LOCKS:
        data = (ROOT / lock).read_bytes()
        hashes[lock] = sha256(data).hexdigest()
        for pkg in tomllib.loads(data.decode())["package"]:
            if "source" not in pkg:
                continue
            key = pkg["name"] + "@" + pkg["version"]
            require(pkg["source"] == "registry+https://github.com/rust-lang/crates.io-index", key)
            require(versions.setdefault(key, pkg["checksum"]) == pkg["checksum"], key)
    return versions, hashes


def inventory(cache):
    """Read only checksum-matched registry archives, never run dependency build scripts."""
    versions, hashes = locked()
    groups = defaultdict(list)
    nested = {}
    for key, digest in sorted(versions.items()):
        name, version = key.split("@")
        filename = f"{name}-{version}.crate"
        paths = cache.glob("index.crates.io-*/" + filename)
        path = next((p for p in paths if sha256(p.read_bytes()).hexdigest() == digest), None)
        require(path, key + " missing or changed in Cargo cache")
        with tarfile.open(path) as archive:
            data = archive.extractfile(path.stem + "/Cargo.toml").read()
            # Some crates carry components or artwork with their own terms.
            for member in archive:
                relative = Path(member.name).relative_to(path.stem)
                if (member.isfile() and len(relative.parts) > 1 and relative.name.upper().startswith(
                        ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "PATENTS", "UNLICENSE"))):
                    nested.setdefault(key, {})[relative.as_posix()] = sha256(archive.extractfile(member).read()).hexdigest()
        pkg = tomllib.loads(data.decode())["package"]
        require(pkg["name"] == name and pkg["version"] == version and pkg.get("license"), key)
        groups[pkg["license"]].append(key)
    return dict(locks=hashes, packages=len(versions), declarations=dict(groups), nestedNotices=nested)


def check_review():
    check_source()
    reviewed = json.loads(REVIEW.read_bytes())
    versions, hashes = locked()
    names = [name for group in reviewed["declarations"].values() for name in group]
    require(reviewed["locks"] == hashes and reviewed["packages"] == len(versions)
            and sorted(names) == sorted(versions), "locked dependency inventory")
    return reviewed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, help="Cargo registry/cache directory for a full offline recheck")
    parser.add_argument("--output", type=Path, help="Write a new inventory for review without changing the baseline")
    args = parser.parse_args()
    if args.output:
        if not args.cache:
            parser.error("--output requires --cache")
        check_source()
        record = inventory(args.cache)
        with args.output.open("x") as stream:
            json.dump(record, stream, indent=2, sort_keys=True)
            stream.write("\n")
        print("Wrote an unreviewed inventory to", args.output)
    else:
        reviewed = check_review()
        if args.cache:
            require(inventory(args.cache) == reviewed, "changed dependency license declarations")
        print("Verified HOL licensing and inventory coverage for", reviewed["packages"], "locked registry packages")
        if args.cache:
            print("Matched every registry checksum and declared license to the review")
