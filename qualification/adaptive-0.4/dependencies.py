"""Offline comparison of the candidate's five Rust locks, npm lock and actual package with public advisories."""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from check_adaptive_040 import inspect_package, PACKAGE, require, sha

PINS = json.loads((Path(__file__).parent / "evidence/artifact.json").read_bytes())
NPM = ROOT / "sdk/portable-0.4/npm"
LOCKS = ["sdk/adaptive-0.3", "sdk/adaptive-0.4", "sdk/adaptive-0.4/tests/reference",
         "sdk/portable-0.4", "starters/adaptive-0.3/service"]


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def cargo(db):
    rev = output("git", "-C", db, "log", "-1", "--format=%H")
    require(not output("git", "-C", db, "status", "--porcelain"), "dirty advisory database")
    reports = {}
    for folder in LOCKS:
        name = folder + "/Cargo.lock"
        p = subprocess.run(["cargo", "audit", "--no-fetch", "--db", db, "--deny", "warnings",
                            "--file", ROOT / name, "--json"], stdout=subprocess.PIPE)
        report = json.loads(p.stdout)
        reports[name] = {"sha256": sha((ROOT / name).read_bytes()), "exit": p.returncode,
                         **{k:report[k] for k in ["database", "lockfile", "vulnerabilities", "warnings"]}}
    return {"database": rev, "tool": output("cargo", "audit", "--version"), "reports": reports}


def npm(zip_path, generation):
    packages = json.loads((NPM / "package-lock.json").read_bytes())["packages"]
    versions = {key.removeprefix("node_modules/"): p["version"] for key, p in packages.items() if key}
    require(all("node_modules/" not in name for name in versions), "unhandled nested dependency")
    require(all(p.get("integrity", "").startswith("sha512-") and p.get("dev") is True and
                p.get("resolved", "").startswith("https://registry.npmjs.org/")
                for name, p in packages.items() if name), "unexpected lockfile dependency")
    records, hits = 0, []
    with ZipFile(zip_path) as archive:
        for info in archive.infolist():
            if not info.filename.endswith(".json"):
                continue
            require(info.file_size < 64 << 20, "oversized record")
            row = json.loads(archive.read(info))
            records += 1
            if row.get("withdrawn"):
                continue
            for item in row.get("affected", []):
                pkg = item.get("package", {})
                if pkg.get("ecosystem") != "npm" or pkg.get("name") not in versions:
                    continue
                name = pkg["name"]
                hits.append({"id": row["id"], "name": name, "version": versions[name],
                             "listed": versions[name] in item.get("versions", []),
                             "ranges": item.get("ranges", []), "enumerated": bool(item.get("versions"))})
    require(records > 1000, "incomplete advisory input")
    npm_path = str(Path(shutil.which("npm")).resolve())
    result = subprocess.run(["node", str(Path(__file__).with_name("ranges.cjs")), npm_path],
                            input=json.dumps(hits), capture_output=True, text=True)
    require(result.returncode == 0, result.stderr)
    with zip_path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"generation": generation, "datasetSHA256": digest, "records": records,
            "lockSha256": sha((NPM / "package-lock.json").read_bytes()), "versions": versions,
            "matchingAffectedEntries": len(hits), **json.loads(result.stdout)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("db", type=Path)
    parser.add_argument("osv", type=Path)
    parser.add_argument("generation")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--package", type=Path, default=ROOT / "target/adaptive-040-results" / PACKAGE)
    args = parser.parse_args()
    raw = args.package.read_bytes()
    require(sha(raw) == PINS["candidate"], "unexpected package digest")
    files, wasm = inspect_package(raw)
    require((NPM / "package.json").read_bytes() == files["package.json"], "manifest mismatch")
    info = json.loads(files["package.json"])
    require(info["private"] and "dependencies" not in info, "unexpected runtime dependency")
    result = {"packageSha256": sha(raw), "wasmSha256": sha(wasm),
              "runtimeDependencies": [], "cargo": cargo(args.db),
              "npmOSV": npm(args.osv, args.generation)}
    result["passed"] = (not result["npmOSV"]["affected"] and not result["npmOSV"]["unresolved"]
                        and all(v["exit"] == 0 and not v["vulnerabilities"]["found"] and not v["warnings"]
                                for v in result["cargo"]["reports"].values()))
    args.destination.parent.mkdir(parents=True, exist_ok=True)
    with args.destination.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps(result["npmOSV"]))
    print(result["cargo"]["database"], "passed", result["passed"])
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
