"""Replay the published candidate evidence using Python and Node built-ins only."""
import json
from pathlib import Path
import subprocess
import sys

from summarize import FIXTURES, PINS, PRIOR, RC, PROFILES, distribution, replay, validate

HERE = Path(__file__).resolve().parent
DATA = HERE / "evidence"
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_adaptive_040 import CONTENTS, check_workers, require, sha, source_files


def read(name):
    return json.loads((DATA / (name + ".json")).read_bytes())


def check_release():
    files = read("source")
    require(sorted(files) == source_files(), "source inventory changed")
    for name, expected in files.items():
        path = ROOT / name
        require(path.resolve().is_relative_to(ROOT) and not path.is_symlink()
                and sha(path.read_bytes()) == expected, "changed source " + name)
    require(set(PINS["members"]) == CONTENTS, "package inventory")
    for name in ("LICENSE", "NOTICE", "README.md", "CHANGELOG.md", "package.json"):
        src = name if name in ("LICENSE", "NOTICE") else "sdk/portable-0.4/npm/" + name
        require(PINS["members"][name] == files[src], "package input mismatch " + name)
    require(PINS["priorDist"] == {k:v for k,v in PINS["members"].items() if k.startswith("dist/")},
            "runtime changed")
    q = read("qualification")
    require(q["tarballSha256"] == RC and q["tarballBytes"] == PINS["tarballBytes"]
            and q["wasm"]["sha256"] == PINS["wasmSha256"] and q["wasm"]["imports"] == 0
            and q["files"] == sorted(CONTENTS) and q["packRuns"] == 2, "candidate mismatch")
    require(q["publicRelease"] is False and q["production"] is False and q["version"] == "0.4.0",
            "unexpected release claim")
    require(q["workflow"] == dict(retry="AlreadyAccepted", decisions=2, jobs=1, observed=0,
            policies=["1", "2"], rows="9007199254740993", changedFileRejected=True, delivery="unknown"),
            "workflow mismatch")
    require(q["workerSmoke"]["fixtureSha256"] == FIXTURES, "wrong benchmark fixtures")
    check_workers(q)
    for runtime in (q["node"], q["nodeWorker"], q["browsers"]["chromium"], q["browsers"]["webkit"]):
        require(runtime["negativeChecks"] == 86 and runtime["profiles"] == PROFILES
                and runtime["policies"] == ["1","2"] and runtime["receipt"] == "historical"
                and runtime["webCrypto"] == "Ed25519", "runtime coverage")
    commands = read("commands")
    require(commands["independentSha256"] == RC and len(commands["runs"]) == 31 and
            len({r["id"] for r in commands["runs"] if r["exit"] == 0}) == 31, "command results")
    tests = read("tests")
    require(tests["candidate"] == RC and {k:len(set(v)) for k,v in tests["passed"].items()} ==
            {"core-tests":8, "reference-tests":2, "bridge-tests":2, "host-tests":9,
             "node-tests":7, "kit-tests":14}, "test coverage")
    host = read("host-tests")
    require(host["exit"] == host["failed"] == host["ignored"] == 0 and len(host["passed"]) == 68,
            "all-features reference host tests")
    pkg = read("package-review")
    require(pkg["candidate"] == RC and pkg["passed"] and pkg["startupCalls"] == 32
            and pkg["moduleCount"] == 1 and pkg["coverage"]["negativeChecks"] == 86
            and all(pkg[k] == 0 for k in ["runtimeDependencies", "installHooks", "wasmImports", "fetchCalls"]),
            "runtime review")
    deps = read("dependencies")
    require(deps["packageSha256"] == RC and deps["wasmSha256"] == q["wasm"]["sha256"]
            and deps["passed"] and not deps["runtimeDependencies"], "dependency review")
    cargo = deps["cargo"]["reports"]
    require(set(cargo) == {n for n in files if n.endswith("Cargo.lock")} and len(cargo) == 5, "Cargo coverage")
    for name, result in cargo.items():
        require(result["sha256"] == files[name] and result["exit"] == 0
                and not result["warnings"] and not result["vulnerabilities"]["found"], name)
    npm = deps["npmOSV"]
    lock = "sdk/portable-0.4/npm/package-lock.json"
    packages = json.loads((ROOT / lock).read_bytes())["packages"]
    versions = {k.removeprefix("node_modules/"):p["version"] for k,p in packages.items() if k}
    require(commands["npmCheck"] == {"mode":"offline-tree", "lockSha256":files[lock]}
            and npm["lockSha256"] == files[lock] and npm["versions"] == versions
            and not npm["affected"] and not npm["unresolved"], "npm coverage")
    print("Verified", len(files), "release inputs, 31 commands, package and dependency records", flush=True)


def followup():
    results = {}
    for suffix in ("", "2b", "8"):
        name = "arm-chromium-tail" + suffix
        blob = (DATA / "followup" / (name + ".json")).read_bytes()
        session = json.loads(blob)
        validate(name, session)
        results[name] = {"sha256":sha(blob), **{mode:distribution(session, mode)
                                              for mode in ("clone","transfer")}}
    return {"candidate":RC, "original":PINS["original"], "latency":results}


def compare_tails(matrix):
    for scope, percentile in [("worker", "p95"), ("roundTrip", "p95"), ("roundTrip", "p99")]:
        differences = [entry[mode]["candidate"][scope][percentile] - entry[mode]["original"][scope][percentile]
                       for entry in matrix["latency"].values() for mode in ["clone", "transfer"]]
        print(scope, percentile, "faster/equal/slower", sum(d < 0 for d in differences),
              differences.count(0), sum(d > 0 for d in differences), flush=True)


if __name__ == "__main__":
    check_release()
    for label, folder, candidate in [("prior", DATA / "prior", PRIOR), ("current", DATA, RC)]:
        print(label, flush=True)
        compare_tails(replay(folder, candidate))
    extra = followup()
    require(extra == read("followup"), "follow-up digest or summary mismatch")
    print("Linux ARM64 Chromium repeat", flush=True)
    compare_tails(extra)
    subprocess.run(["node", HERE / "replay.mjs"], check=True)
