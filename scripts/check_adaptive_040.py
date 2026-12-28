"""Offline release consistency check. Never extracts or executes a supplied package."""
import argparse
import base64
import hashlib
import io
import json
import math
from pathlib import Path
import tarfile

PACKAGE = "hashgraphonline-ark30-0.4.0.tgz"
FILES = {
    PACKAGE, "verify.mjs", "preview.txt", "package.json", "README.md",
    "sample/evidence.json", "sample/receipt.json", "sample/pin.txt",
    "qualification.json", "source.json", "commands.json",
}
CONTENTS = {
    "package.json", "README.md", "CHANGELOG.md", "LICENSE",
    "NOTICE", "THIRD-PARTY.txt", "dist/index.js", "dist/module.js", "dist/index.d.ts",
}
PROFILES = ["classical", "hybrid-standard", "hybrid-protected", "standard", "protected", "root"]
ROOT = Path(__file__).resolve().parents[1]

def source_files():
    """Only public source, fixtures and manifests needed for this release."""
    paths = {
        "LICENSE", "NOTICE", "crates/ark30-crypto/src/lib.rs", "crates/ark30-crypto/src/rustcrypto.rs",
        ".github/workflows/adaptive-040.yml", "docs/adaptive-0.4.0.md",
        "sdk/portable-0.4/BENCHMARKS.md",
        "scripts/qualify_adaptive_040.py", "scripts/check_adaptive_040.py", "scripts/test_adaptive_040.py",
        "scripts/package_adaptive_040.py",
        "sdk/adaptive-0.3/README.md", "sdk/adaptive-0.3/tests/openssl-v1.json",
        "sdk/adaptive-0.4/README.md", "sdk/adaptive-0.4/tests/dual.json", "sdk/adaptive-0.4/tests/dual-reversed.json",
        "starters/adaptive-0.3/node/package.json", "starters/adaptive-0.3/node/client.ts",
        "starters/adaptive-0.3/node/local.ts", "starters/adaptive-0.3/node/transport.ts",
        "starters/adaptive-0.3/sample/evidence.json", "starters/adaptive-0.3/sample/receipt.json",
        "starters/adaptive-0.3/sample/pin.txt",
        "starters/adaptive-0.4/preview.mjs", "starters/adaptive-0.4/preview.txt",
        "starters/adaptive-0.4/verify.mjs", "starters/adaptive-0.4/README.md",
    }
    for folder in ("sdk/adaptive-0.3", "sdk/adaptive-0.4", "sdk/adaptive-0.4/tests/reference",
                   "sdk/portable-0.4", "starters/adaptive-0.3/service"):
        paths.update(folder + "/" + name for name in ("Cargo.lock", "Cargo.toml"))
    paths.add("sdk/adaptive-0.4/verify/Cargo.toml")
    paths.update("sdk/portable-0.4/npm/" + name for name in (
        "build.mjs", "tsconfig.json", "package.json", "package-lock.json", "README.md", "CHANGELOG.md"))
    for pattern in (
        "sdk/adaptive-0.3/src/**/*.rs", "sdk/adaptive-0.3/tests/**/*.rs", "sdk/adaptive-0.3/examples/**/*.rs",
        "sdk/adaptive-0.3/config/*.json", "sdk/adaptive-0.3/tests/compat/*.json",
        "sdk/adaptive-0.4/*.rs", "sdk/adaptive-0.4/build/*.rs", "sdk/adaptive-0.4/src/*.rs",
        "sdk/adaptive-0.4/verify/*.rs", "sdk/adaptive-0.4/verify/src/*.rs",
        "sdk/adaptive-0.4/tests/*.rs", "sdk/adaptive-0.4/tests/reference/src/*.rs",
        "sdk/portable-0.4/src/*.rs", "sdk/portable-0.4/build/*.rs", "sdk/portable-0.4/npm/src/*.ts", "sdk/portable-0.4/npm/test/*.mjs",
        "sdk/portable-0.4/npm/test/*.ts", "starters/adaptive-0.3/service/src/*.rs",
    ):
        paths.update(p.relative_to(ROOT).as_posix() for p in ROOT.glob(pattern))
    return sorted(paths)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, issue):
    if not ok:
        raise ValueError(issue)


def sums(folder):
    return "".join(f"{sha((folder / name).read_bytes())}  {name}\n" for name in sorted(FILES)).encode()


def inspect_package(raw):
    require(0 < len(raw) < 8 << 20, "unexpected package size")
    result = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as package:
        for member in package:
            name = member.name.removeprefix("package/")
            require(member.name == "package/" + name and name in CONTENTS and name not in result,
                    "unexpected or duplicate package member")
            require(member.isfile() and 0 < member.size <= 4 << 20, "unsafe package entry")
            result[name] = package.extractfile(member).read()
    require(result.keys() == CONTENTS, "missing member")
    info = json.loads(result["package.json"])
    require(info["name"] == "@hashgraphonline/ark30" and info["version"] == "0.4.0"
            and info["private"] is True, "package identity or publication flag")
    require(info.get("license") == "Apache-2.0" and all(
        result[name] == (ROOT / name).read_bytes() for name in ["LICENSE", "NOTICE"]),
        "license or notice mismatch")
    scripts = {"build", "test", "qualify"}
    scripts.update({"test:workers", "bench:workers"})
    require(not any(info.get(key) for key in ("dependencies", "optionalDependencies", "peerDependencies"))
            and set(info.get("scripts", {})) == scripts, "unexpected package behavior")
    module = result["dist/module.js"]
    prefix = b'export const binary = "'
    require(module.startswith(prefix) and module.endswith(b'"\n'), "module envelope")
    binary = base64.b64decode(module[len(prefix):-2], validate=True)
    require(binary.startswith(b"\0asm\x01\0\0\0"), "WebAssembly header")
    require(not any(s in binary for s in (b"/Users/", b"/private/", b"/home/", b"/tmp/", b"/.cargo/")),
            "nonportable build path")
    return result, binary


def check_workers(q):
    require("nodeWorker" in q and "workerSmoke" in q, "missing worker results")
    runtimes = {"nodeWorker": q["nodeWorker"], **q["browsers"]}
    smoke = q["workerSmoke"]
    require(smoke["mode"] == "bench" and smoke["schema"] == 1 and
            smoke["packages"]["candidate"]["tarballSha256"] == q["tarballSha256"] and
            smoke["packages"]["candidate"]["wasmSha256"] == q["wasm"]["sha256"],
            "worker benchmark package mismatch")
    require(smoke["engines"].keys() == runtimes.keys() and
            smoke["method"]["rounds"] == 2 and smoke["method"]["batches"] == 1 and
            smoke["method"]["eligible"] is False and smoke["method"]["paired"] is False and
            smoke["gate"] == {"status": "informational", "issues": []}, "worker smoke scope")
    calls = {"classical": 24, "hybrid-standard": 10, "hybrid-protected": 4, "standard": 16,
             "protected": 4, "root": 3, "receiptText": 24, "receiptBytes": 24, "receipt1MiB": 5,
             "reviewAndAttach": 2, "rpcClone": 16, "rpcTransfer": 16}
    for name, result in runtimes.items():
        require(result["messages"] == 24 and result["transferred"] == 12 and result["mixed"] == 48
                and result["refused"] == 27 and result["boundary"] == 8 << 20
                and result["fallback"] is True and result["restart"] is True
                and result["missingWasm"] == "unavailable", "worker stress coverage")
        record = smoke["engines"][name]
        runs = record["raw"]["candidate"]
        require(record["version"] == result["version"] and len(runs) == 2, "worker engine mismatch")
        for run in runs:
            require(run["rows"].keys() == calls.keys(), "missing worker workload")
            for key, expected in calls.items():
                row = run["rows"][key]
                require(row["calls"] == expected and len(row["samples"]) == 1 and
                        math.isfinite(row["samples"][0]) and row["samples"][0] > 0,
                        "invalid worker timing")
        for key in calls:
            mean = sum(run["rows"][key]["samples"][0] for run in runs) / 2
            require(record["candidate"][key]["p50"] == mean, "worker summary mismatch")


def check(folder, expected=None, compare_source=False):
    entries = list(folder.rglob("*"))
    require(not any(p.is_symlink() for p in entries), "links are not part of this kit")
    require({p.relative_to(folder).as_posix() for p in entries if p.is_file()} == FILES | {"SHA256SUMS"},
            "unexpected kit inventory")
    recorded = (folder / "SHA256SUMS").read_bytes()
    if expected is not None:
        require(sha(recorded) == expected, "independent checksum mismatch")
    require(sums(folder) == recorded, "kit digest mismatch")
    def load(name):
        return json.loads((folder / name).read_bytes())
    q = load("qualification.json")
    require(q["publicRelease"] is False and q["production"] is False, "unapproved promotion")
    raw = (folder / PACKAGE).read_bytes()
    members, binary = inspect_package(raw)
    require(q["name"] == "@hashgraphonline/ark30" and q["version"] == "0.4.0"
            and q["tarballSha256"] == sha(raw) and q["tarballBytes"] == len(raw)
            and q["packRuns"] == 2 and q["files"] == sorted(CONTENTS), "archive record mismatch")
    require(q["wasm"]["imports"] == 0 and q["wasm"]["bytes"] == len(binary)
            and q["wasm"]["sha256"] == sha(binary), "module record mismatch")
    require(q["browsers"].keys() == {"chromium", "webkit"}
            and all(b["offline"] is True for b in q["browsers"].values()), "browser coverage")
    check_workers(q)
    for runtime in [q["node"], *q["browsers"].values(), q["nodeWorker"]]:
        require(runtime["profiles"] == PROFILES and runtime["legacy"] == ["0.1.0", "0.1.1"]
                and set(runtime["walletOrders"]) == {"ed25519,ecdsa-secp256k1", "ecdsa-secp256k1,ed25519"}
                and runtime["negativeChecks"] >= 86 and runtime["policies"] == ["1", "2"]
                and runtime["receipt"] == "historical" and runtime["webCrypto"] == "Ed25519",
                "missing compatibility checks")
        require(set(runtime["verificationMs"]) == set(PROFILES), "profile timing coverage")
        for sample in [runtime["receiptMs"], *runtime["verificationMs"].values()]:
            require(sample["n"] >= 25 and 0 <= sample["p50"] <= sample["p95"], "invalid timing data")
    require(q["workflow"] == dict(retry="AlreadyAccepted", decisions=2, jobs=1, observed=0,
            policies=["1", "2"], rows="9007199254740993", changedFileRejected=True, delivery="unknown"),
            "missing workflow coverage")
    evidence = load("sample/evidence.json")
    require(evidence["receipt"] == load("sample/receipt.json")
            and evidence["receipt"]["genesis"] == (folder / "sample/pin.txt").read_text().strip()
            and evidence["terms"]["fields"]["artifact"] == sha((folder / "preview.txt").read_bytes()),
            "inconsistent sample")
    commands = load("commands.json")
    sources = load("source.json")
    lock_digest = sources["sdk/portable-0.4/npm/package-lock.json"]
    require(commands["npmCheck"] == {"mode": "offline-tree", "lockSha256": lock_digest},
            "npm evidence mismatch")
    require(commands["independentSha256"] == sha(raw), "independent rebuild")
    ids = [row["id"] for row in commands["runs"]]
    required = {"rust", "host-rust", "node", "npm", "audit", "npm-install", "npm-tree", "build",
                "consumer", "wasm-clippy", "node-tests", "host-build", "host-tests", "worker-smoke",
                "audit-core", "audit-reference", "audit-host", "audit-bridge", "audit-legacy",
                "rebuild-install", "rebuild", "repack"}
    required.update(f"{label}-{step}" for label in ("core", "reference", "bridge")
                    for step in ("format", "clippy", "tests"))
    require(len(ids) == len(required) and set(ids) == required, "missing release checks")
    require(all(row["exit"] == 0 for row in commands["runs"]), "failed command")
    require(len(sources) >= 40 and sources["sdk/portable-0.4/npm/package.json"] == sha(members["package.json"]),
            "missing package source")
    if compare_source:
        require(sorted(sources) == source_files(), "unexpected input list")
        for name, digest in sources.items():
            path = ROOT / name
            require(path.resolve().is_relative_to(ROOT) and not path.is_symlink(), "unsafe source path")
            require(sha(path.read_bytes()) == digest, "source changed " + name)
    return sha(recorded)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kit", type=Path)
    parser.add_argument("--expected", help="independently obtained SHA-256 of SHA256SUMS")
    parser.add_argument("--compare-source", action="store_true")
    args = parser.parse_args()
    print("Consistent developer candidate", check(args.kit, args.expected, args.compare_source))
