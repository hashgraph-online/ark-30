"""Validate and replay the public worker qualification records."""
import argparse
from hashlib import sha256
import json
import math
from pathlib import Path
from statistics import median

PINS = json.loads((Path(__file__).parent / "evidence/artifact.json").read_bytes())
ORIGINAL, RC = PINS["original"], PINS["candidate"]
PRIOR = "4e44d09cc9fdb47a2e2ea4245159db2f06777617be93da84c76c02c2a88d0bcd"
FIXTURES = "bbcf64828f6e0c9a7abb854d5f5a20742c05579333f871f256382cb48ae982c7"
COMMON = ["nodeWorker", "chromium", "webkit"]
CHECKS = {f"{p}-{e}-check" for p in ["mac","arm","x64"] for e in [*COMMON,"firefox"]}
CHECKS.update(["mac-chrome-check", "arm-nodeWorker-check24", "x64-nodeWorker-check24"])
TAILS = {f"{p}-{e}-tail{s}" for e in COMMON for p, suffixes in
         [("mac", ("", "b")), ("arm", ("", "8", "2b"))] for s in suffixes}
TAILS.update(["mac-firefox-tail","mac-chrome-tail","arm-firefox-tail8"])
PROFILES = ["classical","hybrid-standard","hybrid-protected","standard","protected","root"]


def need(ok, label):
    if not ok:
        raise ValueError(label)


def ranks(values):
    xs = sorted(values)
    return {"p50": median(xs), "p95": xs[math.ceil(.95*len(xs))-1],
            "p99": xs[math.ceil(.99*len(xs))-1], "maximum": xs[-1]}


def validate(key, data, candidate=RC):
    need(key in CHECKS | TAILS and data["version"] == 1, "unknown session")
    need(not {"cpu", "osRelease", "parallelism", "started", "finished"} & data.keys(), "host metadata")
    host, engine, kind = key.split("-")
    need(data["candidate"] == candidate and data["fixtures"] == FIXTURES and data["offline"] is True, key)
    need(data["platform"] == ("darwin" if host == "mac" else "linux"), key)
    need(data["arch"] == ("x64" if host == "x64" else "arm64") and data["engine"] == engine, key)
    need(data["engineVersion"] and data["playwright"] == "1.66.0", key)
    if key in CHECKS:
        need(data["mode"] == "check" and all(data[k] is True for k in
             ["passed","restart","unavailable","fallback"]), key)
        tests = data["coverage"]
        need(tests["profiles"] == PROFILES and tests["legacy"] == ["0.1.0","0.1.1"]
             and set(tests["walletOrders"]) == {"ed25519,ecdsa-secp256k1","ecdsa-secp256k1,ed25519"} and tests["receipt"] == "historical", key)
        need(all(tests[k] == value for k,value in dict(negativeChecks=86, refused=27, mixed=48,
             boundary=8388608, messages=24, transferred=12).items()), key)
        if engine == "nodeWorker":
            major = "v24." if host == "mac" or kind == "check24" else "v26."
            need(data["node"].startswith(major) and data["mainThread"]["negativeChecks"] == 86, key)
        return
    need(data["mode"] == "tail" and data["original"] == ORIGINAL and host != "x64", key)
    need(data["perMode"] == 128 and len(data["rounds"]) == 8 and data["warmupPerWorker"] == 24, key)
    if host == "arm":
        need(data["containerCPUs"] == (8 if kind == "tail8" else 2), key)
    need(data["samples"] == ["roundTripMs","inWorkerMs","workerThreadCpuMs"], key)
    for i, pair in enumerate(data["rounds"]):
        need(pair["order"] == (["candidate","original"] if i%2 else ["original","candidate"]), key)
        for role in pair["order"]:
            need(math.isfinite(pair[role]["clockStepMs"]) and pair[role]["clockStepMs"] >= 0, key)
            rows = pair[role]["rows"]
            need(set(rows) == {"clone","transfer"}, key)
            for batch in rows.values():
                need(len(batch) == 128, key)
                for wall, work, cpu in batch:
                    need(math.isfinite(wall) and math.isfinite(work) and wall >= 0 and work >= 0, key)
                    need((math.isfinite(cpu) and cpu >= 0) if engine == "nodeWorker" else cpu is None, key)


def distribution(data, mode):
    result = {}
    per_pair = {}
    for role in ["original", "candidate"]:
        sets = [p[role]["rows"][mode] for p in data["rounds"]]
        per_pair[role] = [ranks([x[0] for x in batch])["p95"] for batch in sets]
        rows = [row for batch in sets for row in batch]
        slowest = max(rows, key=lambda x:x[0])
        result[role] = {"n": len(rows), "roundTrip": ranks([r[0] for r in rows]),
                        "worker": ranks([r[1] for r in rows]), "slowest": slowest,
                        "workerCPU": ranks([r[2] for r in rows]) if rows[0][2] is not None else None}
    diffs = [b-a for a,b in zip(per_pair["original"],per_pair["candidate"],strict=True)]
    result["pairedP95"] = {"medianChangeMs":median(diffs),"faster":sum(d<0 for d in diffs),
                           "slower":sum(d>0 for d in diffs), "ties":diffs.count(0)}
    return result


def summarize(raw, candidate=RC):
    need(set(raw)==CHECKS | TAILS,"unexpected session list")
    report = {"candidate":candidate, "original":ORIGINAL, "tests":{}, "latency":{}, "requests":0}
    for key, blob in sorted(raw.items()):
        data = json.loads(blob)
        validate(key, data, candidate)
        if key in CHECKS:
            report["tests"][key] = data
        else:
            info = {k:data[k] for k in ["engineVersion","engine","node","containerCPUs"] if k in data}
            info["clockStepMs"] = median(r[role]["clockStepMs"] for r in data["rounds"] for role in r["order"])
            for mode in ["clone","transfer"]:
                info[mode] = distribution(data, mode)
                report["requests"] += sum(info[mode][v]["n"] for v in ["original","candidate"])
            report["latency"][key] = info
    return report


def replay(folder, candidate=RC, write=False):
    sessions = folder / "sessions"
    names = sorted(CHECKS | TAILS)
    need(sorted(f.name for f in sessions.iterdir()) == [n+".json" for n in names], "session inventory")
    raw = {n:(sessions / (n+".json")).read_bytes() for n in names}
    summary = summarize(raw, candidate)
    summary["sessionSha256"] = {n:sha256(blob).hexdigest() for n,blob in raw.items()}
    result = folder / "matrix.json"
    if write:
        with result.open("x") as stream:
            json.dump(summary, stream, indent=2)
            stream.write("\n")
    need(json.loads(result.read_bytes()) == summary, "summary or session digest mismatch")
    print(len(CHECKS), "passed runtime checks,", len(TAILS), "latency runs,", summary["requests"], "timed requests")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--write", action="store_true", help="collect a new matrix from the sessions subdirectory")
    parser.add_argument("--prior", action="store_true", help="replay the previous candidate")
    args = parser.parse_args()
    replay(args.folder, PRIOR if args.prior else RC, args.write)
