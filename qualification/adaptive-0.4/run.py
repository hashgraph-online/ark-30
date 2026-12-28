"""Run pinned package checks and paired latency trials. No image pulls, publication or uploads."""
import argparse
import os
import shutil
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from summarize import CHECKS, TAILS, ORIGINAL, RC, validate

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_adaptive_040 import PACKAGE, require, sha, source_files

IMAGES = {
    "arm": ("mcr.microsoft.com/playwright@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe",
            "node@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202"),
    "x64": ("mcr.microsoft.com/playwright@sha256:53d5d5e3cd8179ce4918b00797931f5bc2c4ea4963349bef423e6d43628308e9", "node@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c")
}


def command(key, source, candidate, baseline):
    host, engine, run = key.split("-")
    mode = "tail" if run.startswith("tail") else "check"
    if host == "mac":
        return ["node", HERE / "matrix.mjs", mode, engine, candidate] + (
            [baseline] if mode == "tail" else [])
    old_node = run == "check24" or (mode == "tail" and engine == "nodeWorker")
    arch = "arm64" if host == "arm" else "amd64"
    args = ["docker","run","--rm","--pull=never","--platform=linux/" + arch,"--network=none",
            "--read-only","--cap-drop=ALL","--security-opt=no-new-privileges",
            "--user=" + ("node" if old_node else "pwuser"), "--shm-size=1g",
            "--tmpfs=/tmp:rw,nosuid,nodev,size=1g","--env","HOME=/tmp","--env","npm_config_offline=true"]
    mounts = [(source,"/snapshot"),(HERE,"/suite"),(candidate,"/candidate.tgz")]
    if mode == "tail":
        args.append("--cpuset-cpus=" + ("2-9" if run == "tail8" else "2,3"))
        mounts.append((baseline, "/original.tgz"))
    for src, dst in mounts:
        args.extend(["--mount", f"type=bind,src={src},dst={dst},readonly"])
    args.extend(["--workdir=/snapshot", IMAGES[host][int(old_node)],
                 "node", "/suite/matrix.mjs", mode, engine, "/candidate.tgz"])
    if mode == "tail":
        args.append("/original.tgz")
    return args


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("session", choices=["all", *sorted(CHECKS | TAILS)])
    p.add_argument("results", type=Path)
    p.add_argument("--candidate", type=Path, default=ROOT / "target/adaptive-040-results" / PACKAGE)
    p.add_argument("--baseline", type=Path, help="original 0.4.0 archive, required for tail runs")
    p.add_argument("--firefox-cache", type=Path, help="optional separate Playwright cache on macOS")
    args = p.parse_args()
    keys = sorted(CHECKS) + sorted(TAILS) if args.session == "all" else [args.session]
    candidate = args.candidate.resolve()
    baseline = args.baseline.resolve() if args.baseline else None
    require(sha(candidate.read_bytes()) == RC, "unexpected candidate archive")
    if any(key in TAILS for key in keys):
        require(baseline and sha(baseline.read_bytes()) == ORIGINAL, "expected the baseline archive")
    args.results.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="ark30-session-") as tmp:
        source = Path(tmp).resolve()
        # Never mount the working checkout, credentials or dependency caches.
        for name in source_files():
            path = ROOT / name
            require(path.resolve().is_relative_to(ROOT) and not path.is_symlink(), "unsafe source")
            (source / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, source / name)
        subprocess.run(["npm", "ci", "--offline", "--ignore-scripts", "--no-fund", "--no-audit"],
                       cwd=source / "sdk/portable-0.4/npm", check=True)
        for key in keys:
            destination = args.results / (key + ".json")
            require(not destination.exists(), "use a fresh results directory")
            env = os.environ.copy()
            if key.startswith("mac-firefox-") and args.firefox_cache:
                env["PLAYWRIGHT_BROWSERS_PATH"] = str(args.firefox_cache.resolve())
            print("Running", key, flush=True)
            blob = subprocess.check_output(command(key, source, candidate, baseline), cwd=source, env=env)
            validate(key, json.loads(blob))
            with destination.open("xb") as out:
                out.write(blob)
            print("Verified", key, flush=True)


if __name__ == "__main__":
    main()
