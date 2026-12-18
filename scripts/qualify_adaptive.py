"""Exercise the reviewed beta archive in a separate disposable SQLite application."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

from check_adaptive_archives import candidates

ROOT = Path(__file__).resolve().parents[1]
APP = Path("qualification/adaptive")



def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def call(*args, cwd):
    result = subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE)
    if result.returncode:
        print(result.stdout)
        result.check_returncode()
    return result.stdout.strip()


def measure(binary, mode, samples, folder):
    start = time.monotonic()
    # Collect rusage in a separate Python process so compiler memory is excluded.
    command = [sys.executable, "-B", "-c", """
import resource, subprocess, sys
subprocess.run(sys.argv[1:], check=True)
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
""", binary, mode, str(samples)]
    rows = call(*command, cwd=folder).splitlines()
    rss = int(rows.pop()) * (1 if sys.platform == "darwin" else 1024)
    result = [json.loads(r) for r in rows]
    if mode == "profiles":
        if len(result) != 12 or any(r["signUs"]["n"] != samples or r["verifyUs"]["n"] != samples for r in result):
            raise ValueError("Incomplete profile sample")
    elif [r["clients"] for r in result] != [1, 4] or any(
            r["clients"] * samples != r["approvals"] or r["approvals"] != r["receiverCount"] for r in result):
        raise ValueError("Incomplete load sample")
    return dict(elapsedSeconds=round(time.monotonic() - start, 2), peakRssBytes=rss, samples=result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--samples", type=int, default=101)
    parser.add_argument("--per-worker", type=int, default=128)
    parser.add_argument("--tests-only", action="store_true", help="Run formatting, lint and recovery tests without timing")
    parser.add_argument("--fetch", action="store_true", help="Fetch the locked test dependencies before offline checks")
    args = parser.parse_args()
    if args.output.exists() or args.samples < 100 or args.per_worker < 100:
        parser.error("Use a new output file and at least 100 observations for each case")
    candidate = candidates()[1]
    archive = args.artifacts / candidate["name"]
    if digest(archive) != candidate["sha256"]:
        raise ValueError("Unreviewed archive")
    sources = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "src/lib.rs", "src/database.rs",
               "src/schema.sql", "src/main.rs", "src/fixture.rs", "src/writer.rs",
               "tests/operations.rs", "tests/capacity.rs"]
    def original(name):
        return ROOT / APP / ("Cargo.toml.in" if name == "Cargo.toml" else name)

    report = dict(betaSha256=digest(archive), runnerSha256=digest(Path(__file__)),
                  scope="Synthetic local SQLite WAL, synchronous FULL, no external effects",
                  inputs={name: digest(original(name)) for name in sources})
    with tempfile.TemporaryDirectory(prefix="adaptive-qualification-") as tmp:
        work = Path(tmp).resolve()
        with tarfile.open(archive) as package:
            package.extractall(work / "sdk", filter="data")
        (work / "sdk" / archive.stem).rename(work / "sdk/adaptive")
        app = work / APP
        for source in sources:
            (app / source).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original(source), app / source)
        report["rustc"] = call("rustc", "-vV", cwd=app).splitlines()
        if args.fetch:
            call("cargo", "fetch", "--locked", cwd=app)
        target = ROOT / "target/adaptive-ops"
        args_cargo = ["--quiet", "--offline", "--locked", "--release", "--target-dir", target]
        call("cargo", "fmt", "--check", cwd=app)
        call("cargo", "clippy", *args_cargo, "--all-targets", "--", "-D", "warnings", cwd=app)
        log = call("cargo", "test", "--test", "operations", "--test", "capacity",
                   *args_cargo, "--", "--format", "pretty", cwd=app)
        # A child may print between the test name and its final "ok". Check
        # both harness exit status and totals instead of requiring one line.
        report["tests"] = sorted(line.split()[1] for line in log.splitlines()
                                 if line.startswith("test ") and " ..." in line)
        if (len(set(report["tests"])) != 10 or
                any(f"test result: ok. {n} passed; 0 failed; 0 ignored;" not in log for n in (4, 6))):
            raise ValueError(log)
        call("cargo", "build", *args_cargo, cwd=app)
        binary = target / "release/adaptive-qualification"
        report["binarySha256"] = digest(binary)
        print("Operational tests passed", report["tests"], flush=True)
        workloads = [] if args.tests_only else [("load", args.per_worker), ("profiles", args.samples)]
        for field, count in workloads:
            print(f"Running {field} with {count} samples per case", flush=True)
            report[field] = measure(binary, field, count, app)
            print(f"{field} passed in {report[field]['elapsedSeconds']} seconds", flush=True)
        if digest(binary) != report["binarySha256"] or any(digest(original(p)) != report["inputs"][p] for p in sources):
            raise ValueError("Inputs changed while measuring")
    args.output.parent.mkdir(exist_ok=True, parents=True)
    with args.output.open("x") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
