"""Collect public GitHub Actions metadata for an exact release checkout.

The release verifier calls validate_ci offline on the CI owner's signed evidence.
Collecting public responses alone never approves a release.
"""
import argparse
import json
from pathlib import Path
import subprocess
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
TARGET = "hashgraph-online/ark-30"
API = f"https://api.github.com/repos/{TARGET}/actions/runs"
ADAPTIVE = ".github/workflows/adaptive-archives.yml"
WORKSPACE = ".github/workflows/ci.yml"
RUNNERS = ("ubuntu-24.04", "ubuntu-24.04-arm", "macos-15")
RUST = ("1.88.0", "stable")
MATRIX = {f"verify ({runner}, {rust})": (runner, rust) for runner in RUNNERS for rust in RUST}
WORKFLOWS = {ADAPTIVE: MATRIX, WORKSPACE: {"verify": ("ubuntu-24.04", None)}}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def positive(number):
    return type(number) is int and number > 0


def successful(item):
    return item["status"] == "completed" and item["conclusion"] == "success"


def required_steps(runner, rust):
    if rust is None:
        return {"Install native build dependencies", "Verify Rust and public test vectors",
                "Exercise the file-backed signer and verifier"}
    steps = {"Prepare toolchain", "Check workspace integration"}
    if rust == "1.88.0":
        steps.add("Qualify archive bytes using the original packaging toolchain")
        if runner == "ubuntu-24.04":
            steps.add("Compare the crates.io dry run to the beta archive")
            steps.add("Validate release decisions and recover after process termination")
    return steps


def validate_ci(evidence, commit):
    """Require one complete successful attempt per workflow at the same commit."""
    require(set(evidence) == set(WORKFLOWS), "Missing or unexpected CI workflow")
    runs, jobs = set(), set()
    for path, expected in WORKFLOWS.items():
        run = evidence[path]["run"]
        result = evidence[path]["jobs"]
        run_id, attempt = run["id"], run["run_attempt"]
        require(positive(run_id) and run_id not in runs and positive(attempt), "Invalid CI run or attempt")
        runs.add(run_id)
        require(run["repository"]["full_name"] == run["head_repository"]["full_name"] == TARGET
                and run["path"].split("@", 1)[0] == path and run["head_sha"] == commit
                and run["event"] in ("push", "workflow_dispatch") and successful(run),
                "CI run failed or differs from the release source")
        rows = result["jobs"]
        require(result["total_count"] == len(rows) == len(expected)
                and {job["name"] for job in rows} == set(expected), "Incomplete or duplicate CI jobs")
        for job in rows:
            runner, rust = expected[job["name"]]
            require(positive(job["id"]) and job["id"] not in jobs and job["run_id"] == run_id
                    and job.get("run_attempt") == attempt and job["head_sha"] == commit
                    and job["labels"] == [runner] and successful(job), "Failed or mismatched CI job")
            jobs.add(job["id"])
            for name in required_steps(runner, rust):
                steps = [step for step in job["steps"] if step["name"] == name]
                require(len(steps) == 1 and successful(steps[0]), "Missing or unsuccessful CI step " + name)


def read(path):
    url = API + path
    request = Request(url, headers={"Accept": "application/vnd.github+json"})
    with urlopen(request, timeout=30) as response:
        require(response.url == url and response.status == 200, "Unexpected GitHub API response")
        data = response.read(4_000_001)
    require(len(data) <= 4_000_000, "Oversize CI metadata")
    return json.loads(data)


def collect(adaptive_id, workspace_id, commit):
    evidence = {}
    for path, run_id in ((ADAPTIVE, adaptive_id), (WORKSPACE, workspace_id)):
        require(positive(run_id), "Expected numeric GitHub run ID")
        run = read(f"/{run_id}")
        attempt = run["run_attempt"]
        require(run["id"] == run_id and positive(attempt), "Unexpected GitHub run")
        jobs = read(f"/{run_id}/attempts/{attempt}/jobs?per_page=100")
        evidence[path] = {"run": run, "jobs": jobs}
    validate_ci(evidence, commit)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adaptive_id", type=int)
    parser.add_argument("workspace_id", type=int)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    require(not subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT),
            "Collect CI evidence from the clean release commit")
    evidence = collect(args.adaptive_id, args.workspace_id, commit)
    with args.output.open("x") as stream:
        json.dump(evidence, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
    print(f"Verified six Adaptive jobs and workspace CI at {commit}. CI owner review required.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"HOLD. Unable to verify hosted CI. {exc}") from exc
