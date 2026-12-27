"""Build and exercise the portable developer candidate in a fresh source tree."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from check_adaptive_040 import PACKAGE, ROOT, check, require, sha, source_files, sums

CORE = "sdk/adaptive-0.4"
BRIDGE = "sdk/portable-0.4"
REFERENCE = CORE + "/tests/reference"
HOST = "starters/adaptive-0.3/service"
LEGACY = "sdk/adaptive-0.3"
NPM = BRIDGE + "/npm"


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def qualify(destination):
    require(not destination.exists(), "choose a fresh output directory")
    runs = []
    environment = os.environ.copy()
    environment.update(npm_config_offline="true", npm_config_audit="false", CARGO_NET_OFFLINE="true")
    with tempfile.TemporaryDirectory(prefix="ark30-040-") as work:
        root = Path(work).resolve() / "sources"
        repeat = root.parent / "independent-build"
        out = root.parent / "kit"
        sources = {}
        for name in source_files():
            src = ROOT / name
            require(src.resolve().is_relative_to(ROOT) and not src.is_symlink(), "unexpected source")
            dst = root / name
            dst.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(src, dst)
            second = repeat / name
            second.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(dst, second)
            sources[name] = sha(dst.read_bytes())

        def run(label, args, cwd=".", tree=root):
            print(f"[{label}]", " ".join(args), flush=True)
            start = time.monotonic()
            p = subprocess.run(args, cwd=tree / cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               env=environment)
            output = p.stdout.decode("utf-8", "replace")
            print(output, flush=True)
            p.check_returncode()
            runs.append({"id": label, "tree": tree.name, "directory": cwd, "exit": p.returncode,
                         "command": [a.replace(str(out), "$KIT") for a in args],
                         "seconds": round(time.monotonic() - start, 3)})
            return output.strip()

        versions = {name: run(name, command) for name, command in (
            ("rust", ["rustc", "+1.88.0", "-Vv"]), ("host-rust", ["rustc", "+1.89.0", "-Vv"]),
            ("node", ["node", "--version"]), ("npm", ["npm", "--version"]),
            ("audit", ["cargo", "audit", "--version"]),
        )}
        require(versions["node"].startswith("v24."), "qualify using Node 24")
        for label, folder in [("core", CORE), ("reference", REFERENCE), ("bridge", BRIDGE),
                              ("host", HOST), ("legacy", LEGACY)]:
            run("audit-" + label, ["cargo", "audit", "--no-fetch", "--deny", "warnings",
                 "--file", folder + "/Cargo.lock"])

        for label, folder in [("core", CORE), ("reference", REFERENCE), ("bridge", BRIDGE)]:
            run(label+"-format", ["cargo", "+1.88.0", "fmt", "--all", "--", "--check"], folder)
            run(label+"-clippy", ["cargo", "+1.88.0", "clippy", "--locked", "--offline",
                "--workspace", "--all-targets", "--", "-D", "warnings"], folder)
            run(label+"-tests", ["cargo", "+1.88.0", "test", "--locked", "--offline",
                "--workspace", "--release"], folder)
        run("wasm-clippy", ["cargo", "+1.88.0", "clippy", "--offline", "--locked",
            "--target", "wasm32-unknown-unknown", "--", "-D", "warnings"], BRIDGE)
        run("host-tests", ["cargo", "+1.88.0", "test", "--offline", "--locked", "--release",
            "--test", "application", "--no-default-features", "--features", "app"], LEGACY)
        run("host-build", ["cargo", "+1.89.0", "build", "--release", "--locked", "--offline"], HOST)
        run("npm-install", ["npm", "ci", "--offline", "--ignore-scripts", "--no-fund", "--no-audit"], NPM)
        lock = NPM + "/package-lock.json"
        # Check the installed graph locally. OSV review is a separate evidence step.
        run("npm-tree", ["npm", "ls", "--offline", "--all", "--json"], NPM)
        npm_check = {"mode": "offline-tree", "lockSha256": sources[lock]}
        run("build", ["npm", "run", "build"], NPM)
        run("node-tests", ["npm", "test"], NPM)
        run("consumer", ["npm", "run", "qualify", "--", str(out)], NPM)
        # Exercise the timing harness with the actual tarball on every CI runner.
        # Only a full, paired run is eligible to report a performance decision.
        run("worker-smoke", ["npm", "run", "bench:workers", "--", "--quick",
            "--candidate", str(out / PACKAGE), "--candidate-sha256", sha((out / PACKAGE).read_bytes()),
            "--out", "worker-smoke.json"], NPM)
        result = json.loads((out / "qualification.json").read_bytes())
        result["workerSmoke"] = json.loads((root / NPM / "worker-smoke.json").read_bytes())
        write_json(out / "qualification.json", result)
        # Recompile every npm runtime input under a different path and target cache.
        run("rebuild-install", ["npm", "ci", "--offline", "--ignore-scripts", "--no-fund", "--no-audit"], NPM, repeat)
        run("rebuild", ["npm", "run", "build"], NPM, repeat)
        run("repack", ["npm", "pack", "--ignore-scripts", "--offline", "--json"], NPM, repeat)
        rebuilt = repeat / NPM / PACKAGE
        require(rebuilt.read_bytes() == (out / PACKAGE).read_bytes(), "independent package builds differed")

        # Verify every copied input is still exactly the one we tested.
        require(all(sha((root / name).read_bytes()) == digest for name, digest in sources.items()),
                "source tree changed during qualification")
        write_json(out / "source.json", sources)
        write_json(out / "commands.json", {"tools": versions, "runs": runs, "npmCheck": npm_check,
                                          "independentSha256": sha(rebuilt.read_bytes())})
        (out / "SHA256SUMS").write_bytes(sums(out))
        pin = check(out, compare_source=True)
        subprocess.run([sys.executable, "-B", str(root / "scripts/test_adaptive_040.py"),
                        str(out), "-v"], cwd=root, check=True)
        require(not destination.exists(), "output directory appeared during testing")
        shutil.copytree(out, destination)
        check(destination, pin, compare_source=True)
        print("Development kit verified.", len(runs), "commands.", len(sources), "inputs.")
        print("SHA256SUMS sha256", pin)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    qualify(args.output.resolve())
