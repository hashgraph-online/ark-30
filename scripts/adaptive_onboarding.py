"""Run each documented walkthrough from the beta archive with a clean Cargo home."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
from time import monotonic

from check_adaptive_archives import candidates




def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    candidate = candidates()[1]
    archive = args.artifacts / candidate["name"]
    checksum = sha256(archive.read_bytes()).hexdigest()
    if candidate["sha256"] != checksum:
        raise ValueError("Archive changed")
    report = dict(betaSha256=checksum, independentDevelopers=0, scope="Automated offline source installs. Excludes downloads and toolchain setup.", runs=[])
    with tempfile.TemporaryDirectory(prefix="adaptive-onboarding-") as tmp:
        work = Path(tmp).resolve()
        with tarfile.open(archive) as package:
            package.extractall(work / "source", filter="data")
        subprocess.run(["cargo", "vendor", "--quiet", "--offline", "--locked", "--versioned-dirs",
                        work / "vendor"], cwd=work / "source" / archive.stem, check=True)
        (work / ".cargo").mkdir()
        (work / ".cargo/config.toml").write_text('[source.crates-io]\nreplace-with = "local"\n[source.local]\ndirectory = "vendor"\n')
        for example, features, expected in [
            ("authorize", [], "Replay rejected."),
            ("invoice", ["--no-default-features", "--features", "invoice"], "Two approvals, one cancellation, no payments."),
        ]:
            destination = work / example
            with tarfile.open(archive) as package:
                package.extractall(destination, filter="data")
            env = dict(os.environ, CARGO_HOME=str(destination / "home"), CARGO_NET_OFFLINE="true",
                       RUSTUP_TOOLCHAIN="1.88.0", CARGO_TARGET_DIR=str(destination / "target"))
            command = ["cargo", "run", "--release", "--locked", *features, "--example", example]
            start = monotonic()
            result = subprocess.run(command, cwd=destination / archive.stem, text=True, env=env, stdout=subprocess.PIPE)
            elapsed = round(monotonic() - start, 2)
            result.check_returncode()
            if expected not in result.stdout:
                raise ValueError(result.stdout)
            entry = dict(command=command, elapsedSeconds=elapsed, expectedOutput=expected, passed=True)
            report["runs"].append(entry)
            print(entry, flush=True)
    with args.output.open("x") as out:
        json.dump(report, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
