"""Check a live 0.1.1 to 0.4.0 CLI handoff using disposable local state."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import threading

from prepare import ROOT, require


def exercise(before, after, folder):
    config = ROOT / "sdk/adaptive-0.3/config/starter.json"
    # This is also the SHA-256 of config/starter.json in the 0.1.1 archive.
    require(hashlib.sha256(config.read_bytes()).hexdigest() ==
            "38b90907e0d4b25adac1d4dd2492b2763e52a4d849f1855aa27ffff658e4c1e6",
            "starter config changed")
    state = folder / "ledger.json"

    def call(binary, *args, fail=False):
        result = subprocess.run([binary, *args], cwd=folder, timeout=60, capture_output=True)
        require(result.returncode == (1 if fail else 0),
                f"{Path(binary).name} {args[0]} returned {result.returncode}")
        return result.stderr if fail else result.stdout

    version = json.loads(call(after, "--json", "version"))
    require(version["version"] == "0.4.0" and version["data"]["package"] == "hol-ark30-adaptive",
            "expected the Adaptive 0.4.0 CLI")
    call("openssl", "genpkey", "-algorithm", "ED25519", "-out", "disposable.pem")
    spki = call("openssl", "pkey", "-in", "disposable.pem", "-pubout", "-outform", "DER")
    public = spki[-32:].hex()
    call(before, "init", "--config", config, "--public-key", public, "--out", "starter")
    anchor = "starter/anchor.json"
    pin = call(before, "fingerprint", "--anchor", anchor).decode().strip()
    call(before, "trust", "--anchor", anchor, "--pin", pin, "--state", state)

    def request(binary, number):
        name = f"invoice-{number}"
        (folder / name).write_bytes(f"disposable invoice {number}".encode())
        action = ["--state", state, "--operation", "invoice.approve", "--payload", name]
        call(binary, "prepare", *action, "--out", name + ".request")
        call(binary, "message", *action, "--proof", name + ".request", "--out", name + ".message")
        call("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", "disposable.pem",
             "-in", name + ".message", "-out", name + ".sig")
        extra = [] if binary == before else ["--state", state]
        call(binary, "attach", *extra, "--request", name + ".request",
             "--signature", name + ".sig", "--out", name + ".proof")
        return [*action, "--proof", name + ".proof"]

    first = request(before, 1)
    call(before, "accept", *first)
    second = request(before, 2)
    snapshot = state.read_bytes()
    require(json.loads(snapshot)["sequence"] == 1, "unexpected old checkpoint")
    require(call(after, "fingerprint", "--anchor", anchor).decode().strip() == pin,
            "enrollment fingerprint changed")
    call(after, "accept", *first, fail=True)
    call(after, "verify", *second)
    mismatch = second.copy()
    mismatch[mismatch.index("--payload") + 1] = "invoice-1"
    call(after, "accept", *mismatch, fail=True)
    require(state.read_bytes() == snapshot, "verification or refusal wrote state")

    barrier = threading.Barrier(8, timeout=30)

    def accept(_):
        barrier.wait()
        result = subprocess.run([after, "--json", "accept", *second], cwd=folder,
                                timeout=60, capture_output=True)
        require(result.returncode in (0, 1), "unexpected exit status")
        reply = json.loads(result.stdout if result.returncode == 0 else result.stderr)
        require(reply["ok"] is (result.returncode == 0), "inconsistent CLI status")
        if reply["ok"]:
            require(reply["code"] == "Accepted" and reply["data"]["committed"] is True,
                    "expected a committed acceptance")
        return reply["ok"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        require(sum(pool.map(accept, range(8))) == 1, "expected exactly one successful commit")
    require(json.loads(state.read_bytes())["sequence"] == 2, "race advanced the wrong sequence")
    call(after, "accept", *second, fail=True)
    call(after, "accept", *request(after, 3))
    require(json.loads(state.read_bytes())["sequence"] == 3, "new client failed to continue")
    print("PASS  Preserved enrollment, rejected replay and changed payload, "
          "committed one of eight attempts and continued at sequence 3")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path, help="installed 0.1.1 CLI")
    parser.add_argument("current", type=Path, help="installed 0.4.0 CLI")
    args = parser.parse_args()
    old = args.previous.resolve(strict=True)
    new = args.current.resolve(strict=True)
    require(not old.samefile(new), "use separate CLI installs")
    with TemporaryDirectory(prefix="adaptive-upgrade-") as tmp:
        exercise(old, new, Path(tmp))
