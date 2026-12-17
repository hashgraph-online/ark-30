"""Exercise the installed CLI, its vault prompts and an independent Ed25519 wallet.

Usage: python3 tests/cli_workflow.py target/release/ark30-adaptive [--stdin]
Requires Unix, Python 3 and OpenSSL 3 or later. All keys belong to a temporary test fixture.
"""

import errno
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile


BIN = Path(sys.argv[1]).resolve()
CONFIG = Path(__file__).resolve().parents[1] / "config"
PROFILES = {"classical": 1, "hybrid-standard": 2, "hybrid-protected": 3,
            "standard": 4, "protected": 5, "root": 6}
PQ_IDS = {1: [], 2: [257], 3: [258, 515], 4: [257], 5: [258, 515], 6: [258, 516]}
OPS_PASS = "disposable operations fixture"
ROOT_PASS = "disposable root fixture"


def run(*args, fail=False):
    result = subprocess.run(args, capture_output=True)
    if (result.returncode != 0) != fail:
        raise AssertionError(f"{args[0:2]} returned {result.returncode}: {result.stderr.decode()}")
    return result.stdout


def decision(code, *args, status=0):
    result = subprocess.run([BIN, "--json", *args], capture_output=True)
    assert result.returncode == status, (code, result.stderr)
    assert not (result.stdout if status else result.stderr)
    output = json.loads(result.stderr if status else result.stdout)
    assert output["schema"] == "ARK-30/CLI/1"
    assert output["version"] == VERSION and output["protocol"] == "ARK-30/ADAPTIVE/1"
    assert output["ok"] is (status == 0) and output["code"] == code
    if status:
        assert output["data"] is None
        assert len(output) == 6
    return output["data"]


def terminal(args, prompts, fail=False):
    """Wait for each prompt before submitting a disposable fixture passphrase."""
    if "--stdin" in sys.argv[2:]:
        data = "".join(password + "\n" for _, password in prompts).encode()
        result = subprocess.run([BIN, "--password-stdin", "--json", *args], input=data, capture_output=True)
        assert (result.returncode != 0) == fail, (args[0], result.stderr)
        assert json.loads(result.stderr if fail else result.stdout)["ok"] is not fail
        return
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(BIN, [str(BIN), *map(str, args)])
    pending = list(prompts)
    buffer = b""
    try:
        while True:
            if not select.select([fd], [], [], 60)[0]:
                raise TimeoutError("vault prompt timed out")
            try:
                chunk = os.read(fd, 4096)
            except OSError as error:
                if error.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            buffer += chunk
            if pending and pending[0][0].encode() in buffer:
                _, password = pending.pop(0)
                os.write(fd, password.encode() + b"\n")
                buffer = b""
    finally:
        os.close(fd)
        _, status = os.waitpid(pid, 0)
    detail = buffer.decode(errors="replace").replace(OPS_PASS, "[fixture]").replace(ROOT_PASS, "[fixture]")
    assert not pending and (os.waitstatus_to_exitcode(status) != 0) == fail, (args[0], len(pending), detail)


def head(major, count):
    if count < 24:
        return bytes([32 * major + count])
    for suffix, width in enumerate((1, 2, 4, 8), 24):
        if count < 1 << (8 * width):
            return bytes([32 * major + suffix]) + count.to_bytes(width, "big")
    raise ValueError(count)


def cbor(value):
    if isinstance(value, int):
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return head(3, len(encoded)) + encoded
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(map(cbor, value))
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in sorted(value.items()))
    raise TypeError(type(value))


def digest(*parts):
    return hashlib.sha3_512(b"".join(parts)).digest()


def reference(state, proof):
    """Rebuild the policy, enrollment, v2 key opening and signing message from public inputs."""
    anchor = state["anchor"]
    c = anchor["config"]
    ids_by_name = {"ed25519": 1, "ecdsa-secp256k1": 2}
    alg = ids_by_name[c["classical_algorithm"]] if c.get("classical_algorithm") else 0
    rules = sorted([r["operation"], PROFILES[r["profile"]], sorted(PROFILES[x] for x in r.get("step_up", []))]
                   for r in c["operations"])
    requirements = sorted([PROFILES[r["profile"]], sorted(ids_by_name[a] for a in r["require"])]
                          for r in c.get("account_requirements", []))
    config = [c["protocol"], c["domain"], c["network"], c["identity"], c["version"], alg, c["max_age_seconds"], rules, requirements]
    routes = c.get("operation_accounts", {})
    if routes:
        config.append([[op, ids_by_name[routes[op]]] for op in sorted(routes)])
    policy = digest(b"HOL-ARK-30/ADAPTIVE/POLICY/v1\0",
                    cbor([config, bytes.fromhex(anchor.get("account_key", "")), bytes.fromhex(anchor.get("additional_key", "")), bytes.fromhex(anchor["enrollment"])]))
    pins = [[PROFILES[h["profile"]], bytes.fromhex(h["commitment"])] for h in anchor["genesis"]]
    pin = digest(b"HOL-ARK-30/ADAPTIVE/ANCHOR/v1\0", policy, cbor(pins))
    assert pin.hex() == proof["anchor_id"]
    p = PROFILES[proof["profile"]]
    classical = dict(requirements).get(p, [alg] if p <= 3 else [])
    if proof["operation"] in routes:
        classical = [ids_by_name[routes[proof["operation"]]]]
    ids = classical + PQ_IDS[p]
    rotation = []
    if proof["pq"]:
        r = proof["pq"]
        scope = digest(b"HOL-ARK-30/ADAPTIVE/PROFILE/v1\0", policy, p.to_bytes(8, "big"))
        opening = {0: 2, 1: "HOL-ARK-30/KEY/v2", 2: scope, 3: r["epoch"],
                   4: PQ_IDS[p], 5: bytes.fromhex(r["public_keys"]), 6: bytes.fromhex(r["salt"])}
        current = digest(cbor(opening))
        live = next(h for h in state["heads"] if h["profile"] == proof["profile"])
        assert (r["epoch"], current.hex()) == (live["epoch"], live["commitment"])
        rotation = [r["epoch"], current, bytes.fromhex(r["next"])]
    return b"HOL-ARK-30/ADAPTIVE/AUTH/v1\0" + cbor([
        *config[:5], pin, proof["operation"], p, ids, state["sequence"], proof["issued_at"],
        proof["expires_at"], bytes.fromhex(proof["nonce"]), bytes.fromhex(proof["payload"]), rotation])


def workflow(base):
    key = base / "disposable.pem"
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", key)
    spki = run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")
    assert spki[:-32].hex() == "302a300506032b6570032100"
    public = spki[-32:].hex()
    state = base / "verifier.json"
    starter, expanded = base / "starter", base / "expanded"
    run(BIN, "init", "--config", CONFIG / "starter.json", "--public-key", public, "--out", starter)
    starter_anchor = starter / "anchor.json"
    pin = run(BIN, "fingerprint", "--anchor", starter_anchor).decode().strip()
    decision("Rejected", "trust", "--anchor", starter_anchor, "--pin", "00" * 64, "--state", state, status=1)
    assert not state.exists()
    assert decision("Installed", "trust", "--anchor", starter_anchor, "--pin", pin, "--state", state) == {
        "revision": 1, "sequence": 0}
    run(BIN, "trust", "--anchor", starter_anchor, "--pin", pin, "--state", state, fail=True)
    password_prompts = [("New operational PQ passphrase: ", OPS_PASS), ("Confirm passphrase: ", OPS_PASS),
                        ("New offline Root passphrase: ", ROOT_PASS), ("Confirm passphrase: ", ROOT_PASS)]
    terminal(["init", "--config", CONFIG / "example.json", "--public-key", public, "--out", expanded], password_prompts)
    successor = expanded / "anchor.json"
    successor_id = run(BIN, "fingerprint", "--anchor", successor, "--raw")
    assert len(successor_id) == 64

    def request(tag, operation, payload, vault=None, profile=None, account=True):
        data, req, msg, sig, proof = [base / f"{tag}.{suffix}" for suffix in ("payload", "request", "message", "sig", "proof")]
        data.write_bytes(payload)
        action = ["--state", state, "--operation", operation, "--payload", data]
        prepare = ["prepare", *action, "--out", req]
        if profile:
            prepare += ["--profile", profile]
        if vault:
            run(BIN, *prepare, fail=True)
            terminal([*prepare, "--vault", expanded / vault], [("PQ vault passphrase: ", ROOT_PASS if vault == "root.vault" else OPS_PASS)])
        else:
            run(BIN, *prepare)
        run(BIN, "message", *action, "--proof", req, "--out", msg)
        assert msg.read_bytes() == reference(json.loads(state.read_text()), json.loads(req.read_text()))
        if account:
            run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", msg, "-out", sig)
            assert decision("Attached", "attach", "--state", state, "--request", req,
                            "--signature", sig, "--out", proof)["validated"]
        else:
            proof = req
        print(f"{tag:<12} {json.loads(req.read_text())['profile']:<18} {proof.stat().st_size:>7} public JSON bytes")
        return [*action, "--proof", proof]

    pre = request("pre", "invoice.approve", b"invoice-1")
    assert not decision("Verified", "verify", *pre)["committed"]
    contenders = [subprocess.Popen([BIN, "accept", *pre], stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(2)]
    for contender in contenders:
        contender.communicate()
    assert sorted(p.returncode == 0 for p in contenders) == [False, True]
    decision("StaleCheckpoint", "accept", *pre, status=1)
    legacy = subprocess.run([BIN, "--json-errors", "accept", *pre], capture_output=True)
    assert legacy.returncode == 1 and json.loads(legacy.stderr) == {"code": "StaleCheckpoint"}
    update = request("update", "policy.upgrade", successor_id)
    run(BIN, "upgrade", "--state", state, "--proof", update[-1], "--anchor", successor, "--pin", successor_id.hex())
    run(BIN, "verify", *pre, fail=True)
    for n in (1, 2):
        args = request(f"hybrid{n}", "invoice.approve", f"invoice-{n + 1}".encode(), vault="pq.vault")
        run(BIN, "verify", *args, "--require-profile", "hybrid-protected", fail=True)
        accepted = decision("Accepted", "accept", *args, "--require-profile", "hybrid-standard")
        assert accepted["committed"] and accepted["next_sequence"] == n + 2
        run(BIN, "accept", *args, fail=True)
    protected = request("protected", "session.open", b"elevated session", vault="pq.vault", profile="hybrid-protected")
    run(BIN, "accept", *protected, "--require-profile", "hybrid-protected")
    third_config = json.loads((CONFIG / "example.json").read_text())
    third_config["version"] += 1
    third_file, third_dir = base / "third-config.json", base / "third"
    third_file.write_text(json.dumps(third_config))
    terminal(["init", "--config", third_file, "--public-key", public, "--out", third_dir], password_prompts)
    third_anchor = third_dir / "anchor.json"
    third_id = run(BIN, "fingerprint", "--anchor", third_anchor, "--raw")
    root_args = request("root", "policy.upgrade", third_id, vault="root.vault", account=False)
    before = state.read_bytes()
    run(BIN, "upgrade", "--state", state, "--proof", root_args[-1], "--anchor", successor, "--pin", successor_id.hex(), fail=True)
    assert state.read_bytes() == before
    run(BIN, "upgrade", "--state", state, "--proof", root_args[-1], "--anchor", third_anchor, "--pin", third_id.hex())
    final = json.loads(state.read_text())
    assert (final["sequence"], final["anchor"]["config"]["version"]) == (6, 3)
    print("PASS  OpenSSL wallet, pinned enrollment, classical-to-PQ migration, detached signing, independent CBOR and commitment agreement, durable PQ rotation, step-up and replay checks")


def pq_only_identity(base):
    identity = run(BIN, "new-id").decode().strip()
    config = base / "pq-config.json"
    config.write_text(json.dumps({
        "protocol": "ARK-30/ADAPTIVE/1", "domain": "example", "network": "local",
        "identity": identity, "version": 1, "max_age_seconds": 300,
        "operations": [{"operation": "note.sign", "profile": "standard"}],
    }))
    enrollment, state = base / "pq-enrollment", base / "pq-state.json"
    terminal(["init", "--config", config, "--out", enrollment],
             [("New operational PQ passphrase: ", OPS_PASS), ("Confirm passphrase: ", OPS_PASS)])
    anchor = enrollment / "anchor.json"
    pin = run(BIN, "fingerprint", "--anchor", anchor).decode().strip()
    run(BIN, "trust", "--anchor", anchor, "--pin", pin, "--state", state)
    payload, proof, message = base / "note.txt", base / "note.proof", base / "note.msg"
    payload.write_bytes(b"Approve the points report.")
    action = ["--state", state, "--operation", "note.sign", "--payload", payload]
    terminal(["prepare", *action, "--vault", enrollment / "pq.vault", "--out", proof],
             [("PQ vault passphrase: ", OPS_PASS)])
    check = [*action, "--proof", proof]
    run(BIN, "message", *check, "--out", message)
    before, signed = json.loads(state.read_text()), json.loads(proof.read_text())
    assert before["anchor"]["config"]["identity"] == identity
    assert not before["anchor"].get("account_key") and not signed.get("account_signature")
    assert reference(before, signed) == message.read_bytes()
    run(BIN, "accept", *check)
    run(BIN, "accept", *check, fail=True)
    print("PASS  Fresh ARK-30 ID and post-quantum-only CLI enrollment, signature and acceptance")


if __name__ == "__main__":
    name, VERSION = run(BIN, "--version").decode().split()
    assert name == "ark30-adaptive"
    assert decision("Version", "version")["package"] == "hol-ark30-adaptive"
    decision("InvalidArguments", "missing-command", status=2)
    assert decision("DemoCompleted", "demo", "--from", CONFIG / "starter.json")["sequence"] == 9
    with tempfile.TemporaryDirectory(prefix="ark30-adaptive-test-") as directory:
        workflow(Path(directory))
        pq_only_identity(Path(directory))
