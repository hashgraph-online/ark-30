"""Independent stdlib CBOR/hash/trust checks for archived ARK byte vectors.

Does not implement PQ signature verification. Rust verifies the archived signatures
and exact negative errors separately. Uses only PUBLIC fixture files in this repo.
"""
import hashlib
import json
import re
from pathlib import Path
from reference_vectors import cbor

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "vectors/ark30/signed-v1"
ALGORITHMS = {1: [0x0101], 2: [0x0102, 0x0201], 3: [0x0102, 0x0202]}
LENGTHS = {0x0101: (1952, 3309), 0x0102: (2592, 4627), 0x0201: (48, 16224), 0x0202: (64, 29792)}
PARAMETERS = {0x0101: "ML-DSA-65", 0x0102: "ML-DSA-87", 0x0201: "SLH-DSA-SHAKE-192s", 0x0202: "SLH-DSA-SHAKE-256s"}


def digest(data):
    return hashlib.sha3_512(data).digest()


class Decoder:
    """Strict bounded independent decoder for the published CBOR subset."""
    def __init__(self, data):
        assert len(data) <= 256 * 1024
        self.data = data
        self.offset = 0

    def take(self, length):
        end = self.offset + length
        assert end <= len(self.data)
        value = self.data[self.offset:end]
        self.offset = end
        return value

    def value(self, depth=0):
        assert depth <= 16
        byte = self.take(1)[0]
        major, info = byte >> 5, byte & 31
        if info < 24:
            number = info
        else:
            assert info in (24, 25, 26, 27)
            width = 1 << (info - 24)
            number = int.from_bytes(self.take(width), "big")
            assert number >= {1: 24, 2: 256, 4: 65536, 8: 4294967296}[width]
        if major == 0:
            return number
        if major == 1:
            assert number < 1 << 63
            return -1 - number
        if major in (2, 3):
            assert number <= (128 * 1024 if major == 2 else 4096)
            data = self.take(number)
            return data if major == 2 else data.decode("utf-8", errors="strict")
        assert major in (4, 5) and number <= 64
        if major == 4:
            return [self.value(depth + 1) for _ in range(number)]
        result = {}
        previous = -1
        for _ in range(number):
            key = self.value(depth + 1)
            assert type(key) is int and key >= 0 and key > previous
            previous = key
            result[key] = self.value(depth + 1)
        return result


def decode(data):
    decoder = Decoder(data)
    value = decoder.value()
    assert decoder.offset == len(data)
    assert cbor(value) == data
    return value


def fields(value, keys):
    assert type(value) is dict and list(value) == list(keys)


def state_from_env(env):
    return {"identity_id": env[5], "policy_id": env[6].hex(), "current_epoch": env[7],
            "next_sequence": env[8], "current_commitment": env[14].hex(), "recovery_epoch": env[17]}


def next_state(env):
    state = state_from_env(env)
    state.update(current_epoch=env[7] + 1, next_sequence=env[8] + 1, current_commitment=env[15].hex())
    return state


def main():
    manifest = json.loads((CORPUS / "manifest.json").read_text())
    assert manifest["version"] == 1 and manifest["keys_are_public_test_fixtures"] is True
    assert manifest["nist_revision"] == "975de31eb83d87039ec88934fdc47d8c312b892d"
    nist = {}
    assert set(manifest["nist_sources"]) == {"ml-keygen.json", "slh-keygen.json"}
    for filename, expected in manifest["nist_sources"].items():
        data = (ROOT / "vectors/nist" / filename).read_bytes()
        assert digest(data).hex() == expected
        nist[filename] = json.loads(data)
    bootstrap_policy = bytes.fromhex(manifest["bootstrap"]["policy_hex"])
    root_state = manifest["bootstrap"]["state"]
    assert decode(bootstrap_policy)[2] == 3 and decode(bootstrap_policy)[7] == bytes(64)
    assert root_state["policy_id"] == digest(bootstrap_policy).hex()
    registrations = {}
    positives = negatives = 0
    names = set()
    for case in manifest["cases"]:
        assert case["name"] not in names
        names.add(case["name"])
        assert re.fullmatch(r"[a-z0-9-]+\.hex", case["file"])
        raw = (CORPUS / case["file"]).read_bytes()
        assert len(raw) <= 2 * 256 * 1024 + 1
        data = bytes.fromhex(raw.decode("ascii"))
        assert len(data) == case["artifact_bytes"] and digest(data).hex() == case["artifact_sha3_512"]
        if case["name"] == "root-audit":
            assert (ROOT / "crates/ark30-chain/examples/fixtures/root-audit.cbor").read_bytes() == data
        artifact = decode(data)
        fields(artifact, range(1, 5))
        assert artifact[1] == 1
        policy, signed, receipt = map(decode, (artifact[2], artifact[3], artifact[4]))
        fields(policy, range(1, 9)); fields(signed, range(1, 6)); fields(receipt, range(1, 11))
        assert policy[1] == signed[1] == receipt[1] == receipt[2] == 1
        env = decode(signed[2])
        public, signatures = map(decode, (signed[3], signed[5]))
        fields(env, range(1, 18)); fields(public, (1, 2)); fields(signatures, (1, 2))
        assert env[1] == public[1] == signatures[1] == 1
        assert len(signed[4]) == len(env[9]) == 32
        assert 0 <= env[7] < 1 << 64 and 0 <= env[8] < 1 << 64 and 0 <= env[17] < 1 << 64
        assert -(1 << 63) <= env[10] < env[11] < 1 << 63
        assert env[6] == digest(artifact[2])
        assert bytes.fromhex(case["trusted_policy_hex"]) == artifact[2]
        assert digest(b"HOL-ARK-30/AUTH/v1" + signed[2]).hex() == case["authorization_id"]
        expected_receipt = {1: 1, 2: 1, 3: digest(env[5].encode()), 4: env[6], 5: env[8], 6: env[14], 7: env[15],
                            8: digest(signed[2]), 9: digest(signed[5]), 10: digest(env[12])}
        assert receipt == expected_receipt and len(artifact[4]) <= 1024
        for bundle, length_index in ((public, 0), (signatures, 1)):
            ids = []
            for algorithm, value in bundle[2]:
                assert algorithm in LENGTHS and len(value) == LENGTHS[algorithm][length_index]
                ids.append(algorithm)
            assert ids == sorted(set(ids)) and ids
        required = ALGORITHMS[policy[2]]
        if case["expected"] != "algorithm_set_mismatch":
            assert env[16] == [a for a, _ in public[2]] == [a for a, _ in signatures[2]] == required
        commitment = digest(b"HOL-ARK-30/KEY/v1" + signed[3] + signed[4] + env[7].to_bytes(8, "big") + env[6])
        if case["expected"] not in ("algorithm_set_mismatch", "commitment_mismatch"):
            assert commitment == env[14]
        # Public keys independently equal the named NIST case, even when the
        # negative fixture's signature/operation is mutated.
        sources = case["nist_key_sources"]
        for algorithm, public_key in public[2]:
            matches = []
            for source in sources:
                groups = nist[source["file"]]["testGroups"]
                group = next(g for g in groups if g["tgId"] == source["tgId"])
                sample = next(t for t in group["tests"] if t["tcId"] == source["tcId"])
                if group["parameterSet"] == PARAMETERS[algorithm]:
                    matches.append(bytes.fromhex(sample["pk"]))
            assert matches == [public_key]
        if case["expected"] == "valid":
            assert case["now"] <= env[11] and env[10] <= case["now"] + 120
            assert env[11] - env[10] <= policy[8]
            assert (env[2], env[3], env[5]) == (policy[3], policy[4], policy[5])
            assert env[4] == case["expected_purpose"] and env[4] in policy[6]
            assert case["trusted_state"] == state_from_env(env)
            assert case["next_state"] == next_state(env)
            if policy[2] == 3:
                assert artifact[2] == bootstrap_policy and case["trusted_state"] == root_state
                if env[4] == "register-policy":
                    operation = decode(env[12]); fields(operation, (1, 2, 3))
                    operational = decode(operation[2])
                    assert operation[1] == 1 and operational[2] in (1, 2)
                    assert operational[7].hex() == root_state["current_commitment"]
                    assert (operational[3], operational[4], operational[5]) == (policy[3], policy[4], policy[5])
                    registrations[case["name"]] = (operation[2], {"identity_id": operational[5], "policy_id": digest(operation[2]).hex(),
                        "current_epoch": 0, "next_sequence": 0, "current_commitment": operation[3].hex(), "recovery_epoch": 0})
                root_state = next_state(env)
            else:
                assert registrations[case["trust"]] == (artifact[2], case["trusted_state"])
            positives += 1
        else:
            assert case["expected"] in {"invalid_signature", "commitment_mismatch", "algorithm_set_mismatch", "binding_mismatch", "expired", "replay_or_sequence_gap"}
            negatives += 1
    assert (positives, negatives, root_state["current_epoch"], len(registrations)) == (5, 12, 3, 2)
    print("17 archived ARK cases: independent canonical/hash/NIST-key/Root-trust reference passed")
    print("PQ signature and exact negative-error verification are performed by Rust, not this script")


if __name__ == "__main__":
    main()
