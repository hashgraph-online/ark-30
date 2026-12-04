"""Independent stdlib-only CBOR encoder for provisional ARK protocol vectors.

This reference covers wire bytes, not independent PQ signature verification.
Usage: python3 scripts/reference_vectors.py --check (or --write initially).
"""
import argparse
import hashlib
from pathlib import Path


def head(major, number):
    if number < 24:
        return bytes([(major << 5) | number])
    width = next(size for size in (1, 2, 4, 8) if number < 1 << (8 * size))
    info = {1: 24, 2: 25, 4: 26, 8: 27}[width]
    return bytes([(major << 5) | info]) + number.to_bytes(width, "big")


def cbor(value):
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return head(3, len(encoded)) + encoded
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(map(cbor, value))
    if isinstance(value, dict):
        # Core deterministic map order is lexicographic encoded-key order.
        entries = sorted((cbor(k), cbor(v)) for k, v in value.items())
        return head(5, len(entries)) + b"".join(k + v for k, v in entries)
    raise TypeError(type(value))


def envelope():
    return {
        1: 1, 2: "HOL-ARK-30", 3: "hedera:local", 4: "transfer",
        5: "hol:ark:demo:alice", 6: bytes([1]) * 64, 7: 0, 8: 0,
        9: bytes([2]) * 32, 10: 1700000000, 11: 1700000600,
        12: bytes([0xa0]), 13: b"", 14: bytes([3]) * 64,
        15: bytes([4]) * 64, 16: [0x0101], 17: 0,
    }


def protocol_vectors():
    policy = cbor({
        1: 1, 2: 1, 3: "HOL-ARK-30", 4: "hedera:local",
        5: "hol:ark:demo:alice", 6: ["transfer"],
        7: bytes([9]) * 64, 8: 600,
    })
    public_keys = cbor({1: 1, 2: [[0x0101, bytes([5]) * 1952]]})
    policy_id = hashlib.sha3_512(policy).digest()
    commitment = hashlib.sha3_512(
        b"HOL-ARK-30/KEY/v1" + public_keys + bytes([7]) * 32
        + (42).to_bytes(8, "big") + policy_id
    ).digest()
    signatures = cbor({1: 1, 2: [[0x0101, bytes([6]) * 3309]]})
    # These are complete hash-linked structural fixtures, not valid PQ signatures.
    artifact_envelope = envelope()
    artifact_envelope.update({6: policy_id, 7: 42, 14: commitment})
    artifact_envelope_bytes = cbor(artifact_envelope)
    signed = cbor({1: 1, 2: artifact_envelope_bytes, 3: public_keys, 4: bytes([7]) * 32, 5: signatures})
    receipt = cbor({
        1: 1, 2: 1, 3: hashlib.sha3_512(artifact_envelope[5].encode()).digest(),
        4: policy_id, 5: artifact_envelope[8], 6: commitment, 7: artifact_envelope[15],
        8: hashlib.sha3_512(artifact_envelope_bytes).digest(),
        9: hashlib.sha3_512(signatures).digest(), 10: hashlib.sha3_512(artifact_envelope[12]).digest(),
    })
    artifact = cbor({1: 1, 2: policy, 3: signed, 4: receipt})
    protected_policy = cbor({
        1: 1, 2: 2, 3: "HOL-ARK-30", 4: "hedera:local",
        5: "hol:ark:demo:bob", 6: ["transfer"], 7: bytes([9]) * 64, 8: 600,
    })
    topology = cbor({1: 1, 2: 2, 3: [["alice", policy], ["bob", protected_policy]]})
    recovery = cbor({
        1: 1, 2: "HOL-ARK-30", 3: "hedera:local", 4: "hol:ark:demo:alice",
        5: policy_id, 6: 42, 7: 0, 8: commitment, 9: 5, 10: 6,
        11: bytes([4]) * 64, 12: bytes([8]) * 64,
    })
    transfer = {
        1: 1, 2: "hedera:hbar-transfer", 3: "hedera:local", 4: "0.0.2",
        5: "0.0.1234", 6: 100000000, 7: 100000000,
        8: "ARK simulated fixture", 9: 1,
    }
    transfer_audit = cbor(transfer)
    transfer[9] = 2
    transfer_execute = cbor(transfer)
    # Fabricated STRUCTURAL result: no native ledger/authority claim or signed
    # positive authorization. Its operation hash agrees with the intent fixture.
    execution_receipt = cbor({
        1: 1, 2: "ark30:execution-result", 3: bytes([0x41]) * 64,
        4: bytes([0x42]) * 64, 5: hashlib.sha3_512(transfer_execute).digest(),
        6: "simulated:authorization", 7: 1, 8: "simulated:native-transfer",
        9: 1, 10: "SUCCESS", 11: 1000, 12: 10000, 13: 11,
    })
    # Provisional public discovery pins, not actual publication or PQ authority.
    scope_fields = b"".join(len(s).to_bytes(8, "big") + s for s in
                            (b"hedera:local", b"0.0.111"))
    native_id = b"0.0.2@1700000000.1"
    native_reference_key = hashlib.sha3_512(
        b"HOL-ARK-30/HCS1-NATIVE-REFERENCE/v1" + scope_fields
        + len(native_id).to_bytes(8, "big") + native_id
    ).digest()
    public_authorization = cbor({
        1: 1, 2: 1, 3: "hedera:local", 4: "0.0.111",
        5: hashlib.sha3_512(receipt).digest(), 6: "0.0.777",
        7: hashlib.sha3_512(artifact).digest(), 8: len(artifact), 9: "",
    })
    public_native = cbor({
        1: 1, 2: 2, 3: "hedera:local", 4: "0.0.111",
        5: native_reference_key, 6: "0.0.778", 7: bytes([0x55]) * 64,
        8: 12345, 9: native_id.decode(),
    })
    # Synthetic unsigned reservation: no sender identity, SDK signature,
    # publication, ledger outcome or sending-capability claim.
    announcement_id = b"0.0.2@1700000001.1"
    announcement_reservation = cbor({
        1: 1, 2: public_authorization, 3: "0.0.222",
        4: announcement_id.decode(), 5: bytes([0x66]) * 64,
        6: [1700000000, 99], 7: "0.0.2@1700000000.2",
        8: "0.0.2@1700000000.3",
    })
    announcement_fields = scope_fields + len(b"0.0.222").to_bytes(8, "big") + b"0.0.222"
    announcement_key = hashlib.sha3_512(
        b"HOL-ARK-30/HCS1-ANNOUNCEMENT/v1" + announcement_fields
        + (1).to_bytes(8, "big") + hashlib.sha3_512(receipt).digest()
    ).digest()
    announcement_claim_key = hashlib.sha3_512(
        b"HOL-ARK-30/HCS1-ANNOUNCEMENT-ID/v1" + b"hedera:local"
        + announcement_id
    ).digest()
    return {
        "envelope-v1": cbor(envelope()), "policy-v1": policy,
        "policy-id-v1": policy_id, "public-keys-v1": public_keys,
        "commitment-v1": commitment, "signature-bundle-v1": signatures,
        "authorization-id-v1": hashlib.sha3_512(b"HOL-ARK-30/AUTH/v1" + cbor(envelope())).digest(),
        "artifact-envelope-v1": artifact_envelope_bytes, "signed-authorization-v1": signed,
        "receipt-v1": receipt, "artifact-v1": artifact,
        "multiple-signer-policy-v1": topology,
        "multiple-signer-policy-id-v1": hashlib.sha3_512(topology).digest(),
        "recovery-request-v1": recovery,
        "recovery-request-id-v1": hashlib.sha3_512(b"HOL-ARK-30/RECOVERY-PROPOSAL/v1" + recovery).digest(),
        "transfer-audit-v1": transfer_audit,
        "transfer-execute-v1": transfer_execute,
        "execution-receipt-v1": execution_receipt,
        "rotate-intent-v1": cbor({1: 1, 2: "ark30:rotate"}),
        "public-authorization-reference-v1": public_authorization,
        "public-native-reference-v1": public_native,
        "public-native-reference-key-v1": native_reference_key,
        "public-announcement-reservation-v1": announcement_reservation,
        "public-announcement-key-v1": announcement_key,
        "public-announcement-claim-key-v1": announcement_claim_key,
        "public-announcement-signed-key-v1": hashlib.sha3_512(
            b"HOL-ARK-30/HCS1-ANNOUNCEMENT-SIGNED/v1" + announcement_key
        ).digest(),
        "chain-configuration-v1": cbor({1:1,2:"hedera:local",3:"0.0.111",4:"0.0.2",5:100000000}),
        "chain-configuration-v2": cbor({1:2,2:"hedera:local",3:"0.0.111",4:"0.0.2",5:100000000,6:"0.0.222"}),
    }


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1] / "vectors/ark30"
    for name, encoded in protocol_vectors().items():
        target = root / f"{name}.hex"
        expected = encoded.hex() + "\n"
        if args.write and not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("x", encoding="utf-8") as output:
                output.write(expected)
        elif target.read_text(encoding="utf-8") != expected:
            raise SystemExit(f"independent protocol vector mismatch: {name}")
        print(f"{name}: {len(encoded)} bytes; independent reference passed")


if __name__ == "__main__":
    main()
