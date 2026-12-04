//! Independent Python wire/hash fixtures; synthetic signatures are NOT crypto-valid.
use ark30_chain::{ArkReceiptV1, AuthorizationArtifact, MAX_RECEIPT};
use ark30_core::{AuthorizationEnvelope, commitment_v1};
fn fixture(hex: &str) -> Vec<u8> {
    let bytes = hex.trim().as_bytes();
    bytes
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
#[test]
fn independent_full_artifact_and_receipt_hash_links() {
    let receipt_bytes = fixture(include_str!("../../../vectors/ark30/receipt-v1.hex"));
    let artifact_bytes = fixture(include_str!("../../../vectors/ark30/artifact-v1.hex"));
    let artifact = AuthorizationArtifact::decode(&artifact_bytes).unwrap();
    assert_eq!(artifact.encode().unwrap(), artifact_bytes);
    let receipt = ArkReceiptV1::decode(&receipt_bytes).unwrap();
    assert_eq!(receipt.encode().unwrap(), receipt_bytes);
    assert!(receipt_bytes.len() <= MAX_RECEIPT);
    assert_eq!(artifact.receipt(), &receipt);
    let signed = artifact.signed();
    let env = AuthorizationEnvelope::decode(&signed.envelope_bytes).unwrap();
    assert_eq!(env.policy_id, *artifact.policy().policy_id());
    assert_eq!(receipt.policy_id, env.policy_id);
    assert_eq!(
        receipt.identity_id_hash,
        ark30_crypto::hash_parts(&[env.identity_id.as_bytes()])
    );
    assert_eq!(
        receipt.envelope_hash,
        ark30_crypto::hash_parts(&[&signed.envelope_bytes])
    );
    assert_eq!(
        receipt.signature_bundle_hash,
        ark30_crypto::hash_parts(&[&signed.signatures.encode().unwrap()])
    );
    assert_eq!(
        receipt.operation_hash,
        ark30_crypto::hash_parts(&[&env.operation])
    );
    assert_eq!(
        receipt.current_commitment,
        commitment_v1(
            &signed.public_keys,
            &signed.commitment_salt,
            env.key_epoch,
            &env.policy_id
        )
        .unwrap()
    );
    assert_eq!(receipt.next_commitment, env.next_key_commitment);
    assert_eq!(receipt.sequence_number, env.sequence_number);
    assert_eq!(
        signed.encode().unwrap(),
        fixture(include_str!(
            "../../../vectors/ark30/signed-authorization-v1.hex"
        ))
    );
    assert_eq!(
        env.encode().unwrap(),
        fixture(include_str!(
            "../../../vectors/ark30/artifact-envelope-v1.hex"
        ))
    );
    let trusted = ark30_core::IdentityState {
        identity_id: env.identity_id.clone(),
        policy_id: env.policy_id,
        current_epoch: env.key_epoch,
        next_sequence: env.sequence_number,
        current_commitment: env.current_key_commitment,
        recovery_epoch: env.recovery_epoch,
    };
    assert!(
        matches!(
            ark30_core::verify_authorization(
                &ark30_crypto::RustCryptoProvider::new(),
                artifact.policy(),
                &trusted,
                signed,
                ark30_core::VerificationContext::new(env.issued_at, &env.purpose)
            ),
            Err(ark30_core::VerificationError::InvalidSignature)
        ),
        "synthetic wire fixture became cryptographically accepted"
    );
}
#[test]
fn receipt_optional_reference_bounds_and_hostile_encodings() {
    let bytes = fixture(include_str!("../../../vectors/ark30/receipt-v1.hex"));
    let mut receipt = ArkReceiptV1::decode(&bytes).unwrap();
    receipt.native_transaction_ref = Some("x".repeat(256));
    let encoded = receipt.encode().unwrap();
    assert!(encoded.len() <= MAX_RECEIPT);
    assert_eq!(ArkReceiptV1::decode(&encoded).unwrap(), receipt);
    receipt.native_transaction_ref = Some("x".repeat(257));
    assert!(receipt.encode().is_err());
    receipt.native_transaction_ref = Some("bad\nreference".into());
    assert!(receipt.encode().is_err());
    for length in 0..bytes.len() {
        assert!(ArkReceiptV1::decode(&bytes[..length]).is_err());
    }
    assert!(ArkReceiptV1::decode(&vec![0; MAX_RECEIPT + 1]).is_err());
    let ark30_codec::Value::Map(fields) = ark30_codec::decode(&bytes).unwrap() else {
        panic!("schema");
    };
    for index in 0..fields.len() {
        let mut missing = fields.clone();
        missing.remove(index);
        assert!(
            ArkReceiptV1::decode(&ark30_codec::encode(&ark30_codec::Value::Map(missing)).unwrap())
                .is_err()
        );
        let mut bad = fields.clone();
        bad[index].1 = ark30_codec::Value::Text("wrong-type".into());
        assert!(
            ArkReceiptV1::decode(&ark30_codec::encode(&ark30_codec::Value::Map(bad)).unwrap())
                .is_err()
        );
    }
}

#[test]
fn independent_native_intents_and_structural_result_match_exact_bytes_and_hash() {
    use ark30_chain::{ExecutionMode, ExecutionReceipt, ExecutionStatus, Tinybars, TransferIntent};
    let audit = fixture(include_str!("../../../vectors/ark30/transfer-audit-v1.hex"));
    let execute = fixture(include_str!(
        "../../../vectors/ark30/transfer-execute-v1.hex"
    ));
    for (mode, bytes) in [
        (ExecutionMode::AuditOnly, &audit),
        (ExecutionMode::Execute, &execute),
    ] {
        let intent = TransferIntent::new(
            "hedera:local",
            "0.0.2".parse().unwrap(),
            "0.0.1234".parse().unwrap(),
            Tinybars::parse_hbar("1").unwrap(),
            Tinybars::parse_hbar("1").unwrap(),
            "ARK simulated fixture",
            mode,
        )
        .unwrap();
        assert_eq!(intent.encode().unwrap(), *bytes);
        assert_eq!(TransferIntent::decode(bytes).unwrap(), intent);
    }
    assert_ne!(
        ark30_crypto::hash_parts(&[&audit]),
        ark30_crypto::hash_parts(&[&execute])
    );
    let bytes = fixture(include_str!(
        "../../../vectors/ark30/execution-receipt-v1.hex"
    ));
    let receipt = ExecutionReceipt::decode(&bytes).unwrap();
    assert_eq!(receipt.encode().unwrap(), bytes);
    assert_eq!(
        receipt.operation_hash(),
        &ark30_crypto::hash_parts(&[&execute])
    );
    assert_eq!(receipt.status(), &ExecutionStatus::Succeeded);
    assert_eq!(receipt.fee_tinybars(), 1000);
    // The fixture contains invented simulated IDs; structural decode cannot mint
    // ValidatedExecution or authorize either a result anchor or a transfer.
    assert!(receipt.native_transaction().starts_with("simulated:"));
}

#[test]
fn native_schemas_reject_missing_wrong_typed_truncated_and_contradictory_status_fields() {
    use ark30_chain::{ExecutionReceipt, TransferIntent};
    let intent = fixture(include_str!(
        "../../../vectors/ark30/transfer-execute-v1.hex"
    ));
    let receipt = fixture(include_str!(
        "../../../vectors/ark30/execution-receipt-v1.hex"
    ));
    for (bytes, is_receipt) in [(&intent, false), (&receipt, true)] {
        let accepted = |input: &[u8]| {
            if is_receipt {
                ExecutionReceipt::decode(input).is_ok()
            } else {
                TransferIntent::decode(input).is_ok()
            }
        };
        for end in 0..bytes.len() {
            assert!(!accepted(&bytes[..end]));
        }
        let ark30_codec::Value::Map(fields) = ark30_codec::decode(bytes).unwrap() else {
            panic!("fixture schema");
        };
        for index in 0..fields.len() {
            let mut missing = fields.clone();
            missing.remove(index);
            assert!(!accepted(
                &ark30_codec::encode(&ark30_codec::Value::Map(missing)).unwrap()
            ));
            let mut wrong = fields.clone();
            wrong[index].1 = ark30_codec::Value::Array(vec![]);
            assert!(!accepted(
                &ark30_codec::encode(&ark30_codec::Value::Map(wrong)).unwrap()
            ));
        }
    }
    let ark30_codec::Value::Map(mut fields) = ark30_codec::decode(&receipt).unwrap() else {
        panic!("fixture schema");
    };
    fields[8].1 = ark30_codec::Value::Unsigned(2); // Failed + SUCCESS is contradictory.
    assert!(
        ExecutionReceipt::decode(
            &ark30_codec::encode(&ark30_codec::Value::Map(fields.clone())).unwrap()
        )
        .is_err()
    );
    fields[9].1 = ark30_codec::Value::Text("INVALID_SIGNATURE".into());
    assert!(
        ExecutionReceipt::decode(
            &ark30_codec::encode(&ark30_codec::Value::Map(fields.clone())).unwrap()
        )
        .is_ok()
    );
    fields[12].1 = ark30_codec::Value::Unsigned(1_000_000_000);
    assert!(
        ExecutionReceipt::decode(&ark30_codec::encode(&ark30_codec::Value::Map(fields)).unwrap())
            .is_err()
    );
    assert!(ExecutionReceipt::decode(&vec![0; MAX_RECEIPT + 1]).is_err());
    assert!(TransferIntent::decode(&vec![0; 513]).is_err());
}
