//! Deferred recovery/quorum metadata cannot change ordinary policy or state.
use ark30_codec::Value;
use ark30_core::*;
fn fixture(text: &str) -> Vec<u8> {
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn policy() -> ArkPolicy {
    ArkPolicy::decode(&fixture(include_str!(
        "../../../vectors/ark30/policy-v1.hex"
    )))
    .unwrap()
}
fn target() -> IdentityState {
    let policy = policy();
    IdentityState {
        identity_id: policy.manifest().identity_id.clone(),
        policy_id: *policy.policy_id(),
        current_epoch: 42,
        next_sequence: 0,
        current_commitment: fixture(include_str!("../../../vectors/ark30/commitment-v1.hex"))
            .try_into()
            .unwrap(),
        recovery_epoch: 5,
    }
}
#[test]
fn independent_multiple_signer_representation_preserves_exact_member_profiles() {
    let bytes = fixture(include_str!(
        "../../../vectors/ark30/multiple-signer-policy-v1.hex"
    ));
    let composite = MultipleSignerPolicy::decode(&bytes).unwrap();
    assert_eq!(composite.encode().unwrap(), bytes);
    assert_eq!(
        composite.policy_id().as_slice(),
        fixture(include_str!(
            "../../../vectors/ark30/multiple-signer-policy-id-v1.hex"
        ))
    );
    assert_eq!(composite.required_signers(), 2);
    assert_eq!(composite.signers()[0].policy, policy());
    assert_eq!(
        composite.signers()[0]
            .policy
            .manifest()
            .profile
            .algorithms(),
        &[AlgorithmId::MlDsa65]
    );
    assert_eq!(
        composite.signers()[1]
            .policy
            .manifest()
            .profile
            .algorithms(),
        &[AlgorithmId::MlDsa87, AlgorithmId::SlhDsaShake192s]
    );
    let changed = MultipleSignerPolicy::new(1, composite.signers().to_vec()).unwrap();
    assert_ne!(changed.policy_id(), composite.policy_id());
    assert!(
        ArkPolicy::decode(&bytes).is_err(),
        "composite metadata must not become a single-signer policy"
    );
}
#[test]
fn duplicate_votes_bad_threshold_scope_or_purpose_are_rejected() {
    let composite = MultipleSignerPolicy::decode(&fixture(include_str!(
        "../../../vectors/ark30/multiple-signer-policy-v1.hex"
    )))
    .unwrap();
    let signers = composite.signers().to_vec();
    for threshold in [0, 3, u16::MAX] {
        assert!(MultipleSignerPolicy::new(threshold, signers.clone()).is_err());
    }
    let mut duplicate_policy = signers.clone();
    duplicate_policy[1].policy = duplicate_policy[0].policy.clone();
    assert!(MultipleSignerPolicy::new(2, duplicate_policy).is_err());
    let mut duplicate_name = signers.clone();
    duplicate_name[1].signer_id = duplicate_name[0].signer_id.clone();
    assert!(MultipleSignerPolicy::new(2, duplicate_name).is_err());
    let mut reversed = signers.clone();
    reversed.reverse();
    assert!(MultipleSignerPolicy::new(2, reversed).is_err());
    let mut excessive = Vec::new();
    for index in 0..17 {
        let mut manifest = policy().manifest().clone();
        manifest.identity_id = format!("ark:fixture:{index:02}");
        excessive.push(SignerPolicy {
            signer_id: format!("signer-{index:02}"),
            policy: ArkPolicy::new(manifest).unwrap(),
        });
    }
    assert!(MultipleSignerPolicy::new(2, excessive).is_err());
    for mutation in 0..3 {
        let mut changed = signers.clone();
        let mut manifest = changed[1].policy.manifest().clone();
        match mutation {
            0 => manifest.network_id = "hedera:testnet".into(),
            1 => manifest.domain = "other".into(),
            _ => manifest.allowed_purposes = vec!["other".into()],
        }
        changed[1].policy = ArkPolicy::new(manifest).unwrap();
        assert!(MultipleSignerPolicy::new(2, changed).is_err());
    }
    let mut controls = signers.clone();
    controls[1].signer_id = "bob\n".into();
    assert!(MultipleSignerPolicy::new(2, controls).is_err());
    for length in 0..composite.encode().unwrap().len() {
        assert!(MultipleSignerPolicy::decode(&composite.encode().unwrap()[..length]).is_err());
    }
}
#[test]
fn independent_recovery_request_is_checkpoint_bound_and_default_is_unsupported() {
    let state = target();
    let policy = policy();
    let request = RecoveryRequest::new(&policy, state.clone(), [4; 64], [8; 64]).unwrap();
    let bytes = fixture(include_str!(
        "../../../vectors/ark30/recovery-request-v1.hex"
    ));
    assert_eq!(request.encode().unwrap(), bytes);
    assert_eq!(RecoveryRequest::decode(&bytes).unwrap(), request);
    assert_eq!(
        request.request_id().unwrap().as_slice(),
        fixture(include_str!(
            "../../../vectors/ark30/recovery-request-id-v1.hex"
        ))
    );
    assert_eq!(request.next_recovery_epoch(), 6);
    assert!(request.matches(&policy, &state));
    let review = UnsupportedRecovery.review(&request).unwrap();
    assert_eq!(review.disposition, RecoveryDisposition::Unsupported);
    assert_eq!(review.review_digest, None);
    assert_eq!(state, target());
    for mutate in 0..6 {
        let mut changed = state.clone();
        match mutate {
            0 => changed.identity_id.push('x'),
            1 => changed.policy_id[0] ^= 1,
            2 => changed.current_epoch += 1,
            3 => changed.next_sequence += 1,
            4 => changed.current_commitment[0] ^= 1,
            _ => changed.recovery_epoch += 1,
        }
        assert!(!request.matches(&policy, &changed));
    }
    let mut network = policy.manifest().clone();
    network.network_id = "hedera:testnet".into();
    assert!(!request.matches(&ArkPolicy::new(network).unwrap(), &state));
    let mut exhausted = state.clone();
    exhausted.recovery_epoch = u64::MAX;
    assert!(RecoveryRequest::new(&policy, exhausted, [4; 64], [8; 64]).is_err());
    for (commitment, evidence) in [
        ([0; 64], [8; 64]),
        (state.current_commitment, [8; 64]),
        ([4; 64], [0; 64]),
    ] {
        assert!(RecoveryRequest::new(&policy, state.clone(), commitment, evidence).is_err());
    }
    // Exhausted ordinary counters can still be reviewed; the hook has no apply rule.
    let mut ordinary_exhausted = state;
    ordinary_exhausted.current_epoch = u64::MAX;
    ordinary_exhausted.next_sequence = u64::MAX;
    assert!(RecoveryRequest::new(&policy, ordinary_exhausted, [4; 64], [8; 64]).is_ok());
}
#[test]
fn recovery_import_rejects_unknown_missing_typed_overflow_and_noncanonical_fields() {
    let bytes = fixture(include_str!(
        "../../../vectors/ark30/recovery-request-v1.hex"
    ));
    for length in 0..bytes.len() {
        assert!(RecoveryRequest::decode(&bytes[..length]).is_err());
    }
    let Value::Map(fields) = ark30_codec::decode(&bytes).unwrap() else {
        panic!("fixture");
    };
    for index in 0..fields.len() {
        let mut missing = fields.clone();
        missing.remove(index);
        assert!(
            RecoveryRequest::decode(&ark30_codec::encode(&Value::Map(missing)).unwrap()).is_err()
        );
        let mut typed = fields.clone();
        typed[index].1 = Value::Array(vec![]);
        assert!(
            RecoveryRequest::decode(&ark30_codec::encode(&Value::Map(typed)).unwrap()).is_err()
        );
    }
    for (index, value) in [(8, u64::MAX), (9, 0), (9, 7)] {
        let mut wrong_epoch = fields.clone();
        wrong_epoch[index].1 = Value::Unsigned(value);
        assert!(
            RecoveryRequest::decode(&ark30_codec::encode(&Value::Map(wrong_epoch)).unwrap())
                .is_err()
        );
    }
    let mut unknown = fields;
    unknown.push((13, Value::Unsigned(0)));
    assert!(RecoveryRequest::decode(&ark30_codec::encode(&Value::Map(unknown)).unwrap()).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(RecoveryRequest::decode(&trailing).is_err());
}
