//! Root registration binds policy governance to both required root schemes.
use ark30_core::*;
use ark30_crypto::{RustCryptoProvider, SignatureProvider};

#[test]
fn rooted_operational_policy_bootstrap_and_tampering() {
    let crypto = RustCryptoProvider::new();
    let root_policy = ArkPolicy::new(PolicyManifest {
        profile: Profile::Root,
        domain: "HOL-ARK-30".into(),
        network_id: "hedera:local".into(),
        identity_id: "hol:ark:demo:alice".into(),
        allowed_purposes: vec!["register-policy".into()],
        root_authority: [0; 64],
        max_lifetime_secs: 600,
    })
    .unwrap();
    let root_keys = Profile::Root
        .algorithms()
        .iter()
        .map(|a| crypto.generate(*a).unwrap())
        .collect::<Vec<_>>();
    let root_bundle = PublicKeyBundle {
        entries: root_keys
            .iter()
            .map(|k| PublicKeyEntry {
                algorithm: k.handle.algorithm(),
                public_key: k.public_key.clone(),
            })
            .collect(),
    };
    let root_commitment =
        commitment_v1(&root_bundle, &[7; 32], 0, root_policy.policy_id()).unwrap();
    let root_state = IdentityState {
        identity_id: root_policy.manifest().identity_id.clone(),
        policy_id: *root_policy.policy_id(),
        current_epoch: 0,
        next_sequence: 0,
        current_commitment: root_commitment,
        recovery_epoch: 0,
    };
    let operational_policy = ArkPolicy::new(PolicyManifest {
        profile: Profile::Standard,
        domain: "HOL-ARK-30".into(),
        network_id: "hedera:local".into(),
        identity_id: root_state.identity_id.clone(),
        allowed_purposes: vec!["transfer".into()],
        root_authority: root_commitment,
        max_lifetime_secs: 600,
    })
    .unwrap();
    let operational_key = crypto.generate(AlgorithmId::MlDsa65).unwrap();
    let operational_bundle = PublicKeyBundle {
        entries: vec![PublicKeyEntry {
            algorithm: AlgorithmId::MlDsa65,
            public_key: operational_key.public_key,
        }],
    };
    let initial = commitment_v1(
        &operational_bundle,
        &[6; 32],
        0,
        operational_policy.policy_id(),
    )
    .unwrap();
    let registration = PolicyRegistration {
        policy: operational_policy.clone(),
        initial_commitment: initial,
    };
    assert_eq!(
        PolicyRegistration::decode(&registration.encode().unwrap()).unwrap(),
        registration
    );
    let sign_registration = |operation: &PolicyRegistration| {
        let env = AuthorizationEnvelope {
            protocol_version: 1,
            domain: "HOL-ARK-30".into(),
            network_id: "hedera:local".into(),
            purpose: "register-policy".into(),
            identity_id: root_state.identity_id.clone(),
            policy_id: root_state.policy_id,
            key_epoch: 0,
            sequence_number: 0,
            nonce: [2; 32],
            issued_at: 1700000000,
            expires_at: 1700000600,
            operation: operation.encode().unwrap(),
            operation_context: vec![],
            current_key_commitment: root_commitment,
            next_key_commitment: [8; 64],
            mandatory_algorithms: Profile::Root.algorithms().to_vec(),
            recovery_epoch: 0,
        };
        let message = env.signing_message().unwrap();
        SignedAuthorization {
            envelope_bytes: env.encode().unwrap(),
            public_keys: root_bundle.clone(),
            commitment_salt: [7; 32],
            signatures: SignatureBundle {
                entries: root_keys
                    .iter()
                    .map(|key| SignatureEntry {
                        algorithm: key.handle.algorithm(),
                        signature: crypto.sign(&key.handle, &message).unwrap(),
                    })
                    .collect(),
            },
        }
    };
    let signed = sign_registration(&registration);
    let retry = sign_registration(&registration);
    assert_eq!(
        signed.authorization_id().unwrap(),
        retry.authorization_id().unwrap()
    );
    assert_ne!(
        signed.artifact_hash().unwrap(),
        retry.artifact_hash().unwrap()
    );
    verify_policy_registration(&crypto, &root_policy, &root_state, &retry, 1700000000).unwrap();
    let established =
        verify_policy_registration(&crypto, &root_policy, &root_state, &signed, 1700000000)
            .unwrap();
    assert_eq!(established.policy(), &operational_policy);
    assert_eq!(established.initial_state().current_commitment, initial);
    assert_eq!(established.initial_state().current_epoch, 0);
    assert_eq!(established.initial_state().next_sequence, 0);
    assert_eq!(
        established
            .root_authorization()
            .next_state(&root_state)
            .unwrap()
            .current_epoch,
        1
    );

    let mut missing = signed.clone();
    missing.signatures.entries.pop();
    assert!(matches!(
        verify_policy_registration(&crypto, &root_policy, &root_state, &missing, 1700000000),
        Err(VerificationError::AlgorithmSetMismatch)
    ));
    let mut altered = signed.clone();
    let mut env = AuthorizationEnvelope::decode(&altered.envelope_bytes).unwrap();
    env.operation[5] ^= 1;
    altered.envelope_bytes = env.encode().unwrap();
    assert!(
        verify_policy_registration(&crypto, &root_policy, &root_state, &altered, 1700000000)
            .is_err()
    );

    let mut manifest = operational_policy.manifest().clone();
    manifest.root_authority = [1; 64];
    let wrong_root = PolicyRegistration {
        policy: ArkPolicy::new(manifest).unwrap(),
        initial_commitment: initial,
    };
    let correctly_signed_wrong_root = sign_registration(&wrong_root);
    assert!(matches!(
        verify_policy_registration(
            &crypto,
            &root_policy,
            &root_state,
            &correctly_signed_wrong_root,
            1700000000
        ),
        Err(VerificationError::BindingMismatch)
    ));
    assert!(
        verify_policy_registration(
            &crypto,
            &operational_policy,
            &root_state,
            &signed,
            1700000000
        )
        .is_err()
    );
}
