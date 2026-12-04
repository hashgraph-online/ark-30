//! Focused alpha lifecycle checks using the real RustCrypto provider.
use ark30_codec::Value;
use ark30_core::{
    AlgorithmId, PublicKeyBundle, PublicKeyEntry, SignatureBundle, SignatureEntry,
    lifecycle::{
        AlgorithmStatus, GovernedIdentity, OperatingMode, PolicyManifest, PolicyUpdate,
        SignedPolicy,
    },
    v2::{self, ActionBinding, Authorization, Extension, State},
};
use ark30_crypto::{GeneratedKey, RustCryptoProvider, SignatureProvider};
use std::collections::BTreeMap;

fn keys(crypto: &RustCryptoProvider, algorithms: &[AlgorithmId]) -> Vec<GeneratedKey> {
    algorithms
        .iter()
        .map(|id| crypto.generate(*id).unwrap())
        .collect()
}
fn public(keys: &[GeneratedKey]) -> PublicKeyBundle {
    PublicKeyBundle {
        entries: keys
            .iter()
            .map(|key| PublicKeyEntry {
                algorithm: key.handle.algorithm(),
                public_key: key.public_key.clone(),
            })
            .collect(),
    }
}
fn signatures(
    crypto: &RustCryptoProvider,
    keys: &[GeneratedKey],
    message: &[u8],
) -> SignatureBundle {
    SignatureBundle {
        entries: keys
            .iter()
            .map(|key| SignatureEntry {
                algorithm: key.handle.algorithm(),
                signature: crypto.sign(&key.handle, message).unwrap(),
            })
            .collect(),
    }
}
fn sign_policy(
    crypto: &RustCryptoProvider,
    root: &[GeneratedKey],
    update: &PolicyUpdate,
) -> SignedPolicy {
    SignedPolicy {
        update: update.encode().unwrap(),
        signatures: signatures(crypto, root, &update.signing_bytes().unwrap()),
    }
}
fn action(
    crypto: &RustCryptoProvider,
    identity: &GovernedIdentity,
    keys: &[GeneratedKey],
    salt: [u8; 32],
) -> v2::Signed {
    let policy = identity.policy();
    let state = identity.state();
    let context = ark30_codec::encode(&Value::Text("approve exact alpha action".into())).unwrap();
    let mut extensions = BTreeMap::new();
    extensions.insert(
        v2::POLICY_EXTENSION.into(),
        Extension {
            mandatory: true,
            bytes: ark30_codec::encode(&Value::Unsigned(policy.policy_version)).unwrap(),
        },
    );
    let envelope = Authorization {
        domain: policy.domain.clone(),
        network: policy.network.clone(),
        purpose: policy.purpose.clone(),
        identity: policy.identity.clone(),
        policy_id: *identity.policy_id(),
        key_epoch: state.key_epoch,
        sequence: state.sequence,
        nonce: [11; 32],
        issued_at_ms: 1_000,
        expires_at_ms: 2_000,
        operation: "alpha.test".into(),
        operation_context: context.clone(),
        action_binding: ActionBinding::for_action(&context),
        current_commitment: state.commitment,
        next_commitment: [99; 64],
        algorithms: policy.required_algorithms.clone(),
        recovery_epoch: state.recovery_epoch,
        extensions,
    };
    v2::Signed {
        envelope: envelope.encode().unwrap(),
        public_keys: public(keys),
        salt,
        signatures: signatures(crypto, keys, &envelope.signing_bytes().unwrap()),
    }
}

#[test]
fn real_root_signed_retirement_rejects_rollback_substitution_and_implicit_profile_fallback() {
    let crypto = RustCryptoProvider::new();
    let root = keys(&crypto, v2::Profile::Root.algorithms());
    let standard = keys(&crypto, v2::Profile::Standard.algorithms());
    let replacement = keys(&crypto, &[AlgorithmId::MlDsa87]);
    let manifest = PolicyManifest {
        domain: "alpha.test".into(),
        network: "simulated:alpha".into(),
        purpose: "agent-action".into(),
        identity: b"stable-owner".to_vec(),
        policy_version: 1,
        previous_policy_id: [0; 64],
        operational_profile: v2::Profile::Standard,
        required_algorithms: v2::Profile::Standard.algorithms().to_vec(),
        algorithm_status: PolicyManifest::all_allowed(),
        mode: OperatingMode::Normal,
        root_public_keys: public(&root),
        recovery_public_keys: None,
        recovery_binding: None,
    };
    let genesis = PolicyUpdate {
        next_state: State {
            key_epoch: 0,
            sequence: 0,
            recovery_epoch: 0,
            commitment: v2::commitment(&public(&standard), &[1; 32], 0, &manifest.id().unwrap())
                .unwrap(),
        },
        manifest,
        previous_state: None,
    };
    let signed_genesis = sign_policy(&crypto, &root, &genesis);
    let encoded = signed_genesis.encode().unwrap();
    assert_eq!(
        SignedPolicy::decode(&encoded).unwrap().encode().unwrap(),
        encoded
    );
    assert!(v2::Signed::decode(&encoded).is_err());
    let mut identity =
        GovernedIdentity::bootstrap(&signed_genesis, &public(&root), &crypto).unwrap();
    let first = action(&crypto, &identity, &standard, [1; 32]);
    identity.verify(&first, 1_500, &crypto).unwrap();

    let mut next_policy = identity.policy().clone();
    next_policy.policy_version += 1;
    next_policy.previous_policy_id = *identity.policy_id();
    next_policy.operational_profile = v2::Profile::Protected;
    // The named Protected profile remains unchanged. This is an explicit pinned
    // custom suite, authorized by Root to retire ML-DSA-65 operational keys.
    next_policy.required_algorithms = vec![AlgorithmId::MlDsa87];
    next_policy
        .algorithm_status
        .iter_mut()
        .find(|(id, _)| *id == AlgorithmId::MlDsa65)
        .unwrap()
        .1 = AlgorithmStatus::Disabled;
    let migration = PolicyUpdate {
        next_state: State {
            key_epoch: 1,
            sequence: 0,
            recovery_epoch: 0,
            commitment: v2::commitment(
                &public(&replacement),
                &[2; 32],
                1,
                &next_policy.id().unwrap(),
            )
            .unwrap(),
        },
        manifest: next_policy,
        previous_state: Some(identity.state().clone()),
    };
    let signed_migration = sign_policy(&crypto, &root, &migration);

    let before = identity.state().clone();
    let mut substituted = signed_migration.clone();
    let mut changed = migration.clone();
    changed.manifest.mode = OperatingMode::Bunker;
    substituted.update = changed.encode().unwrap();
    assert!(identity.apply_policy(&substituted, &crypto).is_err());
    assert_eq!(identity.state(), &before);
    assert_eq!(identity.policy().policy_version, 1);

    identity.apply_policy(&signed_migration, &crypto).unwrap();
    assert_eq!(identity.policy().identity, b"stable-owner");
    assert_eq!(identity.policy().policy_version, 2);
    assert_eq!(identity.state().key_epoch, 1);
    assert!(identity.apply_policy(&signed_genesis, &crypto).is_err());
    assert!(identity.apply_policy(&signed_migration, &crypto).is_err());
    assert!(identity.verify(&first, 1_500, &crypto).is_err());

    let migrated_action = action(&crypto, &identity, &replacement, [2; 32]);
    assert!(
        v2::verify(
            &migrated_action,
            &identity.trust(),
            identity.state(),
            1_500,
            &crypto
        )
        .is_err()
    );
    let verified = identity.verify(&migrated_action, 1_500, &crypto).unwrap();
    identity.apply_authorization(verified).unwrap();
    assert_eq!(identity.state().sequence, 1);
    assert!(identity.verify(&migrated_action, 1_500, &crypto).is_err());

    // Structural safety is checked before signing a proposed follow-up policy.
    let mut invalid = identity.policy().clone();
    invalid.required_algorithms = vec![AlgorithmId::MlDsa65];
    assert!(invalid.encode().is_err());
    invalid = identity.policy().clone();
    invalid.mode = OperatingMode::Guarded;
    assert!(invalid.encode().is_err());
    assert!(!OperatingMode::Bunker.permits_authorization());
    assert!(!OperatingMode::CriticalMigration.permits_authorization());
    assert!(!OperatingMode::Recovery.permits_authorization());
}
