//! Trusted verifier security boundaries with real PQ signatures.
use ark30_core::*;
use ark30_crypto::{RustCryptoProvider, SignatureProvider, SignatureVerifier};
use std::sync::atomic::{AtomicUsize, Ordering};

fn fixture(
    profile: Profile,
) -> (
    RustCryptoProvider,
    ArkPolicy,
    IdentityState,
    SignedAuthorization,
) {
    let crypto = RustCryptoProvider::new();
    let policy = ArkPolicy::new(PolicyManifest {
        profile,
        domain: "HOL-ARK-30".into(),
        network_id: "hedera:local".into(),
        identity_id: "hol:ark:demo:alice".into(),
        allowed_purposes: vec!["transfer".into()],
        root_authority: [9; 64],
        max_lifetime_secs: 600,
    })
    .unwrap();
    let mut keys = Vec::new();
    let mut handles = Vec::new();
    for algorithm in profile.algorithms() {
        let generated = crypto.generate(*algorithm).unwrap();
        keys.push(PublicKeyEntry {
            algorithm: *algorithm,
            public_key: generated.public_key,
        });
        handles.push(generated.handle);
    }
    let public_keys = PublicKeyBundle { entries: keys };
    let salt = [7; 32];
    let commitment = commitment_v1(&public_keys, &salt, 0, policy.policy_id()).unwrap();
    let state = IdentityState {
        identity_id: policy.manifest().identity_id.clone(),
        policy_id: *policy.policy_id(),
        current_epoch: 0,
        next_sequence: 0,
        current_commitment: commitment,
        recovery_epoch: 0,
    };
    let env = AuthorizationEnvelope {
        protocol_version: 1,
        domain: policy.manifest().domain.clone(),
        network_id: policy.manifest().network_id.clone(),
        purpose: "transfer".into(),
        identity_id: state.identity_id.clone(),
        policy_id: state.policy_id,
        key_epoch: 0,
        sequence_number: 0,
        nonce: [2; 32],
        issued_at: 1700000000,
        expires_at: 1700000600,
        operation: vec![0xa0],
        operation_context: vec![],
        current_key_commitment: commitment,
        next_key_commitment: [8; 64],
        mandatory_algorithms: profile.algorithms().to_vec(),
        recovery_epoch: 0,
    };
    let message = env.signing_message().unwrap();
    let signatures = handles
        .iter()
        .map(|handle| SignatureEntry {
            algorithm: handle.algorithm(),
            signature: crypto.sign(handle, &message).unwrap(),
        })
        .collect();
    (
        crypto,
        policy,
        state,
        SignedAuthorization {
            envelope_bytes: env.encode().unwrap(),
            public_keys,
            commitment_salt: salt,
            signatures: SignatureBundle {
                entries: signatures,
            },
        },
    )
}

fn verify(
    crypto: &dyn SignatureVerifier,
    policy: &ArkPolicy,
    state: &IdentityState,
    signed: &SignedAuthorization,
    now: i64,
) -> Result<VerifiedAuthorization, VerificationError> {
    verify_authorization(
        crypto,
        policy,
        state,
        signed,
        VerificationContext::new(now, "transfer"),
    )
}

#[test]
fn standard_and_protected_and_root_authorizations_rotate_exactly_once() {
    for profile in [Profile::Standard, Profile::Protected, Profile::Root] {
        let (crypto, policy, state, signed) = fixture(profile);
        let encoded = signed.encode().unwrap();
        let decoded = SignedAuthorization::decode(&encoded).unwrap();
        assert_eq!(decoded.encode().unwrap(), encoded);
        let verified = verify(&crypto, &policy, &state, &decoded, 1700000000).unwrap();
        assert_eq!(
            verified.authorization_id(),
            &signed.authorization_id().unwrap()
        );
        let next = verified.next_state(&state).unwrap();
        assert_eq!(next.current_epoch, 1);
        assert_eq!(next.next_sequence, 1);
        assert_eq!(next.current_commitment, [8; 64]);
        assert!(matches!(
            verified.next_state(&next),
            Err(VerificationError::StateConflict)
        ));
        assert!(verify(&crypto, &policy, &next, &signed, 1700000000).is_err());
    }
}

#[test]
fn mutation_of_every_signed_field_fails() {
    let (crypto, policy, state, signed) = fixture(Profile::Standard);
    let ark30_codec::Value::Map(original) = ark30_codec::decode(&signed.envelope_bytes).unwrap()
    else {
        panic!()
    };
    for index in 0..17 {
        let mut fields = original.clone();
        let value = &mut fields[index].1;
        match value {
            ark30_codec::Value::Unsigned(number) => {
                if index == 10 {
                    *number -= 1;
                } else {
                    *number += 1;
                }
            }
            ark30_codec::Value::Text(text) => text.push('x'),
            ark30_codec::Value::Bytes(bytes) => {
                if bytes.is_empty() {
                    bytes.push(0);
                } else {
                    bytes[0] ^= 1;
                }
            }
            ark30_codec::Value::Array(values) => values[0] = ark30_codec::Value::Unsigned(0x0102),
            _ => panic!(),
        }
        let mut changed = signed.clone();
        changed.envelope_bytes = ark30_codec::encode(&ark30_codec::Value::Map(fields)).unwrap();
        assert!(
            verify(&crypto, &policy, &state, &changed, 1700000000).is_err(),
            "signed field {} accepted",
            index + 1
        );
    }
}

struct CountingVerifier<'a> {
    inner: &'a RustCryptoProvider,
    calls: AtomicUsize,
}
impl SignatureVerifier for CountingVerifier<'_> {
    fn verify(
        &self,
        algorithm: AlgorithmId,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), ark30_crypto::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.verify(algorithm, key, message, signature)
    }
}

#[test]
fn cheap_failures_precede_crypto_and_provider_can_be_swapped() {
    let (crypto, policy, state, signed) = fixture(Profile::Standard);
    let counting = CountingVerifier {
        inner: &crypto,
        calls: AtomicUsize::new(0),
    };
    let mut changed = signed.clone();
    changed.commitment_salt[0] ^= 1;
    assert!(matches!(
        verify(&counting, &policy, &state, &changed, 1700000000),
        Err(VerificationError::CommitmentMismatch)
    ));
    changed = signed.clone();
    changed.signatures.entries.clear();
    assert!(matches!(
        verify(&counting, &policy, &state, &changed, 1700000000),
        Err(VerificationError::AlgorithmSetMismatch)
    ));
    let mut replay = state.clone();
    replay.next_sequence = 1;
    assert!(matches!(
        verify(&counting, &policy, &replay, &signed, 1700000000),
        Err(VerificationError::ReplayOrSequenceGap)
    ));
    assert_eq!(counting.calls.load(Ordering::SeqCst), 0);
    verify(&counting, &policy, &state, &signed, 1700000000).unwrap();
    assert_eq!(counting.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn strict_expiry_future_issuance_and_policy_lifetime() {
    let (crypto, policy, state, signed) = fixture(Profile::Standard);
    verify(&crypto, &policy, &state, &signed, 1700000600).unwrap();
    assert!(matches!(
        verify(&crypto, &policy, &state, &signed, 1700000601),
        Err(VerificationError::Expired)
    ));
    verify(&crypto, &policy, &state, &signed, 1699999880).unwrap();
    assert!(matches!(
        verify(&crypto, &policy, &state, &signed, 1699999879),
        Err(VerificationError::NotYetValid)
    ));
    let mut manifest = policy.manifest().clone();
    manifest.max_lifetime_secs = 599;
    let other = ArkPolicy::new(manifest).unwrap();
    // The changed manifest has a distinct immutable ID, so the original fails binding.
    assert!(matches!(
        verify(&crypto, &other, &state, &signed, 1700000000),
        Err(VerificationError::BindingMismatch)
    ));
    let mut env = AuthorizationEnvelope::decode(&signed.envelope_bytes).unwrap();
    env.expires_at += 1;
    let mut changed = signed.clone();
    changed.envelope_bytes = env.encode().unwrap();
    assert!(matches!(
        verify(&crypto, &policy, &state, &changed, 1700000000),
        Err(VerificationError::LifetimeExceeded)
    ));
}

#[test]
fn policy_downgrade_key_signature_and_recovery_tampering() {
    let (crypto, policy, state, signed) = fixture(Profile::Protected);
    let mut changed = signed.clone();
    let mut env = AuthorizationEnvelope::decode(&changed.envelope_bytes).unwrap();
    env.mandatory_algorithms = vec![AlgorithmId::MlDsa87];
    changed.envelope_bytes = env.encode().unwrap();
    changed.public_keys.entries.pop();
    changed.signatures.entries.pop();
    assert!(matches!(
        verify(&crypto, &policy, &state, &changed, 1700000000),
        Err(VerificationError::AlgorithmSetMismatch)
    ));
    changed = signed.clone();
    changed.public_keys.entries[0].public_key[0] ^= 1;
    assert!(matches!(
        verify(&crypto, &policy, &state, &changed, 1700000000),
        Err(VerificationError::CommitmentMismatch)
    ));
    changed = signed.clone();
    changed.signatures.entries[1].signature[0] ^= 1;
    assert!(matches!(
        verify(&crypto, &policy, &state, &changed, 1700000000),
        Err(VerificationError::InvalidSignature)
    ));
    let mut state = state;
    state.recovery_epoch = 1;
    assert!(matches!(
        verify(&crypto, &policy, &state, &signed, 1700000000),
        Err(VerificationError::RecoveryEpochMismatch)
    ));
}

#[test]
fn integer_extremes_are_rejected_without_arithmetic_panics() {
    let (crypto, policy, mut state, signed) = fixture(Profile::Standard);
    state.current_epoch = u64::MAX;
    let mut env = AuthorizationEnvelope::decode(&signed.envelope_bytes).unwrap();
    env.key_epoch = u64::MAX;
    let mut changed = signed.clone();
    changed.envelope_bytes = env.encode().unwrap();
    assert!(matches!(
        verify(&crypto, &policy, &state, &changed, 1700000000),
        Err(VerificationError::StateExhausted)
    ));
    state.current_epoch = 0;
    state.next_sequence = u64::MAX;
    env.key_epoch = 0;
    env.sequence_number = u64::MAX;
    changed.envelope_bytes = env.encode().unwrap();
    assert!(matches!(
        verify(&crypto, &policy, &state, &changed, 1700000000),
        Err(VerificationError::StateExhausted)
    ));
    state.next_sequence = 0;
    env.sequence_number = 0;
    env.issued_at = i64::MIN;
    env.expires_at = i64::MAX;
    changed.envelope_bytes = env.encode().unwrap();
    assert!(matches!(
        verify(&crypto, &policy, &state, &changed, i64::MAX),
        Err(VerificationError::LifetimeExceeded)
    ));
}
