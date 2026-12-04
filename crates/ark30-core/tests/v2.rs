//! Hostile signed-field, scope, algorithm, extension and checkpoint tests.
use ark30_codec::Value;
use ark30_core::{
    v2::{self, ActionBinding, Authorization, Extension, State, Trust},
    *,
};
use ark30_crypto::{RustCryptoProvider, SignatureProvider};
use std::collections::BTreeMap;

fn fixture() -> (v2::Signed, Trust, State) {
    fixture_with(|_| {})
}

fn fixture_with(change: impl FnOnce(&mut Authorization)) -> (v2::Signed, Trust, State) {
    let provider = RustCryptoProvider::new();
    let key = provider.generate(AlgorithmId::MlDsa65).unwrap();
    let public_keys = PublicKeyBundle {
        entries: vec![PublicKeyEntry {
            algorithm: AlgorithmId::MlDsa65,
            public_key: key.public_key,
        }],
    };
    let salt = [31; 32];
    let policy_id = [22; 64];
    let commitment = v2::commitment(&public_keys, &salt, 5, &policy_id).unwrap();
    let mut extensions = BTreeMap::new();
    extensions.insert(
        v2::POLICY_EXTENSION.into(),
        Extension {
            mandatory: true,
            bytes: ark30_codec::encode(&Value::Unsigned(7)).unwrap(),
        },
    );
    let action = ark30_codec::encode(&Value::Map(vec![
        (0, Value::Text("agent.transfer".into())),
        (1, Value::Unsigned(1000)),
    ]))
    .unwrap();
    let mut e = Authorization {
        domain: "group".into(),
        network: "simulated:group".into(),
        purpose: "agent-action".into(),
        identity: b"owner".to_vec(),
        policy_id,
        key_epoch: 5,
        sequence: 9,
        nonce: [6; 32],
        issued_at_ms: 1_000,
        expires_at_ms: 11_000,
        operation: "agent.transfer".into(),
        operation_context: action.clone(),
        action_binding: ActionBinding::for_action(&action),
        current_commitment: commitment,
        next_commitment: [8; 64],
        algorithms: vec![AlgorithmId::MlDsa65],
        recovery_epoch: 3,
        extensions,
    };
    change(&mut e);
    let signed = v2::Signed {
        envelope: e.encode().unwrap(),
        public_keys,
        salt,
        signatures: SignatureBundle {
            entries: vec![SignatureEntry {
                algorithm: AlgorithmId::MlDsa65,
                signature: provider
                    .sign(&key.handle, &e.signing_bytes().unwrap())
                    .unwrap(),
            }],
        },
    };
    let trust = Trust {
        domain: e.domain,
        network: e.network,
        purpose: e.purpose,
        identity: e.identity,
        policy_id,
        profile: v2::Profile::Standard,
        policy_version: 7,
        recovery_binding: None,
    };
    let state = State {
        key_epoch: 5,
        sequence: 9,
        recovery_epoch: 3,
        commitment,
    };
    (signed, trust, state)
}

fn recovery_binding() -> v2::RecoveryBinding {
    v2::RecoveryBinding {
        profile: "derec-library/0.0.8".into(),
        secret_id: vec![1],
        recovery_epoch: 3,
        object_kind: 4,
        capsule_digest: [3; 64],
        threshold_hint: 2,
        helper_count_hint: 3,
    }
}

#[test]
fn recovery_metadata_presence_and_value_must_match_pinned_trust() {
    let binding = recovery_binding();
    let verifier = RustCryptoProvider::new();
    for mandatory in [false, true] {
        let (signed, mut trust, state) = fixture_with(|e| {
            e.extensions.insert(
                v2::RECOVERY_EXTENSION.into(),
                Extension {
                    mandatory,
                    bytes: binding.encode().unwrap(),
                },
            );
        });
        // A real signature cannot introduce recovery metadata absent from trust.
        assert!(v2::verify(&signed, &trust, &state, 2_000, &verifier).is_err());
        trust.recovery_binding = Some(binding.clone());
        assert_eq!(
            v2::verify(&signed, &trust, &state, 2_000, &verifier).is_ok(),
            mandatory
        );
        if mandatory {
            for field in 0..7 {
                let mut mismatch = binding.clone();
                match field {
                    0 => mismatch.profile.push('x'),
                    1 => mismatch.secret_id.push(2),
                    2 => mismatch.recovery_epoch += 1,
                    3 => mismatch.object_kind = 5,
                    4 => mismatch.capsule_digest[0] ^= 1,
                    5 => mismatch.threshold_hint = 3,
                    _ => mismatch.helper_count_hint = 4,
                }
                trust.recovery_binding = Some(mismatch);
                assert!(
                    v2::verify(&signed, &trust, &state, 2_000, &verifier).is_err(),
                    "accepted mismatched recovery field {field}"
                );
            }
        }
        assert_eq!(state.key_epoch, 5);
        assert_eq!(state.sequence, 9);
    }
    let (signed, mut trust, state) = fixture();
    v2::verify(&signed, &trust, &state, 2_000, &verifier).unwrap();
    trust.recovery_binding = Some(binding);
    assert!(v2::verify(&signed, &trust, &state, 2_000, &verifier).is_err());
}

#[test]
fn unknown_optional_extension_payloads_are_canonical_signed_and_preserved() {
    let payload = ark30_codec::encode_v2(&Value::TextMap(vec![
        ("z".into(), Value::Unsigned(1)),
        ("aa".into(), Value::Text("opaque".into())),
    ]))
    .unwrap();
    let (signed, trust, state) = fixture_with(|e| {
        e.extensions.insert(
            "org.unknown.v1".into(),
            Extension {
                mandatory: false,
                bytes: payload.clone(),
            },
        );
    });
    let verifier = RustCryptoProvider::new();
    let verified = v2::verify(&signed, &trust, &state, 2_000, &verifier).unwrap();
    assert_eq!(
        verified.envelope().extensions["org.unknown.v1"].bytes,
        payload
    );
    let decoded = v2::Signed::decode(&signed.encode().unwrap()).unwrap();
    assert_eq!(decoded.envelope, signed.envelope);

    let mut invalid_payloads = vec![
        vec![],
        vec![0xff],
        vec![0x18, 0x00],
        vec![0x00, 0x00],
        vec![0x9f, 0xff],
        vec![0xa2, 0x61, b'z', 1, 0x61, b'z', 2],
        vec![0; 4097],
    ];
    let mut deep = vec![0x81; ark30_codec::MAX_DEPTH + 1];
    deep.push(0);
    invalid_payloads.push(deep);
    let original = Authorization::decode(&signed.envelope).unwrap();
    let Value::Map(fields) = ark30_codec::decode_v2(&signed.envelope).unwrap() else {
        panic!("fixture");
    };
    for payload in invalid_payloads {
        let mut malformed = original.clone();
        malformed
            .extensions
            .get_mut("org.unknown.v1")
            .unwrap()
            .bytes = payload.clone();
        assert!(malformed.encode().is_err());
        // Exercise the untrusted decoder too, bypassing the typed encoder.
        let mut wire_fields = fields.clone();
        let Value::TextMap(extensions) = &mut wire_fields[19].1 else {
            panic!("fixture");
        };
        let (_, Value::Array(pair)) = extensions
            .iter_mut()
            .find(|(name, _)| name == "org.unknown.v1")
            .unwrap()
        else {
            panic!("fixture");
        };
        pair[1] = Value::Bytes(payload);
        let mut changed = signed.clone();
        changed.envelope = ark30_codec::encode_v2(&Value::Map(wire_fields)).unwrap();
        assert!(Authorization::decode(&changed.envelope).is_err());
        assert!(v2::verify(&changed, &trust, &state, 2_000, &verifier).is_err());
    }
    let mut changed = signed;
    let mut changed_envelope = original;
    changed_envelope
        .extensions
        .get_mut("org.unknown.v1")
        .unwrap()
        .bytes = vec![2];
    changed.envelope = changed_envelope.encode().unwrap();
    assert!(v2::verify(&changed, &trust, &state, 2_000, &verifier).is_err());
}

#[test]
fn verified_envelope_snapshot_survives_input_mutation_and_requires_exact_checkpoint() {
    let (mut signed, trust, state) = fixture();
    let verifier = RustCryptoProvider::new();
    let original = Authorization::decode(&signed.envelope).unwrap();
    let verified = v2::verify(&signed, &trust, &state, 2_000, &verifier).unwrap();
    let stale = v2::verify(&signed, &trust, &state, 2_000, &verifier).unwrap();
    let mut changed = original.clone();
    changed.operation = "agent.tool-call".into();
    changed.operation_context = ark30_codec::encode(&Value::Text("other action".into())).unwrap();
    changed.action_binding = ActionBinding::for_action(&changed.operation_context);
    signed.envelope = changed.encode().unwrap();
    assert_eq!(verified.envelope(), &original);
    assert_eq!(verified.id(), &original.id().unwrap());
    assert_ne!(
        verified.envelope().operation_context,
        changed.operation_context
    );
    assert!(v2::verify(&signed, &trust, &state, 2_000, &verifier).is_err());

    let mut conflicting = state.clone();
    conflicting.sequence += 1;
    let conflicting_before = conflicting.clone();
    assert!(stale.apply(&mut conflicting).is_err());
    assert_eq!(conflicting, conflicting_before);
    let mut accepted = state.clone();
    verified.apply(&mut accepted).unwrap();
    assert_eq!(accepted.key_epoch, state.key_epoch + 1);
    assert_eq!(accepted.sequence, state.sequence + 1);
    assert_eq!(accepted.recovery_epoch, state.recovery_epoch);
    assert_eq!(accepted.commitment, original.next_commitment);
}
#[test]
fn every_signed_field_mutation_and_all_truncations_reject_without_state_changes() {
    let (signed, trust, state) = fixture();
    let verifier = RustCryptoProvider::new();
    v2::verify(&signed, &trust, &state, 2_000, &verifier).unwrap();
    let Value::Map(original) = ark30_codec::decode_v2(&signed.envelope).unwrap() else {
        panic!()
    };
    for i in 0..20 {
        let mut fields = original.clone();
        let value = &mut fields[i].1;
        match value {
            Value::Unsigned(n) => *n += 1,
            Value::Text(s) => s.push('x'),
            Value::Bytes(b) => b[0] ^= 1,
            Value::Array(a) => a.clear(),
            Value::TextMap(a) => a.clear(),
            _ => panic!(),
        }
        let mut changed = signed.clone();
        changed.envelope = ark30_codec::encode_v2(&Value::Map(fields)).unwrap();
        assert!(
            v2::verify(&changed, &trust, &state, 2_000, &verifier).is_err(),
            "accepted field {i}"
        );
    }
    for end in 0..signed.envelope.len() {
        assert!(Authorization::decode(&signed.envelope[..end]).is_err());
    }
    let encoded = signed.encode().unwrap();
    assert_eq!(
        v2::Signed::decode(&encoded).unwrap().envelope,
        signed.envelope
    );
    assert!(SignedAuthorization::decode(&encoded).is_err());
    let mut state_after = state.clone();
    v2::verify(&signed, &trust, &state, 2_000, &verifier)
        .unwrap()
        .apply(&mut state_after)
        .unwrap();
    assert!(v2::verify(&signed, &trust, &state_after, 2_000, &verifier).is_err());
    assert!(
        v2::verify(&signed, &trust, &state, 2_000, &verifier)
            .unwrap()
            .apply(&mut state_after)
            .is_err()
    );
    assert_eq!(state.key_epoch, 5);
    assert_eq!(state.sequence, 9);
}
#[test]
fn extensions_are_critical_and_policy_versions_fail_closed() {
    let (signed, mut trust, state) = fixture();
    let mut e = Authorization::decode(&signed.envelope).unwrap();
    e.extensions.insert(
        "org.unknown.v1".into(),
        Extension {
            mandatory: true,
            bytes: vec![0],
        },
    );
    assert!(e.encode().is_err());
    e.extensions.get_mut("org.unknown.v1").unwrap().mandatory = false;
    assert!(Authorization::decode(&e.encode().unwrap()).is_ok());
    trust.policy_version -= 1;
    assert!(v2::verify(&signed, &trust, &state, 2_000, &RustCryptoProvider::new()).is_err());
    e.algorithms = vec![AlgorithmId::SlhDsaShake256s];
    let mut changed = signed.clone();
    changed.envelope = e.encode().unwrap();
    assert!(v2::verify(&changed, &trust, &state, 2_000, &RustCryptoProvider::new()).is_err());
    let binding = v2::RecoveryBinding {
        profile: "derec-library/0.0.8".into(),
        secret_id: vec![1],
        recovery_epoch: 2,
        object_kind: 4,
        capsule_digest: [3; 64],
        threshold_hint: 2,
        helper_count_hint: 3,
    };
    e.extensions.insert(
        v2::RECOVERY_EXTENSION.into(),
        Extension {
            mandatory: true,
            bytes: binding.encode().unwrap(),
        },
    );
    assert!(e.encode().is_err());
    e.extensions.get_mut(v2::RECOVERY_EXTENSION).unwrap().bytes = vec![0xff];
    assert!(e.encode().is_err());
}
#[test]
fn commitment_components_are_typed_and_sha2_ids_never_alias_shake() {
    let (signed, trust, state) = fixture();
    assert_ne!(
        AlgorithmId::SlhDsaSha2256s.wire_id(),
        AlgorithmId::SlhDsaShake256s.wire_id()
    );
    assert_ne!(
        AlgorithmId::SlhDsaSha2192s.wire_id(),
        AlgorithmId::SlhDsaShake192s.wire_id()
    );
    let mut public = signed.public_keys.clone();
    public.entries[0].public_key[0] ^= 1;
    assert_ne!(
        v2::commitment(&public, &signed.salt, 5, &trust.policy_id).unwrap(),
        state.commitment
    );
    assert_ne!(
        v2::commitment(&signed.public_keys, &[99; 32], 5, &trust.policy_id).unwrap(),
        state.commitment
    );
    assert_ne!(
        v2::commitment(&signed.public_keys, &signed.salt, 6, &trust.policy_id).unwrap(),
        state.commitment
    );
    assert_ne!(
        v2::commitment(&signed.public_keys, &signed.salt, 5, &[1; 64]).unwrap(),
        state.commitment
    );
    assert_ne!(
        commitment_v1(&signed.public_keys, &signed.salt, 5, &trust.policy_id).unwrap(),
        state.commitment
    );
    assert_ne!(
        ActionBinding::for_action(b"a").0,
        ActionBinding::for_action(b"ab").0
    );
}
