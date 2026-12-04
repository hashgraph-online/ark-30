//! Independent policy/bundle/commitment bytes and fail-closed bundle decoders.
use ark30_core::*;

fn hex(value: &str) -> Vec<u8> {
    let value = value.trim();
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn vectors_python_policy_bundle_and_commitment() {
    let policy = ArkPolicy::new(PolicyManifest {
        profile: Profile::Standard,
        domain: "HOL-ARK-30".into(),
        network_id: "hedera:local".into(),
        identity_id: "hol:ark:demo:alice".into(),
        allowed_purposes: vec!["transfer".into()],
        root_authority: [9; 64],
        max_lifetime_secs: 600,
    })
    .unwrap();
    let expected = hex(include_str!("../../../vectors/ark30/policy-v1.hex"));
    assert_eq!(policy.encode().unwrap(), expected);
    assert_eq!(ArkPolicy::decode(&expected).unwrap(), policy);
    assert_eq!(
        policy.policy_id().as_slice(),
        hex(include_str!("../../../vectors/ark30/policy-id-v1.hex"))
    );
    let public_keys = PublicKeyBundle {
        entries: vec![PublicKeyEntry {
            algorithm: AlgorithmId::MlDsa65,
            public_key: vec![5; 1952],
        }],
    };
    assert_eq!(
        public_keys.encode().unwrap(),
        hex(include_str!("../../../vectors/ark30/public-keys-v1.hex"))
    );
    let current = commitment_v1(&public_keys, &[7; 32], 42, policy.policy_id()).unwrap();
    assert_eq!(
        current.as_slice(),
        hex(include_str!("../../../vectors/ark30/commitment-v1.hex"))
    );
    let signatures = SignatureBundle {
        entries: vec![SignatureEntry {
            algorithm: AlgorithmId::MlDsa65,
            signature: vec![6; 3309],
        }],
    };
    assert_eq!(
        signatures.encode().unwrap(),
        hex(include_str!(
            "../../../vectors/ark30/signature-bundle-v1.hex"
        ))
    );
    assert!(
        SignatureBundle::decode(&signatures.encode().unwrap())
            .unwrap()
            .encode()
            .unwrap()
            == signatures.encode().unwrap()
    );
    let mut changed = public_keys.clone();
    changed.entries[0].public_key[0] ^= 1;
    assert_ne!(
        commitment_v1(&changed, &[7; 32], 42, policy.policy_id()).unwrap(),
        current
    );
    assert_ne!(
        commitment_v1(&public_keys, &[8; 32], 42, policy.policy_id()).unwrap(),
        current
    );
    assert_ne!(
        commitment_v1(&public_keys, &[7; 32], 43, policy.policy_id()).unwrap(),
        current
    );
    assert_ne!(
        commitment_v1(&public_keys, &[7; 32], 42, &[0; 64]).unwrap(),
        current
    );
}

#[test]
fn reject_missing_unknown_duplicate_and_bad_bundle_lengths() {
    use ark30_codec::Value;
    let cases = [
        Value::Map(vec![(1, Value::Unsigned(1))]),
        Value::Map(vec![(1, Value::Unsigned(2)), (2, Value::Array(vec![]))]),
        Value::Map(vec![
            (1, Value::Unsigned(1)),
            (
                2,
                Value::Array(vec![Value::Array(vec![
                    Value::Unsigned(0xffff),
                    Value::Bytes(vec![0; 1952]),
                ])]),
            ),
        ]),
        Value::Map(vec![
            (1, Value::Unsigned(1)),
            (
                2,
                Value::Array(vec![Value::Array(vec![
                    Value::Unsigned(0x0101),
                    Value::Bytes(vec![0; 1951]),
                ])]),
            ),
        ]),
        Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Array(vec![])),
            (3, Value::Unsigned(0)),
        ]),
    ];
    for case in cases {
        let bytes = ark30_codec::encode(&case).unwrap();
        assert!(PublicKeyBundle::decode(&bytes).is_err());
        assert!(SignatureBundle::decode(&bytes).is_err());
    }
    let keys = PublicKeyBundle {
        entries: vec![
            PublicKeyEntry {
                algorithm: AlgorithmId::MlDsa65,
                public_key: vec![0; 1952],
            },
            PublicKeyEntry {
                algorithm: AlgorithmId::MlDsa65,
                public_key: vec![0; 1952],
            },
        ],
    };
    assert!(matches!(keys.encode(), Err(Error::AlgorithmSet)));
}

#[test]
fn immutable_policy_cannot_accept_empty_roots_or_unordered_purposes() {
    let manifest = PolicyManifest {
        profile: Profile::Standard,
        domain: "HOL-ARK-30".into(),
        network_id: "hedera:local".into(),
        identity_id: "alice".into(),
        allowed_purposes: vec!["transfer".into()],
        root_authority: [0; 64],
        max_lifetime_secs: 600,
    };
    assert!(ArkPolicy::new(manifest.clone()).is_err());
    let mut changed = manifest.clone();
    changed.profile = Profile::Root;
    assert!(ArkPolicy::new(changed.clone()).is_ok());
    changed.allowed_purposes = vec!["transfer".into(), "register-policy".into()];
    assert!(ArkPolicy::new(changed).is_err());
}
