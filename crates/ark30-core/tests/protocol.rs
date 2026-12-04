//! Protocol byte vectors, adversarial schemas and integer boundary tests.
use ark30_codec::Value;
use ark30_core::{AUTH_DOMAIN, AlgorithmId, AuthorizationEnvelope, Error, MAX_OPERATION, Profile};

fn sample() -> AuthorizationEnvelope {
    AuthorizationEnvelope {
        protocol_version: 1,
        domain: "HOL-ARK-30".into(),
        network_id: "hedera:local".into(),
        purpose: "transfer".into(),
        identity_id: "hol:ark:demo:alice".into(),
        policy_id: [1; 64],
        key_epoch: 0,
        sequence_number: 0,
        nonce: [2; 32],
        issued_at: 1_700_000_000,
        expires_at: 1_700_000_600,
        operation: vec![0xa0],
        operation_context: vec![],
        current_key_commitment: [3; 64],
        next_key_commitment: [4; 64],
        mandatory_algorithms: Profile::Standard.algorithms().to_vec(),
        recovery_epoch: 0,
    }
}

#[test]
fn vectors_independent_python_envelope() {
    let reference = include_str!("../../../vectors/ark30/envelope-v1.hex").trim();
    let expected = (0..reference.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&reference[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(sample().encode().unwrap(), expected);
    assert_eq!(AuthorizationEnvelope::decode(&expected).unwrap(), sample());
    let message = sample().signing_message().unwrap();
    assert_eq!(&message[..AUTH_DOMAIN.len()], AUTH_DOMAIN);
    assert_eq!(&message[AUTH_DOMAIN.len()..], expected);
    let reference_id = include_str!("../../../vectors/ark30/authorization-id-v1.hex").trim();
    let id = sample()
        .authorization_id()
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(id, reference_id);
}

#[test]
fn rejects_unknown_missing_extra_and_wrongly_typed_fields() {
    let Value::Map(original) = ark30_codec::decode(&sample().encode().unwrap()).unwrap() else {
        panic!()
    };
    for mode in 0..6 {
        let mut fields = original.clone();
        match mode {
            0 => {
                fields.pop();
            }
            1 => fields.push((18, Value::Unsigned(0))),
            2 => fields[0].1 = Value::Unsigned(2),
            3 => fields[15].1 = Value::Array(vec![Value::Unsigned(0xffff)]),
            4 => fields[5].1 = Value::Bytes(vec![0; 63]),
            5 => fields[9].1 = Value::Unsigned(u64::MAX),
            _ => unreachable!(),
        }
        assert!(
            AuthorizationEnvelope::decode(&ark30_codec::encode(&Value::Map(fields)).unwrap())
                .is_err()
        );
    }
}

#[test]
fn time_algorithm_and_resource_boundaries() {
    let mut env = sample();
    env.issued_at = i64::MIN;
    env.expires_at = i64::MAX;
    assert_eq!(
        AuthorizationEnvelope::decode(&env.encode().unwrap()).unwrap(),
        env
    );
    env.expires_at = i64::MIN;
    assert_eq!(env.encode(), Err(Error::InvalidInterval));
    env = sample();
    env.mandatory_algorithms = vec![AlgorithmId::MlDsa65, AlgorithmId::MlDsa65];
    assert_eq!(env.encode(), Err(Error::AlgorithmSet));
    env.mandatory_algorithms = vec![AlgorithmId::SlhDsaShake192s, AlgorithmId::MlDsa87];
    assert_eq!(env.encode(), Err(Error::AlgorithmSet));
    env = sample();
    env.operation = vec![0; MAX_OPERATION + 1];
    assert_eq!(env.encode(), Err(Error::Limit));
}

#[test]
fn registry_unique_and_profile_sets_exact() {
    let ids = [
        AlgorithmId::MlDsa65,
        AlgorithmId::MlDsa87,
        AlgorithmId::SlhDsaShake192s,
        AlgorithmId::SlhDsaShake256s,
    ];
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(
            AlgorithmId::from_wire(u64::from(id.wire_id())).unwrap(),
            *id
        );
        assert!(ids[..i].iter().all(|other| other.wire_id() != id.wire_id()));
    }
    assert_eq!(Profile::Standard.algorithms(), &[AlgorithmId::MlDsa65]);
    assert_eq!(
        Profile::Protected.algorithms(),
        &[AlgorithmId::MlDsa87, AlgorithmId::SlhDsaShake192s]
    );
    assert_eq!(
        Profile::Root.algorithms(),
        &[AlgorithmId::MlDsa87, AlgorithmId::SlhDsaShake256s]
    );
}

#[test]
fn accepted_round_trips_across_integer_boundaries() {
    for epoch in [0, 23, 24, 255, 256, 65535, 65536, u32::MAX as u64, u64::MAX] {
        for profile in [Profile::Standard, Profile::Protected, Profile::Root] {
            let mut env = sample();
            env.key_epoch = epoch;
            env.sequence_number = epoch;
            env.mandatory_algorithms = profile.algorithms().to_vec();
            let bytes = env.encode().unwrap();
            let decoded = AuthorizationEnvelope::decode(&bytes).unwrap();
            assert_eq!(decoded, env);
            assert_eq!(decoded.encode().unwrap(), bytes);
        }
    }
}
