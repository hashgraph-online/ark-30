//! Archived byte vectors have real signatures from public NIST test keys.
use ark30_chain::AuthorizationArtifact;
use ark30_core::{
    ArkPolicy, AuthorizationEnvelope, IdentityState, Profile, VerificationContext,
    VerificationError as Failure, verify_authorization, verify_policy_registration,
};
use ark30_crypto::RustCryptoProvider;
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};
fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.trim().len() % 2, 0);
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value.as_str().unwrap()).try_into().unwrap()
}
fn state(value: &Value) -> IdentityState {
    IdentityState {
        identity_id: value["identity_id"].as_str().unwrap().into(),
        policy_id: fixed(&value["policy_id"]),
        current_epoch: value["current_epoch"].as_u64().unwrap(),
        next_sequence: value["next_sequence"].as_u64().unwrap(),
        current_commitment: fixed(&value["current_commitment"]),
        recovery_epoch: value["recovery_epoch"].as_u64().unwrap(),
    }
}
fn failure(name: &str) -> Failure {
    match name {
        "invalid_signature" => Failure::InvalidSignature,
        "commitment_mismatch" => Failure::CommitmentMismatch,
        "algorithm_set_mismatch" => Failure::AlgorithmSetMismatch,
        "binding_mismatch" => Failure::BindingMismatch,
        "expired" => Failure::Expired,
        "replay_or_sequence_gap" => Failure::ReplayOrSequenceGap,
        _ => panic!("unknown negative expectation"),
    }
}
#[test]
fn archived_profiles_root_registration_and_twelve_negative_cases() {
    let manifest: Value = serde_json::from_str(include_str!(
        "../../../vectors/ark30/signed-v1/manifest.json"
    ))
    .unwrap();
    assert_eq!(manifest["version"], 1);
    assert_eq!(manifest["keys_are_public_test_fixtures"], true);
    let mut root_state = state(&manifest["bootstrap"]["state"]);
    let root_policy = ArkPolicy::decode(&unhex(
        manifest["bootstrap"]["policy_hex"].as_str().unwrap(),
    ))
    .unwrap();
    assert_eq!(root_policy.manifest().profile, Profile::Root);
    assert_eq!(root_policy.manifest().root_authority, [0; 64]);
    let mut registrations = BTreeMap::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/ark30/signed-v1");
    let mut positives = 0;
    let mut negatives = 0;
    for case in manifest["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let file = case["file"].as_str().unwrap();
        assert!(!file.contains('/') && !file.contains("..") && file.ends_with(".hex"));
        let bytes = unhex(&std::fs::read_to_string(root.join(file)).unwrap());
        assert_eq!(bytes.len() as u64, case["artifact_bytes"].as_u64().unwrap());
        assert_eq!(
            ark30_crypto::hash_parts(&[&bytes]),
            fixed::<64>(&case["artifact_sha3_512"])
        );
        let artifact = AuthorizationArtifact::decode(&bytes).unwrap();
        assert_eq!(artifact.encode().unwrap(), bytes);
        assert_eq!(
            artifact.signed().authorization_id().unwrap(),
            fixed::<64>(&case["authorization_id"])
        );
        let policy =
            ArkPolicy::decode(&unhex(case["trusted_policy_hex"].as_str().unwrap())).unwrap();
        let prior = state(&case["trusted_state"]);
        let purpose = case["expected_purpose"].as_str().unwrap();
        let result = verify_authorization(
            &RustCryptoProvider::new(),
            &policy,
            &prior,
            artifact.signed(),
            VerificationContext::new(case["now"].as_i64().unwrap(), purpose),
        );
        if case["expected"] == "valid" {
            let checked = result.unwrap();
            artifact.validate_links().unwrap();
            artifact
                .reference(&checked, "archive:public-nist-fixtures")
                .unwrap()
                .verify_bytes(&checked, &bytes)
                .unwrap();
            assert_eq!(
                checked.next_state(&prior).unwrap(),
                state(&case["next_state"])
            );
            if policy.manifest().profile == Profile::Root {
                assert_eq!(policy, root_policy);
                assert_eq!(
                    prior, root_state,
                    "Root fixtures must form one ordered chain"
                );
                if purpose == "register-policy" {
                    let registration = verify_policy_registration(
                        &RustCryptoProvider::new(),
                        &root_policy,
                        &root_state,
                        artifact.signed(),
                        case["now"].as_i64().unwrap(),
                    )
                    .unwrap();
                    registrations.insert(name.to_owned(), registration);
                }
                root_state = checked.next_state(&root_state).unwrap();
            } else {
                let registration = registrations.get(case["trust"].as_str().unwrap()).unwrap();
                assert_eq!(registration.policy(), &policy);
                assert_eq!(registration.initial_state(), &prior);
            }
            positives += 1;
        } else {
            assert_eq!(
                result.unwrap_err(),
                failure(case["expected"].as_str().unwrap()),
                "{name}"
            );
            negatives += 1;
        }
        assert_eq!(
            prior,
            state(&case["trusted_state"]),
            "verification modified supplied state"
        );
        // Even crypto-invalid fixtures retain exact receipt/hash relationships;
        // receipt matching alone is deliberately insufficient authorization.
        let env = AuthorizationEnvelope::decode(&artifact.signed().envelope_bytes).unwrap();
        assert_eq!(
            artifact.receipt().envelope_hash,
            ark30_crypto::hash_parts(&[&artifact.signed().envelope_bytes])
        );
        assert_eq!(
            artifact.receipt().operation_hash,
            ark30_crypto::hash_parts(&[&env.operation])
        );
        assert_eq!(
            artifact.receipt().signature_bundle_hash,
            ark30_crypto::hash_parts(&[&artifact.signed().signatures.encode().unwrap()])
        );
    }
    assert_eq!((positives, negatives), (5, 12));
    assert_eq!(root_state.current_epoch, 3);
    assert_eq!(registrations.len(), 2);
}
