//! Public fixture generation only. No runtime provider accepts deterministic RNG.
use ark30_chain::{ArkReceiptV1, AuthorizationArtifact};
use ark30_codec::Value as Cbor;
use ark30_core::*;
use ark30_crypto::{RustCryptoProvider, SecretKeyMaterial, SignatureProvider, SoftwareCustody};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const NOW: i64 = 1_700_000_000;
const REVISION: &str = "975de31eb83d87039ec88934fdc47d8c312b892d";
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn nist(ml: &Value, slh: &Value, algorithm: AlgorithmId, index: usize) -> Value {
    let (data, parameter) = match algorithm {
        AlgorithmId::MlDsa65 => (ml, "ML-DSA-65"),
        AlgorithmId::MlDsa87 => (ml, "ML-DSA-87"),
        AlgorithmId::SlhDsaShake192s => (slh, "SLH-DSA-SHAKE-192s"),
        AlgorithmId::SlhDsaShake256s => (slh, "SLH-DSA-SHAKE-256s"),
        AlgorithmId::SlhDsaSha2192s | AlgorithmId::SlhDsaSha2256s => {
            panic!("v1 fixture generator does not use v2 SHA2 profiles")
        }
    };
    let group = data["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["parameterSet"] == parameter)
        .unwrap();
    json!({"file": if algorithm.wire_id() < 0x0200 { "ml-keygen.json" } else { "slh-keygen.json" }, "tgId": group["tgId"], "case": group["tests"][index]})
}
struct Keys {
    public: PublicKeyBundle,
    salt: [u8; 32],
    index: usize,
    sources: Vec<Value>,
}
fn keys(ml: &Value, slh: &Value, profile: Profile, index: usize) -> Keys {
    let sources: Vec<_> = profile
        .algorithms()
        .iter()
        .map(|a| nist(ml, slh, *a, index))
        .collect();
    let public = PublicKeyBundle {
        entries: profile
            .algorithms()
            .iter()
            .zip(&sources)
            .map(|(algorithm, source)| PublicKeyEntry {
                algorithm: *algorithm,
                public_key: unhex(source["case"]["pk"].as_str().unwrap()),
            })
            .collect(),
    };
    let salt: [u8; 32] = ark30_crypto::hash_parts(&[
        b"ARK-30/PUBLIC-FIXTURE-SALT/v1",
        &profile.algorithms()[0].wire_id().to_be_bytes(),
        &(index as u64).to_be_bytes(),
    ])[..32]
        .try_into()
        .unwrap();
    Keys {
        public,
        salt,
        index,
        sources,
    }
}
fn policy(profile: Profile, root: [u8; 64]) -> ArkPolicy {
    ArkPolicy::new(PolicyManifest {
        profile,
        domain: "HOL-ARK-30".into(),
        network_id: "hedera:local".into(),
        identity_id: "hol:ark:public-corpus".into(),
        allowed_purposes: if profile == Profile::Root {
            vec!["audit".into(), "register-policy".into()]
        } else {
            vec!["audit".into()]
        },
        root_authority: root,
        max_lifetime_secs: 600,
    })
    .unwrap()
}
fn state(policy: &ArkPolicy, keys: &Keys) -> IdentityState {
    IdentityState {
        identity_id: policy.manifest().identity_id.clone(),
        policy_id: *policy.policy_id(),
        current_epoch: 0,
        next_sequence: 0,
        current_commitment: commitment_v1(&keys.public, &keys.salt, 0, policy.policy_id()).unwrap(),
        recovery_epoch: 0,
    }
}
fn state_json(state: &IdentityState) -> Value {
    json!({"identity_id": state.identity_id, "policy_id": hex(&state.policy_id), "current_epoch": state.current_epoch,
        "next_sequence": state.next_sequence, "current_commitment": hex(&state.current_commitment), "recovery_epoch": state.recovery_epoch})
}
fn sign_slh<P: slh_dsa::ParameterSet>(case: &Value, message: &[u8]) -> Vec<u8> {
    let bytes = unhex(case["sk"].as_str().unwrap());
    let key = slh_dsa::SigningKey::<P>::try_from(bytes.as_slice()).unwrap();
    key.try_sign_with_context(message, &[], None)
        .unwrap()
        .to_vec()
}
fn artifact(
    policy: &ArkPolicy,
    state: &IdentityState,
    current: &Keys,
    next: &Keys,
    purpose: &str,
    operation: Vec<u8>,
) -> AuthorizationArtifact {
    let envelope = AuthorizationEnvelope {
        protocol_version: 1,
        domain: policy.manifest().domain.clone(),
        network_id: policy.manifest().network_id.clone(),
        purpose: purpose.into(),
        identity_id: state.identity_id.clone(),
        policy_id: state.policy_id,
        key_epoch: state.current_epoch,
        sequence_number: state.next_sequence,
        nonce: ark30_crypto::hash_parts(&[
            b"ARK-30/PUBLIC-FIXTURE-NONCE/v1",
            policy.policy_id(),
            &state.current_epoch.to_be_bytes(),
        ])[..32]
            .try_into()
            .unwrap(),
        issued_at: NOW,
        expires_at: NOW + 600,
        operation,
        operation_context: vec![],
        current_key_commitment: state.current_commitment,
        next_key_commitment: commitment_v1(
            &next.public,
            &next.salt,
            state.current_epoch + 1,
            policy.policy_id(),
        )
        .unwrap(),
        mandatory_algorithms: policy.manifest().profile.algorithms().to_vec(),
        recovery_epoch: state.recovery_epoch,
    };
    let message = envelope.signing_message().unwrap();
    let crypto = RustCryptoProvider::new();
    let signatures = current
        .public
        .entries
        .iter()
        .zip(&current.sources)
        .map(|(entry, source)| {
            let case = &source["case"];
            let signature = match entry.algorithm {
                AlgorithmId::MlDsa65 | AlgorithmId::MlDsa87 => {
                    let material = SecretKeyMaterial::new(
                        entry.algorithm,
                        Zeroizing::new(unhex(case["seed"].as_str().unwrap())),
                    )
                    .unwrap();
                    let key = crypto.import_key(material).unwrap();
                    assert_eq!(key.public_key, entry.public_key);
                    crypto.sign(&key.handle, &message).unwrap()
                }
                AlgorithmId::SlhDsaShake192s => sign_slh::<slh_dsa::Shake192s>(case, &message),
                AlgorithmId::SlhDsaShake256s => sign_slh::<slh_dsa::Shake256s>(case, &message),
                AlgorithmId::SlhDsaSha2192s | AlgorithmId::SlhDsaSha2256s => {
                    panic!("v1 fixture generator does not use v2 SHA2 profiles")
                }
            };
            SignatureEntry {
                algorithm: entry.algorithm,
                signature,
            }
        })
        .collect();
    let signed = SignedAuthorization {
        envelope_bytes: envelope.encode().unwrap(),
        public_keys: current.public.clone(),
        commitment_salt: current.salt,
        signatures: SignatureBundle {
            entries: signatures,
        },
    };
    let verified = verify_authorization(
        &crypto,
        policy,
        state,
        &signed,
        VerificationContext::new(NOW, purpose),
    )
    .unwrap();
    AuthorizationArtifact::new(policy.clone(), signed, &verified).unwrap()
}
fn raw_artifact(policy: &ArkPolicy, signed: &SignedAuthorization) -> Vec<u8> {
    let env = AuthorizationEnvelope::decode(&signed.envelope_bytes).unwrap();
    let receipt = ArkReceiptV1 {
        identity_id_hash: ark30_crypto::hash_parts(&[env.identity_id.as_bytes()]),
        policy_id: env.policy_id,
        sequence_number: env.sequence_number,
        current_commitment: env.current_key_commitment,
        next_commitment: env.next_key_commitment,
        envelope_hash: ark30_crypto::hash_parts(&[&signed.envelope_bytes]),
        signature_bundle_hash: ark30_crypto::hash_parts(&[&signed.signatures.encode().unwrap()]),
        operation_hash: ark30_crypto::hash_parts(&[&env.operation]),
        native_transaction_ref: None,
    };
    ark30_codec::encode(&Cbor::Map(vec![
        (1, Cbor::Unsigned(1)),
        (2, Cbor::Bytes(policy.encode().unwrap())),
        (3, Cbor::Bytes(signed.encode().unwrap())),
        (4, Cbor::Bytes(receipt.encode().unwrap())),
    ]))
    .unwrap()
}
fn add(
    cases: &mut Vec<Value>,
    files: &mut BTreeMap<String, Vec<u8>>,
    name: &str,
    artifact: &AuthorizationArtifact,
    state: &IdentityState,
    trust: &str,
    source_keys: &Keys,
) {
    let bytes = artifact.encode().unwrap();
    let env = AuthorizationEnvelope::decode(&artifact.signed().envelope_bytes).unwrap();
    let file = format!("{name}.hex");
    files.insert(file.clone(), bytes.clone());
    let key_sources: Vec<_> = source_keys.sources.iter().map(|source| json!({"file": source["file"], "tgId": source["tgId"], "tcId": source["case"]["tcId"]})).collect();
    cases.push(json!({"name": name, "file": file, "expected": "valid", "artifact_sha3_512": hex(&ark30_crypto::hash_parts(&[&bytes])),
        "artifact_bytes": bytes.len(), "authorization_id": hex(&artifact.signed().authorization_id().unwrap()), "trusted_policy_hex": hex(&artifact.policy().encode().unwrap()),
        "trusted_state": state_json(state), "expected_purpose": env.purpose, "now": NOW, "trust": trust, "nist_key_sources": key_sources, "nist_key_index": source_keys.index,
        "next_state": state_json(&verify_authorization(&RustCryptoProvider::new(), artifact.policy(), state, artifact.signed(), VerificationContext::new(NOW, &env.purpose)).unwrap().next_state(state).unwrap())}));
}
fn negative(
    cases: &mut Vec<Value>,
    files: &mut BTreeMap<String, Vec<u8>>,
    parent: usize,
    suffix: &str,
    expected: &str,
    mutate: impl FnOnce(&mut SignedAuthorization),
) {
    let base = cases[parent].clone();
    let artifact = AuthorizationArtifact::decode(&files[base["file"].as_str().unwrap()]).unwrap();
    let mut signed = artifact.signed().clone();
    mutate(&mut signed);
    let bytes = raw_artifact(artifact.policy(), &signed);
    let name = format!("{}-{suffix}", base["name"].as_str().unwrap());
    let file = format!("{name}.hex");
    files.insert(file.clone(), bytes.clone());
    let mut case = base;
    case["name"] = json!(name);
    case["file"] = json!(file);
    case["expected"] = json!(expected);
    case["artifact_sha3_512"] = json!(hex(&ark30_crypto::hash_parts(&[&bytes])));
    case["artifact_bytes"] = json!(bytes.len());
    case["authorization_id"] = json!(hex(&signed.authorization_id().unwrap()));
    case.as_object_mut().unwrap().remove("next_state");
    cases.push(case);
}

pub fn generate(
    ml_source: &[u8],
    slh_source: &[u8],
) -> serde_json::Result<(Value, BTreeMap<String, Vec<u8>>)> {
    let ml = serde_json::from_slice(ml_source)?;
    let slh = serde_json::from_slice(slh_source)?;
    let keys = |profile, index| keys(&ml, &slh, profile, index);
    let mut files = BTreeMap::new();
    let mut cases = Vec::new();
    let root_policy = policy(Profile::Root, [0; 64]);
    let mut root_keys = keys(Profile::Root, 0);
    let mut root_state = state(&root_policy, &root_keys);
    let bootstrap = json!({"policy_hex": hex(&root_policy.encode().unwrap()), "state": state_json(&root_state)});
    let mut operations = Vec::new();
    for (index, profile, name) in [
        (1, Profile::Standard, "standard"),
        (2, Profile::Protected, "protected"),
    ] {
        let operational = policy(profile, root_state.current_commitment);
        let operational_keys = keys(profile, 4);
        let operational_next = keys(profile, 5);
        let operational_state = state(&operational, &operational_keys);
        let next_root = keys(Profile::Root, index);
        let registration = PolicyRegistration {
            policy: operational.clone(),
            initial_commitment: operational_state.current_commitment,
        };
        let registration_artifact = artifact(
            &root_policy,
            &root_state,
            &root_keys,
            &next_root,
            "register-policy",
            registration.encode().unwrap(),
        );
        let registration_name = format!("root-register-{name}");
        add(
            &mut cases,
            &mut files,
            &registration_name,
            &registration_artifact,
            &root_state,
            "explicit-root-bootstrap",
            &root_keys,
        );
        let verified = verify_policy_registration(
            &RustCryptoProvider::new(),
            &root_policy,
            &root_state,
            registration_artifact.signed(),
            NOW,
        )
        .unwrap();
        assert_eq!(verified.initial_state(), &operational_state);
        root_state = verified
            .root_authorization()
            .next_state(&root_state)
            .unwrap();
        root_keys = next_root;
        operations.push((
            name,
            operational,
            operational_state,
            operational_keys,
            operational_next,
            registration_name,
        ));
    }
    let next_root = keys(Profile::Root, 3);
    let root_audit = artifact(
        &root_policy,
        &root_state,
        &root_keys,
        &next_root,
        "audit",
        vec![0xa0],
    );
    add(
        &mut cases,
        &mut files,
        "root-audit",
        &root_audit,
        &root_state,
        "explicit-root-bootstrap",
        &root_keys,
    );
    for (name, policy, state, current, next, registration_name) in operations {
        let action = artifact(&policy, &state, &current, &next, "audit", vec![0xa0]);
        add(
            &mut cases,
            &mut files,
            &format!("{name}-audit"),
            &action,
            &state,
            &registration_name,
            &current,
        );
    }
    for parent in [2, 3, 4] {
        negative(
            &mut cases,
            &mut files,
            parent,
            "operation-mutated",
            "invalid_signature",
            |signed| {
                let mut env = AuthorizationEnvelope::decode(&signed.envelope_bytes).unwrap();
                env.operation = vec![0xa1, 1, 1];
                signed.envelope_bytes = env.encode().unwrap();
            },
        );
        negative(
            &mut cases,
            &mut files,
            parent,
            "signature-mutated",
            "invalid_signature",
            |signed| {
                signed.signatures.entries.last_mut().unwrap().signature[0] ^= 1;
            },
        );
    }
    negative(
        &mut cases,
        &mut files,
        3,
        "commitment-salt",
        "commitment_mismatch",
        |signed| {
            signed.commitment_salt[0] ^= 1;
        },
    );
    negative(
        &mut cases,
        &mut files,
        4,
        "downgrade",
        "algorithm_set_mismatch",
        |signed| {
            signed.public_keys.entries.pop();
            signed.signatures.entries.pop();
            let mut env = AuthorizationEnvelope::decode(&signed.envelope_bytes).unwrap();
            env.mandatory_algorithms.pop();
            signed.envelope_bytes = env.encode().unwrap();
        },
    );
    negative(
        &mut cases,
        &mut files,
        2,
        "one-signature",
        "algorithm_set_mismatch",
        |signed| {
            signed.signatures.entries.pop();
        },
    );
    negative(
        &mut cases,
        &mut files,
        2,
        "wrong-network",
        "binding_mismatch",
        |signed| {
            let mut env = AuthorizationEnvelope::decode(&signed.envelope_bytes).unwrap();
            env.network_id = "hedera:testnet".into();
            signed.envelope_bytes = env.encode().unwrap();
        },
    );
    let mut expired = cases[3].clone();
    expired["name"] = json!("standard-expired");
    expired["expected"] = json!("expired");
    expired["now"] = json!(NOW + 601);
    expired.as_object_mut().unwrap().remove("next_state");
    cases.push(expired);
    let mut replay = cases[3].clone();
    replay["name"] = json!("standard-replay");
    replay["expected"] = json!("replay_or_sequence_gap");
    replay["trusted_state"]["next_sequence"] = json!(1);
    replay.as_object_mut().unwrap().remove("next_state");
    cases.push(replay);
    Ok((
        json!({"version": 1, "generator": "crates/ark30-chain/examples/archive_vectors.rs", "signature_mode": "pure FIPS context empty; ML deterministic; SLH deterministic fixture only",
        "keys_are_public_test_fixtures": true, "nist_revision": REVISION, "nist_sources": {"ml-keygen.json": hex(&ark30_crypto::hash_parts(&[ml_source])), "slh-keygen.json": hex(&ark30_crypto::hash_parts(&[slh_source]))},
        "primitive_implementations": {"ml-dsa": "0.1.1", "slh-dsa": "0.1.0"}, "bootstrap": bootstrap, "cases": cases}),
        files,
    ))
}
