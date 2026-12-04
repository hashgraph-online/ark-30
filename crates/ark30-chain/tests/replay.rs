//! Ordered simulated mirror observations with archived real PQ signatures.
//! Fixture transaction labels are not actual HCS/native consensus evidence.
use ark30_chain::*;
use ark30_core::{
    ArkPolicy, AuthorizationEnvelope, IdentityState, VerificationContext, VerificationError,
    VerifiedAuthorization, verify_authorization,
};
use ark30_crypto::RustCryptoProvider;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
fn unhex(text: &str) -> Vec<u8> {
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
#[derive(Clone, Copy)]
enum Fault {
    None,
    Unavailable,
    WrongCandidate,
}
struct Fixtures {
    manifest: Value,
    bytes: BTreeMap<[u8; 64], Vec<u8>>,
    fault: Mutex<Fault>,
    reads: AtomicUsize,
}
impl Fixtures {
    fn new() -> Self {
        let manifest: Value = serde_json::from_str(include_str!(
            "../../../vectors/ark30/signed-v1/manifest.json"
        ))
        .unwrap();
        let mut bytes = BTreeMap::new();
        for case in manifest["cases"].as_array().unwrap() {
            let data = unhex(
                &std::fs::read_to_string(
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../../vectors/ark30/signed-v1")
                        .join(case["file"].as_str().unwrap()),
                )
                .unwrap(),
            );
            let artifact = AuthorizationArtifact::decode(&data).unwrap();
            bytes.insert(
                ark30_crypto::hash_parts(&[&artifact.receipt().encode().unwrap()]),
                data,
            );
        }
        Self {
            manifest,
            bytes,
            fault: Mutex::new(Fault::None),
            reads: AtomicUsize::new(0),
        }
    }
    fn case(&self, name: &str) -> &Value {
        self.manifest["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap()
    }
    fn artifact(&self, name: &str) -> AuthorizationArtifact {
        let hash: [u8; 64] = fixed(&self.case(name)["artifact_sha3_512"]);
        AuthorizationArtifact::decode(
            self.bytes
                .values()
                .find(|bytes| ark30_crypto::hash_parts(&[bytes]) == hash)
                .unwrap(),
        )
        .unwrap()
    }
    fn scope(&self) -> ChainScope {
        ChainScope::new("hedera:local", "simulated-replay-topic").unwrap()
    }
    fn engine(&self, limits: ReplayLimits) -> CanonicalReplay {
        CanonicalReplay::new(
            self.scope(),
            ArkPolicy::decode(&unhex(
                self.manifest["bootstrap"]["policy_hex"].as_str().unwrap(),
            ))
            .unwrap(),
            state(&self.manifest["bootstrap"]["state"]),
            Arc::new(RustCryptoProvider::new()),
            limits,
        )
        .unwrap()
    }
    fn message(&self, name: &str, sequence: u64) -> TopicMessage {
        TopicMessage {
            scope: self.scope(),
            topic_sequence: sequence,
            consensus_time: ConsensusTime {
                seconds: 1_700_000_000,
                nanos: sequence as u32,
            },
            transaction_id: format!("fixture-observation:{sequence}"),
            message: self.artifact(name).receipt().encode().unwrap(),
        }
    }
    fn state_of(&self, name: &str) -> IdentityState {
        state(&self.case(name)["trusted_state"])
    }
    fn install_registrations(&self, engine: &mut CanonicalReplay) {
        for (sequence, name) in [
            (1, "root-register-standard"),
            (2, "root-register-protected"),
        ] {
            assert!(matches!(
                engine.observe(&self.message(name, sequence), self).unwrap(),
                ReplayOutcome::Accepted {
                    registered_policy: Some(_),
                    ..
                }
            ));
        }
    }
}
impl ArtifactStore for Fixtures {
    fn publish(
        &self,
        _: &VerifiedAuthorization,
        _: &AuthorizationArtifact,
    ) -> Result<ArtifactReference, Error> {
        Err(Error::OperationRejected)
    }
    fn fetch(&self, _: &VerifiedAuthorization, _: &ArtifactReference) -> Result<Vec<u8>, Error> {
        Err(Error::OperationRejected)
    }
    fn resolve_receipt(&self, receipt: &ArkReceiptV1) -> Result<AuthorizationArtifact, Error> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        match *self.fault.lock().unwrap() {
            Fault::Unavailable => Err(Error::Unavailable),
            Fault::WrongCandidate => Ok(self.artifact("root-audit")),
            Fault::None => AuthorizationArtifact::decode(
                self.bytes
                    .get(&ark30_crypto::hash_parts(&[&receipt.encode()?]))
                    .ok_or(Error::NotFound)?,
            ),
        }
    }
}

#[test]
fn canonical_root_and_all_profiles_advance_once_and_keep_first_observations() {
    let fixtures = Fixtures::new();
    let mut engine = fixtures.engine(ReplayLimits::default());
    for (index, name) in [
        "root-register-standard",
        "root-register-protected",
        "root-audit",
        "standard-audit",
        "protected-audit",
    ]
    .iter()
    .enumerate()
    {
        let result = engine
            .observe(&fixtures.message(name, index as u64 + 1), &fixtures)
            .unwrap();
        assert!(matches!(result, ReplayOutcome::Accepted { .. }));
        let artifact = fixtures.artifact(name);
        let prior = fixtures.state_of(name);
        let expected = state(&fixtures.case(name)["next_state"]);
        assert_eq!(
            engine.state(&prior.identity_id, &prior.policy_id),
            Some(&expected)
        );
        let observation = engine
            .anchor(&artifact.signed().authorization_id().unwrap())
            .unwrap();
        assert_eq!(observation.topic_sequence, index as u64 + 1);
        assert_eq!(observation.prior_state, prior);
        assert_eq!(observation.next_state, expected);
        assert_eq!(observation.artifact_bytes, artifact.encode().unwrap());
    }
    let repeated = engine
        .observe(&fixtures.message("standard-audit", 6), &fixtures)
        .unwrap();
    assert_eq!(
        repeated,
        ReplayOutcome::Rejected(ReplayRejection::Authorization(
            VerificationError::EpochMismatch
        ))
    );
    assert_eq!(
        engine
            .anchor(
                &fixtures
                    .artifact("standard-audit")
                    .signed()
                    .authorization_id()
                    .unwrap()
            )
            .unwrap()
            .topic_sequence,
        4
    );
    assert_eq!(engine.last_topic_sequence(), 6);
}
#[test]
fn invalid_signatures_and_operations_do_not_preempt_the_later_valid_transition() {
    let fixtures = Fixtures::new();
    let mut engine = fixtures.engine(ReplayLimits::default());
    fixtures.install_registrations(&mut engine);
    for (sequence, bad, good) in [
        (3, "root-audit-signature-mutated", "root-audit"),
        (5, "standard-audit-operation-mutated", "standard-audit"),
        (7, "protected-audit-signature-mutated", "protected-audit"),
    ] {
        let prior = fixtures.state_of(good);
        assert_eq!(
            engine
                .observe(&fixtures.message(bad, sequence), &fixtures)
                .unwrap(),
            ReplayOutcome::Rejected(ReplayRejection::Authorization(
                VerificationError::InvalidSignature
            ))
        );
        assert_eq!(
            engine.state(&prior.identity_id, &prior.policy_id),
            Some(&prior)
        );
        assert!(matches!(
            engine
                .observe(&fixtures.message(good, sequence + 1), &fixtures)
                .unwrap(),
            ReplayOutcome::Accepted { .. }
        ));
    }
}

#[test]
fn public_availability_verification_uses_pinned_current_or_exact_historical_trust() {
    let fixtures = Fixtures::new();
    let mut engine = fixtures.engine(ReplayLimits::default());
    assert!(matches!(
        engine.verify_public_artifact(&fixtures.artifact("standard-audit"), 1_700_000_000),
        Err(Error::BindingMismatch)
    ));
    let registration = fixtures.artifact("root-register-standard");
    engine
        .verify_public_artifact(&registration, 1_700_000_000)
        .unwrap();
    assert_eq!(engine.last_topic_sequence(), 0);
    assert!(
        engine
            .verify_public_artifact(&registration, 1_700_100_000)
            .is_err()
    );
    fixtures.install_registrations(&mut engine);
    let before = engine.states().cloned().collect::<Vec<_>>();
    for name in ["root-audit", "standard-audit", "protected-audit"] {
        engine
            .verify_public_artifact(&fixtures.artifact(name), 1_700_000_000)
            .unwrap();
    }
    assert_eq!(engine.states().cloned().collect::<Vec<_>>(), before);
    assert_eq!(engine.last_topic_sequence(), 2);
    assert!(matches!(
        engine.verify_public_artifact(
            &fixtures.artifact("protected-audit-signature-mutated"),
            1_700_000_000
        ),
        Err(Error::AuthorizationRejected(
            VerificationError::InvalidSignature
        ))
    ));
    for (index, name) in ["root-audit", "standard-audit", "protected-audit"]
        .into_iter()
        .enumerate()
    {
        assert!(matches!(
            engine
                .observe(&fixtures.message(name, index as u64 + 3), &fixtures)
                .unwrap(),
            ReplayOutcome::Accepted { .. }
        ));
    }
    let after = engine.states().cloned().collect::<Vec<_>>();
    let reads = fixtures.reads.load(Ordering::SeqCst);
    // These exact already accepted artifacts are now expired and their current
    // epochs have advanced. Public availability still uses the original state/time.
    for name in [
        "root-register-standard",
        "root-register-protected",
        "root-audit",
        "standard-audit",
        "protected-audit",
    ] {
        engine
            .verify_public_artifact(&fixtures.artifact(name), 1_700_100_000)
            .unwrap();
    }
    // Reusing the accepted envelope's action ID with altered public artifact
    // signatures/body cannot borrow the historical private verification.
    for name in [
        "root-audit-signature-mutated",
        "standard-audit-operation-mutated",
        "protected-audit-signature-mutated",
    ] {
        assert!(
            engine
                .verify_public_artifact(&fixtures.artifact(name), 1_700_100_000)
                .is_err()
        );
    }
    assert_eq!(engine.states().cloned().collect::<Vec<_>>(), after);
    assert_eq!(engine.last_topic_sequence(), 5);
    assert_eq!(fixtures.reads.load(Ordering::SeqCst), reads);
}
#[test]
fn missing_retrieval_corrupt_candidate_or_history_gap_never_advances_the_cursor() {
    let fixtures = Fixtures::new();
    let mut engine = fixtures.engine(ReplayLimits::default());
    let root = state(&fixtures.manifest["bootstrap"]["state"]);
    let message = fixtures.message("root-register-standard", 1);
    for fault in [Fault::Unavailable, Fault::WrongCandidate] {
        *fixtures.fault.lock().unwrap() = fault;
        assert!(engine.observe(&message, &fixtures).is_err());
        assert_eq!(engine.last_topic_sequence(), 0);
        assert_eq!(
            engine.state(&root.identity_id, &root.policy_id),
            Some(&root)
        );
    }
    *fixtures.fault.lock().unwrap() = Fault::None;
    let mut gap = message.clone();
    gap.topic_sequence = 2;
    assert!(matches!(
        engine.observe(&gap, &fixtures),
        Err(Error::HistoryGap)
    ));
    assert_eq!(engine.last_topic_sequence(), 0);
    engine.observe(&message, &fixtures).unwrap();
    assert!(matches!(
        engine.observe(&message, &fixtures),
        Err(Error::HistoryGap)
    ));
    let mut regressing = fixtures.message("root-register-protected", 2);
    regressing.consensus_time.nanos = 0;
    assert!(matches!(
        engine.observe(&regressing, &fixtures),
        Err(Error::HistoryGap)
    ));
    assert_eq!(engine.last_topic_sequence(), 1);
    engine
        .observe(&fixtures.message("root-register-protected", 2), &fixtures)
        .unwrap();
}
#[test]
fn unknown_unregistered_and_execution_records_never_resolve_or_rotate() {
    let fixtures = Fixtures::new();
    let mut engine = fixtures.engine(ReplayLimits::default());
    assert_eq!(
        engine
            .observe(&fixtures.message("standard-audit", 1), &fixtures)
            .unwrap(),
        ReplayOutcome::Rejected(ReplayRejection::UnknownPolicy)
    );
    let mut malformed = fixtures.message("root-register-standard", 2);
    malformed.message = vec![0xff];
    assert_eq!(
        engine.observe(&malformed, &fixtures).unwrap(),
        ReplayOutcome::Rejected(ReplayRejection::MalformedReceipt)
    );
    let mut linked = fixtures.message("root-register-standard", 3);
    let mut receipt = ArkReceiptV1::decode(&linked.message).unwrap();
    receipt.native_transaction_ref = Some("fixture:native-execution".into());
    linked.message = receipt.encode().unwrap();
    assert_eq!(
        engine.observe(&linked, &fixtures).unwrap(),
        ReplayOutcome::Rejected(ReplayRejection::ExecutionReference)
    );
    assert_eq!(fixtures.reads.load(Ordering::SeqCst), 0);
    assert_eq!(engine.last_topic_sequence(), 3);
    let root = state(&fixtures.manifest["bootstrap"]["state"]);
    assert_eq!(
        engine.state(&root.identity_id, &root.policy_id),
        Some(&root)
    );
}
#[test]
fn genesis_scope_metadata_limits_and_actual_observation_time_are_enforced() {
    let fixtures = Fixtures::new();
    let policy = ArkPolicy::decode(&unhex(
        fixtures.manifest["bootstrap"]["policy_hex"]
            .as_str()
            .unwrap(),
    ))
    .unwrap();
    let mut wrong = state(&fixtures.manifest["bootstrap"]["state"]);
    wrong.current_epoch = 1;
    assert!(matches!(
        CanonicalReplay::new(
            fixtures.scope(),
            policy,
            wrong,
            Arc::new(RustCryptoProvider::new()),
            ReplayLimits::default()
        ),
        Err(Error::BindingMismatch)
    ));
    for fault in 0..4 {
        let mut engine = fixtures.engine(ReplayLimits::default());
        let mut message = fixtures.message("root-register-standard", 1);
        match fault {
            0 => message.scope = ChainScope::new("hedera:testnet", "other-topic").unwrap(),
            1 => message.consensus_time.nanos = 1_000_000_000,
            2 => message.transaction_id = "invalid\nreference".into(),
            _ => message.message = vec![0; MAX_RECEIPT + 1],
        }
        assert!(engine.observe(&message, &fixtures).is_err());
        assert_eq!(engine.last_topic_sequence(), 0);
    }
    let mut expired = fixtures.engine(ReplayLimits::default());
    let mut message = fixtures.message("root-register-standard", 1);
    message.consensus_time.seconds += 601;
    assert_eq!(
        expired.observe(&message, &fixtures).unwrap(),
        ReplayOutcome::Rejected(ReplayRejection::Authorization(VerificationError::Expired))
    );
    let mut future = fixtures.engine(ReplayLimits::default());
    let mut message = fixtures.message("root-register-standard", 1);
    message.consensus_time.seconds -= 121;
    assert_eq!(
        future.observe(&message, &fixtures).unwrap(),
        ReplayOutcome::Rejected(ReplayRejection::Authorization(
            VerificationError::NotYetValid
        ))
    );
    message.topic_sequence = 2;
    message.consensus_time.seconds += 1;
    assert!(matches!(
        future.observe(&message, &fixtures).unwrap(),
        ReplayOutcome::Accepted { .. }
    ));
    let mut limit = fixtures.engine(ReplayLimits {
        policies: 1,
        ..ReplayLimits::default()
    });
    assert!(matches!(
        limit.observe(&fixtures.message("root-register-standard", 1), &fixtures),
        Err(Error::Limit)
    ));
    assert_eq!(limit.last_topic_sequence(), 0);
    let mut limit = fixtures.engine(ReplayLimits {
        accepted_transitions: 1,
        ..ReplayLimits::default()
    });
    limit
        .observe(&fixtures.message("root-register-standard", 1), &fixtures)
        .unwrap();
    assert!(matches!(
        limit.observe(&fixtures.message("root-register-protected", 2), &fixtures),
        Err(Error::Limit)
    ));
    assert_eq!(limit.last_topic_sequence(), 1);
}
#[test]
fn two_cryptographically_valid_forks_choose_exactly_the_first_in_topic_order() {
    use ark30_crypto::{AlgorithmId, SecretKeyMaterial, SignatureProvider, SoftwareCustody};
    let mut fixtures = Fixtures::new();
    let original = fixtures.artifact("standard-audit");
    let original_id = original.signed().authorization_id().unwrap();
    let nist: Value =
        serde_json::from_str(include_str!("../../../vectors/nist/ml-keygen.json")).unwrap();
    let group = nist["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["parameterSet"] == "ML-DSA-65")
        .unwrap();
    let source = &group["tests"][4];
    let crypto = RustCryptoProvider::new();
    let key = crypto
        .import_key(
            SecretKeyMaterial::new(
                AlgorithmId::MlDsa65,
                zeroize::Zeroizing::new(unhex(source["seed"].as_str().unwrap())),
            )
            .unwrap(),
        )
        .unwrap();
    let next = crypto.generate(AlgorithmId::MlDsa65).unwrap();
    let next_bundle = ark30_core::PublicKeyBundle {
        entries: vec![ark30_core::PublicKeyEntry {
            algorithm: AlgorithmId::MlDsa65,
            public_key: next.public_key,
        }],
    };
    let mut signed = original.signed().clone();
    let mut env = AuthorizationEnvelope::decode(&signed.envelope_bytes).unwrap();
    env.operation = vec![0xa1, 1, 2];
    env.next_key_commitment = ark30_core::commitment_v1(
        &next_bundle,
        &ark30_crypto::random_array::<32>().unwrap(),
        1,
        &env.policy_id,
    )
    .unwrap();
    signed.envelope_bytes = env.encode().unwrap();
    signed.signatures.entries[0].signature = crypto
        .sign(&key.handle, &env.signing_message().unwrap())
        .unwrap();
    let checked = verify_authorization(
        &crypto,
        original.policy(),
        &fixtures.state_of("standard-audit"),
        &signed,
        VerificationContext::new(env.issued_at, "audit"),
    )
    .unwrap();
    let alternative =
        AuthorizationArtifact::new(original.policy().clone(), signed, &checked).unwrap();
    fixtures.bytes.insert(
        ark30_crypto::hash_parts(&[&alternative.receipt().encode().unwrap()]),
        alternative.encode().unwrap(),
    );
    for alternative_first in [false, true] {
        let mut engine = fixtures.engine(ReplayLimits::default());
        fixtures.install_registrations(&mut engine);
        let mut first = fixtures.message("standard-audit", 3);
        let mut second = fixtures.message("standard-audit", 4);
        if alternative_first {
            first.message = alternative.receipt().encode().unwrap();
        } else {
            second.message = alternative.receipt().encode().unwrap();
        }
        assert!(matches!(
            engine.observe(&first, &fixtures).unwrap(),
            ReplayOutcome::Accepted { .. }
        ));
        assert_eq!(
            engine.observe(&second, &fixtures).unwrap(),
            ReplayOutcome::Rejected(ReplayRejection::Authorization(
                VerificationError::EpochMismatch
            ))
        );
        let prior = fixtures.state_of("standard-audit");
        assert_eq!(
            engine
                .state(&prior.identity_id, &prior.policy_id)
                .unwrap()
                .current_commitment,
            if alternative_first {
                env.next_key_commitment
            } else {
                AuthorizationEnvelope::decode(&original.signed().envelope_bytes)
                    .unwrap()
                    .next_key_commitment
            }
        );
        assert_eq!(
            engine
                .state(&prior.identity_id, &prior.policy_id)
                .unwrap()
                .current_epoch,
            1
        );
        assert!(
            engine
                .anchor(if alternative_first {
                    checked.authorization_id()
                } else {
                    &original_id
                })
                .is_some()
        );
    }
}
