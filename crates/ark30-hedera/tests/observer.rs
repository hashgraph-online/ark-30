//! Real archived PQ signatures retrieved through owned HTTP fixtures with
//! synthetic native metadata. This is NOT actual local/testnet consensus.
use ark30_chain::*;
use ark30_client::{BlockingPool, Clock, WorkerLimits};
use ark30_core::{
    ArkPolicy, IdentityState, VerificationContext, VerifiedAuthorization, verify_authorization,
};
use ark30_crypto::RustCryptoProvider;
use ark30_hedera::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    sync::Arc,
    time::{Duration, Instant},
};
const NOW: i64 = 1_700_000_000;
struct Archive(BTreeMap<Vec<u8>, AuthorizationArtifact>);
impl ArtifactStore for Archive {
    fn publish(
        &self,
        _: &VerifiedAuthorization,
        _: &AuthorizationArtifact,
    ) -> Result<ArtifactReference, ark30_chain::Error> {
        Err(ark30_chain::Error::Storage)
    }
    fn fetch(
        &self,
        _: &VerifiedAuthorization,
        _: &ArtifactReference,
    ) -> Result<Vec<u8>, ark30_chain::Error> {
        Err(ark30_chain::Error::NotFound)
    }
    fn resolve_receipt(
        &self,
        receipt: &ArkReceiptV1,
    ) -> Result<AuthorizationArtifact, ark30_chain::Error> {
        self.0
            .get(&receipt.encode()?)
            .cloned()
            .ok_or(ark30_chain::Error::NotFound)
    }
}
struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Result<i64, ark30_client::Error> {
        Ok(NOW + 1000)
    }
}
fn unhex(text: &str) -> Vec<u8> {
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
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
fn corpus() -> (Value, Vec<AuthorizationArtifact>) {
    let manifest: Value = serde_json::from_str(include_str!(
        "../../../vectors/ark30/signed-v1/manifest.json"
    ))
    .unwrap();
    let entries = manifest["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["expected"] == "valid")
        .map(|c| {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../vectors/ark30/signed-v1")
                .join(c["file"].as_str().unwrap());
            AuthorizationArtifact::decode(&unhex(&std::fs::read_to_string(path).unwrap())).unwrap()
        })
        .collect();
    (manifest, entries)
}
fn routes(entries: &[AuthorizationArtifact], first_sequence: u64) -> Vec<(&'static str, Vec<u8>)> {
    let messages=entries.iter().enumerate().map(|(index,a)| {
        let sequence=first_sequence+index as u64;
        json!({"topic_id":"0.0.111","sequence_number":sequence,"consensus_timestamp":format!("{NOW}.{sequence:09}"),
            "payer_account_id":"0.0.2","message":STANDARD.encode(a.receipt().encode().unwrap()),"running_hash":STANDARD.encode([1;48]),"running_hash_version":3})
    }).collect::<Vec<_>>();
    let mut routes = vec![(
        "GET /api/v1/topics/0.0.111/messages?",
        serde_json::to_vec(&json!({"messages":messages,"links":{"next":null}})).unwrap(),
    )];
    for index in 0..entries.len() {
        let sequence = first_sequence + index as u64;
        let native = json!({"transaction_id":format!("0.0.2-{}-{sequence:09}",NOW-5),"node":"0.0.3","name":"CONSENSUSSUBMITMESSAGE","scheduled":false,"nonce":0,"parent_consensus_timestamp":null,
            "consensus_timestamp":format!("{NOW}.{sequence:09}"),"valid_start_timestamp":format!("{}.{sequence:09}",NOW-5),"valid_duration_seconds":"120","max_fee":"100000000","charged_tx_fee":1000,
            "result":"SUCCESS","transaction_hash":STANDARD.encode([3;48]),"memo_base64":null,"bytes":null,"entity_id":"0.0.111"});
        routes.push((
            "GET /api/v1/transactions?",
            serde_json::to_vec(&json!({"transactions":[native]})).unwrap(),
        ));
    }
    routes
}
fn fixture(routes: Vec<(&'static str, Vec<u8>)>) -> (HederaConfig, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut input = ConfigInput::local("0.0.111".parse().unwrap(), "0.0.2".parse().unwrap());
    input.mirror_endpoint = format!("http://{}", listener.local_addr().unwrap());
    let task = std::thread::spawn(move || {
        for (path, body) in routes {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "missing fixture HTTP request");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            let mut chunk = [0; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).unwrap();
                assert!(count > 0 && request.len() + count <= 4096);
                request.extend_from_slice(&chunk[..count]);
            }
            assert!(std::str::from_utf8(&request).unwrap().starts_with(path));
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            stream.write_all(&body).unwrap();
        }
    });
    (HederaConfig::new(input).unwrap(), task)
}
fn observer(
    config: HederaConfig,
    manifest: &Value,
    archive: Archive,
    pool: BlockingPool,
) -> CanonicalObserver {
    CanonicalObserver::new(ObserverInput {
        config,
        root_policy: ArkPolicy::decode(&unhex(
            manifest["bootstrap"]["policy_hex"].as_str().unwrap(),
        ))
        .unwrap(),
        genesis: state(&manifest["bootstrap"]["state"]),
        artifacts: Arc::new(archive),
        verifier: Arc::new(RustCryptoProvider::new()),
        workers: pool,
        replay_limits: ReplayLimits::default(),
        native_bytes: None,
    })
    .unwrap()
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
#[test]
fn actual_http_replay_verifies_all_profiles_and_already_anchored_retry_sends_nothing() {
    let (manifest, entries) = corpus();
    let mut script = routes(&entries, 1);
    script.extend(routes(&entries, 1));
    script.extend(routes(&entries, 1));
    let (config, server) = fixture(script);
    let archive = Archive(
        entries
            .iter()
            .map(|a| (a.receipt().encode().unwrap(), a.clone()))
            .collect(),
    );
    let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
    let observer = observer(config.clone(), &manifest, archive, pool.clone());
    let adapter = HederaAdapter::new(
        NativeTransactions::new(config.clone(), hiero_sdk::PrivateKey::generate_ed25519()),
        observer,
        Arc::new(FixedClock),
        pool,
    )
    .unwrap();
    let case = &manifest["cases"][2];
    assert_eq!(case["name"], "root-audit");
    let expected = state(&case["next_state"]);
    let observed = runtime()
        .block_on(adapter.lookup_state(&expected.identity_id, &expected.policy_id))
        .unwrap()
        .unwrap();
    assert_eq!(observed.state, expected);
    let policy = ArkPolicy::decode(&unhex(case["trusted_policy_hex"].as_str().unwrap())).unwrap();
    let verified = verify_authorization(
        &RustCryptoProvider::new(),
        &policy,
        &state(&case["trusted_state"]),
        entries[2].signed(),
        VerificationContext::new(NOW, "audit"),
    )
    .unwrap();
    let reference = entries[2]
        .reference(&verified, "archive:public-fixtures")
        .unwrap();
    let plan =
        SubmissionPlan::new(config.scope().clone(), &format!("0.0.2@{}.3", NOW - 5)).unwrap();
    let anchored = runtime()
        .block_on(confirm_anchor(&adapter, &verified, &reference, &plan))
        .unwrap()
        .unwrap();
    assert_eq!(anchored.topic_sequence(), 3);
    assert_eq!(
        runtime()
            .block_on(adapter.anchor_authorization(&verified, &reference, &plan))
            .unwrap(),
        SubmissionOutcome::Acknowledged
    );
    server.join().unwrap();
}
#[test]
fn full_observer_never_returns_partial_latest_state_after_gap_or_missing_artifact() {
    let (manifest, entries) = corpus();
    for (first_sequence, available) in [(2, true), (1, false)] {
        let (config, server) = fixture(routes(&entries[..1], first_sequence));
        let archive = Archive(if available {
            BTreeMap::from([(entries[0].receipt().encode().unwrap(), entries[0].clone())])
        } else {
            BTreeMap::new()
        });
        let observer = observer(
            config,
            &manifest,
            archive,
            BlockingPool::new(WorkerLimits::default()).unwrap(),
        );
        let result = runtime().block_on(observer.replay());
        if available {
            assert!(matches!(
                result,
                Err(ark30_hedera::Error::Chain(ark30_chain::Error::HistoryGap))
            ));
        } else {
            assert!(matches!(
                result,
                Err(ark30_hedera::Error::Chain(ark30_chain::Error::NotFound))
            ));
        }
        server.join().unwrap();
    }
}
