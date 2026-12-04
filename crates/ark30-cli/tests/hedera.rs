//! Actual executable/SDK service integration through owned HTTP fixtures with
//! synthetic native metadata and public archived PQ signatures. No ledger sends.
use ark30_chain::*;
use ark30_cli::{HederaServices, HederaServicesInput, NetworkServices};
use ark30_client::{BlockingPool, Clock, WorkerLimits};
use ark30_core::{ArkPolicy, IdentityState, VerificationContext, verify_authorization};
use ark30_crypto::RustCryptoProvider;
use ark30_hedera::{ConfigInput, HederaConfig};
use ark30_keystore::VaultMetadata;
use ark30_wallet::WalletBinding;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
const NOW: i64 = 1_700_000_000;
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
fn corpus() -> Value {
    serde_json::from_str(include_str!(
        "../../../vectors/ark30/signed-v1/manifest.json"
    ))
    .unwrap()
}
fn artifact(case: &Value) -> AuthorizationArtifact {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/ark30/signed-v1")
        .join(case["file"].as_str().unwrap());
    AuthorizationArtifact::decode(&unhex(&std::fs::read_to_string(path).unwrap())).unwrap()
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ark30-cli-hedera-{}",
            ark30_crypto::random_array::<16>()
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn run(args: &[&str], input: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ark"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
fn bootstrap(root: &Path, manifest: &Value) -> (PathBuf, PathBuf) {
    let configured = run(
        &[
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "chain",
            "configure",
            "--topic",
            "0.0.111",
            "--operator",
            "0.0.2",
        ],
        "",
    );
    assert!(
        configured.status.success(),
        "{}",
        String::from_utf8_lossy(&configured.stderr)
    );
    let policy = root.join("root-policy.cbor");
    let genesis = root.join("root-genesis.json");
    std::fs::write(
        &policy,
        unhex(manifest["bootstrap"]["policy_hex"].as_str().unwrap()),
    )
    .unwrap();
    std::fs::write(
        &genesis,
        serde_json::to_vec(&manifest["bootstrap"]["state"]).unwrap(),
    )
    .unwrap();
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(root.join("chain-artifacts")).unwrap();
    (policy, genesis)
}
fn fixture(script: Vec<(&str, Vec<u8>)>) -> (String, std::thread::JoinHandle<()>) {
    let script = script
        .into_iter()
        .map(|(prefix, body)| (prefix.to_owned(), body))
        .collect::<Vec<_>>();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let handle = std::thread::spawn(move || {
        for (prefix, body) in script {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("fixture accept: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = vec![];
            loop {
                let mut bytes = [0; 1024];
                let n = stream.read(&mut bytes).unwrap();
                assert!(n > 0);
                request.extend_from_slice(&bytes[..n]);
                if request.windows(4).any(|p| p == b"\r\n\r\n") {
                    break;
                }
                assert!(request.len() < 8192);
            }
            assert!(String::from_utf8_lossy(&request).starts_with(&prefix));
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            stream.write_all(&body).unwrap();
        }
    });
    (origin, handle)
}
fn routes(entries: &[AuthorizationArtifact]) -> Vec<(&'static str, Vec<u8>)> {
    let messages=entries.iter().enumerate().map(|(index,a)|{let sequence=index as u64+1;json!({"topic_id":"0.0.111","sequence_number":sequence,"consensus_timestamp":format!("{NOW}.{sequence:09}"),"payer_account_id":"0.0.2","message":STANDARD.encode(a.receipt().encode().unwrap()),"running_hash":STANDARD.encode([1;48]),"running_hash_version":3})}).collect::<Vec<_>>();
    let mut script = vec![(
        "GET /api/v1/topics/0.0.111/messages?",
        serde_json::to_vec(&json!({"messages":messages,"links":{"next":null}})).unwrap(),
    )];
    for index in 0..entries.len() {
        let sequence = index as u64 + 1;
        script.push(("GET /api/v1/transactions?",serde_json::to_vec(&json!({"transactions":[{"transaction_id":format!("0.0.2-{}-{sequence:09}",NOW-5),"node":"0.0.3","name":"CONSENSUSSUBMITMESSAGE","scheduled":false,"nonce":0,"parent_consensus_timestamp":null,"consensus_timestamp":format!("{NOW}.{sequence:09}"),"valid_start_timestamp":format!("{}.{sequence:09}",NOW-5),"valid_duration_seconds":"120","max_fee":"100000000","charged_tx_fee":1000,"result":"SUCCESS","transaction_hash":STANDARD.encode([3;48]),"memo_base64":null,"bytes":null,"entity_id":"0.0.111"}]})).unwrap()));
    }
    script
}

#[test]
fn actual_binary_history_replays_all_profiles_from_shared_public_artifacts_and_rejects_bad_pin() {
    let scratch = Scratch::new();
    let manifest = corpus();
    let (policy, genesis) = bootstrap(&scratch.0, &manifest);
    let store = LocalArtifactStore::open(scratch.0.join("chain-artifacts")).unwrap();
    let cases = manifest["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["expected"] == "valid")
        .collect::<Vec<_>>();
    let entries = cases.iter().map(|case| artifact(case)).collect::<Vec<_>>();
    for (case, a) in cases.iter().zip(&entries) {
        let trusted =
            ArkPolicy::decode(&unhex(case["trusted_policy_hex"].as_str().unwrap())).unwrap();
        let token = verify_authorization(
            &RustCryptoProvider::new(),
            &trusted,
            &state(&case["trusted_state"]),
            a.signed(),
            VerificationContext::new(NOW, case["expected_purpose"].as_str().unwrap()),
        )
        .unwrap();
        store.publish(&token, a).unwrap();
    }
    let (origin, server) = fixture(routes(&entries));
    let args = [
        "--json",
        "--data-dir",
        scratch.0.to_str().unwrap(),
        "--hedera",
        "--observer-root-policy",
        policy.to_str().unwrap(),
        "--observer-root-genesis",
        genesis.to_str().unwrap(),
        "--mirror-endpoint",
        origin.as_str(),
        "chain",
        "history",
    ];
    let output = run(&args, "");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        result["data"]["evidence_kind"],
        "configured-mirror-observation"
    );
    assert_eq!(result["data"]["last_topic_sequence"], 5);
    assert_eq!(
        result["data"]["accepted_authorizations"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(result["data"]["states"].as_array().unwrap().len(), 3);
    assert!(
        result["data"]["states"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["current_epoch"] == 3)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("signatures"));
    server.join().unwrap();
    let (doctor_origin, doctor_server) = fixture(vec![(
        "GET /api/v1/topics/0.0.111/messages?",
        serde_json::to_vec(&json!({"messages":[],"links":{"next":null}})).unwrap(),
    )]);
    let mut doctor_args = args[..args.len() - 2].to_vec();
    let mirror_index = doctor_args
        .iter()
        .position(|arg| *arg == "--mirror-endpoint")
        .unwrap()
        + 1;
    doctor_args[mirror_index] = doctor_origin.as_str();
    doctor_args.push("doctor");
    let doctor = run(&doctor_args, "");
    assert!(doctor.status.success());
    let result: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(result["data"]["ready"], false);
    assert_eq!(result["data"]["mirror_reachability"], "passed");
    assert_eq!(result["data"]["operator_credential"], "not-supplied");
    assert_eq!(
        result["data"]["network_checks"]["operator_key_supplied"],
        false
    );
    assert_eq!(
        result["data"]["network_checks"]["consensus_reachability"],
        "not-checked"
    );
    doctor_server.join().unwrap();
    // A missing fifth artifact must not expose the first four as latest history.
    let final_hash = cases.last().unwrap()["artifact_sha3_512"].as_str().unwrap();
    std::fs::remove_file(
        scratch
            .0
            .join("chain-artifacts")
            .join(format!("{final_hash}.cbor")),
    )
    .unwrap();
    let (missing_origin, missing_server) = fixture(routes(&entries));
    let mut missing_args = args.to_vec();
    missing_args[mirror_index] = missing_origin.as_str();
    let missing = run(&missing_args, "");
    assert!(!missing.status.success());
    let result: Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(result["ok"], false);
    assert!(result["data"].is_null());
    missing_server.join().unwrap();
    let mut invalid = manifest["bootstrap"]["state"].clone();
    invalid["current_epoch"] = json!(1);
    std::fs::write(&genesis, serde_json::to_vec(&invalid).unwrap()).unwrap();
    let rejected = run(&args, "");
    assert!(!rejected.status.success());
    let error: Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(error["ok"], false);
    assert!(error["data"].is_null());
}
struct FixedClock;
fn discovery_native(topic: &str, seconds: i64, nanos: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({"transactions":[{"transaction_id":format!("0.0.2-{}-{nanos:09}",seconds-5),"node":"0.0.3","name":"CONSENSUSSUBMITMESSAGE","scheduled":false,"nonce":0,"parent_consensus_timestamp":null,
        "consensus_timestamp":format!("{seconds}.{nanos:09}"),"valid_start_timestamp":format!("{}.{nanos:09}",seconds-5),"valid_duration_seconds":"120","max_fee":"100000000","charged_tx_fee":1000,"result":"SUCCESS","transaction_hash":STANDARD.encode([3;48]),"memo_base64":null,"bytes":null,"entity_id":topic}]})).unwrap()
}
#[test]
fn actual_binary_public_catalogue_recovers_every_profile_into_empty_cache_with_pinned_root() {
    let scratch = Scratch::new();
    let manifest = corpus();
    let (policy, genesis) = bootstrap(&scratch.0, &manifest);
    let configured = run(
        &[
            "--json",
            "--data-dir",
            scratch.0.to_str().unwrap(),
            "chain",
            "configure",
            "--topic",
            "0.0.111",
            "--catalogue-topic",
            "0.0.222",
            "--operator",
            "0.0.2",
            "--replace",
        ],
        "",
    );
    assert!(
        configured.status.success(),
        "{}",
        String::from_utf8_lossy(&configured.stdout)
    );
    let cases = manifest["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["expected"] == "valid")
        .collect::<Vec<_>>();
    let entries = cases.iter().map(|case| artifact(case)).collect::<Vec<_>>();
    let mut encoded = vec![];
    let mut references = vec![];
    for (index, (case, a)) in cases.iter().zip(&entries).enumerate() {
        let trusted =
            ArkPolicy::decode(&unhex(case["trusted_policy_hex"].as_str().unwrap())).unwrap();
        let verified = verify_authorization(
            &RustCryptoProvider::new(),
            &trusted,
            &state(&case["trusted_state"]),
            a.signed(),
            VerificationContext::new(NOW, case["expected_purpose"].as_str().unwrap()),
        )
        .unwrap();
        let encoding = ark30_hedera::Hcs1Encoding::authorization(a, &verified).unwrap();
        references.push(
            ark30_hedera::PublicFileReference::authorization(
                ChainScope::new("hedera:local", "0.0.111").unwrap(),
                a.receipt(),
                encoding.reference(format!("0.0.{}", 800 + index).parse().unwrap()),
            )
            .unwrap(),
        );
        encoded.push(encoding);
    }
    let canonical = routes(&entries);
    let mut script = vec![(canonical[0].0.to_owned(), canonical[0].1.clone())];
    for index in 0..entries.len() {
        script.push((
            canonical[index + 1].0.to_owned(),
            canonical[index + 1].1.clone(),
        ));
        if index == 0 {
            script.push(("GET /api/v1/topics/0.0.222 ".into(),serde_json::to_vec(&json!({"topic_id":"0.0.222","memo":ark30_hedera::PUBLIC_REFERENCE_MEMO,"deleted":false,"admin_key":null,"submit_key":{"_type":"ED25519","key":"03".repeat(32)}})).unwrap()));
            let messages=references.iter().enumerate().map(|(i,r)|json!({"topic_id":"0.0.222","sequence_number":i+1,"consensus_timestamp":format!("{}.{:09}",NOW+10,i+1),"payer_account_id":"0.0.2","message":STANDARD.encode(r.encode().unwrap()),"running_hash":STANDARD.encode([1;48]),"running_hash_version":3})).collect::<Vec<_>>();
            script.push((
                "GET /api/v1/topics/0.0.222/messages?order=asc&limit=100 ".into(),
                serde_json::to_vec(&json!({"messages":messages,"links":{"next":null}})).unwrap(),
            ));
            for i in 0..entries.len() {
                script.push((
                    format!(
                        "GET /api/v1/transactions?timestamp=eq%3A{}.{:09}&limit=100&order=asc ",
                        NOW + 10,
                        i + 1
                    ),
                    discovery_native("0.0.222", NOW + 10, i as u64 + 1),
                ));
            }
        }
        let topic = format!("0.0.{}", 800 + index);
        let encoding = &encoded[index];
        script.push((format!("GET /api/v1/topics/{topic} "),serde_json::to_vec(&json!({"topic_id":topic,"memo":encoding.memo(),"deleted":false,"admin_key":null,"submit_key":{"_type":"ED25519","key":"03".repeat(32)}})).unwrap()));
        let messages=encoding.messages().iter().enumerate().map(|(i,payload)|json!({"topic_id":topic,"sequence_number":i+1,"consensus_timestamp":format!("{NOW}.{:09}",i+1),"payer_account_id":"0.0.2","message":STANDARD.encode(payload),"running_hash":STANDARD.encode([1;48]),"running_hash_version":3})).collect::<Vec<_>>();
        script.push((
            format!("GET /api/v1/topics/{topic}/messages?order=asc&limit=100 "),
            serde_json::to_vec(&json!({"messages":messages,"links":{"next":null}})).unwrap(),
        ));
    }
    let (origin, server) = fixture(
        script
            .iter()
            .map(|(prefix, body)| (prefix.as_str(), body.clone()))
            .collect(),
    );
    let args = [
        "--json",
        "--data-dir",
        scratch.0.to_str().unwrap(),
        "--hedera",
        "--observer-root-policy",
        policy.to_str().unwrap(),
        "--observer-root-genesis",
        genesis.to_str().unwrap(),
        "--mirror-endpoint",
        origin.as_str(),
        "chain",
        "history",
    ];
    let output = run(&args, "");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        result["data"]["accepted_authorizations"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(result["data"]["states"].as_array().unwrap().len(), 3);
    assert_eq!(
        result["data"]["evidence_kind"],
        "configured-mirror-observation"
    );
    server.join().unwrap();
    let store = LocalArtifactStore::open(scratch.0.join("chain-artifacts")).unwrap();
    for a in &entries {
        assert_eq!(
            store
                .resolve_receipt(a.receipt())
                .unwrap()
                .encode()
                .unwrap(),
            a.encode().unwrap()
        );
    }
    let refs =
        ark30_hedera::LocalPublicFileReferences::open(scratch.0.join("public-references")).unwrap();
    for r in &references {
        assert!(
            ark30_hedera::PublicFileReferenceStore::get(&refs, r.scope(), r.kind(), r.lookup_key())
                .unwrap()
                .as_ref()
                == Some(r)
        );
    }
    // Reopened caches need only canonical native links; catalogue/files aren't fetched again.
    let (cached_origin, cached_server) = fixture(routes(&entries));
    let mut repeat = args.to_vec();
    repeat[9] = cached_origin.as_str();
    let output = run(&repeat, "");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    cached_server.join().unwrap();
    assert!(!scratch.0.join("default").exists());
}
impl Clock for FixedClock {
    fn now(&self) -> Result<i64, ark30_client::Error> {
        Ok(NOW)
    }
}
#[test]
fn readonly_service_rejects_mutation_and_explicit_key_input_is_bounded_and_redacted() {
    let scratch = Scratch::new();
    let manifest = corpus();
    let (policy_path, genesis_path) = bootstrap(&scratch.0, &manifest);
    let policy = ArkPolicy::decode(&unhex(
        manifest["bootstrap"]["policy_hex"].as_str().unwrap(),
    ))
    .unwrap();
    let genesis = state(&manifest["bootstrap"]["state"]);
    let scope = ChainScope::new("hedera:local", "0.0.111").unwrap();
    let service = HederaServices::new(HederaServicesInput {
        public_files: None,
        config: HederaConfig::new(ConfigInput::local(
            "0.0.111".parse().unwrap(),
            "0.0.2".parse().unwrap(),
        ))
        .unwrap(),
        root_policy: policy.clone(),
        genesis: genesis.clone(),
        artifacts: Arc::new(LocalArtifactStore::open(scratch.0.join("chain-artifacts")).unwrap()),
        operator_key: None,
        native_bytes: Arc::new(
            ark30_hedera::LocalNativeStore::open(scratch.0.join("chain-artifacts")).unwrap(),
        ),
        clock: Arc::new(FixedClock),
        workers: BlockingPool::new(WorkerLimits::default()).unwrap(),
    })
    .unwrap();
    let mut binding = WalletBinding {
        metadata: VaultMetadata {
            wallet_id: [1; 16],
            identity: policy.manifest().identity_id.clone(),
            network: "hedera:local".into(),
            policy_id: *policy.policy_id(),
        },
        policy: policy.clone(),
        chain_scope: scope,
    };
    let adapter = service.adapter(&binding).unwrap().unwrap();
    binding.chain_scope = ChainScope::new("hedera:local", "0.0.112").unwrap();
    assert!(service.adapter(&binding).is_err());
    let case = &manifest["cases"][0];
    let a = artifact(case);
    let token = verify_authorization(
        &RustCryptoProvider::new(),
        &policy,
        &genesis,
        a.signed(),
        VerificationContext::new(NOW, "register-policy"),
    )
    .unwrap();
    let reference = a.reference(&token, "fixture:public").unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert_eq!(
        runtime
            .block_on(adapter.prepare_anchor(&token, &reference))
            .unwrap_err(),
        ark30_chain::Error::OperationRejected
    );
    let (origin, server) = fixture(vec![(
        "GET /api/v1/topics/0.0.111/messages?",
        serde_json::to_vec(&json!({"messages":[],"links":{"next":null}})).unwrap(),
    )]);
    let args = [
        "--json",
        "--data-dir",
        scratch.0.to_str().unwrap(),
        "--hedera",
        "--observer-root-policy",
        policy_path.to_str().unwrap(),
        "--observer-root-genesis",
        genesis_path.to_str().unwrap(),
        "--mirror-endpoint",
        origin.as_str(),
        "--operator-key-stdin",
        "doctor",
    ];
    for input in [
        "GENERATED INVALID OPERATOR SECRET\n".into(),
        format!("{}\n", "a".repeat(257)),
        "1234".into(),
    ] {
        let output = run(&args, &input);
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("GENERATED"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("GENERATED"));
    }
    let key = hiero_sdk::PrivateKey::generate_ed25519();
    let secret = zeroize::Zeroizing::new(key.to_string_der());
    let line = zeroize::Zeroizing::new(format!("{}\n", secret.as_str()));
    let output = run(&args, &line);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(secret.as_str()));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(secret.as_str()));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["data"]["operator_credential"], "supplied-explicitly");
    assert_eq!(
        result["data"]["network_checks"]["operator_key_supplied"],
        true
    );
    assert_eq!(result["data"]["ready"], false);
    server.join().unwrap();
}
