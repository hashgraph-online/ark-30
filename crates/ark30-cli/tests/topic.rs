//! Native topic setup approval and actual CLI recovery using owned synthetic
//! mirror metadata. No wallet, Root trust, user credentials or ledger sends.
use ark30_cli::*;
use ark30_client::{BlockingPool, Clock, WorkerLimits};
use ark30_hedera::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Parser;
use hiero_sdk::PrivateKey;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
const NOW: i64 = 1_700_000_000;
struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Result<i64, ark30_client::Error> {
        Ok(NOW)
    }
}
struct ExpiredClock;
impl Clock for ExpiredClock {
    fn now(&self) -> Result<i64, ark30_client::Error> {
        Ok(NOW + 121)
    }
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let suffix = ark30_crypto::random_array::<16>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let path = std::env::temp_dir().join(format!("ark30-cli-topic-{suffix}"));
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
struct Input(Arc<Mutex<Vec<Value>>>);
impl Interaction for Input {
    fn password(&mut self, _: &str) -> Result<Zeroizing<Vec<u8>>, ark30_cli::Error> {
        panic!("topic setup must not open wallet custody")
    }
    fn approve(&mut self, _: &ark30_client::PreparedInspection) -> Result<bool, ark30_cli::Error> {
        panic!("native setup requires its own complete review")
    }
    fn approve_native_setup(&mut self, view: &Value) -> Result<bool, ark30_cli::Error> {
        self.0.lock().unwrap().push(view.clone());
        Ok(false)
    }
}
struct RejectStore(AtomicUsize);
struct RejectCatalogueStore(AtomicUsize);
impl CatalogueCreationStore for RejectCatalogueStore {
    fn save(&self, _: &PreparedCatalogueCreation) -> Result<(), ark30_hedera::Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(ark30_hedera::Error::Chain(ark30_chain::Error::Storage))
    }
    fn load(
        &self,
        _: &NetworkConfig,
    ) -> Result<Option<SavedCatalogueCreation>, ark30_hedera::Error> {
        Ok(None)
    }
}
impl TopicCreationStore for RejectStore {
    fn save(&self, _: &PreparedTopicCreation) -> Result<(), ark30_hedera::Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(ark30_hedera::Error::Chain(ark30_chain::Error::Storage))
    }
    fn load(&self, _: &NetworkConfig) -> Result<Option<SavedTopicCreation>, ark30_hedera::Error> {
        Ok(None)
    }
}
fn args(root: &Path, tail: &[&str]) -> Cli {
    let mut args = vec!["ark", "--data-dir", root.to_str().unwrap(), "--json"];
    args.extend_from_slice(tail);
    Cli::try_parse_from(args).unwrap()
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
fn config(consensus: &TcpListener, mirror: &TcpListener) -> NetworkConfig {
    let mut input = NetworkConfigInput::local("0.0.2".parse().unwrap());
    input.consensus_endpoint = consensus.local_addr().unwrap().to_string();
    input.mirror_endpoint = format!("http://{}", mirror.local_addr().unwrap());
    input.timeout = Duration::from_secs(1);
    NetworkConfig::new(input).unwrap()
}
fn service(
    config: NetworkConfig,
    key: PrivateKey,
    store: Arc<dyn TopicCreationStore>,
    workers: BlockingPool,
) -> Arc<TopicProvisioningServices> {
    Arc::new(
        TopicProvisioningServices::new(TopicProvisioningInput {
            config,
            operator_key: Some(key),
            store,
            clock: Arc::new(FixedClock),
            workers,
            configured_topic: None,
        })
        .unwrap(),
    )
}
#[test]
fn native_setup_denial_and_foreign_review_never_write_or_connect_and_yes_still_requires_storage() {
    let scratch = Scratch::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    let mirror = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    mirror.set_nonblocking(true).unwrap();
    let config = config(&consensus, &mirror);
    let key = PrivateKey::generate_ecdsa();
    let public = key
        .public_key()
        .to_bytes_raw()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let rejecting = Arc::new(RejectStore(AtomicUsize::new(0)));
    let seen = Arc::new(Mutex::new(vec![]));
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let first = service(config.clone(), key.clone(), rejecting.clone(), pool.clone());
        let second = service(config.clone(), key, rejecting.clone(), pool.clone());
        let app = Application::new(
            Box::new(Input(seen.clone())),
            Some(first.clone()),
            Some(Arc::new(FixedClock)),
        )
        .unwrap();
        app.execute(args(
            &scratch.0,
            &["chain", "configure", "--operator", "0.0.2"],
        ))
        .await
        .unwrap();
        let original = std::fs::read(scratch.0.join("chain.cbor")).unwrap();
        assert!(matches!(
            app.execute(args(&scratch.0, &["chain", "topic", "create"]))
                .await,
            Err(ark30_cli::Error::ApprovalDenied)
        ));
        let review = first.topic_creation_review("hedera:local").await.unwrap();
        assert!(matches!(
            second.create_topic(review).await,
            Err(ark30_cli::Error::InvalidInput)
        ));
        assert_eq!(rejecting.0.load(Ordering::SeqCst), 0);
        assert!(
            app.execute(args(&scratch.0, &["--yes", "chain", "topic", "create"]))
                .await
                .is_err()
        );
        assert_eq!(rejecting.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            std::fs::read(scratch.0.join("chain.cbor")).unwrap(),
            original
        );
        assert!(!scratch.0.join("default").exists());
        pool.close();
    });
    let captured = seen.lock().unwrap();
    assert_eq!(captured.len(), 1);
    let review = &captured[0];
    assert_eq!(review["submit_key_public_hex"], public);
    assert_eq!(review["payer"], "0.0.2");
    assert_eq!(review["node"], "0.0.3");
    assert_eq!(review["maximum_creation_fee_tinybars"], 100_000_000);
    assert_eq!(review["topic_memo"], TOPIC_MEMO);
    assert_eq!(review["admin_key_present"], false);
    assert_eq!(review["auto_renew_account"], "0.0.2");
    assert_eq!(review["auto_renew_period_seconds"], TOPIC_RENEW_SECONDS);
    assert!(
        review["renewal_authority"]
            .as_str()
            .unwrap()
            .contains("separate")
    );
    assert_eq!(review["root_trust_established"], false);
    assert_eq!(review["ark_state_rotated"], false);
    for listener in [&consensus, &mirror] {
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn catalogue_setup_denial_foreign_role_and_failed_storage_prevent_native_requests() {
    let scratch = Scratch::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    let mirror = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    mirror.set_nonblocking(true).unwrap();
    let config = config(&consensus, &mirror);
    let key = PrivateKey::generate_ecdsa();
    let rejecting = Arc::new(RejectCatalogueStore(AtomicUsize::new(0)));
    let seen = Arc::new(Mutex::new(vec![]));
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let make = || {
            Arc::new(
                CatalogueProvisioningServices::new(CatalogueProvisioningInput {
                    config: config.clone(),
                    operator_key: Some(key.clone()),
                    store: rejecting.clone(),
                    clock: Arc::new(FixedClock),
                    workers: pool.clone(),
                    configured_topic: None,
                })
                .unwrap(),
            )
        };
        let first = make();
        let second = make();
        let app = Application::new(
            Box::new(Input(seen.clone())),
            Some(first.clone()),
            Some(Arc::new(FixedClock)),
        )
        .unwrap();
        app.execute(args(
            &scratch.0,
            &[
                "chain",
                "configure",
                "--operator",
                "0.0.2",
                "--topic",
                "0.0.111",
            ],
        ))
        .await
        .unwrap();
        let original = std::fs::read(scratch.0.join("chain.cbor")).unwrap();
        assert!(matches!(
            app.execute(args(&scratch.0, &["chain", "catalogue", "create"]))
                .await,
            Err(ark30_cli::Error::ApprovalDenied)
        ));
        let foreign = first.topic_creation_review("hedera:local").await.unwrap();
        assert!(matches!(
            second.create_topic(foreign).await,
            Err(ark30_cli::Error::InvalidInput)
        ));
        assert!(matches!(
            app.execute(args(&scratch.0, &["--yes", "chain", "topic", "create"]))
                .await,
            Err(ark30_cli::Error::InvalidInput)
        ));
        assert_eq!(rejecting.0.load(Ordering::SeqCst), 0);
        assert!(
            app.execute(args(&scratch.0, &["--yes", "chain", "catalogue", "create"]))
                .await
                .is_err()
        );
        assert_eq!(rejecting.0.load(Ordering::SeqCst), 1);
        app.execute(args(
            &scratch.0,
            &[
                "chain",
                "configure",
                "--operator",
                "0.0.4",
                "--topic",
                "0.0.111",
                "--replace",
            ],
        ))
        .await
        .unwrap();
        assert!(matches!(
            app.execute(args(&scratch.0, &["--yes", "chain", "catalogue", "create"]))
                .await,
            Err(ark30_cli::Error::InvalidInput)
        ));
        assert_eq!(rejecting.0.load(Ordering::SeqCst), 1);
        app.execute(args(
            &scratch.0,
            &[
                "chain",
                "configure",
                "--operator",
                "0.0.2",
                "--topic",
                "0.0.111",
                "--replace",
            ],
        ))
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(scratch.0.join("chain.cbor")).unwrap(),
            original
        );
        assert!(!scratch.0.join("default").exists());
        pool.close();
    });
    let views = seen.lock().unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0]["operation"], "native-public-catalogue-create");
    assert_eq!(views[0]["topic_memo"], PUBLIC_REFERENCE_MEMO);
    assert_eq!(views[0]["payer"], "0.0.2");
    assert_eq!(views[0]["node"], "0.0.3");
    assert_eq!(views[0]["maximum_creation_fee_tinybars"], 100_000_000);
    assert_eq!(views[0]["admin_key_present"], false);
    assert_eq!(views[0]["auto_renew_period_seconds"], TOPIC_RENEW_SECONDS);
    for listener in [&consensus, &mirror] {
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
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
#[test]
fn actual_binary_validates_setup_and_observer_requirements_before_native_key_input() {
    let scratch = Scratch::new();
    let configured = run(
        &[
            "--json",
            "--data-dir",
            scratch.0.to_str().unwrap(),
            "chain",
            "configure",
            "--operator",
            "0.0.2",
            "--topic",
            "0.0.111",
            "--catalogue-topic",
            "0.0.222",
        ],
        "",
    );
    assert!(configured.status.success());
    let original = std::fs::read(scratch.0.join("chain.cbor")).unwrap();
    let absent_policy = scratch.0.join("absent-root-policy.cbor");
    for (tail, code) in [
        (vec!["chain", "history"], "arguments_invalid"),
        (
            vec![
                "--observer-root-policy",
                absent_policy.to_str().unwrap(),
                "chain",
                "topic",
                "create",
            ],
            "arguments_invalid",
        ),
        (vec!["chain", "topic", "create"], "already_exists"),
        (vec!["chain", "catalogue", "create"], "already_exists"),
        (
            vec![
                "--observer-root-policy",
                absent_policy.to_str().unwrap(),
                "chain",
                "catalogue",
                "create",
            ],
            "arguments_invalid",
        ),
    ] {
        let mut args = vec![
            "--json",
            "--data-dir",
            scratch.0.to_str().unwrap(),
            "--hedera",
            "--operator-key-stdin",
        ];
        args.extend(tail);
        let output = run(&args, "OWNED INVALID KEY INPUT MUST NOT BE CONSUMED\n");
        assert!(!output.status.success());
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["error"]["code"], code, "{result}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("OWNED INVALID"));
        assert_eq!(
            std::fs::read(scratch.0.join("chain.cbor")).unwrap(),
            original
        );
    }
    assert!(!scratch.0.join("default").exists());
}
fn fixture(listener: TcpListener, bodies: Vec<Vec<u8>>, id: String) -> std::thread::JoinHandle<()> {
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        for body in bodies {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("fixture accept: {e}"),
                }
            };
            // Accepted sockets can inherit a nonblocking listener on macOS.
            // Request framing below uses a bounded blocking read; scheduler
            // timing must not turn an ordinary partial arrival into a panic.
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = vec![];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut bytes = [0; 1024];
                let count = stream.read(&mut bytes).unwrap();
                assert!(count > 0 && request.len() + count <= 8192);
                request.extend_from_slice(&bytes[..count]);
            }
            assert!(
                String::from_utf8_lossy(&request)
                    .starts_with(&format!("GET /api/v1/transactions/{id} "))
            );
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            stream.write_all(&body).unwrap();
        }
    })
}
#[test]
fn absent_observation_after_expiry_retains_original_creation_and_cannot_mint_another_send() {
    let scratch = Scratch::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let mirror = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = config(&consensus, &mirror);
    let key = PrivateKey::generate_ed25519();
    let native = TopicProvisioner::new(config.clone(), key.clone());
    let plan = native.prepare(NOW).unwrap();
    let prepared = native.build(&plan, NOW).unwrap();
    let store = Arc::new(LocalTopicCreationStore::open(&scratch.0).unwrap());
    store.save(&prepared).unwrap();
    let original = prepared.bytes().to_vec();
    let id: hiero_sdk::TransactionId = plan.transaction_id().parse().unwrap();
    let mirror_id = format!(
        "{}-{}-{:09}",
        id.account_id,
        id.valid_start.unix_timestamp(),
        id.valid_start.nanosecond()
    );
    let body = serde_json::to_vec(&json!({"transactions":[]})).unwrap();
    let server = fixture(mirror, vec![body.clone(), body.clone(), body], mirror_id);
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        for (native_key, configured_topic) in [
            (Some(key.clone()), None),
            (None, None),
            (Some(key.clone()), Some("0.0.111".parse().unwrap())),
        ] {
            let service = TopicProvisioningServices::new(TopicProvisioningInput {
                config: config.clone(),
                operator_key: native_key,
                store: store.clone(),
                clock: Arc::new(ExpiredClock),
                workers: pool.clone(),
                configured_topic,
            })
            .unwrap();
            let review = service.topic_creation_review("hedera:local").await.unwrap();
            assert!(!review.approval_required());
            assert_eq!(review.view()["outcome"], "reconciliation-required");
            assert_eq!(
                review.view()["creation_transaction_id"],
                plan.transaction_id()
            );
            assert!(review.view()["topic_id"].is_null());
            let outcome = service.create_topic(review).await.unwrap();
            assert_eq!(outcome["approval_required"], false);
            assert_eq!(store.load(&config).unwrap().unwrap().bytes(), original);
        }
        pool.close();
    });
    server.join().unwrap();
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
#[test]
fn actual_binary_recovers_original_creation_without_key_wallet_or_root_and_rejects_wrong_hash() {
    let scratch = Scratch::new();
    let configured = run(
        &[
            "--json",
            "--data-dir",
            scratch.0.to_str().unwrap(),
            "chain",
            "configure",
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
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let mirror = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = config(&consensus, &mirror);
    let native = TopicProvisioner::new(config.clone(), PrivateKey::generate_ed25519());
    let plan = native.prepare(NOW).unwrap();
    let prepared = native.build(&plan, NOW).unwrap();
    let store_dir = scratch.0.join("topic-provisioning");
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&store_dir).unwrap();
    let store = LocalTopicCreationStore::open(&store_dir).unwrap();
    store.save(&prepared).unwrap();
    let id: hiero_sdk::TransactionId = plan.transaction_id().parse().unwrap();
    let mirror_id = format!(
        "{}-{}-{:09}",
        id.account_id,
        id.valid_start.unix_timestamp(),
        id.valid_start.nanosecond()
    );
    let body = json!({"transactions":[{"transaction_id":mirror_id,"node":"0.0.3","name":"CONSENSUSCREATETOPIC","scheduled":false,"nonce":0,"parent_consensus_timestamp":null,
        "consensus_timestamp":format!("{NOW}.000000001"),"valid_start_timestamp":format!("{}.{:09}",id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),
        "valid_duration_seconds":"120","max_fee":"100000000","charged_tx_fee":1000,"result":"SUCCESS","transaction_hash":STANDARD.encode(prepared.native_hash()),
        "memo_base64":null,"bytes":STANDARD.encode(prepared.bytes()),"entity_id":"0.0.111"}]});
    let mut wrong = body.clone();
    wrong["transactions"][0]["transaction_hash"] = json!(STANDARD.encode([0; 48]));
    let server = fixture(
        mirror,
        vec![
            serde_json::to_vec(&body).unwrap(),
            serde_json::to_vec(&body).unwrap(),
            serde_json::to_vec(&wrong).unwrap(),
        ],
        mirror_id,
    );
    drop(native);
    let args = [
        "--json",
        "--data-dir",
        scratch.0.to_str().unwrap(),
        "--hedera",
        "--consensus-endpoint",
        config.consensus_endpoint(),
        "--mirror-endpoint",
        config.mirror_origin(),
        "chain",
        "topic",
        "create",
    ];
    let output = run(&args, "");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let data = &result["data"];
    assert_eq!(data["topic_id"], "0.0.111");
    assert_eq!(data["topic_configured"], true);
    assert_eq!(data["creation_transaction_id"], plan.transaction_id());
    assert_eq!(data["approval_required"], false);
    assert_eq!(data["root_trust_established"], false);
    let after = std::fs::read(scratch.0.join("chain.cbor")).unwrap();
    let repeated = run(&args, "");
    assert!(
        repeated.status.success(),
        "{}",
        String::from_utf8_lossy(&repeated.stderr)
    );
    assert_eq!(std::fs::read(scratch.0.join("chain.cbor")).unwrap(), after);
    let rejected = run(&args, "");
    assert!(!rejected.status.success());
    assert_eq!(std::fs::read(scratch.0.join("chain.cbor")).unwrap(), after);
    server.join().unwrap();
    assert_eq!(
        store
            .load(&config)
            .unwrap()
            .unwrap()
            .plan()
            .transaction_id(),
        plan.transaction_id()
    );
    assert!(!scratch.0.join("default").exists());
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn actual_binary_catalogue_creation_recovers_original_without_key_or_root_and_preserves_authorization_topic()
 {
    for key in [PrivateKey::generate_ed25519(), PrivateKey::generate_ecdsa()] {
        let scratch = Scratch::new();
        assert!(
            run(
                &[
                    "--json",
                    "--data-dir",
                    scratch.0.to_str().unwrap(),
                    "chain",
                    "configure",
                    "--topic",
                    "0.0.111",
                    "--operator",
                    "0.0.2"
                ],
                ""
            )
            .status
            .success()
        );
        let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
        consensus.set_nonblocking(true).unwrap();
        let mirror = TcpListener::bind("127.0.0.1:0").unwrap();
        let config = config(&consensus, &mirror);
        let store_dir = scratch.0.join("catalogue-provisioning");
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&store_dir).unwrap();
        let store = Arc::new(LocalCatalogueCreationStore::open(&store_dir).unwrap());
        let saved = runtime().block_on(async {
            let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
            let creator = CatalogueProvisioner::new(config.clone(), key, pool.clone());
            let prepared = creator.prepare(store.clone(), NOW).await.unwrap();
            store.save(&prepared).unwrap();
            let saved = prepared.public_record().clone();
            pool.close();
            saved
        });
        let id: hiero_sdk::TransactionId = saved.plan().transaction_id().parse().unwrap();
        let mirror_id = format!(
            "{}-{}-{:09}",
            id.account_id,
            id.valid_start.unix_timestamp(),
            id.valid_start.nanosecond()
        );
        let body = json!({"transactions":[{"transaction_id":mirror_id,"node":"0.0.3","name":"CONSENSUSCREATETOPIC","scheduled":false,"nonce":0,"parent_consensus_timestamp":null,"consensus_timestamp":format!("{NOW}.000000001"),"valid_start_timestamp":format!("{}.{:09}",id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),"valid_duration_seconds":"120","max_fee":"100000000","charged_tx_fee":1000,"result":"SUCCESS","transaction_hash":STANDARD.encode(saved.native_hash()),"memo_base64":null,"bytes":STANDARD.encode(saved.bytes()),"entity_id":"0.0.222"}]});
        let mut wrong = body.clone();
        wrong["transactions"][0]["transaction_hash"] = json!(STANDARD.encode([0; 48]));
        let server = fixture(
            mirror,
            vec![
                serde_json::to_vec(&body).unwrap(),
                serde_json::to_vec(&body).unwrap(),
                serde_json::to_vec(&wrong).unwrap(),
            ],
            mirror_id,
        );
        let args = [
            "--json",
            "--data-dir",
            scratch.0.to_str().unwrap(),
            "--hedera",
            "--consensus-endpoint",
            config.consensus_endpoint(),
            "--mirror-endpoint",
            config.mirror_origin(),
            "chain",
            "catalogue",
            "create",
        ];
        let output = run(&args, "");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["command"], "chain.catalogue.create");
        assert_eq!(result["data"]["topic_id"], "0.0.222");
        assert_eq!(result["data"]["approval_required"], false);
        assert_eq!(result["data"]["root_trust_established"], false);
        let after = std::fs::read(scratch.0.join("chain.cbor")).unwrap();
        let ark30_codec::Value::Map(fields) = ark30_codec::decode(&after).unwrap() else {
            unreachable!()
        };
        assert_eq!(fields[0].1, ark30_codec::Value::Unsigned(2));
        assert_eq!(fields[2].1, ark30_codec::Value::Text("0.0.111".into()));
        assert_eq!(fields[5].1, ark30_codec::Value::Text("0.0.222".into()));
        assert!(run(&args, "").status.success());
        assert_eq!(std::fs::read(scratch.0.join("chain.cbor")).unwrap(), after);
        assert!(!run(&args, "").status.success());
        assert_eq!(std::fs::read(scratch.0.join("chain.cbor")).unwrap(), after);
        server.join().unwrap();
        assert_eq!(store.load(&config).unwrap().unwrap().bytes(), saved.bytes());
        assert!(!scratch.0.join("default").exists());
        assert_eq!(
            consensus.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn expired_catalogue_request_remains_original_without_prompt_or_send() {
    let scratch = Scratch::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let mirror = TcpListener::bind("127.0.0.1:0").unwrap();
    let config = config(&consensus, &mirror);
    let key = PrivateKey::generate_ed25519();
    let store = Arc::new(LocalCatalogueCreationStore::open(&scratch.0).unwrap());
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let sender = CatalogueProvisioner::new(config.clone(), key.clone(), pool.clone());
        let prepared = sender.prepare(store.clone(), NOW).await.unwrap();
        let saved = prepared.public_record().clone();
        store.save(&prepared).unwrap();
        let id: hiero_sdk::TransactionId = saved.plan().transaction_id().parse().unwrap();
        let server = fixture(
            mirror,
            vec![serde_json::to_vec(&json!({"transactions":[]})).unwrap()],
            format!(
                "{}-{}-{:09}",
                id.account_id,
                id.valid_start.unix_timestamp(),
                id.valid_start.nanosecond()
            ),
        );
        let services = CatalogueProvisioningServices::new(CatalogueProvisioningInput {
            config: config.clone(),
            operator_key: Some(key),
            store: store.clone(),
            clock: Arc::new(ExpiredClock),
            workers: pool.clone(),
            configured_topic: None,
        })
        .unwrap();
        let review = services
            .topic_creation_review("hedera:local")
            .await
            .unwrap();
        assert!(!review.approval_required());
        assert_eq!(review.view()["native_plan_expired_or_not_yet_valid"], true);
        assert_eq!(
            review.view()["creation_transaction_id"],
            saved.plan().transaction_id()
        );
        assert_eq!(
            services.create_topic(review).await.unwrap()["outcome"],
            "reconciliation-required"
        );
        assert_eq!(store.load(&config).unwrap().unwrap().bytes(), saved.bytes());
        server.join().unwrap();
        pool.close();
    });
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
