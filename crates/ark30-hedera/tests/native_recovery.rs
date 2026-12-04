//! Saved SDK bytes and generated keys with explicitly synthetic native mirror
//! records. These owned loopback tests are not actual consensus evidence.
use ark30_chain::*;
use ark30_client::{BlockingPool, Clock, WorkerLimits};
use ark30_core::{ArkPolicy, IdentityState, VerifiedAuthorization};
use ark30_crypto::RustCryptoProvider;
use ark30_hedera::*;
use ark30_keystore::{MemoryStore, MemoryWrappingKeys, WrappingKeyStore};
use ark30_wallet::simulation as support;
use ark30_wallet::{InitialTrust, RustCryptoFactory, Wallet};
use base64::{Engine, engine::general_purpose::STANDARD};
use hiero_sdk::PrivateKey;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use support::{NOW, block_on, native};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let name = ark30_crypto::random_array::<16>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let path = std::env::temp_dir().join(format!("ark30-native-recovery-{name}"));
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
type Response = (&'static str, u16, Value);
fn fixture(
    consensus: &TcpListener,
) -> (
    HederaConfig,
    mpsc::Sender<Response>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut input = ConfigInput::local("0.0.111".parse().unwrap(), "0.0.2".parse().unwrap());
    input.mirror_endpoint = format!("http://{}", listener.local_addr().unwrap());
    input.consensus_endpoint = consensus.local_addr().unwrap().to_string();
    input.timeout = Duration::from_secs(1);
    let (send, receive) = mpsc::channel::<Response>();
    let thread = std::thread::spawn(move || {
        for (path, status, body) in receive {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "missing owned HTTP request");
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
            let body = serde_json::to_vec(&body).unwrap();
            write!(stream, "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
            stream.write_all(&body).unwrap();
        }
    });
    (HederaConfig::new(input).unwrap(), send, thread)
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
fn authorization(
    config: &HederaConfig,
) -> (
    ArkPolicy,
    IdentityState,
    VerifiedAuthorization,
    ValidatedAnchor,
) {
    let mut binding = native::binding();
    binding.chain_scope = config.scope().clone();
    let keys = MemoryWrappingKeys::new();
    let policy = binding.policy.clone();
    let mut wallet = Wallet::create_wrapped(
        MemoryStore::new(),
        binding.clone(),
        keys.create(&binding.metadata.wallet_id).unwrap(),
        InitialTrust::RootBootstrap,
        Arc::new(RustCryptoFactory),
    )
    .unwrap();
    let genesis = wallet.status().unwrap().state.unwrap();
    let simulated = native::NativeChain::new(binding.chain_scope, genesis.clone());
    wallet
        .prepare(native::request(ExecutionMode::Execute))
        .unwrap();
    wallet.sign_prepared(NOW).unwrap();
    let (verified, reference, plan) = simulated.inner.install(&mut wallet);
    block_on(simulated.anchor_authorization(&verified, &reference, &plan)).unwrap();
    let anchor = block_on(confirm_anchor(&simulated, &verified, &reference, &plan))
        .unwrap()
        .unwrap();
    (policy, genesis, verified, anchor)
}
fn observer(
    config: HederaConfig,
    policy: ArkPolicy,
    genesis: IdentityState,
    directory: &Scratch,
    pool: BlockingPool,
    store: Option<Arc<dyn NativeByteStore>>,
) -> CanonicalObserver {
    CanonicalObserver::new(ObserverInput {
        config,
        root_policy: policy,
        genesis,
        artifacts: Arc::new(LocalArtifactStore::open(&directory.0).unwrap()),
        verifier: Arc::new(RustCryptoProvider::new()),
        workers: pool,
        replay_limits: ReplayLimits::default(),
        native_bytes: store,
    })
    .unwrap()
}
fn timestamp(time: ConsensusTime) -> String {
    format!("{}.{:09}", time.seconds, time.nanos)
}
fn record(prepared: &PreparedTransaction, time: ConsensusTime) -> Value {
    let id: hiero_sdk::TransactionId = prepared.plan().transaction_id().parse().unwrap();
    let transfer = prepared.kind() == TransactionKind::Transfer;
    json!({"transaction_id":format!("{}-{}-{:09}",id.account_id,id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),
        "node":"0.0.3","name":if transfer {"CRYPTOTRANSFER"} else {"CONSENSUSSUBMITMESSAGE"},
        "scheduled":false,"nonce":0,"parent_consensus_timestamp":null,
        "consensus_timestamp":timestamp(time),"valid_start_timestamp":format!("{}.{:09}",id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),
        "valid_duration_seconds":"120","max_fee":"100000000","charged_tx_fee":1000,
        "result":if transfer {"INSUFFICIENT_ACCOUNT_BALANCE"} else {"SUCCESS"},
        "transaction_hash":STANDARD.encode(prepared.native_hash()),
        "memo_base64":if transfer {Some(STANDARD.encode(b"ARK simulated fixture"))} else {None},
        "bytes":STANDARD.encode(prepared.bytes()),"entity_id":if transfer {None} else {Some("0.0.111")}})
}
fn native_response(send: &mpsc::Sender<Response>, record: Value) {
    send.send((
        "GET /api/v1/transactions/",
        200,
        json!({"transactions":[record]}),
    ))
    .unwrap();
}
fn no_consensus_connection(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn keyless_observer_recovers_public_native_bytes_into_empty_cache_before_common_confirmation() {
    let artifact_directory = Scratch::new();
    let reference_directory = Scratch::new();
    let native_directory = Scratch::new();
    let source_directory = Scratch::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    let (config, send, thread) = fixture(&consensus);
    let (policy, genesis, verified, anchor) = authorization(&config);
    let sender = NativeTransactions::new(config.clone(), PrivateKey::generate_ecdsa());
    let plan = sender.prepare_transfer(&verified, &anchor, NOW).unwrap();
    let prepared = sender
        .build_transfer(&verified, &anchor, &plan, NOW)
        .unwrap();
    let source = LocalNativeStore::open(&source_directory.0).unwrap();
    source.put(&prepared).unwrap();
    let saved = source.get(&plan).unwrap().unwrap();
    let encoding = Hcs1Encoding::native_record(&saved).unwrap();
    let public =
        PublicFileReference::native_record(&plan, encoding.reference("0.0.777".parse().unwrap()))
            .unwrap();
    let references = Arc::new(LocalPublicFileReferences::open(&reference_directory.0).unwrap());
    references.put(&public).unwrap();
    let native_cache = Arc::new(LocalNativeStore::open(&native_directory.0).unwrap());
    let native_time = ConsensusTime {
        seconds: anchor.consensus_time().seconds,
        nanos: anchor.consensus_time().nanos + 1,
    };
    let metadata = record(&prepared, native_time);
    drop(prepared);
    drop(sender);
    drop(source);
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let resolver = Arc::new(PublicFileResolver::new(PublicFileResolverInput {
            config:config.clone(), artifacts:Arc::new(LocalArtifactStore::open(&artifact_directory.0).unwrap()),
            references, catalogue:None, native_records:Some(native_cache.clone()), workers:pool.clone(),
        }).unwrap());
        let reader = observer(config.clone(),policy,genesis,&artifact_directory,pool.clone(),None).with_public_files(resolver).unwrap();
        assert!(native_cache.get(&plan).unwrap().is_none());
        native_response(&send,metadata.clone());
        send.send(("GET /api/v1/topics/0.0.777 ",200,json!({"topic_id":"0.0.777","memo":encoding.memo(),"admin_key":null,"deleted":false,"submit_key":{"_type":"ED25519","key":"03".repeat(32)}}))).unwrap();
        let messages = encoding.messages().iter().enumerate().map(|(i,payload)|json!({"topic_id":"0.0.777","sequence_number":i+1,
            "consensus_timestamp":format!("{NOW}.{:09}",i+1),"payer_account_id":"0.0.2","message":STANDARD.encode(payload),
            "running_hash":STANDARD.encode([1;48]),"running_hash_version":3})).collect::<Vec<_>>();
        send.send(("GET /api/v1/topics/0.0.777/messages?",200,json!({"messages":messages,"links":{"next":null}}))).unwrap();
        let recovered = confirm_execution(&reader,&verified,&anchor,&plan).await.unwrap().unwrap();
        assert!(matches!(recovered.receipt().status(),ExecutionStatus::Failed(code) if code=="INSUFFICIENT_ACCOUNT_BALANCE"));
        assert_eq!(native_cache.get(&plan).unwrap().unwrap().encode().unwrap(),saved.encode().unwrap());
        let mut wrong = metadata;
        wrong["transaction_hash"] = json!(STANDARD.encode([9;48]));
        native_response(&send,wrong);
        assert!(confirm_execution(&reader,&verified,&anchor,&plan).await.is_err());
        pool.close();
    });
    drop(send);
    thread.join().unwrap();
    no_consensus_connection(&consensus);
}

#[test]
fn keyless_recovery_requires_saved_exact_native_bytes_and_independent_linked_result() {
    let directory = Scratch::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    let (config, send, thread) = fixture(&consensus);
    let (policy, genesis, verified, anchor) = authorization(&config);
    let sender = NativeTransactions::new(config.clone(), PrivateKey::generate_ed25519());
    let plan = sender.prepare_transfer(&verified, &anchor, NOW).unwrap();
    let prepared = sender
        .build_transfer(&verified, &anchor, &plan, NOW)
        .unwrap();
    let store = Arc::new(LocalNativeStore::open(&directory.0).unwrap());
    store.put(&prepared).unwrap();
    let native_time = ConsensusTime {
        seconds: anchor.consensus_time().seconds,
        nanos: anchor.consensus_time().nanos + 1,
    };
    let native_record = record(&prepared, native_time);
    let runtime = runtime();
    runtime.block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let reader = observer(
            config.clone(),
            policy.clone(),
            genesis.clone(),
            &directory,
            pool.clone(),
            Some(store.clone()),
        );
        native_response(&send, native_record.clone());
        let execution = confirm_execution(&reader, &verified, &anchor, &plan)
            .await
            .unwrap()
            .unwrap();
        let result_plan = sender.prepare_result(&execution, NOW).unwrap();
        let result = sender.build_result(&execution, &result_plan, NOW).unwrap();
        store.put(&result).unwrap();
        let result_time = ConsensusTime {
            seconds: NOW,
            nanos: native_time.nanos + 1,
        };
        let result_record = record(&result, result_time);
        let message = json!({"topic_id":"0.0.111","sequence_number":anchor.topic_sequence()+1,
            "consensus_timestamp":timestamp(result_time),"payer_account_id":"0.0.2",
            "message":STANDARD.encode(execution.receipt().encode().unwrap()),
            "running_hash":STANDARD.encode([1;48]),"running_hash_version":3});
        drop(sender);
        drop(reader);
        // Reopen saved bytes; the recovering adapter contains no SDK operator key.
        let reopened = Arc::new(LocalNativeStore::open(&directory.0).unwrap());
        let reader = observer(
            config.clone(),
            policy.clone(),
            genesis.clone(),
            &directory,
            pool.clone(),
            Some(reopened),
        );
        native_response(&send, native_record.clone());
        let recovered = confirm_execution(&reader, &verified, &anchor, &plan)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            recovered.receipt().encode().unwrap(),
            execution.receipt().encode().unwrap()
        );
        assert!(matches!(
            recovered.receipt().status(),
            ExecutionStatus::Failed(_)
        ));
        native_response(&send, result_record.clone());
        send.send(("GET /api/v1/topics/messages/", 200, message.clone()))
            .unwrap();
        assert!(
            confirm_execution_result(&reader, &recovered, &result_plan)
                .await
                .unwrap()
                .is_some()
        );
        // A hash mismatch, missing saved body, or unrelated plan cannot mint proof.
        let mut wrong_hash = native_record.clone();
        wrong_hash["transaction_hash"] = json!(STANDARD.encode([0; 48]));
        native_response(&send, wrong_hash);
        assert!(
            confirm_execution(&reader, &verified, &anchor, &plan)
                .await
                .is_err()
        );
        let unrelated = SubmissionPlan::new(config.scope().clone(), "0.0.2@9999.0").unwrap();
        native_response(&send, native_record.clone());
        assert!(
            confirm_execution(&reader, &verified, &anchor, &unrelated)
                .await
                .is_err()
        );
        let empty = Scratch::new();
        let missing = observer(
            config.clone(),
            policy.clone(),
            genesis.clone(),
            &empty,
            pool.clone(),
            Some(Arc::new(LocalNativeStore::open(&empty.0).unwrap())),
        );
        native_response(&send, native_record);
        assert!(
            confirm_execution(&missing, &verified, &anchor, &plan)
                .await
                .is_err()
        );
        let mut wrong_message = message;
        wrong_message["message"] = json!(STANDARD.encode(b"wrong linked receipt"));
        native_response(&send, result_record);
        send.send(("GET /api/v1/topics/messages/", 200, wrong_message))
            .unwrap();
        assert!(
            confirm_execution_result(&reader, &recovered, &result_plan)
                .await
                .is_err()
        );
        assert!(
            reader
                .execute_operation(&verified, &anchor, &plan)
                .await
                .is_err()
        );
        pool.close();
    });
    drop(send);
    thread.join().unwrap();
    no_consensus_connection(&consensus);
}

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Result<i64, ark30_client::Error> {
        Ok(NOW)
    }
}
struct RejectStore(AtomicUsize);
impl NativeByteStore for RejectStore {
    fn put(&self, _: &PreparedTransaction) -> Result<(), ark30_hedera::Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(ark30_hedera::Error::Chain(ark30_chain::Error::Storage))
    }
    fn get(
        &self,
        _: &SubmissionPlan,
    ) -> Result<Option<SavedNativeTransaction>, ark30_hedera::Error> {
        Ok(None)
    }
}
#[test]
fn absent_or_failed_native_persistence_prevents_any_consensus_connection() {
    let directory = Scratch::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    let (config, send, thread) = fixture(&consensus);
    let (policy, genesis, verified, anchor) = authorization(&config);
    let runtime = runtime();
    runtime.block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let rejecting = Arc::new(RejectStore(AtomicUsize::new(0)));
        for mismatch in 0..3 {
            let mut input =
                ConfigInput::local("0.0.111".parse().unwrap(), "0.0.2".parse().unwrap());
            input.mirror_endpoint = config.mirror_origin().into();
            input.consensus_endpoint = config.consensus_endpoint().into();
            match mismatch {
                0 => input.operator = "0.0.4".parse().unwrap(),
                1 => input.node = "0.0.4".parse().unwrap(),
                2 => input.maximum_fee = Tinybars::new(200_000_000).unwrap(),
                _ => unreachable!(),
            }
            let native = NativeTransactions::new(
                HederaConfig::new(input).unwrap(),
                PrivateKey::generate_ed25519(),
            );
            let reader = observer(
                config.clone(),
                policy.clone(),
                genesis.clone(),
                &directory,
                pool.clone(),
                None,
            );
            assert!(
                HederaAdapter::new(native, reader, Arc::new(FixedClock), pool.clone()).is_err()
            );
        }
        for failed in [false, true] {
            let reader = observer(
                config.clone(),
                policy.clone(),
                genesis.clone(),
                &directory,
                pool.clone(),
                None,
            );
            let native = NativeTransactions::new(config.clone(), PrivateKey::generate_ed25519());
            let plan = native.prepare_transfer(&verified, &anchor, NOW).unwrap();
            let adapter =
                HederaAdapter::new(native, reader, Arc::new(FixedClock), pool.clone()).unwrap();
            let adapter = if failed {
                adapter.with_native_store(rejecting.clone())
            } else {
                adapter
            };
            send.send(("GET /api/v1/transactions/", 404, json!({})))
                .unwrap();
            assert!(
                adapter
                    .execute_operation(&verified, &anchor, &plan)
                    .await
                    .is_err()
            );
            assert_eq!(rejecting.0.load(Ordering::SeqCst), usize::from(failed));
            no_consensus_connection(&consensus);
        }
        pool.close();
    });
    drop(send);
    thread.join().unwrap();
}
