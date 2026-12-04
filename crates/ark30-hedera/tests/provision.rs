//! Real offline SDK creation bytes, owned public storage, and synthetic native
//! HTTP observations. No local/testnet consensus or user credential access.
use ark30_chain::{ConsensusTime, ExecutionStatus, PublicPersistStep};
use ark30_client::{BlockingPool, WorkerLimits};
use ark30_codec::Value;
use ark30_hedera::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use hiero_sdk::{AnyTransaction, PrivateKey};
use hiero_sdk_proto::{sdk, services};
use prost::Message;
use serde_json::json;
use std::{
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
const NOW: i64 = 1_700_000_000;
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let suffix = ark30_crypto::random_array::<16>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let path = std::env::temp_dir().join(format!("ark30-topic-creation-{suffix}"));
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
fn config() -> NetworkConfig {
    NetworkConfig::new(NetworkConfigInput::local("0.0.2".parse().unwrap())).unwrap()
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
fn record(prepared: &PreparedTopicCreation) -> MirrorTransaction {
    let id: hiero_sdk::TransactionId = prepared.plan().transaction_id().parse().unwrap();
    MirrorTransaction {
        transaction_id: prepared.plan().transaction_id().into(),
        payer: "0.0.2".parse().unwrap(),
        node: "0.0.3".parse().unwrap(),
        time: ConsensusTime {
            seconds: NOW,
            nanos: 1,
        },
        timestamp: format!("{NOW}.000000001"),
        kind: "CONSENSUSCREATETOPIC".into(),
        status: ExecutionStatus::Succeeded,
        charged_fee: 1000,
        maximum_fee: 100_000_000,
        valid_start: ConsensusTime {
            seconds: id.valid_start.unix_timestamp(),
            nanos: id.valid_start.nanosecond(),
        },
        valid_duration: 120,
        native_hash: *prepared.native_hash(),
        memo: vec![],
        entity: Some("0.0.111".parse().unwrap()),
        raw_bytes: Some(prepared.bytes().to_vec()),
    }
}
#[test]
fn both_native_algorithms_create_only_exact_explicit_topic_intent_and_durable_original_id() {
    for key in [PrivateKey::generate_ed25519(), PrivateKey::generate_ecdsa()] {
        let expected = key.public_key().to_bytes_raw();
        let native = TopicProvisioner::new(config(), key);
        let plan = native.prepare(NOW).unwrap();
        let prepared = Arc::new(native.build(&plan, NOW).unwrap());
        let intent = prepared.inspect().unwrap();
        assert_eq!(intent.payer, "0.0.2".parse().unwrap());
        assert_eq!(intent.node, "0.0.3".parse().unwrap());
        assert_eq!(intent.maximum_fee_tinybars, 100_000_000);
        assert_eq!(intent.submit_key, expected);
        assert_eq!(intent.auto_renew_period_seconds, 7_776_000);
        assert_eq!(intent.topic_memo, TOPIC_MEMO);
        assert!(!intent.admin_key_present);
        let list = sdk::TransactionList::decode(prepared.bytes()).unwrap();
        assert_eq!(list.transaction_list.len(), 1);
        let signed = services::SignedTransaction::decode(
            list.transaction_list[0].signed_transaction_bytes.as_slice(),
        )
        .unwrap();
        let body = services::TransactionBody::decode(signed.body_bytes.as_slice()).unwrap();
        assert_eq!(body.transaction_fee, 100_000_000);
        assert!(body.memo.is_empty());
        assert_eq!(body.transaction_valid_duration.unwrap().seconds, 120);
        let services::transaction_body::Data::ConsensusCreateTopic(topic) = body.data.unwrap()
        else {
            panic!("wrong native type")
        };
        assert!(
            topic.admin_key.is_none()
                && topic.fee_schedule_key.is_none()
                && topic.custom_fees.is_empty()
                && topic.fee_exempt_key_list.is_empty()
        );
        assert_eq!(
            topic.auto_renew_period.unwrap().seconds,
            TOPIC_RENEW_SECONDS
        );
        assert_eq!(
            prepared.bytes(),
            native.build(&plan, NOW + 30).unwrap().bytes()
        );
        assert!(native.build(&plan, NOW + 121).is_err());
        let mut restored = AnyTransaction::from_bytes(prepared.bytes()).unwrap();
        restored.freeze().unwrap();
        assert_eq!(
            restored.get_transaction_hash().unwrap().0,
            *prepared.native_hash()
        );
        let directory = Scratch::new();
        let store = Arc::new(LocalTopicCreationStore::open(&directory.0).unwrap());
        assert!(store.load(&config()).unwrap().is_none());
        std::thread::scope(|scope| {
            let handles = (0..8)
                .map(|_| {
                    let store = store.clone();
                    let prepared = prepared.clone();
                    scope.spawn(move || store.save(&prepared))
                })
                .collect::<Vec<_>>();
            for handle in handles {
                handle.join().unwrap().unwrap();
            }
        });
        let saved = LocalTopicCreationStore::open(&directory.0)
            .unwrap()
            .load(&config())
            .unwrap()
            .unwrap();
        assert_eq!(saved.plan().transaction_id(), plan.transaction_id());
        assert_eq!(saved.bytes(), prepared.bytes());
        assert_eq!(
            SavedTopicCreation::decode(&saved.encode().unwrap())
                .unwrap()
                .bytes(),
            prepared.bytes()
        );
        let second = native
            .build(&native.prepare(NOW + 1).unwrap(), NOW + 1)
            .unwrap();
        assert!(store.save(&second).is_err());
        let changed = TopicProvisioner::new(config(), PrivateKey::generate_ed25519())
            .build(&plan, NOW)
            .unwrap();
        assert!(store.save(&changed).is_err());
        assert_eq!(
            store.load(&config()).unwrap().unwrap().bytes(),
            prepared.bytes()
        );
        for (field, value) in [
            (0, Value::Unsigned(2)),
            (1, Value::Text("hedera:invented".into())),
            (2, Value::Text("0.0.4@1700000000.0".into())),
            (3, Value::Bytes(vec![0; 17 * 1024])),
            (4, Value::Bytes(vec![0; 48])),
        ] {
            let Value::Map(mut fields) = ark30_codec::decode(&saved.encode().unwrap()).unwrap()
            else {
                panic!("map")
            };
            fields[field].1 = value;
            assert!(
                SavedTopicCreation::decode(&ark30_codec::encode(&Value::Map(fields)).unwrap())
                    .is_err()
            );
        }
        for cut in [0, 1, 32, saved.encode().unwrap().len() - 1] {
            assert!(SavedTopicCreation::decode(&saved.encode().unwrap()[..cut]).is_err());
        }
        let mut trailing = saved.encode().unwrap();
        trailing.push(0);
        assert!(SavedTopicCreation::decode(&trailing).is_err());
    }
}
#[test]
fn creation_journal_failures_reopen_old_or_exact_complete_record_without_replanning() {
    let native = TopicProvisioner::new(config(), PrivateKey::generate_ed25519());
    let prepared = native.build(&native.prepare(NOW).unwrap(), NOW).unwrap();
    for step in [
        PublicPersistStep::BeforeWrite,
        PublicPersistStep::AfterWrite,
        PublicPersistStep::AfterFileSync,
        PublicPersistStep::AfterInstall,
        PublicPersistStep::AfterDirectorySync,
    ] {
        let directory = Scratch::new();
        let store = LocalTopicCreationStore::open(&directory.0).unwrap();
        assert!(
            store
                .save_with_fault(&prepared, &mut |observed| observed == step)
                .is_err()
        );
        let store = LocalTopicCreationStore::open(&directory.0).unwrap();
        assert_eq!(
            store.load(&config()).unwrap().is_some(),
            matches!(
                step,
                PublicPersistStep::AfterInstall | PublicPersistStep::AfterDirectorySync
            )
        );
        store.save(&prepared).unwrap();
        assert_eq!(
            store.load(&config()).unwrap().unwrap().bytes(),
            prepared.bytes()
        );
    }
}
#[test]
fn creation_observation_checks_original_hash_body_identity_status_fee_time_and_entity() {
    let native = TopicProvisioner::new(config(), PrivateKey::generate_ed25519());
    let prepared = native.build(&native.prepare(NOW).unwrap(), NOW).unwrap();
    let directory = Scratch::new();
    let store = LocalTopicCreationStore::open(&directory.0).unwrap();
    store.save(&prepared).unwrap();
    let saved = store.load(&config()).unwrap().unwrap();
    let original = record(&prepared);
    assert_eq!(
        observe_topic_creation(&config(), &saved, &original)
            .unwrap()
            .topic,
        original.entity
    );
    for mutation in 0..12 {
        let mut bad = original.clone();
        match mutation {
            0 => bad.native_hash[0] ^= 1,
            1 => bad.payer = "0.0.4".parse().unwrap(),
            2 => bad.node = "0.0.4".parse().unwrap(),
            3 => bad.kind = "CONSENSUSSUBMITMESSAGE".into(),
            4 => bad.maximum_fee += 1,
            5 => bad.charged_fee = 100_000_001,
            6 => bad.valid_duration = 119,
            7 => bad.time.seconds = NOW + 121,
            8 => bad.entity = None,
            9 => bad.memo.push(1),
            10 => bad.raw_bytes = Some(vec![0xff]),
            11 => bad.status = ExecutionStatus::Failed("INSUFFICIENT_ACCOUNT_BALANCE".into()),
            _ => unreachable!(),
        }
        assert!(
            observe_topic_creation(&config(), &saved, &bad).is_err(),
            "mutation {mutation}"
        );
    }
    let mut failed = original;
    failed.status = ExecutionStatus::Failed("INSUFFICIENT_ACCOUNT_BALANCE".into());
    failed.entity = None;
    assert!(
        observe_topic_creation(&config(), &saved, &failed)
            .unwrap()
            .topic
            .is_none()
    );
}
struct RejectStore(AtomicUsize);
impl TopicCreationStore for RejectStore {
    fn save(&self, _: &PreparedTopicCreation) -> Result<(), Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(Error::Chain(ark30_chain::Error::Storage))
    }
    fn load(&self, _: &NetworkConfig) -> Result<Option<SavedTopicCreation>, Error> {
        Ok(None)
    }
}
#[test]
fn failed_creation_storage_prevents_any_native_or_mirror_connection() {
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let mirror = TcpListener::bind("127.0.0.1:0").unwrap();
    mirror.set_nonblocking(true).unwrap();
    let mut input = NetworkConfigInput::local("0.0.2".parse().unwrap());
    input.consensus_endpoint = consensus.local_addr().unwrap().to_string();
    input.mirror_endpoint = format!("http://{}", mirror.local_addr().unwrap());
    input.timeout = Duration::from_secs(1);
    let native = TopicProvisioner::new(
        NetworkConfig::new(input).unwrap(),
        PrivateKey::generate_ed25519(),
    );
    let prepared = native.build(&native.prepare(NOW).unwrap(), NOW).unwrap();
    let rejecting = Arc::new(RejectStore(AtomicUsize::new(0)));
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        assert!(
            native
                .submit(prepared, rejecting.clone(), &pool, NOW)
                .await
                .is_err()
        );
        pool.close();
    });
    assert_eq!(rejecting.0.load(Ordering::SeqCst), 1);
    for listener in [&consensus, &mirror] {
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
#[test]
fn independent_creation_query_recovers_without_operator_key_or_root_and_never_sends() {
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut input = NetworkConfigInput::local("0.0.2".parse().unwrap());
    input.consensus_endpoint = consensus.local_addr().unwrap().to_string();
    input.mirror_endpoint = format!("http://{}", listener.local_addr().unwrap());
    let config = NetworkConfig::new(input).unwrap();
    let native = TopicProvisioner::new(config.clone(), PrivateKey::generate_ed25519());
    let plan = native.prepare(NOW).unwrap();
    let prepared = native.build(&plan, NOW).unwrap();
    let observed = record(&prepared);
    let directory = Scratch::new();
    let store = Arc::new(LocalTopicCreationStore::open(&directory.0).unwrap());
    store.save(&prepared).unwrap();
    let id: hiero_sdk::TransactionId = plan.transaction_id().parse().unwrap();
    let body=serde_json::to_vec(&json!({"transactions":[{"transaction_id":format!("{}-{}-{:09}",id.account_id,id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),
        "node":"0.0.3","name":"CONSENSUSCREATETOPIC","scheduled":false,"nonce":0,"parent_consensus_timestamp":null,
        "consensus_timestamp":observed.timestamp,"valid_start_timestamp":format!("{}.{:09}",id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),
        "valid_duration_seconds":"120","max_fee":"100000000","charged_tx_fee":1000,"result":"SUCCESS",
        "transaction_hash":STANDARD.encode(prepared.native_hash()),"memo_base64":null,"bytes":STANDARD.encode(prepared.bytes()),"entity_id":"0.0.111"}]})).unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline);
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
            assert!(
                std::str::from_utf8(&request)
                    .unwrap()
                    .starts_with("GET /api/v1/transactions/0.0.2-")
            );
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            stream.write_all(&body).unwrap();
        }
    });
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        // An already observed creation is acknowledged with no consensus send.
        native
            .submit(prepared, store.clone(), &pool, NOW)
            .await
            .unwrap();
        drop(native);
        let saved = LocalTopicCreationStore::open(&directory.0)
            .unwrap()
            .load(&config)
            .unwrap()
            .unwrap();
        let result = query_topic_creation(&config, saved, &pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.transaction_id, plan.transaction_id());
        assert_eq!(result.topic, Some("0.0.111".parse().unwrap()));
        assert_eq!(result.status, ExecutionStatus::Succeeded);
        pool.close();
    });
    server.join().unwrap();
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
