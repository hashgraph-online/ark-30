//! Actual HCS-1 compression/public PQ artifacts and owned synthetic mirror HTTP.
//! No real inscription, ledger transaction, user credential access or Root discovery.
use ark30_chain::*;
use ark30_client::{BlockingPool, WorkerLimits};
use ark30_core::{
    ArkPolicy, IdentityState, VerificationContext, VerifiedAuthorization, verify_authorization,
};
use ark30_crypto::RustCryptoProvider;
use ark30_hedera::Error;
use ark30_hedera::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use prost::Message;
use serde_json::{Value, json};
use sha2_native::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
const NOW: i64 = 1_700_000_000;
fn unhex(text: &str) -> Vec<u8> {
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn state(value: &Value) -> IdentityState {
    IdentityState {
        identity_id: value["identity_id"].as_str().unwrap().into(),
        policy_id: unhex(value["policy_id"].as_str().unwrap())
            .try_into()
            .unwrap(),
        current_epoch: value["current_epoch"].as_u64().unwrap(),
        next_sequence: value["next_sequence"].as_u64().unwrap(),
        current_commitment: unhex(value["current_commitment"].as_str().unwrap())
            .try_into()
            .unwrap(),
        recovery_epoch: value["recovery_epoch"].as_u64().unwrap(),
    }
}
fn corpus() -> Value {
    serde_json::from_str(include_str!(
        "../../../vectors/ark30/signed-v1/manifest.json"
    ))
    .unwrap()
}
fn fixture_case(case: &Value) -> (AuthorizationArtifact, VerifiedAuthorization) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/ark30/signed-v1")
        .join(case["file"].as_str().unwrap());
    let artifact =
        AuthorizationArtifact::decode(&unhex(&std::fs::read_to_string(path).unwrap())).unwrap();
    let policy = ArkPolicy::decode(&unhex(case["trusted_policy_hex"].as_str().unwrap())).unwrap();
    let verified = verify_authorization(
        &RustCryptoProvider::new(),
        &policy,
        &state(&case["trusted_state"]),
        artifact.signed(),
        VerificationContext::new(
            case["now"].as_i64().unwrap(),
            case["expected_purpose"].as_str().unwrap(),
        ),
    )
    .unwrap();
    (artifact, verified)
}
fn root_fixture() -> (AuthorizationArtifact, VerifiedAuthorization) {
    fixture_case(&corpus()["cases"][0])
}

// Catalogue/native metadata below is deliberately synthetic. It tests scoped
// retrieval and actual archived PQ bytes, not acceptance by a genuine ledger.
fn public_message(topic: &str, sequence: u64, seconds: i64, payload: &[u8]) -> Value {
    json!({"topic_id":topic,"sequence_number":sequence,"consensus_timestamp":format!("{seconds}.{sequence:09}"),
        "payer_account_id":"0.0.2","message":STANDARD.encode(payload),"running_hash":STANDARD.encode([1;48]),"running_hash_version":3})
}
fn public_native(topic: &str, sequence: u64, seconds: i64) -> Value {
    json!({"transactions":[{"transaction_id":format!("0.0.2-{}-{sequence:09}",seconds-1),"valid_start_timestamp":format!("{}.{sequence:09}",seconds-1),
        "consensus_timestamp":format!("{seconds}.{sequence:09}"),"scheduled":false,"nonce":0,"parent_consensus_timestamp":null,
        "node":"0.0.3","name":"CONSENSUSSUBMITMESSAGE","result":"SUCCESS","charged_tx_fee":1000,"max_fee":"100000000","valid_duration_seconds":"120",
        "transaction_hash":STANDARD.encode([1;48]),"entity_id":topic,"memo_base64":"","bytes":null}]})
}
fn public_config(origin: &str, topic: &str) -> HederaConfig {
    config(origin).with_topic(topic.parse().unwrap()).unwrap()
}
fn expose_public_file(server: &UploadServer, encoding: &Hcs1Encoding, topic: &str) {
    server.put(format!("/api/v1/topics/{topic}"), details(encoding, topic));
    server.put(
        format!("/api/v1/topics/{topic}/messages?order=asc&limit=100"),
        page(encoding, topic, 0, encoding.messages().len(), None),
    );
}
fn expose_catalogue(server: &UploadServer, records: &[PublicFileReference]) {
    server.put("/api/v1/topics/0.0.222".into(),json!({"topic_id":"0.0.222","memo":PUBLIC_REFERENCE_MEMO,"admin_key":null,"deleted":false,"submit_key":{"_type":"ED25519","key":hex(&[3;32])}}));
    let messages = records
        .iter()
        .enumerate()
        .map(|(i, r)| public_message("0.0.222", i as u64 + 1, NOW + 10, &r.encode().unwrap()))
        .collect::<Vec<_>>();
    server.put(
        "/api/v1/topics/0.0.222/messages?order=asc&limit=100".into(),
        json!({"messages":messages,"links":{"next":null}}),
    );
    for i in 0..records.len() {
        let sequence = i as u64 + 1;
        server.put(
            format!(
                "/api/v1/transactions?timestamp=eq%3A{}.{:09}&limit=100&order=asc",
                NOW + 10,
                sequence
            ),
            public_native("0.0.222", sequence, NOW + 10),
        );
    }
}

#[test]
fn public_reference_codec_rejects_mutations_and_durable_cache_never_replaces_pins() {
    // Independent stdlib-Python structural vectors; no genuine publication or
    // primitive-valid signature claim. Production constructors must agree.
    let structural_receipt = ArkReceiptV1::decode(&unhex(include_str!(
        "../../../vectors/ark30/receipt-v1.hex"
    )))
    .unwrap();
    let structural_artifact = unhex(include_str!("../../../vectors/ark30/artifact-v1.hex"));
    let vector_scope = ChainScope::new("hedera:local", "0.0.111").unwrap();
    let structural = PublicFileReference::authorization(
        vector_scope.clone(),
        &structural_receipt,
        Hcs1Reference::new(
            "0.0.777".parse().unwrap(),
            ark30_crypto::hash_parts(&[&structural_artifact]),
            structural_artifact.len(),
        )
        .unwrap(),
    )
    .unwrap();
    let expected = unhex(include_str!(
        "../../../vectors/ark30/public-authorization-reference-v1.hex"
    ));
    assert_eq!(structural.encode().unwrap(), expected);
    assert_eq!(PublicFileReference::decode(&expected).unwrap(), structural);
    let structural_plan = SubmissionPlan::new(vector_scope, "0.0.2@1700000000.1").unwrap();
    let structural = PublicFileReference::native_record(
        &structural_plan,
        Hcs1Reference::new("0.0.778".parse().unwrap(), [0x55; 64], 12345).unwrap(),
    )
    .unwrap();
    let expected = unhex(include_str!(
        "../../../vectors/ark30/public-native-reference-v1.hex"
    ));
    assert_eq!(structural.encode().unwrap(), expected);
    assert_eq!(PublicFileReference::decode(&expected).unwrap(), structural);
    assert_eq!(
        structural.lookup_key().as_slice(),
        unhex(include_str!(
            "../../../vectors/ark30/public-native-reference-key-v1.hex"
        ))
    );
    let (artifact, verified) = root_fixture();
    let encoding = Hcs1Encoding::authorization(&artifact, &verified).unwrap();
    let scope = ChainScope::new("hedera:local", "0.0.111").unwrap();
    let reference = PublicFileReference::authorization(
        scope.clone(),
        artifact.receipt(),
        encoding.reference("0.0.777".parse().unwrap()),
    )
    .unwrap();
    let plan = SubmissionPlan::new(scope.clone(), "0.0.2@1700000000.1").unwrap();
    let native =
        PublicFileReference::native_record(&plan, encoding.reference("0.0.778".parse().unwrap()))
            .unwrap();
    for record in [&reference, &native] {
        let bytes = record.encode().unwrap();
        assert!(bytes.len() <= MAX_RECEIPT);
        assert_eq!(PublicFileReference::decode(&bytes).unwrap(), *record);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(PublicFileReference::decode(&trailing).is_err());
        for (index, replacement) in [
            (0, ark30_codec::Value::Unsigned(2)),
            (1, ark30_codec::Value::Unsigned(3)),
            (2, ark30_codec::Value::Text("hedera:other".into())),
            (3, ark30_codec::Value::Text("0.0.0111".into())),
            (4, ark30_codec::Value::Bytes(vec![1; 63])),
            (
                5,
                ark30_codec::Value::Text("https://outside.invalid/file".into()),
            ),
            (6, ark30_codec::Value::Bytes(vec![1; 63])),
            (7, ark30_codec::Value::Unsigned(0)),
            (8, ark30_codec::Value::Text("not-a-native-id".into())),
        ] {
            let ark30_codec::Value::Map(mut fields) = ark30_codec::decode(&bytes).unwrap() else {
                unreachable!()
            };
            fields[index].1 = replacement;
            assert!(
                PublicFileReference::decode(
                    &ark30_codec::encode(&ark30_codec::Value::Map(fields)).unwrap()
                )
                .is_err()
            );
        }
    }
    for step in [
        PublicPersistStep::BeforeWrite,
        PublicPersistStep::AfterWrite,
        PublicPersistStep::AfterFileSync,
        PublicPersistStep::AfterInstall,
        PublicPersistStep::AfterDirectorySync,
    ] {
        let directory = Scratch::new();
        let store = LocalPublicFileReferences::open(&directory.0).unwrap();
        let mut hit = false;
        assert!(
            store
                .put_with_fault(&reference, &mut |s| {
                    if s == step {
                        hit = true;
                        true
                    } else {
                        false
                    }
                })
                .is_err()
        );
        assert!(hit);
        drop(store);
        let store = Arc::new(LocalPublicFileReferences::open(&directory.0).unwrap());
        if let Some(r) = store
            .get(
                &scope,
                PublicFileKind::Authorization,
                reference.lookup_key(),
            )
            .unwrap()
        {
            assert_eq!(r, reference);
        }
        let writers = (0..8)
            .map(|_| {
                let store = store.clone();
                let reference = reference.clone();
                std::thread::spawn(move || store.put(&reference))
            })
            .collect::<Vec<_>>();
        for writer in writers {
            writer.join().unwrap().unwrap();
        }
        assert_eq!(
            store
                .get(&scope, reference.kind(), reference.lookup_key())
                .unwrap(),
            Some(reference.clone())
        );
        let alternate = PublicFileReference::authorization(
            scope.clone(),
            artifact.receipt(),
            encoding.reference("0.0.779".parse().unwrap()),
        )
        .unwrap();
        assert!(store.put(&alternate).is_err());
        let other = ChainScope::new("hedera:testnet", "0.0.111").unwrap();
        assert!(
            store
                .get(&other, reference.kind(), reference.lookup_key())
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get(&scope, PublicFileKind::NativeRecord, reference.lookup_key())
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn public_catalogue_returns_no_partial_set_for_bad_tail_native_links_or_replacements() {
    let server = UploadServer::new();
    let (artifact, verified) = root_fixture();
    let encoding = Hcs1Encoding::authorization(&artifact, &verified).unwrap();
    let selected = public_config(&server.origin, "0.0.111");
    let record = PublicFileReference::authorization(
        selected.scope().clone(),
        artifact.receipt(),
        encoding.reference("0.0.777".parse().unwrap()),
    )
    .unwrap();
    expose_catalogue(&server, &[record.clone(), record.clone()]);
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let catalogue = PublicFileCatalogue::new(
            &selected,
            public_config(&server.origin, "0.0.222"),
            pool.clone(),
        )
        .unwrap();
        assert!(PublicFileCatalogue::new(&selected, selected.clone(), pool.clone()).is_err());
        assert_eq!(catalogue.references().await.unwrap(), vec![record.clone()]);
        let path = "/api/v1/topics/0.0.222/messages?order=asc&limit=100";
        let original: Value = serde_json::from_slice(&server.routes.lock().unwrap()[path]).unwrap();
        for mutation in 0..5 {
            let mut changed = original.clone();
            match mutation {
                0 => changed["messages"][1]["message"] = json!(STANDARD.encode([0xff])),
                1 => changed["messages"][1]["sequence_number"] = json!(3),
                2 => {
                    changed["messages"][1]["consensus_timestamp"] =
                        changed["messages"][0]["consensus_timestamp"].clone()
                }
                3 => changed["messages"][1]["topic_id"] = json!("0.0.999"),
                _ => changed["links"]["next"] = json!("https://outside.invalid/messages"),
            };
            server.put(path.into(), changed);
            assert!(catalogue.references().await.is_err());
        }
        server.put(path.into(), original);
        let native_path = format!(
            "/api/v1/transactions?timestamp=eq%3A{}.000000002&limit=100&order=asc",
            NOW + 10
        );
        let original_native = public_native("0.0.222", 2, NOW + 10);
        for mutation in 0..4 {
            let mut changed = original_native.clone();
            match mutation {
                0 => changed["transactions"][0]["entity_id"] = json!("0.0.999"),
                1 => changed["transactions"][0]["result"] = json!("INVALID_SIGNATURE"),
                2 => {
                    let duplicate = changed["transactions"][0].clone();
                    changed["transactions"]
                        .as_array_mut()
                        .unwrap()
                        .push(duplicate);
                }
                _ => changed["transactions"][0]["scheduled"] = json!(true),
            };
            server.put(native_path.clone(), changed);
            assert!(catalogue.references().await.is_err());
        }
        server.put(native_path, original_native);
        let replacement = PublicFileReference::authorization(
            selected.scope().clone(),
            artifact.receipt(),
            encoding.reference("0.0.778".parse().unwrap()),
        )
        .unwrap();
        expose_catalogue(&server, &[record.clone(), replacement]);
        assert!(catalogue.references().await.is_err());
        expose_catalogue(&server, std::slice::from_ref(&record));
        assert_eq!(catalogue.references().await.unwrap(), vec![record]);
        let record = catalogue.references().await.unwrap().remove(0);
        // Sixteen individually valid pages still cannot silently return a
        // truncated catalogue when a seventeenth page is advertised.
        for index in 0..16 {
            let sequence = index as u64 + 1;
            let path = if index==0 {"/api/v1/topics/0.0.222/messages?order=asc&limit=100".to_owned()}
                else {format!("/api/v1/topics/0.0.222/messages?order=asc&limit=100&sequencenumber=gt%3A{index}")};
            let next = format!("/api/v1/topics/0.0.222/messages?order=asc&limit=100&sequencenumber=gt%3A{sequence}");
            server.put(path,json!({"messages":[public_message("0.0.222",sequence,NOW+10,&record.encode().unwrap())],"links":{"next":next}}));
            server.put(format!("/api/v1/transactions?timestamp=eq%3A{}.{sequence:09}&limit=100&order=asc",NOW+10),public_native("0.0.222",sequence,NOW+10));
        }
        let before = server.requests.load(std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(catalogue.references().await,Err(Error::Limit)));
        assert_eq!(server.requests.load(std::sync::atomic::Ordering::SeqCst)-before,33);
        pool.close();
    });
}

#[test]
fn public_catalogue_recovers_all_profiles_into_empty_cache_and_canonical_pinned_root_replay() {
    let server = UploadServer::new();
    let manifest = corpus();
    let fixtures = manifest["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["expected"] == "valid")
        .map(fixture_case)
        .collect::<Vec<_>>();
    let selected = public_config(&server.origin, "0.0.111");
    let mut references = Vec::new();
    let mut messages = Vec::new();
    for (i, (artifact, verified)) in fixtures.iter().enumerate() {
        let topic = format!("0.0.{}", 777 + i);
        let encoding = Hcs1Encoding::authorization(artifact, verified).unwrap();
        expose_public_file(&server, &encoding, &topic);
        references.push(
            PublicFileReference::authorization(
                selected.scope().clone(),
                artifact.receipt(),
                encoding.reference(topic.parse().unwrap()),
            )
            .unwrap(),
        );
        let sequence = i as u64 + 1;
        messages.push(public_message(
            "0.0.111",
            sequence,
            NOW,
            &artifact.receipt().encode().unwrap(),
        ));
        server.put(
            format!("/api/v1/transactions?timestamp=eq%3A{NOW}.{sequence:09}&limit=100&order=asc"),
            public_native("0.0.111", sequence, NOW),
        );
    }
    expose_catalogue(&server, &references);
    server.put(
        "/api/v1/topics/0.0.111/messages?order=asc&limit=100".into(),
        json!({"messages":messages,"links":{"next":null}}),
    );
    let artifact_dir = Scratch::new();
    let index_dir = Scratch::new();
    let cache = Arc::new(LocalArtifactStore::open(&artifact_dir.0).unwrap());
    let index = Arc::new(LocalPublicFileReferences::open(&index_dir.0).unwrap());
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let catalogue = Arc::new(
            PublicFileCatalogue::new(
                &selected,
                public_config(&server.origin, "0.0.222"),
                pool.clone(),
            )
            .unwrap(),
        );
        let resolver = Arc::new(
            PublicFileResolver::new(PublicFileResolverInput {
                config: selected.clone(),
                artifacts: cache.clone(),
                references: index.clone(),
                catalogue: Some(catalogue),
                native_records: None,
                workers: pool.clone(),
            })
            .unwrap(),
        );
        let observer = CanonicalObserver::new(ObserverInput {
            config: selected.clone(),
            root_policy: ArkPolicy::decode(&unhex(
                manifest["bootstrap"]["policy_hex"].as_str().unwrap(),
            ))
            .unwrap(),
            genesis: state(&manifest["bootstrap"]["state"]),
            artifacts: cache.clone(),
            verifier: Arc::new(RustCryptoProvider::new()),
            workers: pool.clone(),
            replay_limits: ReplayLimits::default(),
            native_bytes: None,
        })
        .unwrap()
        .with_public_files(resolver.clone())
        .unwrap();
        let replay = observer.replay().await.unwrap();
        assert_eq!(replay.accepted_anchors().count(), 5);
        assert_eq!(replay.states().count(), 3);
        for (artifact, _) in &fixtures {
            assert_eq!(
                cache
                    .resolve_receipt(artifact.receipt())
                    .unwrap()
                    .encode()
                    .unwrap(),
                artifact.encode().unwrap()
            );
        }
        let count = server.requests.load(std::sync::atomic::Ordering::SeqCst);
        for (artifact, _) in &fixtures {
            resolver.cache_receipt(artifact.receipt()).await.unwrap();
        }
        assert_eq!(
            count,
            server.requests.load(std::sync::atomic::Ordering::SeqCst)
        );
        assert_eq!(
            observer.replay().await.unwrap().accepted_anchors().count(),
            5
        );
        // Definitive unknown/malformed/execution-reference messages remain
        // rejections, without causing unavailable public retrieval to abort.
        let mut extended = messages.clone();
        let mut unknown = fixtures[0].0.receipt().clone();
        unknown.policy_id = [99; 64];
        let mut execution = fixtures[0].0.receipt().clone();
        execution.native_transaction_ref = Some("0.0.2@1700000000.1".into());
        for (i, payload) in [
            unknown.encode().unwrap(),
            vec![0xff],
            execution.encode().unwrap(),
        ]
        .into_iter()
        .enumerate()
        {
            let sequence = i as u64 + 6;
            extended.push(public_message("0.0.111", sequence, NOW, &payload));
            server.put(
                format!(
                    "/api/v1/transactions?timestamp=eq%3A{NOW}.{sequence:09}&limit=100&order=asc"
                ),
                public_native("0.0.111", sequence, NOW),
            );
        }
        server.put(
            "/api/v1/topics/0.0.111/messages?order=asc&limit=100".into(),
            json!({"messages":extended,"links":{"next":null}}),
        );
        let count = server.requests.load(std::sync::atomic::Ordering::SeqCst);
        let complete = observer.replay().await.unwrap();
        assert_eq!(complete.accepted_anchors().count(), 5);
        assert_eq!(complete.last_topic_sequence(), 8);
        assert_eq!(
            server.requests.load(std::sync::atomic::Ordering::SeqCst) - count,
            9
        );
        pool.close();
    });
}

struct SubstitutedPublicReferences {
    record: PublicFileReference,
}
#[test]
fn public_catalogue_whole_query_deadline_retains_admission_and_allows_retry() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    let (accepted, arrival) = tokio::sync::oneshot::channel();
    let metadata = json!({"topic_id":"0.0.222","memo":PUBLIC_REFERENCE_MEMO,"admin_key":null,"deleted":false,"submit_key":{"_type":"ED25519","key":hex(&[3;32])}});
    let handle = std::thread::spawn(move || {
        let mut accepted = Some(accepted);
        for index in 0..4 {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("catalogue fixture accept: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|b| b == b"\r\n\r\n") {
                let mut bytes = [0; 1024];
                let n = stream.read(&mut bytes).unwrap();
                assert!(n > 0 && request.len() + n <= 8192);
                request.extend_from_slice(&bytes[..n]);
            }
            let request = std::str::from_utf8(&request).unwrap();
            assert!(request.starts_with(if index % 2 == 0 {
                "GET /api/v1/topics/0.0.222 "
            } else {
                "GET /api/v1/topics/0.0.222/messages?"
            }));
            counter.fetch_add(1, Ordering::SeqCst);
            if let Some(accepted) = accepted.take() {
                accepted.send(()).unwrap();
            }
            if index < 2 {
                std::thread::sleep(Duration::from_millis(600));
            }
            let body = serde_json::to_vec(&if index % 2 == 0 {
                metadata.clone()
            } else {
                json!({"messages":[],"links":{"next":null}})
            })
            .unwrap();
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes().into_iter().chain(body).collect::<Vec<_>>();
            if let Err(error) = stream.write_all(&response) {
                assert!(
                    index == 1
                        && matches!(
                            error.kind(),
                            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                        )
                );
            }
        }
    });
    runtime().block_on(async {
        let mut input = NetworkConfigInput::local("0.0.2".parse().unwrap());
        input.mirror_endpoint = origin;
        input.timeout = Duration::from_secs(1);
        let config = NetworkConfig::new(input).unwrap();
        let selected = config
            .clone()
            .with_topic("0.0.111".parse().unwrap())
            .unwrap();
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let catalogue = Arc::new(
            PublicFileCatalogue::new(
                &selected,
                config.with_topic("0.0.222".parse().unwrap()).unwrap(),
                pool.clone(),
            )
            .unwrap(),
        );
        let worker = catalogue.clone();
        let start = Instant::now();
        let first = tokio::spawn(async move { worker.references().await });
        tokio::time::timeout(Duration::from_secs(2), arrival)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            catalogue.references().await,
            Err(Error::Unavailable)
        ));
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        assert!(matches!(first.await.unwrap(), Err(Error::Unavailable)));
        assert!(start.elapsed() < Duration::from_millis(1800));
        assert!(catalogue.references().await.unwrap().is_empty());
        assert_eq!(requests.load(Ordering::SeqCst), 4);
        pool.close();
    });
    handle.join().unwrap();
}
impl PublicFileReferenceStore for SubstitutedPublicReferences {
    fn put(&self, _: &PublicFileReference) -> Result<(), Error> {
        Ok(())
    }
    fn get(
        &self,
        _: &ChainScope,
        _: PublicFileKind,
        _: &[u8; 64],
    ) -> Result<Option<PublicFileReference>, Error> {
        Ok(Some(self.record.clone()))
    }
}
#[test]
fn public_resolver_rejects_substituted_scope_receipt_and_file_without_partial_artifact_cache() {
    let server = UploadServer::new();
    let (artifact, verified) = root_fixture();
    let encoding = Hcs1Encoding::authorization(&artifact, &verified).unwrap();
    let selected = public_config(&server.origin, "0.0.111");
    expose_public_file(&server, &encoding, "0.0.777");
    let mut different_receipt = artifact.receipt().clone();
    different_receipt.sequence_number += 1;
    let alternatives = [
        PublicFileReference::authorization(
            ChainScope::new("hedera:testnet", "0.0.111").unwrap(),
            artifact.receipt(),
            encoding.reference("0.0.777".parse().unwrap()),
        )
        .unwrap(),
        PublicFileReference::authorization(
            selected.scope().clone(),
            &different_receipt,
            encoding.reference("0.0.777".parse().unwrap()),
        )
        .unwrap(),
    ];
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        for record in alternatives {
            let directory = Scratch::new();
            let cache = Arc::new(LocalArtifactStore::open(&directory.0).unwrap());
            let resolver = PublicFileResolver::new(PublicFileResolverInput {
                config: selected.clone(),
                artifacts: cache.clone(),
                references: Arc::new(SubstitutedPublicReferences { record }),
                catalogue: None,
                native_records: None,
                workers: pool.clone(),
            })
            .unwrap();
            let count = server.requests.load(std::sync::atomic::Ordering::SeqCst);
            assert!(resolver.cache_receipt(artifact.receipt()).await.is_err());
            assert_eq!(
                count,
                server.requests.load(std::sync::atomic::Ordering::SeqCst)
            );
            assert!(matches!(
                cache.resolve_receipt(artifact.receipt()),
                Err(ark30_chain::Error::NotFound)
            ));
        }
        let directory = Scratch::new();
        let cache = Arc::new(LocalArtifactStore::open(&directory.0).unwrap());
        let wrong = Hcs1Reference::new(
            "0.0.777".parse().unwrap(),
            [9; 64],
            encoding.original_size(),
        )
        .unwrap();
        let record =
            PublicFileReference::authorization(selected.scope().clone(), artifact.receipt(), wrong)
                .unwrap();
        let resolver = PublicFileResolver::new(PublicFileResolverInput {
            config: selected.clone(),
            artifacts: cache.clone(),
            references: Arc::new(SubstitutedPublicReferences { record }),
            catalogue: None,
            native_records: None,
            workers: pool.clone(),
        })
        .unwrap();
        assert!(resolver.cache_receipt(artifact.receipt()).await.is_err());
        assert!(matches!(
            cache.resolve_receipt(artifact.receipt()),
            Err(ark30_chain::Error::NotFound)
        ));
        pool.close();
    });
}

#[test]
fn public_native_resolver_caches_exact_bytes_after_key_drop_and_preserves_all_durability_boundaries()
 {
    let (artifact, verified) = root_fixture();
    for key in [
        hiero_sdk::PrivateKey::generate_ed25519(),
        hiero_sdk::PrivateKey::generate_ecdsa(),
    ] {
        let server = UploadServer::new();
        let selected = public_config(&server.origin, "0.0.111");
        let sender = NativeTransactions::new(selected.clone(), key);
        let plan = sender.prepare_anchor(&verified, NOW).unwrap();
        let reference = artifact
            .reference(&verified, "fixture:public-reference-input")
            .unwrap();
        let prepared = sender
            .build_anchor(&verified, &reference, &plan, NOW)
            .unwrap();
        let source_dir = Scratch::new();
        let source = LocalNativeStore::open(&source_dir.0).unwrap();
        source.put(&prepared).unwrap();
        let saved = source.get(&plan).unwrap().unwrap();
        let raw = saved.encode().unwrap();
        let encoding = Hcs1Encoding::native_record(&saved).unwrap();
        drop(prepared);
        drop(sender);
        let pin = PublicFileReference::native_record(
            &plan,
            encoding.reference("0.0.777".parse().unwrap()),
        )
        .unwrap();
        expose_public_file(&server, &encoding, "0.0.777");
        expose_catalogue(&server, &[pin]);
        for step in [
            PublicPersistStep::BeforeWrite,
            PublicPersistStep::AfterWrite,
            PublicPersistStep::AfterFileSync,
            PublicPersistStep::AfterInstall,
            PublicPersistStep::AfterDirectorySync,
        ] {
            let directory = Scratch::new();
            let store = LocalNativeStore::open(&directory.0).unwrap();
            let mut hit = false;
            assert!(
                store
                    .import_record_with_fault(&plan, &raw, &mut |s| {
                        if s == step {
                            hit = true;
                            true
                        } else {
                            false
                        }
                    })
                    .is_err()
            );
            assert!(hit);
            drop(store);
            let store = Arc::new(LocalNativeStore::open(&directory.0).unwrap());
            let writers = (0..8)
                .map(|_| {
                    let store = store.clone();
                    let plan = plan.clone();
                    let raw = raw.clone();
                    std::thread::spawn(move || store.import_record(&plan, &raw))
                })
                .collect::<Vec<_>>();
            for writer in writers {
                writer.join().unwrap().unwrap();
            }
            assert_eq!(store.get(&plan).unwrap().unwrap().encode().unwrap(), raw);
            let wrong = SubmissionPlan::new(plan.scope().clone(), "0.0.2@1700000000.1").unwrap();
            assert!(store.import_record(&wrong, &raw).is_err());
        }
        let artifact_dir = Scratch::new();
        let index_dir = Scratch::new();
        let native_dir = Scratch::new();
        let native = Arc::new(LocalNativeStore::open(&native_dir.0).unwrap());
        runtime().block_on(async {
            let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
            let catalogue = Arc::new(
                PublicFileCatalogue::new(
                    &selected,
                    public_config(&server.origin, "0.0.222"),
                    pool.clone(),
                )
                .unwrap(),
            );
            let resolver = PublicFileResolver::new(PublicFileResolverInput {
                config: selected.clone(),
                artifacts: Arc::new(LocalArtifactStore::open(&artifact_dir.0).unwrap()),
                references: Arc::new(LocalPublicFileReferences::open(&index_dir.0).unwrap()),
                catalogue: Some(catalogue),
                native_records: Some(native.clone()),
                workers: pool.clone(),
            })
            .unwrap();
            resolver.cache_native(&plan).await.unwrap();
            let fetched = native.get(&plan).unwrap().unwrap();
            assert_eq!(fetched.encode().unwrap(), raw);
            assert_eq!(fetched.native_hash(), saved.native_hash());
            let count = server.requests.load(std::sync::atomic::Ordering::SeqCst);
            resolver.cache_native(&plan).await.unwrap();
            assert_eq!(
                count,
                server.requests.load(std::sync::atomic::Ordering::SeqCst)
            );
            let wrong = SubmissionPlan::new(
                ChainScope::new("hedera:testnet", "0.0.111").unwrap(),
                plan.transaction_id(),
            )
            .unwrap();
            assert!(resolver.cache_native(&wrong).await.is_err());
            assert_eq!(
                count,
                server.requests.load(std::sync::atomic::Ordering::SeqCst)
            );
            pool.close();
        });
    }
}
#[test]
fn every_archived_profile_roundtrips_exact_public_bytes_with_reordering_and_identical_duplicates() {
    let manifest = corpus();
    for case in manifest["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["expected"] == "valid")
    {
        let (artifact, verified) = fixture_case(case);
        let prepared = Hcs1Encoding::authorization(&artifact, &verified).unwrap();
        let raw = artifact.encode().unwrap();
        assert_eq!(prepared.original_size(), raw.len());
        assert_eq!(prepared.hash(), &ark30_crypto::hash_parts(&[&raw]));
        assert_eq!(
            prepared.memo(),
            format!("{}:zstd:base64", hex(&Sha256::digest(&raw)))
        );
        assert!(prepared.messages().len() > 1 && prepared.messages().len() <= HCS1_MAX_CHUNKS);
        assert!(
            prepared
                .messages()
                .iter()
                .all(|message| message.len() <= MAX_RECEIPT)
        );
        let first: Value = serde_json::from_slice(&prepared.messages()[0]).unwrap();
        assert_eq!(first["o"], 0);
        assert!(
            first["c"]
                .as_str()
                .unwrap()
                .starts_with("data:application/cbor;base64,")
        );
        let reference = prepared.reference("0.0.777".parse().unwrap());
        assert_eq!(reference.locator(), "hcs://1/0.0.777");
        let mut messages = prepared.messages().to_vec();
        messages.reverse();
        messages.push(messages[0].clone());
        assert_eq!(
            decode_hcs1(prepared.memo(), &messages, &reference).unwrap(),
            raw
        );
        let other_index = if case["name"] == manifest["cases"][0]["name"] {
            1
        } else {
            0
        };
        let (other, wrong) = fixture_case(&manifest["cases"][other_index]);
        assert!(Hcs1Encoding::authorization(&artifact, &wrong).is_err());
        assert!(Hcs1Encoding::authorization(&other, &verified).is_err());
    }
}
fn messages_for(compressed: &[u8]) -> Vec<Vec<u8>> {
    let encoded = format!(
        "data:application/cbor;base64,{}",
        STANDARD.encode(compressed)
    );
    encoded
        .as_bytes()
        .chunks(990)
        .enumerate()
        .map(|(order, content)| {
            serde_json::to_vec(&json!({"o":order,"c":std::str::from_utf8(content).unwrap()}))
                .unwrap()
        })
        .collect()
}
#[test]
fn hostile_json_base64_frames_lengths_and_memos_cannot_bypass_reconstruction_bounds() {
    let (artifact, verified) = root_fixture();
    let prepared = Hcs1Encoding::authorization(&artifact, &verified).unwrap();
    let reference = prepared.reference("0.0.777".parse().unwrap());
    for invalid in [
        br#"{"o":0,"o":0,"c":"a"}"#.to_vec(),
        br#"{"o":-1,"c":"a"}"#.to_vec(),
        br#"{"o":0.0,"c":"a"}"#.to_vec(),
        br#"{"o":512,"c":"a"}"#.to_vec(),
        br#"{"o":18446744073709551615,"c":"a"}"#.to_vec(),
        br#"{"o":0,"c":""}"#.to_vec(),
        br#"{"o":0,"c":"\u00e9"}"#.to_vec(),
        br#"{"o":0,"c":"a","extra":1}"#.to_vec(),
        br#"{"o":0,"c":12}"#.to_vec(),
        br#"{"o":"0","c":"a"}"#.to_vec(),
        serde_json::to_vec(&json!({"o":0,"c":"a".repeat(1024)})).unwrap(),
    ] {
        assert!(decode_hcs1(prepared.memo(), &[invalid], &reference).is_err());
    }
    assert!(decode_hcs1(prepared.memo(), &[], &reference).is_err());
    assert!(
        decode_hcs1(
            prepared.memo(),
            &vec![prepared.messages()[0].clone(); HCS1_MAX_MESSAGES + 1],
            &reference
        )
        .is_err()
    );
    let mut missing = prepared.messages().to_vec();
    missing.remove(1);
    assert!(decode_hcs1(prepared.memo(), &missing, &reference).is_err());
    let mut conflicting = prepared.messages().to_vec();
    let mut item: Value = serde_json::from_slice(&conflicting[0]).unwrap();
    item["c"] = json!("conflicting");
    conflicting.push(serde_json::to_vec(&item).unwrap());
    assert!(decode_hcs1(prepared.memo(), &conflicting, &reference).is_err());
    for memo in [
        "0:zstd:base64".to_string(),
        format!("{}:brotli:base64", "0".repeat(64)),
        format!("{}:zstd:base64", "0".repeat(64)),
        format!("+{}:zstd:base64", "f".repeat(63)),
    ] {
        assert!(decode_hcs1(&memo, prepared.messages(), &reference).is_err());
    }
    assert!(Hcs1Reference::new(reference.topic(), *reference.hash(), 0).is_err());
    assert!(
        Hcs1Reference::new(
            reference.topic(),
            *reference.hash(),
            ark30_codec::MAX_INPUT + 1
        )
        .is_err()
    );
    let wrong = Hcs1Reference::new(reference.topic(), [0; 64], reference.original_size()).unwrap();
    assert!(decode_hcs1(prepared.memo(), prepared.messages(), &wrong).is_err());
    let wrong_size = Hcs1Reference::new(
        reference.topic(),
        *reference.hash(),
        reference.original_size() - 1,
    )
    .unwrap();
    assert!(decode_hcs1(prepared.memo(), prepared.messages(), &wrong_size).is_err());
    let raw = artifact.encode().unwrap();
    let encoded = prepared
        .messages()
        .iter()
        .map(|message| {
            serde_json::from_slice::<Value>(message).unwrap()["c"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect::<String>();
    let compressed = STANDARD
        .decode(
            encoded
                .strip_prefix("data:application/cbor;base64,")
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        decode_hcs1(prepared.memo(), &messages_for(&compressed), &reference).unwrap(),
        raw
    );
    let mut trailing = compressed.clone();
    trailing.extend_from_slice(&compressed);
    let mut garbage = compressed.clone();
    garbage.push(0);
    let mut truncated = compressed.clone();
    truncated.pop();
    for bytes in [
        trailing,
        garbage,
        truncated,
        vec![0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0],
    ] {
        assert!(decode_hcs1(prepared.memo(), &messages_for(&bytes), &reference).is_err());
    }
    let oversized = vec![b'Z'; ark30_codec::MAX_INPUT + 1];
    let compressed = zstd::stream::encode_all(oversized.as_slice(), 10).unwrap();
    let memo = format!("{}:zstd:base64", hex(&Sha256::digest(&oversized)));
    let pin = Hcs1Reference::new(
        reference.topic(),
        ark30_crypto::hash_parts(&[&oversized]),
        ark30_codec::MAX_INPUT,
    )
    .unwrap();
    assert!(decode_hcs1(&memo, &messages_for(&compressed), &pin).is_err());
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 10).unwrap();
    encoder.window_log(22).unwrap();
    encoder.write_all(&raw).unwrap();
    encoder.flush().unwrap();
    let compressed = encoder.finish().unwrap();
    assert!(decode_hcs1(prepared.memo(), &messages_for(&compressed), &reference).is_err());
}
fn details(prepared: &Hcs1Encoding, topic: &str) -> Value {
    json!({"topic_id":topic,"memo":prepared.memo(),"admin_key":null,"deleted":false,"submit_key":{"_type":"ED25519","key":hex(&[3;32])}})
}
#[test]
fn topic_policy_rejects_admin_deletion_missing_submit_and_malformed_public_keys() {
    let (artifact, verified) = root_fixture();
    let prepared = Hcs1Encoding::authorization(&artifact, &verified).unwrap();
    let reference = prepared.reference("0.0.777".parse().unwrap());
    let original = details(&prepared, "0.0.777");
    assert_eq!(
        validate_hcs1_topic(&serde_json::to_vec(&original).unwrap(), &reference).unwrap(),
        prepared.memo()
    );
    for key in [
        json!({"_type":"ECDSA_SECP256K1","key":format!("02{}",hex(&[4;32]))}),
        json!({"_type":"ProtobufEncoded","key":hex(&hiero_sdk_proto::services::Key{key:Some(hiero_sdk_proto::services::key::Key::Ed25519(vec![3;32]))}.encode_to_vec())}),
        json!({"_type":"ProtobufEncoded","key":hex(&hiero_sdk_proto::services::Key{key:Some(hiero_sdk_proto::services::key::Key::EcdsaSecp256k1([vec![2],vec![4;32]].concat()))}.encode_to_vec())}),
    ] {
        let mut value = original.clone();
        value["submit_key"] = key;
        assert!(validate_hcs1_topic(&serde_json::to_vec(&value).unwrap(), &reference).is_ok());
    }
    for (field, replacement) in [
        ("admin_key", json!({"_type":"ED25519","key":hex(&[3;32])})),
        ("deleted", json!(true)),
        ("deleted", Value::Null),
        ("topic_id", json!("0.0.778")),
        ("memo", json!("not-a-file-memo")),
        ("submit_key", Value::Null),
        (
            "submit_key",
            json!({"_type":"ED25519","key":format!("+{}","a".repeat(63))}),
        ),
        (
            "submit_key",
            json!({"_type":"ECDSA_SECP256K1","key":hex(&[4;33])}),
        ),
        (
            "submit_key",
            json!({"_type":"ProtobufEncoded","key":"122003"}),
        ),
        ("submit_key", json!({"_type":"unknown","key":hex(&[3;32])})),
    ] {
        let mut changed = original.clone();
        changed[field] = replacement;
        assert!(validate_hcs1_topic(&serde_json::to_vec(&changed).unwrap(), &reference).is_err());
    }
    for field in ["admin_key", "deleted", "submit_key", "memo", "topic_id"] {
        let mut value = original.clone();
        value.as_object_mut().unwrap().remove(field);
        assert!(validate_hcs1_topic(&serde_json::to_vec(&value).unwrap(), &reference).is_err());
    }
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ark30-hcs1-{}",
            hex(&ark30_crypto::random_array::<16>().unwrap())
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
fn server(script: Vec<(String, Vec<u8>)>) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        for (prefix, body) in script {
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
                    Err(e) => panic!("fixture accept {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = vec![];
            while !request.windows(4).any(|p| p == b"\r\n\r\n") {
                let mut bytes = [0; 1024];
                let n = stream.read(&mut bytes).unwrap();
                assert!(n > 0 && request.len() + n <= 8192);
                request.extend_from_slice(&bytes[..n]);
            }
            assert!(String::from_utf8_lossy(&request).starts_with(&prefix));
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            stream.write_all(&body).unwrap();
        }
    });
    (origin, handle)
}
fn page(
    prepared: &Hcs1Encoding,
    topic: &str,
    start: usize,
    end: usize,
    next: Option<&str>,
) -> Value {
    let mut contents = prepared.messages().to_vec();
    contents.reverse();
    let messages=contents[start..end].iter().enumerate().map(|(i,content)|{let sequence=start+i+1;json!({"topic_id":topic,"sequence_number":sequence,"consensus_timestamp":format!("{NOW}.{sequence:09}"),"payer_account_id":"0.0.2","message":STANDARD.encode(content),"running_hash":STANDARD.encode([1;48]),"running_hash_version":3})}).collect::<Vec<_>>();
    json!({"messages":messages,"links":{"next":next}})
}
fn config(origin: &str) -> NetworkConfig {
    let mut input = NetworkConfigInput::local("0.0.2".parse().unwrap());
    input.mirror_endpoint = origin.into();
    input.timeout = Duration::from_secs(2);
    NetworkConfig::new(input).unwrap()
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
#[test]
fn actual_http_overflow_cache_replays_every_profile_from_independently_pinned_root() {
    let manifest = corpus();
    let cases = manifest["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["expected"] == "valid")
        .collect::<Vec<_>>();
    let fixtures = cases
        .iter()
        .map(|case| fixture_case(case))
        .collect::<Vec<_>>();
    let prepared = fixtures
        .iter()
        .map(|(artifact, verified)| Hcs1Encoding::authorization(artifact, verified).unwrap())
        .collect::<Vec<_>>();
    let mut script = vec![];
    for (index, prepared) in prepared.iter().enumerate() {
        let topic = format!("0.0.{}", 777 + index);
        let split = prepared.messages().len() / 2;
        let next = format!(
            "/api/v1/topics/{topic}/messages?order=asc&limit=100&sequencenumber=gt:{split}"
        );
        script.push((
            format!("GET /api/v1/topics/{topic} "),
            serde_json::to_vec(&details(prepared, &topic)).unwrap(),
        ));
        script.push((
            format!("GET /api/v1/topics/{topic}/messages?"),
            serde_json::to_vec(&page(prepared, &topic, 0, split, Some(&next))).unwrap(),
        ));
        script.push((
            format!("GET /api/v1/topics/{topic}/messages?"),
            serde_json::to_vec(&page(
                prepared,
                &topic,
                split,
                prepared.messages().len(),
                None,
            ))
            .unwrap(),
        ));
    }
    let (origin, handle) = server(script);
    let scratch = Scratch::new();
    let store = Arc::new(LocalArtifactStore::open(&scratch.0).unwrap());
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let reader = Hcs1Reader::new(config(&origin), pool.clone()).unwrap();
        for (index, (prepared, (artifact, verified))) in prepared.iter().zip(&fixtures).enumerate()
        {
            let reference = prepared.reference(format!("0.0.{}", 777 + index).parse().unwrap());
            reader
                .cache_authorization(&reference, artifact.receipt(), store.clone())
                .await
                .unwrap();
            let local = artifact
                .reference(
                    verified,
                    &format!("ark30:local:sha3-512:{}", hex(reference.hash())),
                )
                .unwrap();
            assert_eq!(
                store.fetch(verified, &local).unwrap(),
                artifact.encode().unwrap()
            );
        }
        pool.close();
    });
    handle.join().unwrap();
    let policy = ArkPolicy::decode(&unhex(
        manifest["bootstrap"]["policy_hex"].as_str().unwrap(),
    ))
    .unwrap();
    let scope = ChainScope::new("hedera:local", "0.0.111").unwrap();
    let mut replay = CanonicalReplay::new(
        scope.clone(),
        policy,
        state(&manifest["bootstrap"]["state"]),
        Arc::new(RustCryptoProvider::new()),
        ReplayLimits::default(),
    )
    .unwrap();
    for (index, (artifact, _)) in fixtures.iter().enumerate() {
        let sequence = index as u64 + 1;
        replay
            .observe(
                &TopicMessage {
                    scope: scope.clone(),
                    topic_sequence: sequence,
                    consensus_time: ConsensusTime {
                        seconds: NOW,
                        nanos: sequence as u32,
                    },
                    transaction_id: format!("owned-fixture-{sequence}"),
                    message: artifact.receipt().encode().unwrap(),
                },
                store.as_ref(),
            )
            .unwrap();
    }
    assert_eq!(replay.accepted_anchors().count(), 5);
    assert_eq!(replay.states().count(), 3);
}
#[test]
fn failed_public_retrieval_never_caches_partial_artifacts_or_follows_an_escaping_page() {
    let (artifact, verified) = root_fixture();
    let prepared = Hcs1Encoding::authorization(&artifact, &verified).unwrap();
    let reference = prepared.reference("0.0.777".parse().unwrap());
    for case in 0..5 {
        let mut metadata = details(&prepared, "0.0.777");
        let mut body = page(&prepared, "0.0.777", 0, prepared.messages().len(), None);
        match case {
            0 => metadata["admin_key"] = json!({"_type":"ED25519","key":hex(&[3;32])}),
            1 => body["messages"][0]["sequence_number"] = json!(2),
            2 => body["messages"][0]["topic_id"] = json!("0.0.778"),
            3 => body["messages"][0]["chunk_info"] = json!({}),
            4 => body["links"]["next"] = json!("/api/v1/accounts?order=asc"),
            _ => unreachable!(),
        }
        let mut script = vec![(
            "GET /api/v1/topics/0.0.777 ".into(),
            serde_json::to_vec(&metadata).unwrap(),
        )];
        if case != 0 {
            script.push((
                "GET /api/v1/topics/0.0.777/messages?".into(),
                serde_json::to_vec(&body).unwrap(),
            ));
        }
        let (origin, handle) = server(script);
        let scratch = Scratch::new();
        let store = Arc::new(LocalArtifactStore::open(&scratch.0).unwrap());
        runtime().block_on(async {
            let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
            let reader = Hcs1Reader::new(config(&origin), pool.clone()).unwrap();
            assert!(
                reader
                    .cache_authorization(&reference, artifact.receipt(), store.clone())
                    .await
                    .is_err()
            );
            pool.close();
        });
        handle.join().unwrap();
        assert!(store.resolve_receipt(artifact.receipt()).is_err());
        assert_eq!(std::fs::read_dir(&scratch.0).unwrap().count(), 0);
    }
}

#[test]
fn public_native_records_retrieve_exact_original_sdk_bytes_without_the_operator_key() {
    let (artifact, verified) = root_fixture();
    for key in [
        hiero_sdk::PrivateKey::generate_ed25519(),
        hiero_sdk::PrivateKey::generate_ecdsa(),
    ] {
        let directory = Scratch::new();
        let store = LocalNativeStore::open(&directory.0).unwrap();
        let selected = HederaConfig::new(ConfigInput::local(
            "0.0.111".parse().unwrap(),
            "0.0.2".parse().unwrap(),
        ))
        .unwrap();
        let sender = NativeTransactions::new(selected, key);
        let plan = sender.prepare_anchor(&verified, NOW).unwrap();
        let reference = artifact
            .reference(&verified, "fixture:public-hcs1-input")
            .unwrap();
        let native = sender
            .build_anchor(&verified, &reference, &plan, NOW)
            .unwrap();
        store.put(&native).unwrap();
        let saved = store.get(&plan).unwrap().unwrap();
        let prepared = Hcs1Encoding::native_record(&saved).unwrap();
        drop(sender);
        let pin = prepared.reference("0.0.777".parse().unwrap());
        let (origin, handle) = server(vec![
            (
                "GET /api/v1/topics/0.0.777 ".into(),
                serde_json::to_vec(&details(&prepared, "0.0.777")).unwrap(),
            ),
            (
                "GET /api/v1/topics/0.0.777/messages?".into(),
                serde_json::to_vec(&page(
                    &prepared,
                    "0.0.777",
                    0,
                    prepared.messages().len(),
                    None,
                ))
                .unwrap(),
            ),
        ]);
        runtime().block_on(async {
            let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
            let reader = Hcs1Reader::new(config(&origin), pool.clone()).unwrap();
            let bytes = reader.read(&pin).await.unwrap();
            let fetched = pool
                .run(move || Ok(SavedNativeTransaction::decode(&bytes)))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(fetched.plan(), saved.plan());
            assert_eq!(fetched.bytes(), saved.bytes());
            assert_eq!(fetched.native_hash(), saved.native_hash());
            assert_eq!(fetched.kind(), saved.kind());
            pool.close();
        });
        handle.join().unwrap();
    }
}

#[test]
fn stalled_fetch_has_a_deadline_rejects_parallel_admission_and_releases_its_permit() {
    let (artifact, verified) = root_fixture();
    let prepared = Hcs1Encoding::authorization(&artifact, &verified).unwrap();
    let pin = prepared.reference("0.0.777".parse().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (accepted, arrival) = tokio::sync::oneshot::channel();
    let (checked, ready) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let accept = || {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("fixture accept {e}"),
                }
            }
        };
        let stalled = accept();
        accepted.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(5)).unwrap();
        // The rejected concurrent fetch must not have opened another connection.
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        drop(stalled);
        checked.send(()).unwrap();
        let mut retry = accept();
        retry.set_nonblocking(false).unwrap();
        retry
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = vec![];
        while !request.windows(4).any(|p| p == b"\r\n\r\n") {
            let mut buffer = [0; 1024];
            let count = retry.read(&mut buffer).unwrap();
            assert!(count > 0 && request.len() + count <= 8192);
            request.extend_from_slice(&buffer[..count]);
        }
        assert!(String::from_utf8_lossy(&request).starts_with("GET /api/v1/topics/0.0.777 "));
        retry
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    runtime().block_on(async {
        let mut input = NetworkConfigInput::local("0.0.2".parse().unwrap());
        input.mirror_endpoint = origin;
        input.timeout = Duration::from_secs(1);
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let reader = Arc::new(Hcs1Reader::new(NetworkConfig::new(input).unwrap(), pool).unwrap());
        let first_reader = reader.clone();
        let first_pin = pin.clone();
        let started = Instant::now();
        let first = tokio::spawn(async move { first_reader.read(&first_pin).await });
        tokio::time::timeout(Duration::from_secs(3), arrival)
            .await
            .unwrap()
            .unwrap();
        let parallel = Instant::now();
        assert!(matches!(reader.read(&pin).await, Err(Error::Unavailable)));
        assert!(parallel.elapsed() < Duration::from_millis(250));
        assert!(first.await.unwrap().is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
        release.send(()).unwrap();
        ready.await.unwrap();
        assert!(matches!(reader.read(&pin).await, Err(Error::Unavailable)));
    });
    handle.join().unwrap();
}

fn file_native_config() -> NetworkConfig {
    NetworkConfig::new(NetworkConfigInput::local("0.0.2".parse().unwrap())).unwrap()
}
fn file_encoding() -> Hcs1Encoding {
    let (artifact, verified) = root_fixture();
    Hcs1Encoding::authorization(&artifact, &verified).unwrap()
}
#[test]
fn file_topic_native_body_is_bound_to_original_content_and_total_fee_for_both_algorithms() {
    for key in [
        hiero_sdk::PrivateKey::generate_ed25519(),
        hiero_sdk::PrivateKey::generate_ecdsa(),
    ] {
        let expected_key = key.public_key().to_bytes_raw();
        let sender = Hcs1Provisioner::new(file_native_config(), key);
        let encoding = file_encoding();
        let hash = *encoding.hash();
        let memo = encoding.memo().to_owned();
        let prepared = sender.prepare(encoding, NOW).unwrap();
        let review = prepared.inspect().unwrap();
        assert_eq!(review.file_hash, hash);
        assert_eq!(review.native.topic_memo, memo);
        assert_eq!(review.native.submit_key, expected_key);
        assert!(!review.native.admin_key_present);
        assert_eq!(review.native.auto_renew_period_seconds, TOPIC_RENEW_SECONDS);
        assert_eq!(
            review.maximum_total_fee_tinybars,
            100_000_000 * (review.chunk_count as u64 + 1)
        );
        let saved = prepared.public_record();
        let bytes = saved.encode().unwrap();
        assert!(bytes.len() <= 64 * 1024);
        let decoded = SavedHcs1Creation::decode(&bytes, saved.messages().to_vec()).unwrap();
        assert_eq!(decoded.native().bytes(), saved.native().bytes());
        assert_eq!(decoded.file_hash(), &hash);
        assert!(SavedTopicCreation::decode(&saved.native().encode().unwrap()).is_err());
        let mut changed = saved.messages().to_vec();
        changed[0][0] ^= 1;
        assert!(SavedHcs1Creation::decode(&bytes, changed).is_err());
        let list = hiero_sdk_proto::sdk::TransactionList::decode(saved.native().bytes()).unwrap();
        let signed = hiero_sdk_proto::services::SignedTransaction::decode(
            list.transaction_list[0].signed_transaction_bytes.as_slice(),
        )
        .unwrap();
        let body = hiero_sdk_proto::services::TransactionBody::decode(signed.body_bytes.as_slice())
            .unwrap();
        let hiero_sdk_proto::services::transaction_body::Data::ConsensusCreateTopic(topic) =
            body.data.unwrap()
        else {
            panic!("wrong native kind");
        };
        assert_eq!(topic.memo, memo);
        assert!(topic.admin_key.is_none() && topic.custom_fees.is_empty());
        let directory = Scratch::new();
        let store = Arc::new(LocalHcs1CreationStore::open(&directory.0).unwrap());
        store.save(&prepared).unwrap();
        let original_id = saved.native().plan().transaction_id().to_owned();
        runtime().block_on(async {
            let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
            let restored = sender
                .restore(store.clone(), hash, &pool)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                restored.public_record().native().plan().transaction_id(),
                original_id
            );
            assert_eq!(restored.public_record().messages(), saved.messages());
            pool.close();
        });
        // A new initial preparation cannot replace the persisted original ID.
        let replacement = sender.prepare(file_encoding(), NOW + 1).unwrap();
        assert!(store.save(&replacement).is_err());
        assert_eq!(
            store
                .load(sender.config(), &hash)
                .unwrap()
                .unwrap()
                .native()
                .plan()
                .transaction_id(),
            original_id
        );
    }
}
#[test]
fn all_file_payload_and_manifest_durability_failures_reopen_without_a_partial_manifest() {
    let sender = Hcs1Provisioner::new(
        file_native_config(),
        hiero_sdk::PrivateKey::generate_ed25519(),
    );
    let prepared = Arc::new(sender.prepare(file_encoding(), NOW).unwrap());
    let hash = *prepared.public_record().file_hash();
    let steps = [
        PublicPersistStep::BeforeWrite,
        PublicPersistStep::AfterWrite,
        PublicPersistStep::AfterFileSync,
        PublicPersistStep::AfterInstall,
        PublicPersistStep::AfterDirectorySync,
    ];
    let payloads = (0..prepared.public_record().messages().len())
        .flat_map(|index| steps.map(|step| Hcs1CreationPersistStep::Payload { index, step }));
    let manifest = steps.map(Hcs1CreationPersistStep::Manifest);
    for failure in payloads.chain(manifest) {
        let directory = Scratch::new();
        let store = LocalHcs1CreationStore::open(&directory.0).unwrap();
        assert!(
            store
                .save_with_fault(&prepared, &mut |at| at == failure)
                .is_err()
        );
        drop(store);
        let reopened = Arc::new(LocalHcs1CreationStore::open(&directory.0).unwrap());
        if let Some(saved) = reopened.load(sender.config(), &hash).unwrap() {
            assert_eq!(saved.messages(), prepared.public_record().messages());
            assert_eq!(
                saved.native().bytes(),
                prepared.public_record().native().bytes()
            );
        }
        reopened.save(&prepared).unwrap();
        let saved = reopened.load(sender.config(), &hash).unwrap().unwrap();
        assert_eq!(saved.messages(), prepared.public_record().messages());
    }
    let directory = Scratch::new();
    let store = Arc::new(LocalHcs1CreationStore::open(&directory.0).unwrap());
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
    assert_eq!(
        store
            .load(sender.config(), &hash)
            .unwrap()
            .unwrap()
            .native()
            .bytes(),
        prepared.public_record().native().bytes()
    );
}
struct FailedFileStore;
impl Hcs1CreationStore for FailedFileStore {
    fn save(&self, _: &PreparedHcs1Creation) -> Result<(), Error> {
        Err(Error::Unavailable)
    }
    fn load(&self, _: &NetworkConfig, _: &[u8; 64]) -> Result<Option<SavedHcs1Creation>, Error> {
        Ok(None)
    }
}
struct ForgedFileStore(SavedHcs1Creation);
impl Hcs1CreationStore for ForgedFileStore {
    fn save(&self, _: &PreparedHcs1Creation) -> Result<(), Error> {
        panic!("a forged native signature must not acquire a save/send capability");
    }
    fn load(&self, _: &NetworkConfig, _: &[u8; 64]) -> Result<Option<SavedHcs1Creation>, Error> {
        Ok(Some(self.0.clone()))
    }
}
#[test]
#[allow(deprecated)]
fn public_file_record_signature_forgery_cannot_restore_a_native_sending_capability() {
    use ark30_codec::Value as Cbor;
    use hiero_sdk_proto::{sdk, services};
    use sha2_native::Sha384;
    let sender = Hcs1Provisioner::new(
        file_native_config(),
        hiero_sdk::PrivateKey::generate_ed25519(),
    );
    let prepared = sender.prepare(file_encoding(), NOW).unwrap();
    let saved = prepared.public_record();
    let Cbor::Map(mut outer) = ark30_codec::decode(&saved.encode().unwrap()).unwrap() else {
        panic!();
    };
    let Cbor::Bytes(native_record) = &outer[4].1 else {
        panic!();
    };
    let Cbor::Map(mut native) = ark30_codec::decode(native_record).unwrap() else {
        panic!();
    };
    let Cbor::Bytes(original) = &native[3].1 else {
        panic!();
    };
    let mut list = sdk::TransactionList::decode(original.as_slice()).unwrap();
    let transaction = &mut list.transaction_list[0];
    let mut signed =
        services::SignedTransaction::decode(transaction.signed_transaction_bytes.as_slice())
            .unwrap();
    let Some(services::signature_pair::Signature::Ed25519(signature)) =
        &mut signed.sig_map.as_mut().unwrap().sig_pair[0].signature
    else {
        panic!();
    };
    signature[0] ^= 1;
    transaction.signed_transaction_bytes = signed.encode_to_vec();
    if transaction.sig_map.is_some() {
        transaction.sig_map = signed.sig_map;
    }
    native[4].1 = Cbor::Bytes(Sha384::digest(&transaction.signed_transaction_bytes).to_vec());
    native[3].1 = Cbor::Bytes(list.encode_to_vec());
    outer[4].1 = Cbor::Bytes(ark30_codec::encode(&Cbor::Map(native)).unwrap());
    let bytes = ark30_codec::encode(&Cbor::Map(outer)).unwrap();
    // Public parsing checks structure/hash/links, not native signing authority.
    let forged = SavedHcs1Creation::decode(&bytes, saved.messages().to_vec()).unwrap();
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let mut wrong_hash = *saved.file_hash();
        wrong_hash[0] ^= 1;
        assert!(matches!(
            sender
                .restore(Arc::new(ForgedFileStore(saved.clone())), wrong_hash, &pool)
                .await,
            Err(Error::BindingMismatch)
        ));
        assert!(matches!(
            sender
                .restore(Arc::new(ForgedFileStore(forged)), *saved.file_hash(), &pool)
                .await,
            Err(Error::BindingMismatch)
        ));
        pool.close();
    });
}
#[test]
fn failed_file_storage_prevents_both_mirror_and_consensus_requests() {
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    let mirror = TcpListener::bind("127.0.0.1:0").unwrap();
    for listener in [&consensus, &mirror] {
        listener.set_nonblocking(true).unwrap();
    }
    let mut input = NetworkConfigInput::local("0.0.2".parse().unwrap());
    input.consensus_endpoint = consensus.local_addr().unwrap().to_string();
    input.mirror_endpoint = format!("http://{}", mirror.local_addr().unwrap());
    let sender = Hcs1Provisioner::new(
        NetworkConfig::new(input).unwrap(),
        hiero_sdk::PrivateKey::generate_ed25519(),
    );
    let prepared = sender.prepare(file_encoding(), NOW).unwrap();
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        assert!(matches!(
            sender
                .submit(prepared, Arc::new(FailedFileStore), &pool, NOW)
                .await,
            Err(Error::Unavailable)
        ));
        pool.close();
    });
    for listener in [&consensus, &mirror] {
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
fn file_creation_record(saved: &SavedHcs1Creation) -> MirrorTransaction {
    let id: hiero_sdk::TransactionId = saved.native().plan().transaction_id().parse().unwrap();
    MirrorTransaction {
        transaction_id: id.to_string(),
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
        native_hash: *saved.native().native_hash(),
        memo: vec![],
        entity: Some("0.0.777".parse().unwrap()),
        raw_bytes: Some(saved.native().bytes().to_vec()),
    }
}
#[test]
fn file_creation_observation_checks_original_body_and_does_not_accept_an_authorization_topic() {
    let sender = Hcs1Provisioner::new(
        file_native_config(),
        hiero_sdk::PrivateKey::generate_ed25519(),
    );
    let prepared = sender.prepare(file_encoding(), NOW).unwrap();
    let saved = prepared.public_record();
    let original = file_creation_record(saved);
    assert_eq!(
        observe_hcs1_creation(sender.config(), saved, &original)
            .unwrap()
            .topic,
        Some("0.0.777".parse().unwrap())
    );
    assert!(observe_topic_creation(sender.config(), saved.native(), &original).is_err());
    for variant in 0..8 {
        let mut changed = original.clone();
        match variant {
            0 => changed.native_hash[0] ^= 1,
            1 => changed.kind = "CONSENSUSSUBMITMESSAGE".into(),
            2 => changed.entity = None,
            3 => changed.payer = "0.0.9".parse().unwrap(),
            4 => changed.node = "0.0.9".parse().unwrap(),
            5 => changed.maximum_fee += 1,
            6 => changed.time.seconds += 121,
            _ => changed.raw_bytes.as_mut().unwrap()[0] ^= 1,
        }
        assert!(observe_hcs1_creation(sender.config(), saved, &changed).is_err());
    }
    let mut failed = original;
    failed.status = ExecutionStatus::Failed("INVALID_SIGNATURE".into());
    failed.entity = None;
    assert_eq!(
        observe_hcs1_creation(sender.config(), saved, &failed)
            .unwrap()
            .topic,
        None
    );
}
#[test]
fn historical_file_creation_recovers_keylessly_and_expired_absence_never_regenerates_or_sends() {
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut input = NetworkConfigInput::local("0.0.2".parse().unwrap());
    input.consensus_endpoint = consensus.local_addr().unwrap().to_string();
    input.mirror_endpoint = format!("http://{}", listener.local_addr().unwrap());
    let selected = NetworkConfig::new(input).unwrap();
    let sender = Hcs1Provisioner::new(selected.clone(), hiero_sdk::PrivateKey::generate_ed25519());
    let prepared = sender.prepare(file_encoding(), NOW).unwrap();
    let hash = *prepared.public_record().file_hash();
    let id: hiero_sdk::TransactionId = prepared
        .public_record()
        .native()
        .plan()
        .transaction_id()
        .parse()
        .unwrap();
    let original_id = id.to_string();
    let body = serde_json::to_vec(&json!({"transactions":[{
        "transaction_id":format!("{}-{}-{:09}",id.account_id,id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),
        "node":"0.0.3","name":"CONSENSUSCREATETOPIC","scheduled":false,"nonce":0,"parent_consensus_timestamp":null,
        "consensus_timestamp":format!("{NOW}.000000001"),"valid_start_timestamp":format!("{}.{:09}",id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),
        "valid_duration_seconds":"120","max_fee":"100000000","charged_tx_fee":1000,"result":"SUCCESS",
        "transaction_hash":STANDARD.encode(prepared.public_record().native().native_hash()),"memo_base64":null,
        "bytes":STANDARD.encode(prepared.public_record().native().bytes()),"entity_id":"0.0.777"}]})).unwrap();
    let directory = Scratch::new();
    let store = Arc::new(LocalHcs1CreationStore::open(&directory.0).unwrap());
    let server_store = store.clone();
    let server_config = selected.clone();
    let handle = std::thread::spawn(move || {
        for index in 0..3 {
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
                    Err(e) => panic!("fixture accept {e}"),
                }
            };
            // The first network request must already have complete durable bytes.
            assert!(server_store.load(&server_config, &hash).unwrap().is_some());
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = vec![];
            while !request.windows(4).any(|p| p == b"\r\n\r\n") {
                let mut buffer = [0; 1024];
                let count = stream.read(&mut buffer).unwrap();
                assert!(count > 0 && request.len() + count <= 8192);
                request.extend_from_slice(&buffer[..count]);
            }
            assert!(
                String::from_utf8_lossy(&request).starts_with("GET /api/v1/transactions/0.0.2-")
            );
            if index == 1 {
                stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
            } else {
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
            }
        }
    });
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let observed = sender
            .submit(prepared, store.clone(), &pool, NOW + 200)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed.topic, Some("0.0.777".parse().unwrap()));
        let restored = sender
            .restore(store.clone(), hash, &pool)
            .await
            .unwrap()
            .unwrap();
        assert!(
            sender
                .submit(restored, store.clone(), &pool, NOW + 200)
                .await
                .is_err()
        );
        let saved = store.load(&selected, &hash).unwrap().unwrap();
        assert_eq!(saved.native().plan().transaction_id(), original_id);
        drop(sender);
        let observed = query_hcs1_creation(&selected, saved, &pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed.transaction_id, original_id);
        pool.close();
    });
    handle.join().unwrap();
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

struct UploadServer {
    origin: String,
    routes: Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>>,
    requests: Arc<std::sync::atomic::AtomicUsize>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}
impl UploadServer {
    fn new() -> Self {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let routes = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::<
            String,
            Vec<u8>,
        >::new()));
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let entries = routes.clone();
        let counter = requests.clone();
        let stopping = stop.clone();
        let handle = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                let mut stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => panic!("fixture accept {e}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = vec![];
                while !request.windows(4).any(|p| p == b"\r\n\r\n") {
                    let mut bytes = [0; 1024];
                    let n = stream.read(&mut bytes).unwrap();
                    assert!(n > 0 && request.len() + n <= 8192);
                    request.extend_from_slice(&bytes[..n]);
                }
                let request = std::str::from_utf8(&request).unwrap();
                assert!(request.starts_with("GET "));
                let path = request.split_whitespace().nth(1).unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                let body = entries.lock().unwrap().get(path).cloned();
                if let Some(body) = body {
                    write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
                    stream.write_all(&body).unwrap();
                } else {
                    stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                }
            }
        });
        Self {
            origin,
            routes,
            requests,
            stop,
            handle: Some(handle),
        }
    }
    fn put(&self, path: String, json: Value) {
        self.routes
            .lock()
            .unwrap()
            .insert(path, serde_json::to_vec(&json).unwrap());
    }
}
impl Drop for UploadServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        self.handle.take().unwrap().join().unwrap();
    }
}
fn transaction_path(id: &str) -> String {
    let id: hiero_sdk::TransactionId = id.parse().unwrap();
    format!(
        "/api/v1/transactions/{}-{}-{:09}",
        id.account_id,
        id.valid_start.unix_timestamp(),
        id.valid_start.nanosecond()
    )
}
fn upload_native_json(
    id: &str,
    hash: &[u8; 48],
    bytes: &[u8],
    kind: &str,
    seconds: i64,
    nanos: u32,
) -> Value {
    let id: hiero_sdk::TransactionId = id.parse().unwrap();
    json!({"transactions":[{"transaction_id":format!("{}-{}-{:09}",id.account_id,id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),"node":"0.0.3","name":kind,"scheduled":false,"nonce":0,"parent_consensus_timestamp":null,
        "consensus_timestamp":format!("{seconds}.{nanos:09}"),"valid_start_timestamp":format!("{}.{:09}",id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),"valid_duration_seconds":"120","max_fee":"100000000","charged_tx_fee":1000,"result":"SUCCESS","transaction_hash":STANDARD.encode(hash),"memo_base64":null,"bytes":STANDARD.encode(bytes),"entity_id":"0.0.777"}]})
}
fn upload_message(file: &SavedHcs1Creation, index: usize) -> Value {
    json!({"topic_id":"0.0.777","sequence_number":index+1,"consensus_timestamp":format!("{NOW}.{:09}",index+2),"payer_account_id":"0.0.2","message":STANDARD.encode(&file.messages()[index]),"running_hash":STANDARD.encode([1;48]),"running_hash_version":3})
}
fn upload_file(
    server: &UploadServer,
    consensus: &TcpListener,
    key: hiero_sdk::PrivateKey,
) -> (NetworkConfig, Arc<SavedHcs1Creation>) {
    let (artifact, verified) = fixture_case(&corpus()["cases"][3]);
    upload_encoding(
        server,
        consensus,
        key,
        Hcs1Encoding::authorization(&artifact, &verified).unwrap(),
    )
}
fn upload_encoding(
    server: &UploadServer,
    consensus: &TcpListener,
    key: hiero_sdk::PrivateKey,
    encoding: Hcs1Encoding,
) -> (NetworkConfig, Arc<SavedHcs1Creation>) {
    let mut input = NetworkConfigInput::local("0.0.2".parse().unwrap());
    input.mirror_endpoint = server.origin.clone();
    input.consensus_endpoint = consensus.local_addr().unwrap().to_string();
    let config = NetworkConfig::new(input).unwrap();
    let creator = Hcs1Provisioner::new(config.clone(), key);
    let prepared = creator.prepare(encoding, NOW).unwrap();
    let file = Arc::new(prepared.public_record().clone());
    server.put(
        transaction_path(file.native().plan().transaction_id()),
        upload_native_json(
            file.native().plan().transaction_id(),
            file.native().native_hash(),
            file.native().bytes(),
            "CONSENSUSCREATETOPIC",
            NOW,
            1,
        ),
    );
    let review = file.inspect().unwrap();
    server.put("/api/v1/topics/0.0.777".into(),json!({"topic_id":"0.0.777","deleted":false,"admin_key":null,"memo":file.memo(),"submit_key":{"_type":if review.native.submit_algorithm=="Ed25519" {"ED25519"} else {"ECDSA_SECP256K1"},"key":hex(&review.native.submit_key)}}));
    server.put("/api/v1/topics/0.0.777/messages?order=asc&limit=100".into(),json!({"messages":(0..file.messages().len()).map(|i|upload_message(&file,i)).collect::<Vec<_>>(),"links":{"next":null}}));
    (config, file)
}
fn expose_chunk(server: &UploadServer, file: &SavedHcs1Creation, saved: &SavedHcs1Chunk) {
    let index = saved.reservation().index();
    let id = saved.reservation().plan().transaction_id();
    server.put(
        transaction_path(id),
        upload_native_json(
            id,
            saved.native_hash(),
            saved.bytes(),
            "CONSENSUSSUBMITMESSAGE",
            NOW,
            (index + 2) as u32,
        ),
    );
    server.put(
        format!("/api/v1/topics/messages/{NOW}.{:09}", index + 2),
        upload_message(file, index),
    );
}
#[test]
fn complete_original_chunk_upload_retrieves_exact_pinned_file_and_recovers_keylessly_for_both_algorithms()
 {
    for key in [
        hiero_sdk::PrivateKey::generate_ed25519(),
        hiero_sdk::PrivateKey::generate_ecdsa(),
    ] {
        let server = UploadServer::new();
        let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
        consensus.set_nonblocking(true).unwrap();
        let (config, file) = upload_file(&server, &consensus, key.clone());
        assert!(file.messages().len() > 1);
        let directory = Scratch::new();
        let store = Arc::new(LocalHcs1UploadStore::open(&directory.0).unwrap());
        runtime().block_on(async {
            let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
            let uploader = Hcs1Uploader::new(config.clone(), key, pool.clone()).unwrap();
            let observer = Hcs1UploadObserver::new(config.clone(), pool.clone()).unwrap();
            assert!(
                observer
                    .verify(file.clone(), store.clone())
                    .await
                    .unwrap()
                    .is_none()
            );
            for index in 0..file.messages().len() {
                let prepared = uploader
                    .prepare_chunk(file.clone(), index, store.clone(), NOW)
                    .await
                    .unwrap();
                let saved = prepared.public_record();
                let reservation = saved.reservation();
                assert_eq!(
                    store
                        .reservation(reservation.binding(), index)
                        .unwrap()
                        .unwrap()
                        .plan()
                        .transaction_id(),
                    reservation.plan().transaction_id()
                );
                assert!(store.saved(reservation.binding(), index).unwrap().is_none());
                expose_chunk(&server, &file, saved);
                let original_id = reservation.plan().transaction_id().to_owned();
                // Historical original success prevents any second consensus send.
                let outcome = uploader
                    .submit_chunk(prepared, store.clone(), NOW + 200)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(outcome.transaction_id, original_id);
                assert_eq!(outcome.topic_sequence, Some(index as u64 + 1));
            }
            let published = observer
                .verify(file.clone(), store.clone())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(published.reference().hash(), file.file_hash());
            assert_eq!(published.reference().original_size(), file.original_size());
            assert_eq!(published.chunks().len(), file.messages().len());
            assert_eq!(
                published.observed_original_fee_tinybars(),
                1000 * (file.messages().len() as u64 + 1)
            );
            let first_path = transaction_path(&published.chunks()[0].transaction_id);
            let original_native = server
                .routes
                .lock()
                .unwrap()
                .get(&first_path)
                .unwrap()
                .clone();
            for variant in 0..7 {
                let mut changed: Value = serde_json::from_slice(&original_native).unwrap();
                let record = &mut changed["transactions"][0];
                match variant {
                    0 => record["transaction_hash"] = json!(STANDARD.encode([3; 48])),
                    1 => record["entity_id"] = json!("0.0.778"),
                    2 => record["valid_duration_seconds"] = json!("119"),
                    3 => record["max_fee"] = json!("100000001"),
                    4 => record["charged_tx_fee"] = json!(100000001),
                    5 => record["result"] = json!("INVALID_SIGNATURE"),
                    _ => record["consensus_timestamp"] = json!(format!("{NOW}.000000001")),
                }
                server.put(first_path.clone(), changed);
                assert!(observer.verify(file.clone(), store.clone()).await.is_err());
            }
            server
                .routes
                .lock()
                .unwrap()
                .insert(first_path.clone(), original_native);
            let message_path = format!("/api/v1/topics/messages/{NOW}.000000002");
            for variant in 0..4 {
                let mut changed = upload_message(&file, 0);
                match variant {
                    0 => changed["message"] = json!(STANDARD.encode([0; 8])),
                    1 => changed["topic_id"] = json!("0.0.778"),
                    2 => changed["payer_account_id"] = json!("0.0.9"),
                    _ => changed["chunk_info"] = json!({}),
                }
                server.put(message_path.clone(), changed);
                assert!(observer.verify(file.clone(), store.clone()).await.is_err());
            }
            server.put(message_path, upload_message(&file, 0));
            drop(uploader);
            let binding = store.binding(&config, file.file_hash()).unwrap().unwrap();
            let saved = store.saved(&binding, 0).unwrap().unwrap();
            assert!(
                query_hcs1_chunk(&config, file.clone(), saved, &pool)
                    .await
                    .unwrap()
                    .is_some()
            );
            // A hash-correct full file is insufficient when an original native outcome disappears.
            server.routes.lock().unwrap().remove(&transaction_path(
                published.chunks()[0].transaction_id.as_str(),
            ));
            assert!(
                observer
                    .verify(file.clone(), store.clone())
                    .await
                    .unwrap()
                    .is_none()
            );
            pool.close();
        });
        assert_eq!(
            consensus.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
#[test]
fn reserved_chunk_id_survives_missing_signed_bytes_expiry_and_later_chunks_have_new_windows() {
    let server = UploadServer::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let key = hiero_sdk::PrivateKey::generate_ed25519();
    let (config, file) = upload_file(&server, &consensus, key.clone());
    let directory = Scratch::new();
    let store = Arc::new(LocalHcs1UploadStore::open(&directory.0).unwrap());
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let uploader = Hcs1Uploader::new(config.clone(), key, pool.clone()).unwrap();
        let first = uploader
            .prepare_chunk(file.clone(), 0, store.clone(), NOW)
            .await
            .unwrap();
        let id = first
            .public_record()
            .reservation()
            .plan()
            .transaction_id()
            .to_owned();
        let bytes = first.public_record().bytes().to_vec();
        drop(first);
        // Reservation is durable even though approval/send and signed save never occurred.
        let restored = uploader
            .prepare_chunk(file.clone(), 0, store.clone(), NOW + 500)
            .await
            .unwrap();
        assert_eq!(
            restored
                .public_record()
                .reservation()
                .plan()
                .transaction_id(),
            id
        );
        assert_eq!(restored.public_record().bytes(), bytes);
        assert!(
            uploader
                .submit_chunk(restored, store.clone(), NOW + 500)
                .await
                .is_err()
        );
        let binding = store.binding(&config, file.file_hash()).unwrap().unwrap();
        assert_eq!(
            store
                .saved(&binding, 0)
                .unwrap()
                .unwrap()
                .reservation()
                .plan()
                .transaction_id(),
            id
        );
        let next = uploader
            .prepare_chunk(file.clone(), 1, store.clone(), NOW + 500)
            .await
            .unwrap();
        let later: hiero_sdk::TransactionId = next
            .public_record()
            .reservation()
            .plan()
            .transaction_id()
            .parse()
            .unwrap();
        assert_eq!(later.valid_start.unix_timestamp(), NOW + 495);
        pool.close();
    });
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
struct HeldSignedUploadStore {
    base: Arc<LocalHcs1UploadStore>,
    began: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    released: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}
impl Hcs1UploadStore for HeldSignedUploadStore {
    fn bind(&self, b: &Hcs1UploadBinding) -> Result<(), Error> {
        self.base.bind(b)
    }
    fn binding(&self, c: &NetworkConfig, h: &[u8; 64]) -> Result<Option<Hcs1UploadBinding>, Error> {
        self.base.binding(c, h)
    }
    fn reserve(&self, r: &Hcs1ChunkReservation) -> Result<(), Error> {
        self.base.reserve(r)
    }
    fn reservation(
        &self,
        b: &Hcs1UploadBinding,
        i: usize,
    ) -> Result<Option<Hcs1ChunkReservation>, Error> {
        self.base.reservation(b, i)
    }
    fn save(&self, p: &PreparedHcs1Chunk) -> Result<(), Error> {
        self.began.lock().unwrap().take().unwrap().send(()).unwrap();
        self.released
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
        self.base.save(p)
    }
    fn saved(&self, b: &Hcs1UploadBinding, i: usize) -> Result<Option<SavedHcs1Chunk>, Error> {
        self.base.saved(b, i)
    }
}
#[test]
fn cancelled_chunk_waiter_retains_owned_submission_and_admission_until_it_finishes() {
    let server = UploadServer::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let key = hiero_sdk::PrivateKey::generate_ed25519();
    let (config, file) = upload_file(&server, &consensus, key.clone());
    let directory = Scratch::new();
    let store = Arc::new(LocalHcs1UploadStore::open(&directory.0).unwrap());
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let uploader = Arc::new(Hcs1Uploader::new(config.clone(), key, pool.clone()).unwrap());
        let prepared = uploader
            .prepare_chunk(file.clone(), 0, store.clone(), NOW)
            .await
            .unwrap();
        let id = prepared
            .public_record()
            .reservation()
            .plan()
            .transaction_id()
            .to_owned();
        expose_chunk(&server, &file, prepared.public_record());
        let (began, arrival) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let held = Arc::new(HeldSignedUploadStore {
            base: store.clone(),
            began: std::sync::Mutex::new(Some(began)),
            released: std::sync::Mutex::new(released),
        });
        let worker = uploader.clone();
        let waiter =
            tokio::spawn(async move { worker.submit_chunk(prepared, held, NOW + 200).await });
        tokio::time::timeout(Duration::from_secs(3), arrival)
            .await
            .unwrap()
            .unwrap();
        waiter.abort();
        assert!(matches!(waiter.await, Err(e) if e.is_cancelled()));
        assert!(matches!(
            uploader
                .prepare_chunk(file.clone(), 1, store.clone(), NOW)
                .await,
            Err(Error::Unavailable)
        ));
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match uploader
                .prepare_chunk(file.clone(), 0, store.clone(), NOW + 500)
                .await
            {
                Ok(prepared) => {
                    assert_eq!(
                        prepared
                            .public_record()
                            .reservation()
                            .plan()
                            .transaction_id(),
                        id
                    );
                    break;
                }
                Err(Error::Unavailable) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(5)).await
                }
                Err(e) => panic!("owned upload did not finish: {e}"),
            }
        }
        let binding = store.binding(&config, file.file_hash()).unwrap().unwrap();
        assert_eq!(
            store
                .saved(&binding, 0)
                .unwrap()
                .unwrap()
                .reservation()
                .plan()
                .transaction_id(),
            id
        );
        pool.close();
    });
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

struct RejectSignedUploadStore(Arc<LocalHcs1UploadStore>);
impl Hcs1UploadStore for RejectSignedUploadStore {
    fn bind(&self, b: &Hcs1UploadBinding) -> Result<(), Error> {
        self.0.bind(b)
    }
    fn binding(&self, c: &NetworkConfig, h: &[u8; 64]) -> Result<Option<Hcs1UploadBinding>, Error> {
        self.0.binding(c, h)
    }
    fn reserve(&self, r: &Hcs1ChunkReservation) -> Result<(), Error> {
        self.0.reserve(r)
    }
    fn reservation(
        &self,
        b: &Hcs1UploadBinding,
        i: usize,
    ) -> Result<Option<Hcs1ChunkReservation>, Error> {
        self.0.reservation(b, i)
    }
    fn save(&self, _: &PreparedHcs1Chunk) -> Result<(), Error> {
        Err(Error::Unavailable)
    }
    fn saved(&self, b: &Hcs1UploadBinding, i: usize) -> Result<Option<SavedHcs1Chunk>, Error> {
        self.0.saved(b, i)
    }
}
#[test]
fn failed_signed_chunk_persistence_prevents_any_chunk_http_or_consensus_request() {
    let server = UploadServer::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let key = hiero_sdk::PrivateKey::generate_ed25519();
    let (config, file) = upload_file(&server, &consensus, key.clone());
    let directory = Scratch::new();
    let store = Arc::new(LocalHcs1UploadStore::open(&directory.0).unwrap());
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let uploader = Hcs1Uploader::new(config.clone(), key, pool.clone()).unwrap();
        let prepared = uploader
            .prepare_chunk(file.clone(), 0, store.clone(), NOW)
            .await
            .unwrap();
        let original = prepared
            .public_record()
            .reservation()
            .plan()
            .transaction_id()
            .to_owned();
        let requests = server.requests.load(std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            uploader
                .submit_chunk(
                    prepared,
                    Arc::new(RejectSignedUploadStore(store.clone())),
                    NOW
                )
                .await,
            Err(Error::Unavailable)
        ));
        assert_eq!(
            server.requests.load(std::sync::atomic::Ordering::SeqCst),
            requests
        );
        let retry = uploader
            .prepare_chunk(file.clone(), 0, store.clone(), NOW + 10)
            .await
            .unwrap();
        assert_eq!(
            retry.public_record().reservation().plan().transaction_id(),
            original
        );
        pool.close();
    });
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn upload_binding_claim_reservation_and_signed_durability_boundaries_reopen_only_original_records()
{
    let server = UploadServer::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let key = hiero_sdk::PrivateKey::generate_ed25519();
    let (config, file) = upload_file(&server, &consensus, key.clone());
    let initial = Scratch::new();
    let initial_store = Arc::new(LocalHcs1UploadStore::open(&initial.0).unwrap());
    let prepared = runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let uploader = Hcs1Uploader::new(config.clone(), key, pool.clone()).unwrap();
        uploader
            .prepare_chunk(file.clone(), 0, initial_store, NOW)
            .await
            .unwrap()
    });
    let r = prepared.public_record().reservation();
    let steps = [
        PublicPersistStep::BeforeWrite,
        PublicPersistStep::AfterWrite,
        PublicPersistStep::AfterFileSync,
        PublicPersistStep::AfterInstall,
        PublicPersistStep::AfterDirectorySync,
    ];
    for phase in 0..4 {
        for step in steps {
            let directory = Scratch::new();
            let store = LocalHcs1UploadStore::open(&directory.0).unwrap();
            let failure = match phase {
                0 => Hcs1UploadPersistStep::Binding(step),
                1 => Hcs1UploadPersistStep::IdClaim(step),
                2 => Hcs1UploadPersistStep::Reservation(step),
                _ => Hcs1UploadPersistStep::SignedRecord(step),
            };
            match phase {
                0 => assert!(
                    store
                        .bind_with_fault(r.binding(), &mut |at| at == failure)
                        .is_err()
                ),
                1 | 2 => {
                    store.bind(r.binding()).unwrap();
                    assert!(
                        store
                            .reserve_with_fault(r, &mut |at| at == failure)
                            .is_err()
                    );
                }
                _ => {
                    store.bind(r.binding()).unwrap();
                    store.reserve(r).unwrap();
                    assert!(
                        store
                            .save_with_fault(&prepared, &mut |at| at == failure)
                            .is_err()
                    );
                }
            }
            drop(store);
            let reopened = LocalHcs1UploadStore::open(&directory.0).unwrap();
            reopened.bind(r.binding()).unwrap();
            reopened.reserve(r).unwrap();
            reopened.save(&prepared).unwrap();
            assert_eq!(
                reopened.saved(r.binding(), 0).unwrap().unwrap().bytes(),
                prepared.public_record().bytes()
            );
        }
    }
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

// New publication tests use real SDK signatures and archived PQ signatures,
// with synthetic ledger outcomes served only by these owned loopback fixtures.
#[test]
fn announcement_independent_reservation_vector_matches_wire_and_immutable_storage_domains() {
    let bytes = unhex(include_str!(
        "../../../vectors/ark30/public-announcement-reservation-v1.hex"
    ));
    let r = PublicAnnouncementReservation::decode(&bytes).unwrap();
    assert_eq!(r.encode().unwrap(), bytes);
    assert_eq!(r.plan().transaction_id(), "0.0.2@1700000001.1");
    assert_eq!(r.catalogue_topic().to_string(), "0.0.222");
    assert_eq!(
        r.prerequisites_at(),
        ConsensusTime {
            seconds: NOW,
            nanos: 99
        }
    );
    let directory = Scratch::new();
    let store = LocalPublicAnnouncementStore::open(&directory.0).unwrap();
    store.reserve(&r).unwrap();
    let raw = PublicRecordStore::open(&directory.0).unwrap();
    for key in [
        include_str!("../../../vectors/ark30/public-announcement-key-v1.hex"),
        include_str!("../../../vectors/ark30/public-announcement-claim-key-v1.hex"),
    ] {
        assert_eq!(
            raw.get(&unhex(key).try_into().unwrap()).unwrap().unwrap(),
            bytes
        );
    }
    let mut changed = match ark30_codec::decode(&bytes).unwrap() {
        ark30_codec::Value::Map(f) => f,
        _ => unreachable!(),
    };
    changed[5].1 = ark30_codec::Value::Array(vec![
        ark30_codec::Value::Unsigned(NOW as u64),
        ark30_codec::Value::Unsigned(1_000_000_000),
    ]);
    assert!(
        PublicAnnouncementReservation::decode(
            &ark30_codec::encode(&ark30_codec::Value::Map(changed)).unwrap()
        )
        .is_err()
    );
}
async fn published_file(
    server: &UploadServer,
    config: &NetworkConfig,
    file: Arc<SavedHcs1Creation>,
    key: hiero_sdk::PrivateKey,
    pool: &BlockingPool,
) -> PublishedHcs1File {
    let directory = Scratch::new();
    let store = Arc::new(LocalHcs1UploadStore::open(&directory.0).unwrap());
    let uploader = Hcs1Uploader::new(config.clone(), key, pool.clone()).unwrap();
    for index in 0..file.messages().len() {
        let prepared = uploader
            .prepare_chunk(file.clone(), index, store.clone(), NOW)
            .await
            .unwrap();
        expose_chunk(server, &file, prepared.public_record());
        assert!(
            uploader
                .submit_chunk(prepared, store.clone(), NOW + 200)
                .await
                .unwrap()
                .is_some()
        );
    }
    Hcs1UploadObserver::new(config.clone(), pool.clone())
        .unwrap()
        .verify(file, store)
        .await
        .unwrap()
        .unwrap()
}
fn expose_catalogue_creation(server: &UploadServer, saved: &SavedCatalogueCreation) {
    let mut record = upload_native_json(
        saved.plan().transaction_id(),
        saved.native_hash(),
        saved.bytes(),
        "CONSENSUSCREATETOPIC",
        NOW,
        1,
    );
    record["transactions"][0]["entity_id"] = json!("0.0.222");
    server.put(transaction_path(saved.plan().transaction_id()), record);
    let review = saved.inspect().unwrap();
    server.put("/api/v1/topics/0.0.222".into(), json!({"topic_id":"0.0.222","deleted":false,"admin_key":null,"memo":PUBLIC_REFERENCE_MEMO,"submit_key":{"_type":if review.submit_algorithm=="Ed25519" {"ED25519"} else {"ECDSA_SECP256K1"},"key":hex(&review.submit_key)}}));
}
async fn created_catalogue(
    server: &UploadServer,
    config: &NetworkConfig,
    key: hiero_sdk::PrivateKey,
    pool: &BlockingPool,
) -> CreatedPublicCatalogue {
    let directory = Scratch::new();
    let store = Arc::new(LocalCatalogueCreationStore::open(&directory.0).unwrap());
    let sender = CatalogueProvisioner::new(config.clone(), key, pool.clone());
    let prepared = sender.prepare(store.clone(), NOW).await.unwrap();
    expose_catalogue_creation(server, prepared.public_record());
    sender
        .submit(prepared, store.clone(), NOW + 200)
        .await
        .unwrap()
        .unwrap();
    CreatedPublicCatalogue::observe(config.clone(), store.load(config).unwrap().unwrap(), pool)
        .await
        .unwrap()
        .unwrap()
}
fn expose_announcement(server: &UploadServer, saved: &SavedPublicAnnouncement) {
    let id = saved.reservation().plan().transaction_id();
    let mut native = upload_native_json(
        id,
        saved.native_hash(),
        saved.bytes(),
        "CONSENSUSSUBMITMESSAGE",
        NOW + 1,
        1,
    );
    native["transactions"][0]["entity_id"] = json!("0.0.222");
    let message = public_message(
        "0.0.222",
        1,
        NOW + 1,
        &saved.reservation().reference().encode().unwrap(),
    );
    server.put(transaction_path(id), native.clone());
    server.put(
        format!("/api/v1/topics/messages/{}.000000001", NOW + 1),
        message.clone(),
    );
    server.put(
        "/api/v1/topics/0.0.222/messages?order=asc&limit=100".into(),
        json!({"messages":[message],"links":{"next":null}}),
    );
    server.put(
        format!(
            "/api/v1/transactions?timestamp=eq%3A{}.000000001&limit=100&order=asc",
            NOW + 1
        ),
        native,
    );
}

#[test]
fn catalogue_original_creation_recovers_both_native_algorithms_and_all_durability_steps() {
    for key in [
        hiero_sdk::PrivateKey::generate_ed25519(),
        hiero_sdk::PrivateKey::generate_ecdsa(),
    ] {
        let server = UploadServer::new();
        let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
        consensus.set_nonblocking(true).unwrap();
        let (config, _) = upload_file(&server, &consensus, key.clone());
        runtime().block_on(async {
            let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
            let directory = Scratch::new();
            let store = Arc::new(LocalCatalogueCreationStore::open(&directory.0).unwrap());
            let sender = CatalogueProvisioner::new(config.clone(), key.clone(), pool.clone());
            let prepared = sender.prepare(store.clone(), NOW).await.unwrap();
            assert!(store.load(&config).unwrap().is_none());
            let saved = prepared.public_record().clone();
            let review = prepared.inspect().unwrap();
            assert_eq!(review.payer.to_string(), "0.0.2");
            assert_eq!(review.node.to_string(), "0.0.3");
            assert_eq!(review.maximum_fee_tinybars, 100_000_000);
            assert!(SavedTopicCreation::decode(&saved.encode().unwrap()).is_err());
            assert!(
                CreatedPublicCatalogue::observe(config.clone(), saved.clone(), &pool)
                    .await
                    .unwrap()
                    .is_none()
            );
            for step in [
                PublicPersistStep::BeforeWrite,
                PublicPersistStep::AfterWrite,
                PublicPersistStep::AfterFileSync,
                PublicPersistStep::AfterInstall,
                PublicPersistStep::AfterDirectorySync,
            ] {
                let fault_dir = Scratch::new();
                let failing = LocalCatalogueCreationStore::open(&fault_dir.0).unwrap();
                assert!(
                    failing
                        .save_with_fault(&prepared, &mut |at| at == step)
                        .is_err()
                );
                drop(failing);
                let reopened = LocalCatalogueCreationStore::open(&fault_dir.0).unwrap();
                reopened.save(&prepared).unwrap();
                assert_eq!(
                    reopened.load(&config).unwrap().unwrap().bytes(),
                    saved.bytes()
                );
            }
            store.save(&prepared).unwrap();
            let restored = sender.prepare(store.clone(), NOW + 200).await.unwrap();
            assert_eq!(restored.public_record().bytes(), saved.bytes());
            assert!(
                CatalogueProvisioner::new(
                    config.clone(),
                    hiero_sdk::PrivateKey::generate_ed25519(),
                    pool.clone()
                )
                .prepare(store.clone(), NOW)
                .await
                .is_err()
            );
            // An expired missing request is retained; no replacement SDK call.
            assert!(
                sender
                    .submit(restored, store.clone(), NOW + 200)
                    .await
                    .is_err()
            );
            assert_eq!(
                store
                    .load(&config)
                    .unwrap()
                    .unwrap()
                    .plan()
                    .transaction_id(),
                saved.plan().transaction_id()
            );
            expose_catalogue_creation(&server, &saved);
            let restored = sender.prepare(store.clone(), NOW + 200).await.unwrap();
            assert_eq!(
                sender
                    .submit(restored, store, NOW + 200)
                    .await
                    .unwrap()
                    .unwrap()
                    .topic,
                Some("0.0.222".parse().unwrap())
            );
            drop(sender);
            let created = CreatedPublicCatalogue::observe(config.clone(), saved.clone(), &pool)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(created.topic().to_string(), "0.0.222");
            let path = transaction_path(saved.plan().transaction_id());
            let mut forged: Value =
                serde_json::from_slice(&server.routes.lock().unwrap()[&path]).unwrap();
            forged["transactions"][0]["transaction_hash"] = json!(STANDARD.encode([0; 48]));
            server.put(path, forged);
            assert!(
                CreatedPublicCatalogue::observe(config.clone(), saved, &pool)
                    .await
                    .is_err()
            );
            pool.close();
        });
        assert_eq!(
            consensus.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn announcement_original_authorization_recovers_keylessly_and_rejects_native_message_mutations() {
    for key in [
        hiero_sdk::PrivateKey::generate_ed25519(),
        hiero_sdk::PrivateKey::generate_ecdsa(),
    ] {
        let server = UploadServer::new();
        let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
        consensus.set_nonblocking(true).unwrap();
        let (connection, file) = upload_file(&server, &consensus, key.clone());
        let config = connection
            .clone()
            .with_topic("0.0.111".parse().unwrap())
            .unwrap();
        runtime().block_on(async {
            let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
            let published =
                published_file(&server, &connection, file.clone(), key.clone(), &pool).await;
            assert_eq!(published.network(), Network::Local);
            assert_eq!(published.mirror_origin(), connection.mirror_origin());
            let catalogue = created_catalogue(&server, &connection, key.clone(), &pool).await;
            let publisher =
                PublicReferencePublisher::new(config.clone(), catalogue, key, pool.clone())
                    .unwrap();
            let directory = Scratch::new();
            let store = Arc::new(LocalPublicAnnouncementStore::open(&directory.0).unwrap());
            let (artifact, verified) = fixture_case(&corpus()["cases"][3]);
            let prepared = publisher
                .prepare_authorization(published, artifact, verified, store.clone(), NOW + 1)
                .await
                .unwrap();
            let saved = prepared.public_record().clone();
            let reservation = saved.reservation();
            assert_eq!(
                prepared.inspect().unwrap().maximum_fee_tinybars,
                100_000_000
            );
            assert!(
                store
                    .reservation(reservation.reference(), reservation.catalogue_topic())
                    .unwrap()
                    .unwrap()
                    == *reservation
            );
            assert!(store.saved(reservation).unwrap().is_none());
            assert_eq!(
                SavedPublicAnnouncement::decode(&saved.encode().unwrap())
                    .unwrap()
                    .bytes(),
                saved.bytes()
            );
            expose_announcement(&server, &saved);
            let observed = publisher
                .submit(prepared, store.clone(), NOW + 200)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(observed.topic_sequence, Some(1));
            assert_eq!(observed.fee_tinybars, 1000);
            assert_eq!(observed.transaction_id, reservation.plan().transaction_id());
            assert_eq!(
                store.saved(reservation).unwrap().unwrap().bytes(),
                saved.bytes()
            );
            // The emitted bytes are discoverable without seeding a reference cache.
            let catalogue = PublicFileCatalogue::new(
                &config,
                config
                    .connection()
                    .with_topic("0.0.222".parse().unwrap())
                    .unwrap(),
                pool.clone(),
            )
            .unwrap();
            assert_eq!(
                catalogue.references().await.unwrap(),
                vec![reservation.reference().clone()]
            );
            drop(publisher);
            assert_eq!(
                query_public_announcement(
                    &config,
                    reservation.catalogue_topic(),
                    saved.clone(),
                    &pool
                )
                .await
                .unwrap()
                .unwrap()
                .transaction_id,
                reservation.plan().transaction_id()
            );
            let path = transaction_path(reservation.plan().transaction_id());
            let native: Value =
                serde_json::from_slice(&server.routes.lock().unwrap()[&path]).unwrap();
            for (field, value) in [
                ("node", json!("0.0.4")),
                ("transaction_hash", json!(STANDARD.encode([0; 48]))),
                ("charged_tx_fee", json!(100_000_001)),
                ("entity_id", json!("0.0.333")),
                ("valid_duration_seconds", json!("119")),
                ("bytes", json!(STANDARD.encode([0; 8]))),
                ("consensus_timestamp", json!(format!("{NOW}.000000001"))),
            ] {
                let mut changed = native.clone();
                changed["transactions"][0][field] = value;
                server.put(path.clone(), changed);
                assert!(
                    query_public_announcement(
                        &config,
                        reservation.catalogue_topic(),
                        saved.clone(),
                        &pool
                    )
                    .await
                    .is_err(),
                    "accepted {field}"
                );
            }
            server.put(path, native);
            let message_path = format!("/api/v1/topics/messages/{}.000000001", NOW + 1);
            let message: Value =
                serde_json::from_slice(&server.routes.lock().unwrap()[&message_path]).unwrap();
            for (field, value) in [
                ("topic_id", json!("0.0.333")),
                ("payer_account_id", json!("0.0.4")),
                ("message", json!(STANDARD.encode([0; 4]))),
                (
                    "consensus_timestamp",
                    json!(format!("{}.000000002", NOW + 1)),
                ),
            ] {
                let mut changed = message.clone();
                changed[field] = value;
                server.put(message_path.clone(), changed);
                assert!(
                    query_public_announcement(
                        &config,
                        reservation.catalogue_topic(),
                        saved.clone(),
                        &pool
                    )
                    .await
                    .is_err(),
                    "accepted {field}"
                );
            }
            // Failed original outcomes return no sequence and require no HCS lookup.
            let mut failed: Value = serde_json::from_slice(
                &server.routes.lock().unwrap()
                    [&transaction_path(reservation.plan().transaction_id())],
            )
            .unwrap();
            failed["transactions"][0]["result"] = json!("INSUFFICIENT_TX_FEE");
            failed["transactions"][0]["entity_id"] = Value::Null;
            server.put(
                transaction_path(reservation.plan().transaction_id()),
                failed,
            );
            let requests = server.requests.load(std::sync::atomic::Ordering::SeqCst);
            let failure = query_public_announcement(
                &config,
                reservation.catalogue_topic(),
                saved.clone(),
                &pool,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                failure.status,
                ExecutionStatus::Failed("INSUFFICIENT_TX_FEE".into())
            );
            assert_eq!(failure.topic_sequence, None);
            assert_eq!(
                server.requests.load(std::sync::atomic::Ordering::SeqCst),
                requests + 1
            );
            pool.close();
        });
        assert_eq!(
            consensus.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn announcement_all_fifteen_durability_steps_reopen_exact_original_and_never_replace_ids() {
    let server = UploadServer::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let key = hiero_sdk::PrivateKey::generate_ed25519();
    let (connection, file) = upload_file(&server, &consensus, key.clone());
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let published =
            published_file(&server, &connection, file.clone(), key.clone(), &pool).await;
        let catalogue = created_catalogue(&server, &connection, key.clone(), &pool).await;
        let config = connection
            .clone()
            .with_topic("0.0.111".parse().unwrap())
            .unwrap();
        let publisher =
            PublicReferencePublisher::new(config.clone(), catalogue, key.clone(), pool.clone())
                .unwrap();
        let initial_dir = Scratch::new();
        let initial = Arc::new(LocalPublicAnnouncementStore::open(&initial_dir.0).unwrap());
        let (artifact, verified) = fixture_case(&corpus()["cases"][3]);
        let prepared = publisher
            .prepare_authorization(published, artifact, verified, initial.clone(), NOW + 1)
            .await
            .unwrap();
        let r = prepared.public_record().reservation();
        for phase in 0..3 {
            for step in [
                PublicPersistStep::BeforeWrite,
                PublicPersistStep::AfterWrite,
                PublicPersistStep::AfterFileSync,
                PublicPersistStep::AfterInstall,
                PublicPersistStep::AfterDirectorySync,
            ] {
                let directory = Scratch::new();
                let store = LocalPublicAnnouncementStore::open(&directory.0).unwrap();
                let failure = match phase {
                    0 => PublicAnnouncementPersistStep::IdClaim(step),
                    1 => PublicAnnouncementPersistStep::Reservation(step),
                    _ => PublicAnnouncementPersistStep::Signed(step),
                };
                if phase < 2 {
                    assert!(
                        store
                            .reserve_with_fault(r, &mut |at| at == failure)
                            .is_err()
                    );
                } else {
                    store.reserve(r).unwrap();
                    assert!(
                        store
                            .save_with_fault(&prepared, &mut |at| at == failure)
                            .is_err()
                    );
                }
                drop(store);
                let reopened = LocalPublicAnnouncementStore::open(&directory.0).unwrap();
                reopened.reserve(r).unwrap();
                reopened.save(&prepared).unwrap();
                assert_eq!(
                    reopened.saved(r).unwrap().unwrap().bytes(),
                    prepared.public_record().bytes()
                );
            }
        }
        // A durable reservation without signed bytes still reuses its expired ID.
        let published =
            published_file(&server, &connection, file.clone(), key.clone(), &pool).await;
        let (artifact, verified) = fixture_case(&corpus()["cases"][3]);
        let restored = publisher
            .prepare_authorization(published, artifact, verified, initial.clone(), NOW + 200)
            .await
            .unwrap();
        assert_eq!(
            restored.public_record().bytes(),
            prepared.public_record().bytes()
        );
        assert!(
            publisher
                .submit(restored, initial.clone(), NOW + 200)
                .await
                .is_err()
        );
        assert_eq!(
            initial.saved(r).unwrap().unwrap().bytes(),
            prepared.public_record().bytes()
        );
        // Same native ID cannot claim another catalogue, even in the same scope.
        let mut changed = match ark30_codec::decode(&r.encode().unwrap()).unwrap() {
            ark30_codec::Value::Map(f) => f,
            _ => unreachable!(),
        };
        changed[2].1 = ark30_codec::Value::Text("0.0.333".into());
        let changed = PublicAnnouncementReservation::decode(
            &ark30_codec::encode(&ark30_codec::Value::Map(changed)).unwrap(),
        )
        .unwrap();
        assert!(initial.reserve(&changed).is_err());
        pool.close();
    });
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn announcement_native_record_requires_exact_complete_file_and_preserves_original_plan() {
    for key in [
        hiero_sdk::PrivateKey::generate_ed25519(),
        hiero_sdk::PrivateKey::generate_ecdsa(),
    ] {
        let server = UploadServer::new();
        let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
        consensus.set_nonblocking(true).unwrap();
        let (connection, wrong_file) = upload_file(&server, &consensus, key.clone());
        let config = connection
            .clone()
            .with_topic("0.0.111".parse().unwrap())
            .unwrap();
        let (artifact, verified) = root_fixture();
        let native = NativeTransactions::new(config.clone(), key.clone());
        let plan = native.prepare_anchor(&verified, NOW).unwrap();
        let prepared_native = native
            .build_anchor(
                &verified,
                &artifact
                    .reference(&verified, "fixture:native-publication")
                    .unwrap(),
                &plan,
                NOW,
            )
            .unwrap();
        let native_dir = Scratch::new();
        let native_store = LocalNativeStore::open(&native_dir.0).unwrap();
        native_store.put(&prepared_native).unwrap();
        let record = native_store.get(&plan).unwrap().unwrap();
        runtime().block_on(async {
            let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
            let wrong = published_file(&server, &connection, wrong_file, key.clone(), &pool).await;
            let catalogue = created_catalogue(&server, &connection, key.clone(), &pool).await;
            let publisher =
                PublicReferencePublisher::new(config.clone(), catalogue, key.clone(), pool.clone())
                    .unwrap();
            let directory = Scratch::new();
            let store = Arc::new(LocalPublicAnnouncementStore::open(&directory.0).unwrap());
            let requests = server.requests.load(std::sync::atomic::Ordering::SeqCst);
            assert!(
                publisher
                    .prepare_native(
                        wrong,
                        native_store.get(&plan).unwrap().unwrap(),
                        store.clone(),
                        NOW + 1
                    )
                    .await
                    .is_err()
            );
            assert_eq!(
                server.requests.load(std::sync::atomic::Ordering::SeqCst),
                requests
            );
            let (_, file) = upload_encoding(
                &server,
                &consensus,
                key.clone(),
                Hcs1Encoding::native_record(&record).unwrap(),
            );
            let published = published_file(&server, &connection, file, key, &pool).await;
            let prepared = publisher
                .prepare_native(published, record, store.clone(), NOW + 1)
                .await
                .unwrap();
            let saved = prepared.public_record().clone();
            assert_eq!(
                saved.reservation().reference().kind(),
                PublicFileKind::NativeRecord
            );
            assert_eq!(
                saved.reservation().reference().native_transaction_id(),
                Some(plan.transaction_id())
            );
            expose_announcement(&server, &saved);
            assert!(
                publisher
                    .submit(prepared, store, NOW + 200)
                    .await
                    .unwrap()
                    .is_some()
            );
            drop(publisher);
            drop(native);
            assert!(
                query_public_announcement(&config, "0.0.222".parse().unwrap(), saved, &pool)
                    .await
                    .unwrap()
                    .is_some()
            );
            pool.close();
        });
        assert_eq!(
            consensus.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

struct RejectCatalogueSave;

struct HeldAnnouncementSave {
    base: Arc<LocalPublicAnnouncementStore>,
    began: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    released: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}
impl PublicAnnouncementStore for HeldAnnouncementSave {
    fn reserve(&self, r: &PublicAnnouncementReservation) -> Result<(), Error> {
        self.base.reserve(r)
    }
    fn reservation(
        &self,
        r: &PublicFileReference,
        t: NumericAccountId,
    ) -> Result<Option<PublicAnnouncementReservation>, Error> {
        self.base.reservation(r, t)
    }
    fn saved(
        &self,
        r: &PublicAnnouncementReservation,
    ) -> Result<Option<SavedPublicAnnouncement>, Error> {
        self.base.saved(r)
    }
    fn save(&self, p: &PreparedPublicAnnouncement) -> Result<(), Error> {
        self.began.lock().unwrap().take().unwrap().send(()).unwrap();
        self.released
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
        self.base.save(p)
    }
}
#[test]
fn announcement_cancelled_waiter_retains_owned_submission_and_admission_until_completion() {
    let server = UploadServer::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let key = hiero_sdk::PrivateKey::generate_ed25519();
    let (connection, file) = upload_file(&server, &consensus, key.clone());
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let published =
            published_file(&server, &connection, file.clone(), key.clone(), &pool).await;
        let catalogue = created_catalogue(&server, &connection, key.clone(), &pool).await;
        let config = connection
            .clone()
            .with_topic("0.0.111".parse().unwrap())
            .unwrap();
        let publisher = Arc::new(
            PublicReferencePublisher::new(config, catalogue, key.clone(), pool.clone()).unwrap(),
        );
        let directory = Scratch::new();
        let store = Arc::new(LocalPublicAnnouncementStore::open(&directory.0).unwrap());
        let (artifact, verified) = fixture_case(&corpus()["cases"][3]);
        let prepared = publisher
            .prepare_authorization(published, artifact, verified, store.clone(), NOW + 1)
            .await
            .unwrap();
        let saved = prepared.public_record().clone();
        expose_announcement(&server, &saved);
        let (began, arrival) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let held = Arc::new(HeldAnnouncementSave {
            base: store.clone(),
            began: std::sync::Mutex::new(Some(began)),
            released: std::sync::Mutex::new(released),
        });
        let worker = publisher.clone();
        let waiter = tokio::spawn(async move { worker.submit(prepared, held, NOW + 200).await });
        tokio::time::timeout(Duration::from_secs(3), arrival)
            .await
            .unwrap()
            .unwrap();
        waiter.abort();
        assert!(matches!(waiter.await, Err(e) if e.is_cancelled()));
        let published =
            published_file(&server, &connection, file.clone(), key.clone(), &pool).await;
        let (artifact, verified) = fixture_case(&corpus()["cases"][3]);
        assert!(matches!(
            publisher
                .prepare_authorization(published, artifact, verified, store.clone(), NOW + 500)
                .await,
            Err(Error::Unavailable)
        ));
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let published =
                published_file(&server, &connection, file.clone(), key.clone(), &pool).await;
            let (artifact, verified) = fixture_case(&corpus()["cases"][3]);
            match publisher
                .prepare_authorization(published, artifact, verified, store.clone(), NOW + 500)
                .await
            {
                Ok(prepared) => {
                    assert_eq!(prepared.public_record().bytes(), saved.bytes());
                    break;
                }
                Err(Error::Unavailable) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(5)).await
                }
                Err(e) => panic!("owned announcement did not finish: {e}"),
            }
        }
        assert_eq!(
            store.saved(saved.reservation()).unwrap().unwrap().bytes(),
            saved.bytes()
        );
        pool.close();
    });
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
impl CatalogueCreationStore for RejectCatalogueSave {
    fn save(&self, _: &PreparedCatalogueCreation) -> Result<(), Error> {
        Err(Error::Unavailable)
    }
    fn load(&self, _: &NetworkConfig) -> Result<Option<SavedCatalogueCreation>, Error> {
        Ok(None)
    }
}
struct RejectAnnouncementSave(Arc<LocalPublicAnnouncementStore>);
impl PublicAnnouncementStore for RejectAnnouncementSave {
    fn reserve(&self, r: &PublicAnnouncementReservation) -> Result<(), Error> {
        self.0.reserve(r)
    }
    fn reservation(
        &self,
        r: &PublicFileReference,
        t: NumericAccountId,
    ) -> Result<Option<PublicAnnouncementReservation>, Error> {
        self.0.reservation(r, t)
    }
    fn save(&self, _: &PreparedPublicAnnouncement) -> Result<(), Error> {
        Err(Error::Unavailable)
    }
    fn saved(
        &self,
        r: &PublicAnnouncementReservation,
    ) -> Result<Option<SavedPublicAnnouncement>, Error> {
        self.0.saved(r)
    }
}
#[test]
fn catalogue_and_announcement_failed_signed_save_prevents_every_http_and_consensus_request() {
    let server = UploadServer::new();
    let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
    consensus.set_nonblocking(true).unwrap();
    let key = hiero_sdk::PrivateKey::generate_ed25519();
    let (connection, file) = upload_file(&server, &consensus, key.clone());
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let sender = CatalogueProvisioner::new(connection.clone(), key.clone(), pool.clone());
        let rejected = Arc::new(RejectCatalogueSave);
        let prepared = sender.prepare(rejected.clone(), NOW).await.unwrap();
        let requests = server.requests.load(std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            sender.submit(prepared, rejected, NOW).await,
            Err(Error::Unavailable)
        ));
        assert_eq!(
            server.requests.load(std::sync::atomic::Ordering::SeqCst),
            requests
        );
        let published =
            published_file(&server, &connection, file.clone(), key.clone(), &pool).await;
        let catalogue = created_catalogue(&server, &connection, key.clone(), &pool).await;
        let config = connection
            .clone()
            .with_topic("0.0.111".parse().unwrap())
            .unwrap();
        let publisher =
            PublicReferencePublisher::new(config, catalogue, key.clone(), pool.clone()).unwrap();
        let directory = Scratch::new();
        let store = Arc::new(LocalPublicAnnouncementStore::open(&directory.0).unwrap());
        let (artifact, verified) = fixture_case(&corpus()["cases"][3]);
        let prepared = publisher
            .prepare_authorization(published, artifact, verified, store.clone(), NOW + 1)
            .await
            .unwrap();
        let original = prepared
            .public_record()
            .reservation()
            .plan()
            .transaction_id()
            .to_owned();
        expose_announcement(&server, prepared.public_record());
        let requests = server.requests.load(std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            publisher
                .submit(
                    prepared,
                    Arc::new(RejectAnnouncementSave(store.clone())),
                    NOW + 1
                )
                .await,
            Err(Error::Unavailable)
        ));
        assert_eq!(
            server.requests.load(std::sync::atomic::Ordering::SeqCst),
            requests
        );
        let published = published_file(&server, &connection, file, key, &pool).await;
        let (artifact, verified) = fixture_case(&corpus()["cases"][3]);
        let retried = publisher
            .prepare_authorization(published, artifact, verified, store, NOW + 200)
            .await
            .unwrap();
        assert_eq!(
            retried
                .public_record()
                .reservation()
                .plan()
                .transaction_id(),
            original
        );
        pool.close();
    });
    assert_eq!(
        consensus.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
