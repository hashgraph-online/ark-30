//! Actual command/native SDK/PQ publication orchestration with an owned
//! synthetic mirror. No genuine ledger send, user key or account is involved.
use ark30_chain::*;
use ark30_cli::*;
use ark30_client::{BlockingPool, Clock, WorkerLimits};
use ark30_core::{
    ArkPolicy, IdentityState, VerificationContext, VerifiedAuthorization, verify_authorization,
};
use ark30_crypto::RustCryptoProvider;
use ark30_hedera::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Parser;
use hiero_sdk::PrivateKey;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
const NOW: i64 = 1_700_000_000;
struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Result<i64, ark30_client::Error> {
        Ok(NOW)
    }
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ark30-cli-publication-{}",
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
    fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).unwrap();
        path
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(text: &str) -> Vec<u8> {
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn state(v: &Value) -> IdentityState {
    IdentityState {
        identity_id: v["identity_id"].as_str().unwrap().into(),
        policy_id: unhex(v["policy_id"].as_str().unwrap()).try_into().unwrap(),
        current_commitment: unhex(v["current_commitment"].as_str().unwrap())
            .try_into()
            .unwrap(),
        current_epoch: v["current_epoch"].as_u64().unwrap(),
        next_sequence: v["next_sequence"].as_u64().unwrap(),
        recovery_epoch: v["recovery_epoch"].as_u64().unwrap(),
    }
}
fn root_fixture() -> (
    AuthorizationArtifact,
    VerifiedAuthorization,
    ArkPolicy,
    IdentityState,
) {
    let manifest: Value = serde_json::from_str(include_str!(
        "../../../vectors/ark30/signed-v1/manifest.json"
    ))
    .unwrap();
    let case = &manifest["cases"][0];
    let bytes = unhex(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../vectors/ark30/signed-v1")
                .join(case["file"].as_str().unwrap()),
        )
        .unwrap(),
    );
    let artifact = AuthorizationArtifact::decode(&bytes).unwrap();
    let policy = ArkPolicy::decode(&unhex(case["trusted_policy_hex"].as_str().unwrap())).unwrap();
    let prior = state(&case["trusted_state"]);
    let verified = verify_authorization(
        &RustCryptoProvider::new(),
        &policy,
        &prior,
        artifact.signed(),
        VerificationContext::new(NOW, case["expected_purpose"].as_str().unwrap()),
    )
    .unwrap();
    (artifact, verified, policy, prior)
}
#[derive(Clone)]
struct Routes(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);
impl Routes {
    fn put(&self, path: impl Into<String>, value: Value) {
        self.0
            .lock()
            .unwrap()
            .insert(path.into(), serde_json::to_vec(&value).unwrap());
    }
}
struct Mirror {
    origin: String,
    routes: Routes,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Mirror {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let routes = Routes(Arc::new(Mutex::new(BTreeMap::new())));
        let entries = routes.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                let mut stream = match listener.accept() {
                    Ok((stream, _)) => stream,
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
                    let mut buf = [0; 1024];
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0 && request.len() + n <= 8192);
                    request.extend_from_slice(&buf[..n]);
                }
                let text = std::str::from_utf8(&request).unwrap();
                assert!(text.starts_with("GET "));
                let path = text.split_whitespace().nth(1).unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                let body = entries.0.lock().unwrap().get(path).cloned();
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
            thread: Some(thread),
        }
    }
}
impl Drop for Mirror {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}
fn path(id: &str) -> String {
    let id: hiero_sdk::TransactionId = id.parse().unwrap();
    format!(
        "/api/v1/transactions/{}-{}-{:09}",
        id.account_id,
        id.valid_start.unix_timestamp(),
        id.valid_start.nanosecond()
    )
}
fn native(
    id: &str,
    hash: &[u8; 48],
    bytes: &[u8],
    topic: &str,
    kind: &str,
    seconds: i64,
    nanos: u32,
) -> Value {
    let id: hiero_sdk::TransactionId = id.parse().unwrap();
    json!({"transactions":[{"transaction_id":format!("{}-{}-{:09}",id.account_id,id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),"node":"0.0.3","name":kind,"scheduled":false,"nonce":0,"parent_consensus_timestamp":null,"consensus_timestamp":format!("{seconds}.{nanos:09}"),"valid_start_timestamp":format!("{}.{:09}",id.valid_start.unix_timestamp(),id.valid_start.nanosecond()),"valid_duration_seconds":"120","max_fee":"100000000","charged_tx_fee":1000,"result":"SUCCESS","transaction_hash":STANDARD.encode(hash),"memo_base64":null,"bytes":STANDARD.encode(bytes),"entity_id":topic}]})
}
fn message(topic: &str, sequence: usize, seconds: i64, nanos: u32, payload: &[u8]) -> Value {
    json!({"topic_id":topic,"sequence_number":sequence,"consensus_timestamp":format!("{seconds}.{nanos:09}"),"payer_account_id":"0.0.2","message":STANDARD.encode(payload),"running_hash":STANDARD.encode([1;48]),"running_hash_version":3})
}
fn expose_catalogue(routes: &Routes, saved: &SavedCatalogueCreation) {
    routes.put(
        path(saved.plan().transaction_id()),
        native(
            saved.plan().transaction_id(),
            saved.native_hash(),
            saved.bytes(),
            "0.0.222",
            "CONSENSUSCREATETOPIC",
            NOW,
            1,
        ),
    );
    let review = saved.inspect().unwrap();
    routes.put("/api/v1/topics/0.0.222",json!({"topic_id":"0.0.222","deleted":false,"admin_key":null,"memo":PUBLIC_REFERENCE_MEMO,"submit_key":{"_type":if review.submit_algorithm=="Ed25519" {"ED25519"}else{"ECDSA_SECP256K1"},"key":hex(&review.submit_key)}}));
}
struct Files {
    base: Arc<LocalHcs1CreationStore>,
    routes: Routes,
    reject: AtomicBool,
    saves: AtomicUsize,
    file: Arc<Mutex<Option<SavedHcs1Creation>>>,
    hold: Arc<SaveHold>,
}
#[derive(Default)]
struct SaveHold {
    entered: AtomicBool,
    blocked: Mutex<bool>,
    wake: std::sync::Condvar,
}
struct Release(Arc<SaveHold>);
impl Drop for Release {
    fn drop(&mut self) {
        *self.0.blocked.lock().unwrap() = false;
        self.0.wake.notify_all();
    }
}
impl Hcs1CreationStore for Files {
    fn load(
        &self,
        c: &NetworkConfig,
        h: &[u8; 64],
    ) -> Result<Option<SavedHcs1Creation>, ark30_hedera::Error> {
        self.base.load(c, h)
    }
    fn save(&self, p: &PreparedHcs1Creation) -> Result<(), ark30_hedera::Error> {
        self.saves.fetch_add(1, Ordering::SeqCst);
        if self.reject.load(Ordering::SeqCst) {
            return Err(ark30_hedera::Error::Chain(ark30_chain::Error::Storage));
        }
        let mut blocked = self.hold.blocked.lock().unwrap();
        if *blocked {
            self.hold.entered.store(true, Ordering::SeqCst);
        }
        while *blocked {
            blocked = self.hold.wake.wait(blocked).unwrap();
        }
        drop(blocked);
        self.base.save(p)?;
        let file = p.public_record();
        *self.file.lock().unwrap() = Some(file.clone());
        self.routes.put(
            path(file.native().plan().transaction_id()),
            native(
                file.native().plan().transaction_id(),
                file.native().native_hash(),
                file.native().bytes(),
                "0.0.777",
                "CONSENSUSCREATETOPIC",
                NOW,
                2,
            ),
        );
        let r = file.inspect()?;
        self.routes.put("/api/v1/topics/0.0.777",json!({"topic_id":"0.0.777","deleted":false,"admin_key":null,"memo":file.memo(),"submit_key":{"_type":if r.native.submit_algorithm=="Ed25519" {"ED25519"}else{"ECDSA_SECP256K1"},"key":hex(&r.native.submit_key)}}));
        self.routes.put("/api/v1/topics/0.0.777/messages?order=asc&limit=100",json!({"messages":file.messages().iter().enumerate().map(|(i,p)|message("0.0.777",i+1,NOW,(i+3) as u32,p)).collect::<Vec<_>>(),"links":{"next":null}}));
        Ok(())
    }
}
struct Uploads {
    base: Arc<LocalHcs1UploadStore>,
    routes: Routes,
    file: Arc<Mutex<Option<SavedHcs1Creation>>>,
}
impl Hcs1UploadStore for Uploads {
    fn binding(
        &self,
        c: &NetworkConfig,
        h: &[u8; 64],
    ) -> Result<Option<Hcs1UploadBinding>, ark30_hedera::Error> {
        self.base.binding(c, h)
    }
    fn bind(&self, b: &Hcs1UploadBinding) -> Result<(), ark30_hedera::Error> {
        self.base.bind(b)
    }
    fn reservation(
        &self,
        b: &Hcs1UploadBinding,
        i: usize,
    ) -> Result<Option<Hcs1ChunkReservation>, ark30_hedera::Error> {
        self.base.reservation(b, i)
    }
    fn reserve(&self, r: &Hcs1ChunkReservation) -> Result<(), ark30_hedera::Error> {
        self.base.reserve(r)
    }
    fn saved(
        &self,
        binding: &Hcs1UploadBinding,
        index: usize,
    ) -> Result<Option<SavedHcs1Chunk>, ark30_hedera::Error> {
        self.base.saved(binding, index)
    }
    fn save(&self, p: &PreparedHcs1Chunk) -> Result<(), ark30_hedera::Error> {
        self.base.save(p)?;
        let s = p.public_record();
        let i = s.reservation().index();
        let id = s.reservation().plan().transaction_id();
        let file = self.file.lock().unwrap();
        let file = file.as_ref().unwrap();
        self.routes.put(
            path(id),
            native(
                id,
                s.native_hash(),
                s.bytes(),
                "0.0.777",
                "CONSENSUSSUBMITMESSAGE",
                NOW,
                (i + 3) as u32,
            ),
        );
        self.routes.put(
            format!("/api/v1/topics/messages/{NOW}.{:09}", i + 3),
            message("0.0.777", i + 1, NOW, (i + 3) as u32, &file.messages()[i]),
        );
        Ok(())
    }
}
struct Announcements {
    base: Arc<LocalPublicAnnouncementStore>,
    routes: Routes,
}
impl PublicAnnouncementStore for Announcements {
    fn reservation(
        &self,
        r: &PublicFileReference,
        t: NumericAccountId,
    ) -> Result<Option<PublicAnnouncementReservation>, ark30_hedera::Error> {
        self.base.reservation(r, t)
    }
    fn reserve(&self, r: &PublicAnnouncementReservation) -> Result<(), ark30_hedera::Error> {
        self.base.reserve(r)
    }
    fn saved(
        &self,
        r: &PublicAnnouncementReservation,
    ) -> Result<Option<SavedPublicAnnouncement>, ark30_hedera::Error> {
        self.base.saved(r)
    }
    fn save(&self, p: &PreparedPublicAnnouncement) -> Result<(), ark30_hedera::Error> {
        self.base.save(p)?;
        let s = p.public_record();
        let id = s.reservation().plan().transaction_id();
        let m = message(
            "0.0.222",
            1,
            NOW + 1,
            1,
            &s.reservation().reference().encode()?,
        );
        self.routes.put(
            path(id),
            native(
                id,
                s.native_hash(),
                s.bytes(),
                "0.0.222",
                "CONSENSUSSUBMITMESSAGE",
                NOW + 1,
                1,
            ),
        );
        self.routes
            .put(format!("/api/v1/topics/messages/{}.000000001", NOW + 1), m);
        Ok(())
    }
}
struct Input {
    approve: bool,
    seen: Arc<Mutex<Vec<Value>>>,
}
impl Interaction for Input {
    fn password(&mut self, _: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, ark30_cli::Error> {
        panic!("public publication must not access wallet custody")
    }
    fn approve(&mut self, _: &ark30_client::PreparedInspection) -> Result<bool, ark30_cli::Error> {
        panic!("public publication needs native disclosure approval")
    }
    fn approve_native_setup(&mut self, v: &Value) -> Result<bool, ark30_cli::Error> {
        self.seen.lock().unwrap().push(v.clone());
        Ok(self.approve)
    }
}
fn args(root: &Path, tail: &[&str]) -> Cli {
    let mut a = vec!["ark", "--json", "--data-dir", root.to_str().unwrap()];
    a.extend_from_slice(tail);
    Cli::try_parse_from(a).unwrap()
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn complete_publication_reviews_disclosure_rejects_denial_and_foreign_tickets_and_recovers_both_kinds_keylessly()
 {
    for (kind, key) in [
        ("authorization", PrivateKey::generate_ed25519()),
        ("native", PrivateKey::generate_ecdsa()),
    ] {
        let root = Scratch::new();
        let mirror = Mirror::new();
        let consensus = TcpListener::bind("127.0.0.1:0").unwrap();
        consensus.set_nonblocking(true).unwrap();
        let mut input = ConfigInput::local("0.0.111".parse().unwrap(), "0.0.2".parse().unwrap());
        input.consensus_endpoint = consensus.local_addr().unwrap().to_string();
        input.mirror_endpoint = mirror.origin.clone();
        input.timeout = Duration::from_secs(20);
        let config = HederaConfig::new(input).unwrap();
        let (artifact, verified, policy, genesis) = root_fixture();
        let artifact_path = root.0.join("source.cbor");
        std::fs::write(&artifact_path, artifact.encode().unwrap()).unwrap();
        let natives = Arc::new(LocalNativeStore::open(root.dir("native-records")).unwrap());
        let native_builder = NativeTransactions::new(config.clone(), key.clone());
        let plan = native_builder.prepare_anchor(&verified, NOW).unwrap();
        let prepared_native = native_builder
            .build_anchor(
                &verified,
                &artifact
                    .reference(&verified, "fixture:publication")
                    .unwrap(),
                &plan,
                NOW,
            )
            .unwrap();
        natives.put(&prepared_native).unwrap();
        mirror.routes.put(
            "/api/v1/topics/0.0.111/messages?order=asc&limit=100",
            json!({"messages":[],"links":{"next":null}}),
        );
        let artifacts = Arc::new(LocalArtifactStore::open(root.dir("chain-artifacts")).unwrap());
        let catalogue = Arc::new(
            LocalCatalogueCreationStore::open(root.dir("catalogue-provisioning")).unwrap(),
        );
        let file_slot = Arc::new(Mutex::new(None));
        let files = Arc::new(Files {
            base: Arc::new(LocalHcs1CreationStore::open(root.dir("file-provisioning")).unwrap()),
            routes: mirror.routes.clone(),
            reject: AtomicBool::new(true),
            saves: AtomicUsize::new(0),
            file: file_slot.clone(),
            hold: Arc::new(SaveHold::default()),
        });
        let uploads = Arc::new(Uploads {
            base: Arc::new(LocalHcs1UploadStore::open(root.dir("file-uploads")).unwrap()),
            routes: mirror.routes.clone(),
            file: file_slot,
        });
        let announcements = Arc::new(Announcements {
            base: Arc::new(
                LocalPublicAnnouncementStore::open(root.dir("public-announcements")).unwrap(),
            ),
            routes: mirror.routes.clone(),
        });
        runtime().block_on(async {
            let workers=BlockingPool::new(WorkerLimits::default()).unwrap();
            let creator=CatalogueProvisioner::new(config.connection(),key.clone(),workers.clone());let prepared=creator.prepare(catalogue.clone(),NOW).await.unwrap();catalogue.save(&prepared).unwrap();expose_catalogue(&mirror.routes,prepared.public_record());
            let publisher=|key|Arc::new(PublicPublicationServices::new(PublicPublicationInput {config:config.clone(),catalogue_topic:"0.0.222".parse().unwrap(),catalogue_creations:catalogue.clone(),file_creations:files.clone(),uploads:uploads.clone(),announcements:announcements.clone(),operator_key:key,clock:Arc::new(FixedClock),workers:workers.clone()}).unwrap());
            let backend=publisher(Some(key.clone()));let other=publisher(Some(key.clone()));
            let content=||if kind=="authorization" {PublicationContent::Authorization {artifact:Box::new(artifact.clone()),verified:Box::new(verified.clone())}}else{PublicationContent::Native(Box::new(natives.get(&plan).unwrap().unwrap()))};
            let review=backend.review(content()).await.unwrap();let requests=mirror.requests.load(Ordering::SeqCst);assert!(matches!(other.publish(review).await,Err(ark30_cli::Error::InvalidInput)));assert_eq!(files.saves.load(Ordering::SeqCst),0);assert_eq!(mirror.requests.load(Ordering::SeqCst),requests);
            let make_service=|backend,key|Arc::new(HederaServices::new(HederaServicesInput {config:config.clone(),root_policy:policy.clone(),genesis:genesis.clone(),artifacts:artifacts.clone(),operator_key:key,native_bytes:natives.clone(),public_files:None,clock:Arc::new(FixedClock),workers:workers.clone()}).unwrap().with_publication(backend).unwrap());
            let services=make_service(backend.clone(),Some(key.clone()));let seen=Arc::new(Mutex::new(vec![]));let app=Application::new(Box::new(Input {approve:false,seen:seen.clone()}),Some(services.clone()),Some(Arc::new(FixedClock))).unwrap();
            app.execute(args(&root.0,&["chain","configure","--topic","0.0.111","--catalogue-topic","0.0.222","--operator","0.0.2"])).await.unwrap();
            let source_args=if kind=="authorization" {vec!["chain","publish","--artifact",artifact_path.to_str().unwrap()]}else{vec!["chain","publish","--native-transaction",plan.transaction_id()]};
            assert!(matches!(app.execute(args(&root.0,&source_args)).await,Err(ark30_cli::Error::ApprovalDenied)));assert_eq!(files.saves.load(Ordering::SeqCst),0);let review=seen.lock().unwrap()[0].clone();
            assert_eq!(review["maximum_total_original_fee_tinybars"].as_u64().unwrap(),(review["chunk_count"].as_u64().unwrap()+2)*100_000_000);assert_eq!(review["ark_state_rotated"],false);assert_eq!(review["native_execution_verified"],false);assert_eq!(review["raw_signatures_included"],false);
            if kind=="native" {assert_eq!(review["public_disclosure"]["public_signed_bytes_relayable_for_original_body_while_valid"],true);}
            // Even explicit approval cannot issue a file request before durable save.
            let approved=Application::new(Box::new(Input {approve:true,seen:Arc::new(Mutex::new(vec![]))}),Some(services),Some(Arc::new(FixedClock))).unwrap();
            assert!(approved.execute(args(&root.0,&source_args)).await.is_err());assert_eq!(files.saves.load(Ordering::SeqCst),1);assert!(files.file.lock().unwrap().is_none());
            files.reject.store(false,Ordering::SeqCst);
            if kind=="authorization" {
                // Cancelling the command waiter cannot release admission or
                // abandon an already approved original publication workflow.
                let review=backend.review(content()).await.unwrap();
                *files.hold.blocked.lock().unwrap()=true;
                let release=Release(files.hold.clone());let running=backend.clone();
                let waiter=tokio::spawn(async move {running.publish(review).await});
                tokio::time::timeout(Duration::from_secs(5),async {while !files.hold.entered.load(Ordering::SeqCst) {tokio::time::sleep(Duration::from_millis(5)).await;}}).await.unwrap();
                waiter.abort();assert!(waiter.await.unwrap_err().is_cancelled());
                let blocked=backend.review(content()).await;
                drop(release);
                assert!(matches!(blocked,Err(ark30_cli::Error::Prerequisite)));
                tokio::time::timeout(Duration::from_secs(30),async {
                    loop {
                        match backend.review(content()).await {
                            Err(ark30_cli::Error::Prerequisite)=>tokio::time::sleep(Duration::from_millis(50)).await,
                            Ok(review)=>{assert!(!review.approval_required());break;},
                            Err(error)=>panic!("owned publication failed: {error}"),
                        }
                    }
                }).await.unwrap();
            }
            let result=approved.execute(args(&root.0,&source_args)).await.unwrap().json();assert_eq!(result["data"]["outcome"],"published", "{result}");
            let id=result["data"]["announcement_transaction_id"].clone();let saved_file=files.file.lock().unwrap().clone().unwrap();let original=saved_file.encode().unwrap();
            let recovery=make_service(publisher(None),None);let readonly=Application::new(Box::new(Input {approve:false,seen:seen.clone()}),Some(recovery),Some(Arc::new(FixedClock))).unwrap();let prompts=seen.lock().unwrap().len();let writes=files.saves.load(Ordering::SeqCst);
            let recovered=readonly.execute(args(&root.0,&source_args)).await.unwrap().json();assert_eq!(recovered["data"]["outcome"],"published");assert_eq!(recovered["data"]["announcement_transaction_id"],id);assert_eq!(seen.lock().unwrap().len(),prompts);assert_eq!(files.saves.load(Ordering::SeqCst),writes);assert_eq!(files.base.load(&config.connection(),saved_file.file_hash()).unwrap().unwrap().encode().unwrap(),original);
            // The actual executable uses the current system clock. Install the
            // original valid anchor in synthetic canonical history so expired
            // public authorization bytes must use exact historical trust.
            artifacts.publish(&verified,&artifact).unwrap();
            let original_native=natives.get(&plan).unwrap().unwrap();
            let anchored=message("0.0.111",1,NOW+2,1,&artifact.receipt().encode().unwrap());
            mirror.routes.put("/api/v1/topics/0.0.111/messages?order=asc&limit=100",json!({"messages":[anchored],"links":{"next":null}}));
            mirror.routes.put(format!("/api/v1/transactions?timestamp=eq%3A{}.000000001&limit=100&order=asc",NOW+2),native(plan.transaction_id(),original_native.native_hash(),original_native.bytes(),"0.0.111","CONSENSUSSUBMITMESSAGE",NOW+2,1));
            let manifest:Value=serde_json::from_str(include_str!("../../../vectors/ark30/signed-v1/manifest.json")).unwrap();
            let policy_path=root.0.join("root-policy.cbor");let genesis_path=root.0.join("root-genesis.json");
            std::fs::write(&policy_path,unhex(manifest["bootstrap"]["policy_hex"].as_str().unwrap())).unwrap();std::fs::write(&genesis_path,serde_json::to_vec(&manifest["bootstrap"]["state"]).unwrap()).unwrap();
            let output=std::process::Command::new(env!("CARGO_BIN_EXE_ark")).args(["--json","--data-dir",root.0.to_str().unwrap(),"--hedera","--observer-root-policy",policy_path.to_str().unwrap(),"--observer-root-genesis",genesis_path.to_str().unwrap(),"--consensus-endpoint",config.consensus_endpoint(),"--mirror-endpoint",mirror.origin.as_str()]).args(&source_args).stdin(std::process::Stdio::null()).output().unwrap();
            let actual:Value=serde_json::from_slice(&output.stdout).unwrap();assert!(output.status.success(),"actual publication recovery: {actual}");assert_eq!(actual["data"]["outcome"],"published");assert_eq!(actual["data"]["announcement_transaction_id"],id);assert_eq!(files.base.load(&config.connection(),saved_file.file_hash()).unwrap().unwrap().encode().unwrap(),original);
            assert_eq!(consensus.accept().unwrap_err().kind(),std::io::ErrorKind::WouldBlock);workers.close();
        });
    }
}

#[test]
fn publication_source_selection_is_explicit_and_exclusive() {
    assert!(Cli::try_parse_from(["ark", "chain", "publish"]).is_err());
    assert!(
        Cli::try_parse_from([
            "ark",
            "chain",
            "publish",
            "--artifact",
            "public.cbor",
            "--native-transaction",
            "0.0.2@1700000000.000000000"
        ])
        .is_err()
    );
    assert!(Cli::try_parse_from(["ark", "chain", "publish", "--artifact", "public.cbor"]).is_ok());
    assert!(
        Cli::try_parse_from([
            "ark",
            "chain",
            "publish",
            "--native-transaction",
            "0.0.2@1700000000.000000000"
        ])
        .is_ok()
    );
}
