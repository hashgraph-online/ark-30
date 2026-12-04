//! Real custody/PQ and actual command dispatch, with explicitly simulated consensus.
use ark30_chain::*;
use ark30_cli::*;
use ark30_core::{IdentityState, VerifiedAuthorization};
use ark30_wallet::simulation as support;
use clap::Parser;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;
struct Input {
    approved: bool,
    seen: Arc<Mutex<Vec<Value>>>,
}
impl Interaction for Input {
    fn password(&mut self, _: &str) -> Result<Zeroizing<Vec<u8>>, ark30_cli::Error> {
        Ok(Zeroizing::new(b"OWNED CLI TEST PASSWORD ONLY".to_vec()))
    }
    fn approve(
        &mut self,
        view: &ark30_client::PreparedInspection,
    ) -> Result<bool, ark30_cli::Error> {
        self.seen.lock().unwrap().push(serde_json::json!({"purpose":view.envelope().purpose,"destination":view.transfer().map(|i|i.destination().to_string()),"profile":format!("{:?}",view.profile())}));
        Ok(self.approved)
    }
}
struct Clock;
impl ark30_client::Clock for Clock {
    fn now(&self) -> Result<i64, ark30_client::Error> {
        Ok(support::NOW)
    }
}
struct LateClock;
impl ark30_client::Clock for LateClock {
    fn now(&self) -> Result<i64, ark30_client::Error> {
        Ok(support::NOW + 601)
    }
}
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        let path = PathBuf::from(format!(
            "/private/tmp/ark30-cli-{}",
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
impl Drop for Root {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn state(value: &Value) -> IdentityState {
    fn fixed(v: &Value) -> [u8; 64] {
        let s = v.as_str().unwrap();
        let mut b = [0; 64];
        for (i, p) in s.as_bytes().chunks_exact(2).enumerate() {
            b[i] = u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap();
        }
        b
    }
    IdentityState {
        identity_id: value["identity_id"].as_str().unwrap().into(),
        policy_id: fixed(&value["policy_id"]),
        current_epoch: value["current_epoch"].as_u64().unwrap(),
        next_sequence: value["next_sequence"].as_u64().unwrap(),
        current_commitment: fixed(&value["current_commitment"]),
        recovery_epoch: value["recovery_epoch"].as_u64().unwrap(),
    }
}
fn args(root: &Path, wallet: &str, tail: &[&str]) -> Cli {
    let mut args = vec![
        "ark".to_string(),
        "--data-dir".into(),
        root.to_str().unwrap().into(),
        "--wallet".into(),
        wallet.into(),
        "--password-stdin".into(),
        "--json".into(),
    ];
    args.extend(tail.iter().map(|s| s.to_string()));
    Cli::try_parse_from(args).unwrap()
}
async fn run(app: &Application, root: &Path, wallet: &str, tail: &[&str]) -> Value {
    app.execute(args(root, wallet, tail)).await.unwrap().json()
}
fn app(services: Option<Arc<dyn NetworkServices>>, approve: bool) -> Application {
    Application::new(
        Box::new(Input {
            approved: approve,
            seen: Arc::new(Mutex::new(vec![])),
        }),
        services,
        Some(Arc::new(Clock)),
    )
    .unwrap()
}
struct Services {
    chain: Mutex<Option<Arc<support::native::NativeChain>>>,
    dirs: Mutex<BTreeMap<[u8; 64], PathBuf>>,
}
impl Services {
    fn new() -> Self {
        Self {
            chain: Mutex::new(None),
            dirs: Mutex::new(BTreeMap::new()),
        }
    }
    fn register(&self, result: &Value, root: &Path, wallet: &str) {
        self.dirs.lock().unwrap().insert(
            state(&result["data"]["status"]["state"]).policy_id,
            root.join(wallet).join("artifacts"),
        );
    }
}
impl NetworkServices for Services {
    fn evidence_kind(&self) -> &'static str {
        "simulated"
    }
    fn adapter(
        &self,
        binding: &ark30_wallet::WalletBinding,
    ) -> Result<Option<Arc<dyn ChainAdapter>>, ark30_cli::Error> {
        let Some(chain) = self.chain.lock().unwrap().clone() else {
            return Ok(None);
        };
        let directory = self
            .dirs
            .lock()
            .unwrap()
            .get(binding.policy.policy_id())
            .cloned()
            .unwrap();
        Ok(Some(Arc::new(FilesChain {
            inner: chain,
            directory,
        })))
    }
}
struct FilesChain {
    inner: Arc<support::native::NativeChain>,
    directory: PathBuf,
}
impl ChainAdapter for FilesChain {
    fn scope(&self) -> &ChainScope {
        self.inner.scope()
    }
    fn prepare_anchor<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ArtifactReference,
    ) -> ChainFuture<'a, SubmissionPlan> {
        self.inner.prepare_anchor(a, r)
    }
    fn anchor_authorization<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ArtifactReference,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, SubmissionOutcome> {
        Box::pin(async move {
            let bytes = LocalArtifactStore::open(&self.directory)?.fetch(a, r)?;
            self.inner.inner.put(r, bytes);
            self.inner.anchor_authorization(a, r, p).await
        })
    }
    fn lookup_anchor<'a>(
        &'a self,
        a: &'a [u8; 64],
        p: &'a SubmissionPlan,
        r: &'a ArtifactReference,
    ) -> ChainFuture<'a, Option<AnchorObservation>> {
        self.inner.lookup_anchor(a, p, r)
    }
    fn lookup_state<'a>(
        &'a self,
        i: &'a str,
        p: &'a [u8; 64],
    ) -> ChainFuture<'a, Option<StateObservation>> {
        self.inner.lookup_state(i, p)
    }
    fn execute_operation<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ValidatedAnchor,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, ExecutionOutcome> {
        self.inner.execute_operation(a, r, p)
    }
    fn prepare_execution<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ValidatedAnchor,
    ) -> ChainFuture<'a, SubmissionPlan> {
        self.inner.prepare_execution(a, r)
    }
    fn lookup_execution<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ValidatedAnchor,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, Option<ExecutionObservation>> {
        self.inner.lookup_execution(a, r, p)
    }
    fn prepare_execution_result<'a>(
        &'a self,
        e: &'a ValidatedExecution,
    ) -> ChainFuture<'a, SubmissionPlan> {
        self.inner.prepare_execution_result(e)
    }
    fn anchor_execution_result<'a>(
        &'a self,
        e: &'a ValidatedExecution,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, SubmissionOutcome> {
        self.inner.anchor_execution_result(e, p)
    }
    fn lookup_execution_result<'a>(
        &'a self,
        e: &'a ValidatedExecution,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, Option<ExecutionResultObservation>> {
        self.inner.lookup_execution_result(e, p)
    }
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}
#[test]
fn portable_lifecycle_backup_restore_config_guards_and_honest_doctor_work_without_network() {
    runtime().block_on(async {
        let root = Root::new();
        let app = app(None, true);
        run(
            &app,
            &root.0,
            "root",
            &[
                "chain",
                "configure",
                "--topic",
                "0.0.111",
                "--operator",
                "0.0.2",
            ],
        )
        .await;
        let init = run(
            &app,
            &root.0,
            "root",
            &[
                "wallet",
                "init",
                "--profile",
                "root",
                "--bootstrap-root",
                "--portable",
            ],
        )
        .await;
        assert!(
            init["data"]["status"]["locked_after_exit"]
                .as_bool()
                .unwrap()
        );
        assert!(init["data"]["status"]["registered"].as_bool().unwrap());
        let locked = run(&app, &root.0, "root", &["wallet", "status"]).await;
        assert_eq!(locked["data"]["locked"], true);
        assert!(locked["data"]["state"].is_null());
        let unlocked = run(&app, &root.0, "root", &["wallet", "unlock"]).await;
        assert_eq!(unlocked["data"]["reconciliation_required"], true);
        let backup = root.0.join("backup.vault");
        run(
            &app,
            &root.0,
            "root",
            &["wallet", "backup", "--file", backup.to_str().unwrap()],
        )
        .await;
        let restore = run(
            &app,
            &root.0,
            "restored",
            &["wallet", "restore", "--file", backup.to_str().unwrap()],
        )
        .await;
        assert_eq!(restore["data"]["new_operation_permitted"], false);
        let status = run(
            &app,
            &root.0,
            "restored",
            &["wallet", "status", "--authenticate"],
        )
        .await;
        assert_eq!(status["data"]["state"], init["data"]["status"]["state"]);
        assert!(matches!(
            app.execute(args(&root.0, "restored", &["rotate", "prepare"]))
                .await,
            Err(ark30_cli::Error::Client(ark30_client::Error::Chain(
                ark30_chain::Error::Unavailable
            )))
        ));
        assert!(matches!(
            app.execute(args(
                &root.0,
                "root",
                &["chain", "configure", "--topic", "0.0.112"]
            ))
            .await,
            Err(ark30_cli::Error::AlreadyExists)
        ));
        let doctor = run(&app, &root.0, "root", &["doctor"]).await;
        assert_eq!(doctor["data"]["ready"], false);
        assert_eq!(doctor["data"]["network_reachability"], "not-checked");
        assert_eq!(doctor["data"]["sha3_known_answer"], true);
        assert!(!doctor.to_string().contains("OWNED CLI TEST PASSWORD"));
    });
}

#[test]
fn long_lived_session_opens_locked_rejects_foreign_binding_before_input_and_keeps_quick_honest() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct SessionInput(Arc<AtomicUsize>);
    impl Interaction for SessionInput {
        fn password(&mut self, _: &str) -> Result<Zeroizing<Vec<u8>>, ark30_cli::Error> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Zeroizing::new(b"OWNED SESSION TEST PASSWORD ONLY".to_vec()))
        }
        fn approve(
            &mut self,
            _: &ark30_client::PreparedInspection,
        ) -> Result<bool, ark30_cli::Error> {
            Ok(false)
        }
    }
    runtime().block_on(async {
        let root = Root::new();
        let reads = Arc::new(AtomicUsize::new(0));
        let app = Application::new(
            Box::new(SessionInput(reads.clone())),
            None,
            Some(Arc::new(Clock)),
        )
        .unwrap();
        run(
            &app,
            &root.0,
            "first",
            &[
                "chain",
                "configure",
                "--topic",
                "0.0.111",
                "--operator",
                "0.0.2",
            ],
        )
        .await;
        for name in ["first", "foreign"] {
            run(
                &app,
                &root.0,
                name,
                &[
                    "wallet",
                    "init",
                    "--profile",
                    "root",
                    "--bootstrap-root",
                    "--portable",
                ],
            )
            .await;
        }
        let cli = args(&root.0, "first", &["wallet", "status"]);
        let before = reads.load(Ordering::SeqCst);
        let client = app.open_wallet_session(&cli).await.unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), before);
        assert!(client.status().await.unwrap().locked);
        let foreign = args(&root.0, "foreign", &["wallet", "status"]);
        assert!(matches!(
            app.unlock_wallet_session(&foreign, &client).await,
            Err(ark30_cli::Error::InvalidInput)
        ));
        assert_eq!(reads.load(Ordering::SeqCst), before);
        app.unlock_wallet_session(&cli, &client).await.unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), before + 1);
        assert!(!client.status().await.unwrap().locked);
        assert!(client.status().await.unwrap().reconciliation_required);
        let quick = app.quick_benchmark().await.unwrap();
        assert_eq!(quick["b0"], false);
        assert_eq!(quick["criterion"], false);
        assert_eq!(quick["sha3_512_samples"], 100);
        assert!(quick["p95_nanos"].as_u64().is_some());
        assert_eq!(quick["provenance"], build_provenance());
        client.shutdown().await.unwrap();
        assert!(matches!(
            client.status().await,
            Err(ark30_client::Error::Closed)
        ));
    });
}
#[test]
fn root_command_approvals_exact_ids_export_verify_and_lost_reply_use_one_rotation() {
    runtime().block_on(async{
    let root=Root::new();let services=Arc::new(Services::new());let app=app(Some(services.clone()),true);
    run(&app,&root.0,"root",&["chain","configure","--topic","0.0.111","--operator","0.0.2"]).await;
    let init=run(&app,&root.0,"root",&["wallet","init","--profile","root","--bootstrap-root","--portable"]).await;
    services.register(&init,&root.0,"root");let chain=Arc::new(support::native::NativeChain::new(ChainScope::new("hedera:local","0.0.111").unwrap(),state(&init["data"]["status"]["state"])));
    *services.chain.lock().unwrap()=Some(chain.clone());
    let prepared=run(&app,&root.0,"root",&["rotate","prepare"]).await;let id=prepared["data"]["authorization_id"].as_str().unwrap();
    assert_eq!(prepared["data"]["operation_cbor"],include_str!("../../../vectors/ark30/rotate-intent-v1.hex").trim());
    assert!(matches!(app.execute(args(&root.0,"root",&["--yes","operation","sign","--prepared",id])).await,Err(ark30_cli::Error::ApprovalDenied)));
    assert!(matches!(app.execute(args(&root.0,"root",&["operation","sign","--prepared",&"00".repeat(64)])).await,Err(ark30_cli::Error::InvalidInput)));
    let result=run(&app,&root.0,"root",&["operation","sign","--prepared",id]).await;assert!(!result.to_string().contains("signature_bundle"));
    let signed=root.0.join("signed.cbor");run(&app,&root.0,"root",&["operation","export","--file",signed.to_str().unwrap()]).await;
    let policy=root.0.join("policy.cbor");run(&app,&root.0,"root",&["policy","show","--file",policy.to_str().unwrap()]).await;
    let checkpoint=root.0.join("state.json");std::fs::write(&checkpoint,serde_json::to_vec_pretty(&init["data"]["status"]["state"]).unwrap()).unwrap();
    let verified=run(&app,&root.0,"root",&["operation","verify","--file",signed.to_str().unwrap(),"--policy",policy.to_str().unwrap(),"--state",checkpoint.to_str().unwrap(),"--purpose","rotate"]).await;
    assert_eq!(verified["data"]["verified"],true);assert_eq!(verified["data"]["anchoring_verified"],false);
    chain.inner.lose_next_response();let submitted=run(&app,&root.0,"root",&["operation","submit","--file",signed.to_str().unwrap()]).await;
    assert_eq!(submitted["data"]["outcome"],"rotated");assert_eq!(chain.inner.accepted_count(),1);
    assert_eq!(run(&app,&root.0,"root",&["rotate","reconcile"]).await["data"]["status"]["state"]["current_epoch"],1);
});
}
#[test]
fn denied_semantic_prompt_does_not_reveal_keys_and_audit_demo_never_sends_native() {
    runtime().block_on(async {
        let root = Root::new();
        let services = Arc::new(Services::new());
        let accepted = app(Some(services.clone()), true);
        run(
            &accepted,
            &root.0,
            "root",
            &[
                "chain",
                "configure",
                "--topic",
                "0.0.111",
                "--operator",
                "0.0.2",
            ],
        )
        .await;
        let init = run(
            &accepted,
            &root.0,
            "root",
            &[
                "wallet",
                "init",
                "--profile",
                "root",
                "--bootstrap-root",
                "--portable",
            ],
        )
        .await;
        services.register(&init, &root.0, "root");
        let chain = Arc::new(support::native::NativeChain::new(
            ChainScope::new("hedera:local", "0.0.111").unwrap(),
            state(&init["data"]["status"]["state"]),
        ));
        *services.chain.lock().unwrap() = Some(chain.clone());
        let seen = Arc::new(Mutex::new(vec![]));
        let denied = Application::new(
            Box::new(Input {
                approved: false,
                seen: seen.clone(),
            }),
            Some(services),
            Some(Arc::new(Clock)),
        )
        .unwrap();
        assert!(matches!(
            denied
                .execute(args(
                    &root.0,
                    "root",
                    &["demo", "transfer", "--to", "0.0.1234", "--hbar", "1"]
                ))
                .await,
            Err(ark30_cli::Error::ApprovalDenied)
        ));
        let status = run(
            &accepted,
            &root.0,
            "root",
            &["wallet", "status", "--authenticate"],
        )
        .await;
        assert_eq!(status["data"]["current_key_exposed"], false);
        assert_eq!(seen.lock().unwrap()[0]["destination"], "0.0.1234");
        let id = status["data"]["pending"]["authorization_id"]
            .as_str()
            .unwrap();
        run(
            &accepted,
            &root.0,
            "root",
            &["operation", "sign", "--prepared", id],
        )
        .await;
        run(
            &accepted,
            &root.0,
            "root",
            &["chain", "anchor", "--authorization", id],
        )
        .await;
        assert_eq!(chain.executed.load(std::sync::atomic::Ordering::Relaxed), 0);
    });
}

#[test]
fn native_demo_records_failed_consensus_without_reversing_rotation_and_labels_simulation() {
    runtime().block_on(async {
        let root = Root::new();
        let services = Arc::new(Services::new());
        let app = app(Some(services.clone()), true);
        run(
            &app,
            &root.0,
            "root",
            &[
                "chain",
                "configure",
                "--topic",
                "0.0.111",
                "--operator",
                "0.0.2",
            ],
        )
        .await;
        let init = run(
            &app,
            &root.0,
            "root",
            &[
                "wallet",
                "init",
                "--profile",
                "root",
                "--bootstrap-root",
                "--portable",
            ],
        )
        .await;
        services.register(&init, &root.0, "root");
        let chain = Arc::new(support::native::NativeChain::new(
            ChainScope::new("hedera:local", "0.0.111").unwrap(),
            state(&init["data"]["status"]["state"]),
        ));
        *services.chain.lock().unwrap() = Some(chain.clone());
        chain.fail_native();
        chain.lose_execution_response();
        chain.lose_result_response();
        chain.fault(support::native::Fault::ResultNotObserved);
        let attempt = app
            .execute(args(
                &root.0,
                "root",
                &[
                    "demo",
                    "transfer",
                    "--to",
                    "0.0.1234",
                    "--hbar",
                    "1",
                    "--execute",
                ],
            ))
            .await;
        assert!(matches!(
            attempt,
            Err(ark30_cli::Error::Client(ark30_client::Error::Chain(
                ark30_chain::Error::SubmissionUncertain
            )))
        ));
        let saved = run(&app, &root.0, "root", &["rotate", "status"]).await;
        assert_eq!(saved["data"]["execution"]["phase"], "result-submitted");
        let id = saved["data"]["execution"]["authorization_id"]
            .as_str()
            .unwrap();
        assert!(matches!(
            app.execute(args(
                &root.0,
                "root",
                &["--yes", "operation", "execute", "--authorization", id]
            ))
            .await,
            Err(ark30_cli::Error::ApprovalDenied)
        ));
        let retry = run(
            &app,
            &root.0,
            "root",
            &["operation", "execute", "--authorization", id],
        )
        .await;
        assert_eq!(retry["data"]["outcome"], "pending");
        chain.fault(support::native::Fault::None);
        let result = run(
            &app,
            &root.0,
            "root",
            &["operation", "execute", "--authorization", id],
        )
        .await;
        assert_eq!(result["data"]["outcome"], "execution-recorded");
        assert_eq!(result["data"]["evidence_kind"], "simulated");
        assert_eq!(result["data"]["status"]["state"]["current_epoch"], 1);
        assert_eq!(
            result["data"]["status"]["execution_history"][0]["native_succeeded"],
            false
        );
        assert_eq!(
            result["data"]["status"]["execution_history"][0]["native_status"],
            "INSUFFICIENT_ACCOUNT_BALANCE"
        );
        assert_eq!(chain.executed.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(
            chain
                .result_anchors
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    });
}

async fn e2e_root() -> (
    Root,
    Arc<Services>,
    Application,
    Arc<support::native::NativeChain>,
) {
    let root = Root::new();
    let services = Arc::new(Services::new());
    let application = app(Some(services.clone()), true);
    run(
        &application,
        &root.0,
        "root",
        &[
            "chain",
            "configure",
            "--topic",
            "0.0.111",
            "--operator",
            "0.0.2",
        ],
    )
    .await;
    let init = run(
        &application,
        &root.0,
        "root",
        &[
            "wallet",
            "init",
            "--profile",
            "root",
            "--bootstrap-root",
            "--portable",
        ],
    )
    .await;
    services.register(&init, &root.0, "root");
    let chain = Arc::new(support::native::NativeChain::new(
        ChainScope::new("hedera:local", "0.0.111").unwrap(),
        state(&init["data"]["status"]["state"]),
    ));
    *services.chain.lock().unwrap() = Some(chain.clone());
    (root, services, application, chain)
}

#[test]
fn e2e_audit_report_is_verified_redacted_and_refuses_overwrite_before_rotation() {
    runtime().block_on(async {
        let (root, _, application, chain) = e2e_root().await;
        let path = root.0.join("report.json");
        let result = run(
            &application,
            &root.0,
            "root",
            &[
                "demo",
                "run-e2e",
                "--audit-only",
                "--report-file",
                path.to_str().unwrap(),
            ],
        )
        .await;
        let report = &result["data"];
        assert_eq!(result["command"], "demo.run-e2e");
        assert_eq!(report["schema"], "ark30.e2e/v1");
        assert_eq!(report["ark_protocol"], "ARK-30");
        assert_eq!(report["sdk_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(report["profile"], "Root");
        assert_eq!(report["network"], "hedera:local");
        assert_eq!(report["epoch_before"], 0);
        assert_eq!(report["epoch_after"], 1);
        assert_eq!(report["sequence"], 0);
        assert_eq!(
            report["algorithm_set"],
            serde_json::json!(["ML-DSA-87", "SLH-DSA-SHAKE-256s"])
        );
        for key in [
            "authorization_verified",
            "commitment_transition_verified",
            "hcs_anchor_confirmed",
        ] {
            assert_eq!(report[key], true, "{key}");
        }
        assert_eq!(report["native_transfer_executed"], false);
        assert_eq!(report["native_outcome_observed"], false);
        assert_eq!(
            report["native_network_authority"],
            "Hedera native operator key"
        );
        assert_eq!(
            report["ark_enforcement_scope"],
            "application authorization gate"
        );
        assert_eq!(report["evidence_kind"], "simulated");
        assert_eq!(report["outcome"], "completed");
        assert!(report["benchmark_record"].is_null());
        assert_eq!(report["b0_available"], false);
        assert_eq!(report["build_provenance"]["release_audit"], "pending");
        assert_eq!(report["artifact_hash"].as_str().unwrap().len(), 128);
        assert!(report["authorization_receipt_bytes"].as_u64().unwrap() <= 1024);
        assert!(
            report["authorization_transaction_id"]
                .as_str()
                .unwrap()
                .starts_with("simulated:")
        );
        assert_eq!(report["raw_signatures_included"], false);
        assert_eq!(chain.executed.load(std::sync::atomic::Ordering::Relaxed), 0);
        let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(&saved, report);
        assert!(matches!(
            application
                .execute(args(
                    &root.0,
                    "root",
                    &["demo", "run-e2e", "--report-file", path.to_str().unwrap()]
                ))
                .await,
            Err(ark30_cli::Error::AlreadyExists)
        ));
        let status = run(&application, &root.0, "root", &["rotate", "status"]).await;
        assert_eq!(status["data"]["state"]["current_epoch"], 1);
        assert!(status["data"]["pending"].is_null());
    });
}

#[test]
fn denied_unsigned_draft_can_be_cancelled_by_exact_id_and_replaced() {
    runtime().block_on(async {
        let (root, services, application, chain) = e2e_root().await;
        let prepared = run(&application, &root.0, "root", &["rotate", "prepare"]).await;
        let id = prepared["data"]["authorization_id"].as_str().unwrap();
        let denied = app(Some(services), false);
        assert!(matches!(
            denied
                .execute(args(
                    &root.0,
                    "root",
                    &["operation", "sign", "--prepared", id]
                ))
                .await,
            Err(ark30_cli::Error::ApprovalDenied)
        ));
        let before = run(
            &application,
            &root.0,
            "root",
            &["wallet", "status", "--authenticate"],
        )
        .await;
        assert_eq!(before["data"]["current_key_exposed"], false);
        assert!(
            application
                .execute(args(
                    &root.0,
                    "root",
                    &["operation", "cancel", "--prepared", &"00".repeat(64)]
                ))
                .await
                .is_err()
        );
        let unchanged = run(
            &application,
            &root.0,
            "root",
            &["wallet", "status", "--authenticate"],
        )
        .await;
        assert_eq!(unchanged["data"]["pending"], before["data"]["pending"]);
        let cancelled = run(
            &application,
            &root.0,
            "root",
            &["operation", "cancel", "--prepared", id],
        )
        .await;
        assert_eq!(cancelled["data"]["cancelled"], true);
        assert_eq!(cancelled["data"]["authorization_id"], id);
        assert!(cancelled["data"]["status"]["pending"].is_null());
        assert_eq!(
            cancelled["data"]["status"]["state"],
            before["data"]["state"]
        );
        assert_eq!(cancelled["data"]["status"]["current_key_exposed"], false);
        let replacement = run(&application, &root.0, "root", &["rotate", "prepare"]).await;
        let replacement_id = replacement["data"]["authorization_id"].as_str().unwrap();
        assert_ne!(replacement_id, id);
        assert!(
            application
                .execute(args(
                    &root.0,
                    "root",
                    &["operation", "sign", "--prepared", id]
                ))
                .await
                .is_err()
        );
        run(
            &application,
            &root.0,
            "root",
            &["operation", "sign", "--prepared", replacement_id],
        )
        .await;
        assert!(
            application
                .execute(args(
                    &root.0,
                    "root",
                    &["operation", "cancel", "--prepared", replacement_id]
                ))
                .await
                .is_err()
        );
        assert_eq!(chain.inner.accepted_count(), 0);
        assert_eq!(chain.executed.load(std::sync::atomic::Ordering::Relaxed), 0);
    });
}

#[test]
fn e2e_native_reports_both_success_and_failure_without_undoing_the_ark_transition() {
    runtime().block_on(async {
        for fail in [false, true] {
            let (root, _, application, chain) = e2e_root().await;
            if fail {
                chain.fail_native();
            }
            let result = run(
                &application,
                &root.0,
                "root",
                &[
                    "demo",
                    "run-e2e",
                    "--execute",
                    "--to",
                    "0.0.1234",
                    "--hbar",
                    "1",
                ],
            )
            .await;
            let report = &result["data"];
            assert_eq!(report["epoch_after"], 1);
            assert_eq!(report["commitment_transition_verified"], true);
            assert_eq!(report["hcs_anchor_confirmed"], true);
            assert_eq!(report["native_outcome_observed"], true);
            assert_eq!(report["native_transfer_executed"], !fail);
            assert_eq!(report["execution_result_anchor_confirmed"], true);
            assert_eq!(
                report["outcome"],
                if fail { "native-failed" } else { "completed" }
            );
            assert_eq!(
                report["native_status"],
                if fail {
                    "INSUFFICIENT_ACCOUNT_BALANCE"
                } else {
                    "SUCCESS"
                }
            );
            assert!(report["native_fee_tinybars"].as_u64().unwrap() > 0);
            assert!(report["execution_receipt_bytes"].as_u64().unwrap() <= 1024);
            assert_eq!(chain.executed.load(std::sync::atomic::Ordering::Relaxed), 1);
            assert_eq!(
                chain
                    .result_anchors
                    .load(std::sync::atomic::Ordering::Relaxed),
                1
            );
            assert!(report["wallet_status"]["pending"].is_null());
            assert!(report["wallet_status"]["execution"].is_null());
            let entry = &report["wallet_status"]["execution_history"][0];
            for key in [
                "authorization_id",
                "artifact_hash",
                "native_transaction_id",
                "result_transaction_id",
                "result_topic_sequence",
            ] {
                assert_eq!(entry[key], report[key], "{key}");
            }
        }
    });
}

#[test]
fn e2e_pending_result_reports_native_success_and_recovers_original_ids_after_expiry() {
    runtime().block_on(async {
        let (root, services, application, chain) = e2e_root().await;
        chain.fault(support::native::Fault::ResultNotObserved);
        chain.lose_execution_response();
        chain.lose_result_response();
        // Establish the observed-native/result-pending phase independently. A
        // one-second budget may expire during expensive Root anchor validation.
        assert!(matches!(
            application
                .execute(args(
                    &root.0,
                    "root",
                    &[
                        "demo",
                        "transfer",
                        "--execute",
                        "--to",
                        "0.0.1234",
                        "--hbar",
                        "1",
                        "--memo",
                        "ARK-30 E2E"
                    ]
                ))
                .await,
            Err(ark30_cli::Error::Client(ark30_client::Error::Chain(
                ark30_chain::Error::SubmissionUncertain
            )))
        ));
        let command = [
            "demo",
            "run-e2e",
            "--execute",
            "--to",
            "0.0.1234",
            "--hbar",
            "1",
            "--wait-seconds",
            "1",
        ];
        let result = run(&application, &root.0, "root", &command).await;
        let report = &result["data"];
        assert_eq!(report["outcome"], "reconciliation-required");
        assert_eq!(report["hcs_anchor_confirmed"], true);
        assert_eq!(report["native_transfer_executed"], true);
        assert_eq!(report["execution_result_anchor_confirmed"], false);
        assert_eq!(
            report["wallet_status"]["execution"]["phase"],
            "result-submitted"
        );
        assert!(report["result_topic_sequence"].is_null());
        let original = report["authorization_id"].clone();
        let native = report["native_transaction_id"].clone();
        let result_id = report["result_transaction_id"].clone();
        assert!(matches!(
            application
                .execute(args(
                    &root.0,
                    "root",
                    &[
                        "demo",
                        "run-e2e",
                        "--execute",
                        "--to",
                        "0.0.5678",
                        "--hbar",
                        "1",
                        "--wait-seconds",
                        "1"
                    ]
                ))
                .await,
            Err(ark30_cli::Error::InvalidInput)
        ));
        assert!(matches!(
            application
                .execute(args(
                    &root.0,
                    "root",
                    &["demo", "run-e2e", "--audit-only", "--wait-seconds", "1"]
                ))
                .await,
            Err(ark30_cli::Error::InvalidInput)
        ));
        chain.fault(support::native::Fault::None);
        let late = Application::new(
            Box::new(Input {
                approved: false,
                seen: Arc::new(Mutex::new(vec![])),
            }),
            Some(services),
            Some(Arc::new(LateClock)),
        )
        .unwrap();
        let recovered = run(&late, &root.0, "root", &command).await;
        let recovered = &recovered["data"];
        assert_eq!(recovered["outcome"], "completed");
        assert_eq!(recovered["authorization_id"], original);
        assert_eq!(recovered["native_transaction_id"], native);
        assert_eq!(recovered["result_transaction_id"], result_id);
        assert_eq!(recovered["artifact_hash"], report["artifact_hash"]);
        assert_eq!(recovered["epoch_after"], 1);
        assert_eq!(recovered["execution_result_anchor_confirmed"], true);
        assert_eq!(chain.executed.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(
            chain
                .result_anchors
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    });
}

#[test]
fn e2e_root_automation_denial_leaves_prepared_unsigned_and_can_resume_interactively() {
    runtime().block_on(async {
        let (root, _, application, chain) = e2e_root().await;
        assert!(matches!(
            application
                .execute(args(&root.0, "root", &["--yes", "demo", "run-e2e"]))
                .await,
            Err(ark30_cli::Error::ApprovalDenied)
        ));
        let status = run(&application, &root.0, "root", &["rotate", "status"]).await;
        assert_eq!(status["data"]["pending"]["phase"], "prepared");
        assert_eq!(status["data"]["current_key_exposed"], false);
        let result = run(&application, &root.0, "root", &["demo", "run-e2e"]).await;
        assert_eq!(
            result["data"]["authorization_id"],
            status["data"]["pending"]["authorization_id"]
        );
        assert_eq!(result["data"]["outcome"], "completed");
        assert_eq!(chain.executed.load(std::sync::atomic::Ordering::Relaxed), 0);
    });
}

#[test]
fn e2e_expired_signed_report_preserves_action_without_creating_a_native_submission() {
    runtime().block_on(async {
        let (root, services, application, chain) = e2e_root().await;
        let prepared = run(&application, &root.0, "root", &["rotate", "prepare"]).await;
        let id = prepared["data"]["authorization_id"].as_str().unwrap();
        run(
            &application,
            &root.0,
            "root",
            &["operation", "sign", "--prepared", id],
        )
        .await;
        let signed_before = std::fs::read(root.0.join("root/wallet.vault")).unwrap();
        let late = Application::new(
            Box::new(Input {
                approved: false,
                seen: Arc::new(Mutex::new(vec![])),
            }),
            Some(services),
            Some(Arc::new(LateClock)),
        )
        .unwrap();
        let result = run(
            &late,
            &root.0,
            "root",
            &["demo", "run-e2e", "--wait-seconds", "1"],
        )
        .await;
        let report = &result["data"];
        assert_eq!(report["outcome"], "reconciliation-required");
        assert_eq!(report["authorization_id"], id);
        assert_eq!(report["authorization_verified"], true);
        assert_eq!(report["hcs_anchor_confirmed"], false);
        assert_eq!(report["commitment_transition_verified"], false);
        assert_eq!(report["native_transfer_executed"], false);
        assert_eq!(report["epoch_before"], 0);
        assert_eq!(report["epoch_after"], 0);
        assert!(report["authorization_transaction_id"].is_null());
        assert_eq!(report["wallet_status"]["pending"]["phase"], "signed");
        assert_eq!(report["wallet_status"]["pending"]["authorization_id"], id);
        assert_eq!(report["last_observation_error"], "authorization expired");
        assert_eq!(
            std::fs::read(root.0.join("root/wallet.vault")).unwrap(),
            signed_before
        );
        assert_eq!(chain.executed.load(std::sync::atomic::Ordering::Relaxed), 0);
    });
}

#[test]
fn e2e_rejects_inconsistent_native_arguments_at_parse_time() {
    for tail in [
        vec!["--execute"],
        vec!["--execute", "--to", "0.0.2", "--audit-only"],
        vec!["--wait-seconds", "0"],
        vec!["--wait-seconds", "601"],
    ] {
        let mut args = vec!["ark", "demo", "run-e2e"];
        args.extend(tail);
        assert!(Cli::try_parse_from(args).is_err());
    }
}

#[test]
fn standard_and_protected_cli_genesis_activate_only_after_exact_root_registration() {
    runtime().block_on(async {
        for profile in ["standard", "protected"] {
            let root = Root::new();
            let services = Arc::new(Services::new());
            let app = app(Some(services.clone()), true);
            run(
                &app,
                &root.0,
                "root",
                &[
                    "chain",
                    "configure",
                    "--topic",
                    "0.0.111",
                    "--operator",
                    "0.0.2",
                ],
            )
            .await;
            let init = run(
                &app,
                &root.0,
                "root",
                &[
                    "wallet",
                    "init",
                    "--profile",
                    "root",
                    "--bootstrap-root",
                    "--portable",
                ],
            )
            .await;
            services.register(&init, &root.0, "root");
            let chain = Arc::new(support::native::NativeChain::new(
                ChainScope::new("hedera:local", "0.0.111").unwrap(),
                state(&init["data"]["status"]["state"]),
            ));
            *services.chain.lock().unwrap() = Some(chain.clone());
            let operational = run(
                &app,
                &root.0,
                "op",
                &[
                    "wallet",
                    "init",
                    "--profile",
                    profile,
                    "--root-authority",
                    init["data"]["status"]["state"]["current_commitment"]
                        .as_str()
                        .unwrap(),
                    "--portable",
                ],
            )
            .await;
            services.register(&operational, &root.0, "op");
            assert_eq!(operational["data"]["status"]["registered"], false);
            assert!(matches!(
                app.execute(args(&root.0, "op", &["rotate", "prepare"]))
                    .await,
                Err(ark30_cli::Error::Client(ark30_client::Error::Wallet(
                    ark30_wallet::Error::NotRegistered
                )))
            ));
            let registration = root.0.join("registration.cbor");
            run(
                &app,
                &root.0,
                "op",
                &[
                    "policy",
                    "registration",
                    "--file",
                    registration.to_str().unwrap(),
                ],
            )
            .await;
            let root_policy = root.0.join("root-policy.cbor");
            run(
                &app,
                &root.0,
                "root",
                &["policy", "show", "--file", root_policy.to_str().unwrap()],
            )
            .await;
            let root_state = root.0.join("root-state.json");
            std::fs::write(
                &root_state,
                serde_json::to_vec(&init["data"]["status"]["state"]).unwrap(),
            )
            .unwrap();
            let prepared = run(
                &app,
                &root.0,
                "root",
                &[
                    "operation",
                    "prepare",
                    "--purpose",
                    "register-policy",
                    "--file",
                    registration.to_str().unwrap(),
                ],
            )
            .await;
            run(
                &app,
                &root.0,
                "root",
                &[
                    "operation",
                    "sign",
                    "--prepared",
                    prepared["data"]["authorization_id"].as_str().unwrap(),
                ],
            )
            .await;
            let signed = root.0.join("root-signed.cbor");
            run(
                &app,
                &root.0,
                "root",
                &["operation", "export", "--file", signed.to_str().unwrap()],
            )
            .await;
            let submitted = run(
                &app,
                &root.0,
                "root",
                &["operation", "submit", "--file", signed.to_str().unwrap()],
            )
            .await;
            let tx = submitted["data"]["status"]["checkpoints"][0]["transaction_id"]
                .as_str()
                .unwrap();
            let late = Application::new(
                Box::new(Input {
                    approved: true,
                    seen: Arc::new(Mutex::new(vec![])),
                }),
                Some(services.clone()),
                Some(Arc::new(LateClock)),
            )
            .unwrap();
            let activated = run(
                &late,
                &root.0,
                "op",
                &[
                    "policy",
                    "activate",
                    "--file",
                    signed.to_str().unwrap(),
                    "--root-policy",
                    root_policy.to_str().unwrap(),
                    "--root-state",
                    root_state.to_str().unwrap(),
                    "--transaction",
                    tx,
                ],
            )
            .await;
            assert_eq!(activated["data"]["registered"], true);
            assert_eq!(activated["data"]["reconciliation_required"], false);
            let prepared = run(&app, &root.0, "op", &["rotate", "prepare"]).await;
            run(
                &app,
                &root.0,
                "op",
                &[
                    "--yes",
                    "operation",
                    "sign",
                    "--prepared",
                    prepared["data"]["authorization_id"].as_str().unwrap(),
                ],
            )
            .await;
            let signed_op = root.0.join("op-signed.cbor");
            run(
                &app,
                &root.0,
                "op",
                &["operation", "export", "--file", signed_op.to_str().unwrap()],
            )
            .await;
            let result = run(
                &app,
                &root.0,
                "op",
                &["operation", "submit", "--file", signed_op.to_str().unwrap()],
            )
            .await;
            assert_eq!(result["data"]["status"]["state"]["current_epoch"], 1);
            assert_eq!(chain.inner.accepted_count(), 2);
            let report = run(
                &app,
                &root.0,
                "op",
                &[
                    "--yes",
                    "demo",
                    "run-e2e",
                    "--audit-only",
                    "--wait-seconds",
                    "600",
                ],
            )
            .await;
            let report = &report["data"];
            assert_eq!(
                report["profile"],
                if profile == "standard" {
                    "Standard"
                } else {
                    "Protected"
                }
            );
            assert_eq!(
                report["algorithm_set"],
                if profile == "standard" {
                    serde_json::json!(["ML-DSA-65"])
                } else {
                    serde_json::json!(["ML-DSA-87", "SLH-DSA-SHAKE-192s"])
                }
            );
            assert_eq!(report["epoch_before"], 1);
            assert_eq!(report["epoch_after"], 2);
            assert_eq!(report["sequence"], 1);
            assert_eq!(report["authorization_verified"], true);
            assert_eq!(report["commitment_transition_verified"], true);
            assert_eq!(report["hcs_anchor_confirmed"], true);
            assert_eq!(report["native_transfer_executed"], false);
            assert_eq!(report["evidence_kind"], "simulated");
            assert_eq!(report["outcome"], "completed");
            assert_eq!(chain.inner.accepted_count(), 3);
            assert_eq!(chain.executed.load(std::sync::atomic::Ordering::Relaxed), 0);
        }
    });
}
