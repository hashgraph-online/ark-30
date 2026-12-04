//! One recoverable authorization demonstration; all claims derive from verified
//! bytes and authenticated, queried wallet checkpoints. No benchmark is invented.
use crate::{
    Application, Error,
    app::Options,
    files,
    output::{self, CommandResult},
};
use ark30_chain::{AuthorizationArtifact, ExecutionMode, Tinybars, TransferIntent};
use ark30_client::{ArkClient, OperationDraft, PreparedInspection, WorkflowOutcome};
use ark30_core::{IdentityState, VerificationContext};
use ark30_keystore::FileStore;
use ark30_wallet::{PendingState, WalletStatus};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

pub(crate) struct Request {
    pub network: String,
    pub to: Option<String>,
    pub hbar: String,
    pub memo: String,
    pub execute: bool,
    pub wait_seconds: u16,
    pub report_file: Option<PathBuf>,
}
struct PublicArtifact {
    hash: [u8; 64],
    bytes: usize,
    receipt_bytes: usize,
}
struct Observations<'a> {
    public: Option<&'a PublicArtifact>,
    queried: bool,
    execute: bool,
    evidence: &'a str,
    wait_seconds: u16,
    elapsed: Duration,
    last_error: Option<String>,
}

fn matches_request(view: &PreparedInspection, draft: &OperationDraft) -> Result<(), Error> {
    let env = view.envelope();
    if env.purpose != draft.purpose
        || env.operation != draft.operation
        || env.operation_context != draft.context
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

// Historical verification is a report/query operation. It grants no live send
// capability: submit/execute retain their independent current-clock checks.
async fn artifact(
    app: &Application,
    client: &ArkClient<FileStore>,
    prior: IdentityState,
) -> Result<PublicArtifact, Error> {
    let signed = client.export_signed().await?;
    let policy = client.binding().policy.clone();
    app.worker(move || {
        let env = ark30_core::AuthorizationEnvelope::decode(&signed.envelope_bytes)?;
        let verified = ark30_core::verify_authorization(
            &ark30_crypto::RustCryptoProvider::new(),
            &policy,
            &prior,
            &signed,
            VerificationContext::new(env.issued_at, &env.purpose),
        )
        .map_err(Error::Verification)?;
        let public = AuthorizationArtifact::new(policy, signed, &verified)?;
        let bytes = public.encode()?;
        Ok(PublicArtifact {
            hash: ark30_crypto::hash_parts(&[&bytes]),
            bytes: bytes.len(),
            receipt_bytes: ark30_chain::ArkReceiptV1::from_verified(&verified)?
                .encode()?
                .len(),
        })
    })
    .await
}

fn temporary(error: ark30_client::Error) -> bool {
    match error {
        ark30_client::Error::Chain(
            ark30_chain::Error::Unavailable | ark30_chain::Error::SubmissionUncertain,
        ) => true,
        ark30_client::Error::Wallet(ark30_wallet::Error::Chain(
            ark30_chain::Error::Unavailable | ark30_chain::Error::SubmissionUncertain,
        )) => true,
        // An expired original action stays queryable, without a replacement ID.
        ark30_client::Error::Wallet(ark30_wallet::Error::Verification(
            ark30_core::VerificationError::Expired,
        )) => true,
        _ => false,
    }
}

pub(crate) async fn run(
    app: &Application,
    options: &Options,
    request: Request,
) -> Result<CommandResult, Error> {
    let started = Instant::now();
    if !(1..=600).contains(&request.wait_seconds) || (request.execute && request.to.is_none()) {
        return Err(Error::Arguments);
    }
    let config = app.config(options).await?;
    if config.network != request.network {
        return Err(Error::InvalidInput);
    }
    let draft = if let Some(to) = &request.to {
        let intent = TransferIntent::new(
            &config.network,
            config.operator.ok_or(Error::Prerequisite)?,
            to.parse()?,
            Tinybars::parse_hbar(&request.hbar)?,
            config.fee,
            &request.memo,
            if request.execute {
                ExecutionMode::Execute
            } else {
                ExecutionMode::AuditOnly
            },
        )?;
        OperationDraft {
            purpose: "transfer".into(),
            operation: intent.encode()?,
            context: vec![],
            lifetime_secs: 600,
        }
    } else {
        OperationDraft {
            purpose: "rotate".into(),
            operation: ark30_codec::encode(&ark30_codec::Value::Map(vec![
                (1, ark30_codec::Value::Unsigned(1)),
                (2, ark30_codec::Value::Text("ark30:rotate".into())),
            ]))?,
            context: vec![],
            lifetime_secs: 600,
        }
    };
    if let Some(path) = request.report_file.clone() {
        app.worker(move || files::check_new(&path)).await?;
    }
    let client = app.open(options, true).await?;
    let initial = client.status().await?;
    let mut view = if initial.pending.is_some() {
        Some(client.inspect().await?)
    } else if initial.execution.is_some() {
        Some(client.inspect_execution().await?)
    } else {
        None
    };
    if let Some(view) = &view {
        matches_request(view, &draft)?;
    }
    let mut public = if matches!(
        initial.pending,
        Some(PendingState::Signed { .. } | PendingState::Submitted { .. })
    ) {
        Some(
            artifact(
                app,
                &client,
                initial.state.clone().ok_or(Error::InvalidInput)?,
            )
            .await?,
        )
    } else {
        None
    };
    let mut last_error = None;
    let mut queried = false;
    match client.reconcile().await {
        Ok(_) => queried = true,
        Err(error) if view.is_some() && temporary(error) => last_error = Some(error.to_string()),
        Err(error) => return Err(error.into()),
    }
    if view.is_none() {
        client.prepare(draft).await?;
        view = Some(client.inspect().await?);
    }
    let view = view.ok_or(Error::InvalidInput)?;
    if matches!(
        client.status().await?.pending,
        Some(PendingState::Prepared { .. })
    ) && queried
    {
        app.sign(&client, options, Some(*view.authorization_id()))
            .await?;
        public = Some(
            artifact(
                app,
                &client,
                client.status().await?.state.ok_or(Error::InvalidInput)?,
            )
            .await?,
        );
    }
    let polling = Instant::now();
    let budget = Duration::from_secs(u64::from(request.wait_seconds));
    let mut execution_approved = false;
    loop {
        let status = client.status().await?;
        let anchored = queried
            && status
                .checkpoints
                .iter()
                .any(|c| &c.authorization_id == view.authorization_id());
        let result_recorded = status
            .execution_history
            .iter()
            .any(|e| e.receipt.authorization_id() == view.authorization_id());
        if anchored && (!request.execute || result_recorded) {
            break;
        }
        if polling.elapsed() >= budget {
            break;
        }
        let result = if !queried || matches!(status.pending, Some(PendingState::Prepared { .. })) {
            client.reconcile().await
        } else if status.pending.is_some() {
            client.submit().await
        } else if request.execute && status.execution.is_some() {
            if !execution_approved {
                app.approve_execution(&client, options).await?;
                execution_approved = true;
            }
            client.execute_pending().await
        } else {
            return Err(Error::InvalidInput);
        };
        match result {
            Ok(outcome) => {
                queried = true;
                last_error = None;
                if outcome == WorkflowOutcome::Ready
                    && matches!(
                        client.status().await?.pending,
                        Some(PendingState::Prepared { .. })
                    )
                {
                    app.sign(&client, options, Some(*view.authorization_id()))
                        .await?;
                    public = Some(
                        artifact(
                            app,
                            &client,
                            client.status().await?.state.ok_or(Error::InvalidInput)?,
                        )
                        .await?,
                    );
                }
            }
            Err(error) if temporary(error) => {
                last_error = Some(error.to_string());
            }
            Err(error) => return Err(error.into()),
        }
        tokio::time::sleep(
            Duration::from_millis(100).min(budget.saturating_sub(polling.elapsed())),
        )
        .await;
    }
    let status = client.status().await?;
    let report = report(
        &view,
        &status,
        Observations {
            public: public.as_ref(),
            queried,
            execute: request.execute,
            evidence: app.evidence_kind(),
            wait_seconds: request.wait_seconds,
            elapsed: started.elapsed(),
            last_error,
        },
    )?;
    client.shutdown().await?;
    if let Some(path) = request.report_file {
        let bytes = serde_json::to_vec_pretty(&report).map_err(|_| Error::InvalidInput)?;
        app.worker(move || files::write_new(&path, &bytes)).await?;
    }
    Ok(CommandResult::new("demo.run-e2e", report))
}

fn report(
    view: &PreparedInspection,
    status: &WalletStatus,
    observations: Observations<'_>,
) -> Result<Value, Error> {
    let Observations {
        public,
        queried,
        execute,
        evidence,
        wait_seconds,
        elapsed,
        last_error,
    } = observations;
    let env = view.envelope();
    let id = view.authorization_id();
    let checkpoint = status
        .checkpoints
        .iter()
        .find(|c| &c.authorization_id == id);
    if let (Some(public), Some(checkpoint)) = (public, checkpoint) {
        if public.hash != checkpoint.artifact_hash {
            return Err(Error::InvalidInput);
        }
    }
    let anchored = queried && checkpoint.is_some();
    let transition = anchored
        && status.state.as_ref().is_some_and(|state| {
            state.identity_id == env.identity_id
                && state.policy_id == env.policy_id
                && env.key_epoch.checked_add(1) == Some(state.current_epoch)
                && env.sequence_number.checked_add(1) == Some(state.next_sequence)
                && state.current_commitment == env.next_key_commitment
                && state.recovery_epoch == env.recovery_epoch
        });
    let history = status
        .execution_history
        .iter()
        .find(|e| e.receipt.authorization_id() == id);
    let journal = status
        .execution
        .as_ref()
        .filter(|e| &e.authorization_id == id);
    let receipt = history
        .map(|e| &e.receipt)
        .or_else(|| journal.and_then(|e| e.observed.as_ref()));
    if let Some(receipt) = receipt {
        let checkpoint = checkpoint.ok_or(Error::InvalidInput)?;
        if receipt.artifact_hash() != &checkpoint.artifact_hash
            || receipt.operation_hash() != &ark30_crypto::hash_parts(&[&env.operation])
            || receipt.authorization_transaction() != checkpoint.transaction_id
            || receipt.authorization_topic_sequence() != checkpoint.topic_sequence
        {
            return Err(Error::InvalidInput);
        }
    }
    let native_succeeded =
        receipt.is_some_and(|r| matches!(r.status(), ark30_chain::ExecutionStatus::Succeeded));
    let native_failed =
        receipt.is_some_and(|r| matches!(r.status(), ark30_chain::ExecutionStatus::Failed(_)));
    let complete = transition && (!execute || history.is_some());
    let profile = match view.profile() {
        ark30_core::Profile::Standard => "Standard",
        ark30_core::Profile::Protected => "Protected",
        ark30_core::Profile::Root => "Root",
    };
    let inspection = output::inspection(view);
    let hash = public
        .map(|p| p.hash)
        .or_else(|| checkpoint.map(|c| c.artifact_hash));
    let mut report = json!({
        "schema":"ark30.e2e/v1","ark_protocol":"ARK-30","sdk_version":env!("CARGO_PKG_VERSION"),
        "profile":profile,"network":env.network_id,"identity_id":env.identity_id,
        "epoch_before":env.key_epoch,"epoch_after":status.state.as_ref().map(|s|s.current_epoch),"sequence":env.sequence_number,
        "algorithm_set":inspection["algorithm_names"],"authorization_id":output::hex(id),
        "policy_id":output::hex(&env.policy_id),"purpose":env.purpose,
        "current_commitment":output::hex(&env.current_key_commitment),"next_commitment":output::hex(&env.next_key_commitment),
        "transfer_intent":inspection.get("transfer"),
        "authorization_verified":public.is_some() || anchored,
        "authorization_verification_time":env.issued_at,"live_send_checks":"enforced independently by ArkClient",
        "commitment_transition_verified":transition,"hcs_anchor_confirmed":anchored,
        "native_transfer_executed":native_succeeded,"native_outcome_observed":receipt.is_some(),
        "native_status":receipt.map(|r|r.status().code()),"execution_result_anchor_confirmed":queried && history.is_some(),
        "native_network_authority":"Hedera native operator key","ark_enforcement_scope":"application authorization gate",
        "mode":if execute {"execute"}else{"audit-only"},"evidence_kind":evidence,
        "outcome":if complete && native_failed {"native-failed"}else if complete {"completed"}else{"reconciliation-required"},
        "benchmark_record":null,"b0_available":false,"artifact_hash":hash.as_ref().map(|h|output::hex(h)),
        "artifact_bytes":public.map(|p|p.bytes),"authorization_receipt_bytes":public.map(|p|p.receipt_bytes),
        "execution_receipt_bytes":receipt.map(|r|r.encode().map(|b|b.len())).transpose()?,
        "build_provenance":crate::app::version(),"authorization_topic":view.scope().topic()
    });
    let references = json!({
        "authorization_transaction_id":checkpoint.map(|c|c.transaction_id.as_str()).or(match &status.pending {
            Some(PendingState::Submitted {chain_submission_id,..})=>Some(chain_submission_id.as_str()),_=>None}),
        "authorization_topic_sequence":checkpoint.map(|c|c.topic_sequence),
        "authorization_consensus_time":checkpoint.map(|c|json!({"seconds":c.consensus_time.seconds,"nanos":c.consensus_time.nanos})),
        "native_transaction_id":receipt.map(|r|r.native_transaction()).or_else(||journal.and_then(|j|j.native_transaction_id.as_deref())),
        "native_consensus_time":receipt.map(|r|json!({"seconds":r.consensus_time().seconds,"nanos":r.consensus_time().nanos})),
        "native_fee_tinybars":receipt.map(|r|r.fee_tinybars()),"authorization_fee_tinybars":null,"authorization_fee_available":false,
        "result_transaction_id":history.map(|h|h.result_transaction_id.as_str()).or_else(||journal.and_then(|j|j.result_transaction_id.as_deref())),
        "result_topic_sequence":history.map(|h|h.result_topic_sequence),
        "result_consensus_time":history.map(|h|json!({"seconds":h.result_consensus_time.seconds,"nanos":h.result_consensus_time.nanos})),
        "reconciliation_budget_seconds":wait_seconds,"workflow_elapsed_millis":elapsed.as_millis() as u64,
        "budget_scope":"polling admission; bounded in-flight client calls finish before shutdown",
        "last_observation_error":last_error,"raw_signatures_included":false,"wallet_status":output::status(status)
    });
    report
        .as_object_mut()
        .ok_or(Error::InvalidInput)?
        .extend(references.as_object().ok_or(Error::InvalidInput)?.clone());
    Ok(report)
}
