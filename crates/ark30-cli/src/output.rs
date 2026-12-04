use crate::Error;
use serde_json::{Value, json};
/// Stable public command result. Data is command-specific, documented JSON;
/// signature bytes occur only in an explicitly exported file, never this object.
pub struct CommandResult {
    command: &'static str,
    data: Value,
}
impl CommandResult {
    pub(crate) fn new(command: &'static str, data: Value) -> Self {
        Self { command, data }
    }
    /// Exact one-object success schema; additive changes require schema review.
    pub fn json(&self) -> Value {
        json!({"schema":"ark30.cli/v1","ok":true,"command":self.command,"data":self.data,"error":null})
    }
    /// Safe human rendering of structured public data.
    pub fn human(&self) -> String {
        format!(
            "{}\n{}",
            self.command,
            serde_json::to_string_pretty(&self.data).expect("JSON value")
        )
    }
    /// Exact stable error schema, with redacted message and process status.
    pub fn error_json(command: &str, error: Error) -> Value {
        json!({"schema":"ark30.cli/v1","ok":false,"command":command,"data":null,
            "error":{"code":error.code(),"message":error.to_string(),"exit_code":error.exit_code()}})
    }
}
/// Lowercase public bytes; callers must never pass custody material.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub(crate) fn fixed<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::InvalidInput);
    }
    let mut bytes = [0; N];
    for (target, pair) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *target = u8::from_str_radix(
            std::str::from_utf8(pair).map_err(|_| Error::InvalidInput)?,
            16,
        )
        .map_err(|_| Error::InvalidInput)?;
    }
    Ok(bytes)
}
/// Exact public identity state, with no keys or opening salts.
pub fn state(state: &ark30_core::IdentityState) -> Value {
    json!({"identity_id":state.identity_id,"policy_id":hex(&state.policy_id),"current_epoch":state.current_epoch,
        "next_sequence":state.next_sequence,"current_commitment":hex(&state.current_commitment),"recovery_epoch":state.recovery_epoch})
}
pub(crate) fn profile(profile: ark30_core::Profile) -> &'static str {
    match profile {
        ark30_core::Profile::Standard => "standard",
        ark30_core::Profile::Protected => "protected",
        ark30_core::Profile::Root => "root",
    }
}
/// Complete semantic review of an immutable prepared or native action.
pub fn inspection(view: &ark30_client::PreparedInspection) -> Value {
    let env = view.envelope();
    let mut value = json!({"authorization_id":hex(view.authorization_id()),"profile":profile(view.profile()),"topic":view.scope().topic(),"protocol_version":env.protocol_version,
        "domain":env.domain,"network":env.network_id,"purpose":env.purpose,"identity":env.identity_id,"policy_id":hex(&env.policy_id),
        "epoch":env.key_epoch,"sequence":env.sequence_number,"recovery_epoch":env.recovery_epoch,"issued_at":env.issued_at,"expires_at":env.expires_at,
        "nonce":hex(&env.nonce),"current_commitment":hex(&env.current_key_commitment),"next_commitment":hex(&env.next_key_commitment),
        "algorithms":env.mandatory_algorithms.iter().map(|id|id.wire_id()).collect::<Vec<_>>(),
        "algorithm_names":env.mandatory_algorithms.iter().map(|id|match id {ark30_core::AlgorithmId::MlDsa65=>"ML-DSA-65",ark30_core::AlgorithmId::MlDsa87=>"ML-DSA-87",ark30_core::AlgorithmId::SlhDsaShake192s=>"SLH-DSA-SHAKE-192s",ark30_core::AlgorithmId::SlhDsaShake256s=>"SLH-DSA-SHAKE-256s",ark30_core::AlgorithmId::SlhDsaSha2192s=>"SLH-DSA-SHA2-192s",ark30_core::AlgorithmId::SlhDsaSha2256s=>"SLH-DSA-SHA2-256s"}).collect::<Vec<_>>(),
        "operation_cbor":hex(&env.operation),"context_hex":hex(&env.operation_context),"rotates_after_canonical_anchor":true});
    if let Some(intent) = view.transfer() {
        value["transfer"] = json!({"source":intent.source().to_string(),"destination":intent.destination().to_string(),
        "hbar":intent.amount().hbar_decimal(),"amount_tinybars":intent.amount().value(),"maximum_fee_hbar":intent.maximum_fee().hbar_decimal(),
        "maximum_fee_tinybars":intent.maximum_fee().value(),"memo":intent.memo(),"mode":if intent.mode()==ark30_chain::ExecutionMode::Execute {"execute"}else{"audit-only"}});
    }
    if let Some(registration) = view.registration() {
        value["registration"] = json!({"profile":profile(registration.policy.manifest().profile),
        "policy_id":hex(registration.policy.policy_id()),"manifest_cbor":hex(&registration.policy.encode().expect("immutable valid policy")),
        "identity":registration.policy.manifest().identity_id,"domain":registration.policy.manifest().domain,"network":registration.policy.manifest().network_id,
        "allowed_purposes":registration.policy.manifest().allowed_purposes,"root_authority":hex(&registration.policy.manifest().root_authority),
        "maximum_lifetime_seconds":registration.policy.manifest().max_lifetime_secs,"initial_commitment":hex(&registration.initial_commitment)});
    }
    value
}
/// Authenticated/locked public status with original journal and outcome fields.
pub fn status(status: &ark30_wallet::WalletStatus) -> Value {
    let pending = status.pending.as_ref().map(|phase| match phase {
        ark30_wallet::PendingState::Prepared { authorization_id, next_epoch, next_commitment, .. }=>json!({"phase":"prepared","authorization_id":hex(authorization_id),"next_epoch":next_epoch,"next_commitment":hex(next_commitment)}),
        ark30_wallet::PendingState::Signed { authorization_id, artifact_hash }=>json!({"phase":"signed","authorization_id":hex(authorization_id),"signed_hash":hex(artifact_hash)}),
        ark30_wallet::PendingState::Submitted { authorization_id, chain_submission_id }=>json!({"phase":"submitted","authorization_id":hex(authorization_id),"transaction_id":chain_submission_id}),
    });
    json!({"locked":status.locked,"authenticated":!status.locked,"registered":status.registered,"reconciliation_required":status.reconciliation_required,
        "state":status.state.as_ref().map(state),"pending":pending,"current_key_exposed":status.current_key_exposed,
        "checkpoints":status.checkpoints.iter().map(|c|json!({"authorization_id":hex(&c.authorization_id),"artifact_hash":hex(&c.artifact_hash),
            "artifact_locator":c.artifact_locator,"transaction_id":c.transaction_id,"topic_sequence":c.topic_sequence,"consensus_seconds":c.consensus_time.seconds,"consensus_nanos":c.consensus_time.nanos})).collect::<Vec<_>>(),
        "execution":status.execution.as_ref().map(|e|json!({"authorization_id":hex(&e.authorization_id),"phase":match e.phase {ark30_wallet::ExecutionPhase::AwaitingPlan=>"awaiting-plan",ark30_wallet::ExecutionPhase::Submitted=>"submitted",ark30_wallet::ExecutionPhase::Observed=>"observed",ark30_wallet::ExecutionPhase::ResultSubmitted=>"result-submitted"},"native_transaction_id":e.native_transaction_id,"result_transaction_id":e.result_transaction_id})),
        "execution_history":status.execution_history.iter().map(|entry|json!({"authorization_id":hex(entry.receipt.authorization_id()),"artifact_hash":hex(entry.receipt.artifact_hash()),
            "operation_hash":hex(entry.receipt.operation_hash()),"authorization_transaction_id":entry.receipt.authorization_transaction(),"authorization_topic_sequence":entry.receipt.authorization_topic_sequence(),
            "native_transaction_id":entry.receipt.native_transaction(),"native_status":entry.receipt.status().code(),"native_succeeded":matches!(entry.receipt.status(),ark30_chain::ExecutionStatus::Succeeded),
            "fee_tinybars":entry.receipt.fee_tinybars(),"native_consensus_seconds":entry.receipt.consensus_time().seconds,"native_consensus_nanos":entry.receipt.consensus_time().nanos,
            "result_transaction_id":entry.result_transaction_id,"result_topic_sequence":entry.result_topic_sequence,"result_consensus_seconds":entry.result_consensus_time.seconds,
            "result_consensus_nanos":entry.result_consensus_time.nanos})).collect::<Vec<_>>(),
        "execution_history_count":status.execution_history.len(),"session_scope":"command","locked_after_exit":true})
}
