use crate::{Error, HederaConfig, Network};
use ark30_chain::{
    ArkReceiptV1, ArtifactReference, SubmissionPlan, ValidatedAnchor, ValidatedExecution,
    authorize_transfer,
};
use ark30_core::VerifiedAuthorization;
use hiero_sdk::{
    AccountId, AnyTransaction, Client, Hbar, LedgerId, PrivateKey, TopicId,
    TopicMessageSubmitTransaction, TransactionId, TransferTransaction,
};
use prost::Message;
use time::{Duration, OffsetDateTime};

/// Native body purpose, separate from ARK signing/rotation authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionKind {
    /// Compact verified ARK authorization, never raw PQ signatures.
    Authorization,
    /// Exact approved native Execute HBAR transfer.
    Transfer,
    /// Separately validated native outcome, with no second key rotation.
    ExecutionResult,
}
/// Frozen/signed public native transaction with a selected node and exact ID.
/// Its bytes are conventional operator signatures, not wallet secret material.
/// No raw SDK transaction/signer or send capability is exposed by this type.
///
/// ```compile_fail
/// let forged = ark30_hedera::PreparedTransaction {};
/// ```
pub struct PreparedTransaction {
    pub(crate) kind: TransactionKind,
    pub(crate) plan: SubmissionPlan,
    pub(crate) bytes: Vec<u8>,
    pub(crate) hash: [u8; 48],
    pub(crate) sender: [u8; 64],
    pub(crate) expires_at: Option<i64>,
}
impl PreparedTransaction {
    /// Original exact scoped transaction identity.
    pub fn plan(&self) -> &SubmissionPlan {
        &self.plan
    }
    /// Conventional native SHA-384 hash of the selected signed transaction.
    pub fn native_hash(&self) -> &[u8; 48] {
        &self.hash
    }
    /// Public SDK transaction-list bytes for independent native-body inspection.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Authorization, transfer or linked result.
    pub fn kind(&self) -> TransactionKind {
        self.kind
    }
}
/// Offline verified-only native builders. Takes a separately supplied native
/// operator key, never an ARK wallet handle, and performs no file/network I/O.
/// This object intentionally has no Debug/Display or secret-export method.
pub struct NativeTransactions {
    pub(crate) config: HederaConfig,
    key: PrivateKey,
}
impl NativeTransactions {
    /// Adopt explicit native authority/configuration without reading credentials
    /// or starting the SDK's automatic network updater.
    pub fn new(config: HederaConfig, key: PrivateKey) -> Self {
        Self { config, key }
    }
    /// Immutable independently selected network/topic/operator/fees.
    pub fn config(&self) -> &HederaConfig {
        &self.config
    }
    /// Create the initial HCS identity offline. Wallet must save it before send;
    /// retry callers pass the saved plan instead of calling this method again.
    pub fn prepare_anchor(
        &self,
        authorization: &VerifiedAuthorization,
        now: i64,
    ) -> Result<SubmissionPlan, Error> {
        self.check_authorization(authorization, now)?;
        self.fresh_plan(now)
    }
    /// Derive the same native ID from the queried canonical anchor across
    /// retries and backups lacking a later native plan. Never uses retry time.
    pub fn prepare_transfer(
        &self,
        authorization: &VerifiedAuthorization,
        anchor: &ValidatedAnchor,
        now: i64,
    ) -> Result<SubmissionPlan, Error> {
        transfer_plan(&self.config, authorization, anchor, now)
    }
    /// Initial result publication ID. Wallet saves it before send; retries must
    /// use that exact saved ID. An accepted historical outcome may publish later.
    pub fn prepare_result(
        &self,
        execution: &ValidatedExecution,
        now: i64,
    ) -> Result<SubmissionPlan, Error> {
        if execution.scope() != &self.config.scope {
            return Err(Error::BindingMismatch);
        }
        self.fresh_plan(now)
    }
    /// Build exactly the compact verified receipt, one <=1024-byte HCS message.
    /// Artifact reference must have been published/verified by the caller client.
    pub fn build_anchor(
        &self,
        authorization: &VerifiedAuthorization,
        artifact: &ArtifactReference,
        plan: &SubmissionPlan,
        now: i64,
    ) -> Result<PreparedTransaction, Error> {
        self.check_authorization(authorization, now)?;
        if artifact.signed_hash() != authorization.artifact_hash() {
            return Err(Error::BindingMismatch);
        }
        let payload = ArkReceiptV1::from_verified(authorization)?.encode()?;
        self.message(
            TransactionKind::Authorization,
            payload,
            plan,
            now,
            Some(authorization.envelope().expires_at),
        )
    }
    /// Build only the exact signed Execute operation after private canonical
    /// anchor validation. No substitute recipient/amount parameter exists.
    pub fn build_transfer(
        &self,
        authorization: &VerifiedAuthorization,
        anchor: &ValidatedAnchor,
        plan: &SubmissionPlan,
        now: i64,
    ) -> Result<PreparedTransaction, Error> {
        let gate = authorize_transfer(
            authorization,
            anchor,
            self.config.scope.network(),
            self.config.operator,
            self.config.maximum_fee,
            now,
        )?;
        if self.prepare_transfer(authorization, anchor, now)? != *plan {
            return Err(Error::BindingMismatch);
        }
        let id = self.check_plan(plan, now)?;
        // Bind native consensus validity to the signed ARK expiry as well as
        // the fixed plan. A network delay cannot spend after the approved interval.
        let remaining = i128::from(authorization.envelope().expires_at)
            - i128::from(id.valid_start.unix_timestamp());
        let duration = remaining.min(120);
        // Conservative application window; actual native network configuration
        // is still checked during genuine E2E acceptance.
        if duration < 30 {
            return Err(Error::Chain(ark30_chain::Error::InvalidConsensusTime));
        }
        let intent = gate.intent();
        let amount = i64::try_from(intent.amount().value()).map_err(|_| Error::Limit)?;
        let mut transaction = TransferTransaction::new();
        transaction
            .transaction_id(id)
            .node_account_ids([account(self.config.node)])
            .transaction_valid_duration(Duration::seconds(
                i64::try_from(duration).map_err(|_| Error::Limit)?,
            ))
            .max_transaction_fee(Hbar::from_tinybars(
                i64::try_from(intent.maximum_fee().value()).map_err(|_| Error::Limit)?,
            ))
            .transaction_memo(intent.memo())
            .hbar_transfer(account(intent.source()), Hbar::from_tinybars(-amount))
            .hbar_transfer(account(intent.destination()), Hbar::from_tinybars(amount));
        transaction
            .freeze()
            .map_err(|_| Error::Sdk)?
            .sign(self.key.clone());
        let hash = transaction
            .get_transaction_hash()
            .map_err(|_| Error::Sdk)?
            .0;
        let bytes = transaction.to_bytes().map_err(|_| Error::Sdk)?;
        self.bounded_transaction(
            bytes,
            hash,
            plan,
            TransactionKind::Transfer,
            Some(authorization.envelope().expires_at),
        )
    }
    /// Build a privately validated exact native result, independent of key rotation.
    pub fn build_result(
        &self,
        execution: &ValidatedExecution,
        plan: &SubmissionPlan,
        now: i64,
    ) -> Result<PreparedTransaction, Error> {
        if execution.scope() != &self.config.scope {
            return Err(Error::BindingMismatch);
        }
        self.message(
            TransactionKind::ExecutionResult,
            execution.receipt().encode()?,
            plan,
            now,
            None,
        )
    }
    /// Send a privately constructed frozen transaction once, keeping its exact
    /// ID/node/signature bytes. The wallet/client must durably save the plan and
    /// independently query before this call. Requires a Tokio runtime with I/O
    /// and time enabled. Acknowledgment is never an ARK or native outcome proof.
    /// All attempted-send errors are uncertain and require independent lookup.
    pub(crate) async fn submit(
        &self,
        transaction: &PreparedTransaction,
        now: i64,
    ) -> Result<ark30_chain::SubmissionOutcome, Error> {
        self.check_prepared(transaction, now)?;
        let mut native = AnyTransaction::from_bytes(&transaction.bytes).map_err(|_| Error::Sdk)?;
        native.freeze().map_err(|_| Error::Sdk)?;
        if native
            .get_transaction_id()
            .is_none_or(|id| id.to_string() != transaction.plan.transaction_id())
            || native.get_transaction_hash().map_err(|_| Error::Sdk)?.0 != transaction.hash
        {
            return Err(Error::BindingMismatch);
        }
        let _runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::Configuration)?;
        let client = Client::for_network(std::collections::HashMap::from([(
            self.config.consensus_endpoint.clone(),
            account(self.config.node),
        )]))
        .map_err(|_| Error::Configuration)?;
        client.set_default_regenerate_transaction_id(false);
        client.set_max_attempts(1);
        client.set_operator(account(self.config.operator), self.key.clone());
        client.set_default_max_transaction_fee(Hbar::from_tinybars(
            i64::try_from(self.config.maximum_fee.value()).map_err(|_| Error::Limit)?,
        ));
        client.set_ledger_id(match self.config.network {
            Network::Local => None,
            Network::Testnet => Some(LedgerId::testnet()),
            Network::Mainnet => Some(LedgerId::mainnet()),
        });
        let response = native
            .execute_with_timeout(&client, self.config.timeout)
            .await
            .map_err(crate::submission_error::classify)?;
        if response.transaction_id.to_string() != transaction.plan.transaction_id()
            || response.transaction_hash.0 != transaction.hash
            || response.node_account_id != account(self.config.node)
        {
            return Err(Error::SubmissionUncertain);
        }
        Ok(ark30_chain::SubmissionOutcome::Acknowledged)
    }
    /// Check opaque transaction origin and live validity without network I/O.
    /// A transaction built by a different operator/configuration is rejected.
    pub fn check_prepared(&self, transaction: &PreparedTransaction, now: i64) -> Result<(), Error> {
        self.check_plan(&transaction.plan, now)?;
        if transaction.sender != self.fingerprint() {
            return Err(Error::BindingMismatch);
        }
        if transaction.expires_at.is_some_and(|expiry| now > expiry) {
            return Err(Error::Chain(ark30_chain::Error::InvalidConsensusTime));
        }
        Ok(())
    }
    /// Construct raw requested-operation evidence only after independently
    /// observed ID/hash/node/payer/fee/memo/time match the saved public native
    /// transaction. Decode the requested body rather than outcome transfers,
    /// which include fees and may omit a failed requested transfer entirely.
    /// This is synchronous bounded work; run it on a caller's CPU worker.
    pub fn observe_transfer(
        &self,
        prepared: &PreparedTransaction,
        record: &crate::MirrorTransaction,
    ) -> Result<ark30_chain::ExecutionObservation, Error> {
        if prepared.sender != self.fingerprint() {
            return Err(Error::BindingMismatch);
        }
        observe_saved_transfer(
            &self.config,
            &crate::SavedNativeTransaction::from_prepared(prepared),
            record,
        )
    }
    fn message(
        &self,
        kind: TransactionKind,
        payload: Vec<u8>,
        plan: &SubmissionPlan,
        now: i64,
        expires_at: Option<i64>,
    ) -> Result<PreparedTransaction, Error> {
        if payload.len() > ark30_chain::MAX_RECEIPT {
            return Err(Error::Limit);
        }
        let id = self.check_plan(plan, now)?;
        let mut transaction = TopicMessageSubmitTransaction::new();
        transaction
            .transaction_id(id)
            .node_account_ids([account(self.config.node)])
            .transaction_valid_duration(Duration::seconds(120))
            .regenerate_transaction_id(false)
            .max_transaction_fee(Hbar::from_tinybars(
                i64::try_from(self.config.maximum_fee.value()).map_err(|_| Error::Limit)?,
            ))
            .topic_id(TopicId::new(
                self.config.topic.shard(),
                self.config.topic.realm(),
                self.config.topic.number(),
            ))
            .message(payload)
            .max_chunks(1)
            .chunk_size(1024);
        transaction
            .freeze()
            .map_err(|_| Error::Sdk)?
            .sign(self.key.clone());
        let hash = transaction
            .get_transaction_hash()
            .map_err(|_| Error::Sdk)?
            .0;
        let bytes = transaction.to_bytes().map_err(|_| Error::Sdk)?;
        self.bounded_transaction(bytes, hash, plan, kind, expires_at)
    }
    fn check_authorization(
        &self,
        authorization: &VerifiedAuthorization,
        now: i64,
    ) -> Result<(), Error> {
        let env = authorization.envelope();
        if env.network_id != self.config.scope.network() {
            return Err(Error::BindingMismatch);
        }
        if now > env.expires_at || i128::from(env.issued_at) > i128::from(now) + 120 {
            return Err(Error::Chain(ark30_chain::Error::InvalidConsensusTime));
        }
        Ok(())
    }
    pub(crate) fn check_plan(
        &self,
        plan: &SubmissionPlan,
        now: i64,
    ) -> Result<TransactionId, Error> {
        if plan.scope() != &self.config.scope {
            return Err(Error::BindingMismatch);
        }
        let id = crate::mirror::canonical_id(plan.transaction_id())?;
        if id.to_string() != plan.transaction_id()
            || id.account_id != account(self.config.operator)
            || id.scheduled
            || id.nonce.is_some()
        {
            return Err(Error::BindingMismatch);
        }
        // A stale plan remains the same identity; no automatic replanning occurs.
        let start = i128::from(id.valid_start.unix_timestamp());
        if i128::from(now) < start || i128::from(now) > start + 120 {
            return Err(Error::Chain(ark30_chain::Error::InvalidConsensusTime));
        }
        Ok(id)
    }
    fn fresh_plan(&self, now: i64) -> Result<SubmissionPlan, Error> {
        let nanos = u32::from_be_bytes(ark30_crypto::random_array::<4>().map_err(|_| Error::Sdk)?)
            % 1_000_000_000;
        self.plan_at(now.checked_sub(5).ok_or(Error::Limit)?, nanos)
    }
    fn plan_at(&self, seconds: i64, nanos: u32) -> Result<SubmissionPlan, Error> {
        plan_at(&self.config, seconds, nanos)
    }
    fn fingerprint(&self) -> [u8; 64] {
        // Length-prefix variable public fields to bind the entire selected sender.
        let fields = [
            self.config.scope.network().as_bytes(),
            self.config.scope.topic().as_bytes(),
            self.config.consensus_endpoint.as_bytes(),
            self.config.mirror.as_str().as_bytes(),
        ];
        let mut bytes = Vec::new();
        for field in fields {
            bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
            bytes.extend_from_slice(field);
        }
        ark30_crypto::hash_parts(&[
            b"HOL-ARK-30/HEDERA-SENDER/v1",
            &bytes,
            &self.key.public_key().to_bytes(),
            self.config.operator.to_string().as_bytes(),
            self.config.node.to_string().as_bytes(),
            &self.config.maximum_fee.value().to_be_bytes(),
        ])
    }
    fn bounded_transaction(
        &self,
        bytes: Vec<u8>,
        hash: [u8; 48],
        plan: &SubmissionPlan,
        kind: TransactionKind,
        expires_at: Option<i64>,
    ) -> Result<PreparedTransaction, Error> {
        if bytes.len() > 16 * 1024 {
            return Err(Error::Limit);
        }
        Ok(PreparedTransaction {
            kind,
            plan: plan.clone(),
            bytes,
            hash,
            sender: self.fingerprint(),
            expires_at,
        })
    }
}
/// Inspect original saved public bytes against independent native metadata.
/// Returns raw operation evidence only, never a private confirmation or send
/// capability. Caller must validate the exact approved authorization/anchor and
/// run this bounded protobuf/hash work on a worker; no native key is needed.
pub fn observe_saved_transfer(
    config: &HederaConfig,
    saved: &crate::SavedNativeTransaction,
    record: &crate::MirrorTransaction,
) -> Result<ark30_chain::ExecutionObservation, Error> {
    use hiero_sdk_proto::{sdk, services};
    if saved.kind != TransactionKind::Transfer
        || saved.plan.scope() != config.scope()
        || record.kind != "CRYPTOTRANSFER"
        || record.transaction_id != saved.plan.transaction_id()
        || record.native_hash != saved.hash
        || record.payer != config.operator
        || record.node != config.node
    {
        return Err(Error::BindingMismatch);
    }
    let list = sdk::TransactionList::decode(saved.bytes.as_slice()).map_err(|_| Error::Sdk)?;
    if list.transaction_list.len() != 1 {
        return Err(Error::BindingMismatch);
    }
    if record
        .raw_bytes
        .as_ref()
        .is_some_and(|raw| raw != &saved.bytes && *raw != list.transaction_list[0].encode_to_vec())
    {
        return Err(Error::BindingMismatch);
    }
    let signed = services::SignedTransaction::decode(
        list.transaction_list[0].signed_transaction_bytes.as_slice(),
    )
    .map_err(|_| Error::Sdk)?;
    let body =
        services::TransactionBody::decode(signed.body_bytes.as_slice()).map_err(|_| Error::Sdk)?;
    let duration = body
        .transaction_valid_duration
        .as_ref()
        .map(|d| d.seconds)
        .filter(|d| (30..=120).contains(d))
        .ok_or(Error::BindingMismatch)?;
    if body.encode_to_vec() != signed.body_bytes
        || body.batch_key.is_some()
        || !body.max_custom_fees.is_empty()
        || body.high_volume
        || body.memo.as_bytes() != record.memo
        || body.transaction_fee != record.maximum_fee
        || body.transaction_fee > config.maximum_fee.value()
        || record.charged_fee > record.maximum_fee
        || record.valid_duration != u64::try_from(duration).map_err(|_| Error::BindingMismatch)?
    {
        return Err(Error::BindingMismatch);
    }
    let id = crate::mirror::canonical_id(&record.transaction_id)?;
    if record.valid_start.seconds != id.valid_start.unix_timestamp()
        || record.valid_start.nanos != id.valid_start.nanosecond()
    {
        return Err(Error::BindingMismatch);
    }
    let start = (record.valid_start.seconds, record.valid_start.nanos);
    let actual = (record.time.seconds, record.time.nanos);
    if actual <= start
        || (i128::from(actual.0), actual.1) > (i128::from(start.0) + i128::from(duration), start.1)
        || saved
            .expires_at
            .is_some_and(|expiry| record.time.seconds > expiry)
        || record.time.nanos >= 1_000_000_000
    {
        return Err(Error::Chain(ark30_chain::Error::InvalidConsensusTime));
    }
    let Some(services::transaction_body::Data::CryptoTransfer(transfer)) = body.data else {
        return Err(Error::BindingMismatch);
    };
    if !transfer.token_transfers.is_empty() {
        return Err(Error::BindingMismatch);
    }
    let entries = transfer
        .transfers
        .ok_or(Error::BindingMismatch)?
        .account_amounts;
    if entries.len() != 2
        || entries
            .iter()
            .any(|e| e.is_approval || e.hook_call.is_some())
    {
        return Err(Error::BindingMismatch);
    }
    let debit = entries
        .iter()
        .find(|e| e.amount < 0)
        .ok_or(Error::BindingMismatch)?;
    let credit = entries
        .iter()
        .find(|e| e.amount > 0)
        .ok_or(Error::BindingMismatch)?;
    if i128::from(debit.amount) + i128::from(credit.amount) != 0 {
        return Err(Error::BindingMismatch);
    }
    let numeric =
        |id: &Option<services::AccountId>| -> Result<ark30_chain::NumericAccountId, Error> {
            let id = id.as_ref().ok_or(Error::BindingMismatch)?;
            let Some(services::account_id::Account::AccountNum(number)) = id.account else {
                return Err(Error::BindingMismatch);
            };
            ark30_chain::NumericAccountId::new(
                u64::try_from(id.shard_num).map_err(|_| Error::BindingMismatch)?,
                u64::try_from(id.realm_num).map_err(|_| Error::BindingMismatch)?,
                u64::try_from(number).map_err(|_| Error::BindingMismatch)?,
            )
            .map_err(Error::from)
        };
    let source = numeric(&debit.account_id)?;
    if source != config.operator || numeric(&body.node_account_id)? != config.node {
        return Err(Error::BindingMismatch);
    }
    let intent = ark30_chain::TransferIntent::new(
        config.scope.network(),
        source,
        numeric(&credit.account_id)?,
        ark30_chain::Tinybars::new(
            u64::try_from(credit.amount).map_err(|_| Error::BindingMismatch)?,
        )?,
        ark30_chain::Tinybars::new(body.transaction_fee)?,
        &body.memo,
        ark30_chain::ExecutionMode::Execute,
    )?;
    Ok(ark30_chain::ExecutionObservation {
        scope: config.scope.clone(),
        transaction_id: record.transaction_id.clone(),
        consensus_time: record.time,
        operation_bytes: intent.encode()?,
        status: record.status.clone(),
        fee_tinybars: record.charged_fee,
    })
}

pub(crate) fn transfer_plan(
    config: &HederaConfig,
    authorization: &VerifiedAuthorization,
    anchor: &ValidatedAnchor,
    now: i64,
) -> Result<SubmissionPlan, Error> {
    authorize_transfer(
        authorization,
        anchor,
        config.scope.network(),
        config.operator,
        config.maximum_fee,
        now,
    )?;
    if anchor.scope() != &config.scope {
        return Err(Error::BindingMismatch);
    }
    let time = anchor.consensus_time();
    let hash = ark30_crypto::hash_parts(&[
        b"HOL-ARK-30/HEDERA-TRANSFER-ID/v1",
        authorization.authorization_id(),
        &time.seconds.to_be_bytes(),
        &time.nanos.to_be_bytes(),
        &anchor.topic_sequence().to_be_bytes(),
        config.scope.network().as_bytes(),
        config.scope.topic().as_bytes(),
    ]);
    let nanos = u32::from_be_bytes(hash[..4].try_into().map_err(|_| Error::Sdk)?) % 1_000_000_000;
    let seconds = time.seconds.checked_sub(1).ok_or(Error::Limit)?;
    plan_at(config, seconds, nanos)
}
fn plan_at(config: &HederaConfig, seconds: i64, nanos: u32) -> Result<SubmissionPlan, Error> {
    let valid_start = OffsetDateTime::from_unix_timestamp(seconds)
        .and_then(|time| time.replace_nanosecond(nanos))
        .map_err(|_| Error::Limit)?;
    let id = TransactionId {
        account_id: account(config.operator),
        valid_start,
        scheduled: false,
        nonce: None,
    };
    Ok(SubmissionPlan::new(config.scope.clone(), &id.to_string())?)
}

pub(crate) fn account(id: ark30_chain::NumericAccountId) -> AccountId {
    AccountId::new(id.shard(), id.realm(), id.number())
}
