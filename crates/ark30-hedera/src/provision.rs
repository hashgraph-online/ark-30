use crate::{Error, Network, NetworkConfig};
use ark30_chain::{
    ConsensusTime, ExecutionStatus, NumericAccountId, PublicPersistStep, PublicRecordStore,
};
use ark30_client::BlockingPool;
use ark30_codec::Value;
use hiero_sdk::{
    AnyTransaction, Client, Hbar, LedgerId, PrivateKey, TopicCreateTransaction, TopicId,
    TopicMessageSubmitTransaction, TransactionId,
};
use hiero_sdk_proto::services;
use std::{path::Path, sync::Arc};
use time::{Duration, OffsetDateTime};

/// Exact public topic memo for this provisioning operation.
pub const TOPIC_MEMO: &str = "ARK-30 v0.1 authorization topic";
/// Explicit ninety-day topic renewal period; renewal authority is separate
/// from the maximum transaction fee and must be shown before approval.
pub const TOPIC_RENEW_SECONDS: i64 = 90 * 24 * 60 * 60;

pub(crate) struct SignedNativeMessage {
    pub(crate) plan: TopicCreationPlan,
    pub(crate) bytes: Vec<u8>,
    pub(crate) hash: [u8; 48],
    pub(crate) sender: [u8; 64],
}

/// Native creation identity before a topic exists. It cannot act as an ARK
/// authorization submission plan or establish Root policy/genesis trust.
#[derive(Clone, Eq, PartialEq)]
pub struct TopicCreationPlan {
    network: Network,
    transaction_id: String,
}
impl TopicCreationPlan {
    /// Check a caller-saved identity; no ID generation or network request.
    pub fn new(network: Network, transaction_id: &str) -> Result<Self, Error> {
        crate::mirror::canonical_id(transaction_id)?;
        Ok(Self {
            network,
            transaction_id: transaction_id.into(),
        })
    }
    /// Explicit native network, not response-selected Root trust.
    pub fn network(&self) -> Network {
        self.network
    }
    /// Original canonical SDK identity, unchanged after ambiguous submission.
    pub fn transaction_id(&self) -> &str {
        &self.transaction_id
    }
}
/// Public exact native semantics for review; contains no operator key.
pub struct TopicCreationInspection {
    /// Native payer and explicitly selected auto-renew account.
    pub payer: NumericAccountId,
    /// Exactly one consensus node.
    pub node: NumericAccountId,
    /// Maximum creation transaction fee, excluding future topic renewal fees.
    pub maximum_fee_tinybars: u64,
    /// Full conventional public submit key; native authority, not a PQ Root key.
    pub submit_key: Vec<u8>,
    /// Public algorithm label for the submit key.
    pub submit_algorithm: &'static str,
    /// Explicit renewal period; no implicit SDK choice.
    pub auto_renew_period_seconds: i64,
    /// Exact public topic memo.
    pub topic_memo: String,
    /// False: no admin key is installed by this operation.
    pub admin_key_present: bool,
}
/// Sealed generated native body. Untrusted record decoding cannot create a
/// submission capability. The signature bytes are public, not custody material.
///
/// ```compile_fail
/// use ark30_hedera::{PreparedTopicCreation, SavedTopicCreation};
/// fn forge(saved: SavedTopicCreation) -> PreparedTopicCreation {
///     PreparedTopicCreation { saved }
/// }
/// ```
pub struct PreparedTopicCreation {
    saved: SavedTopicCreation,
}
impl PreparedTopicCreation {
    /// Original native identity.
    pub fn plan(&self) -> &TopicCreationPlan {
        &self.saved.plan
    }
    /// Public signed SDK transaction-list bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.saved.bytes
    }
    /// Conventional native SHA-384 hash.
    pub fn native_hash(&self) -> &[u8; 48] {
        &self.saved.hash
    }
    /// Exact public semantics; run bounded hashing/protobuf work on a worker.
    pub fn inspect(&self) -> Result<TopicCreationInspection, Error> {
        self.saved.inspect()
    }
}
/// Bounded canonical public creation record. This type has no send or Root
/// confirmation capability; native metadata must be retrieved independently.
#[derive(Clone)]
pub struct SavedTopicCreation {
    plan: TopicCreationPlan,
    bytes: Vec<u8>,
    hash: [u8; 48],
    sender: [u8; 64],
}
impl SavedTopicCreation {
    pub(crate) fn sender_fingerprint(&self) -> &[u8; 64] {
        &self.sender
    }
    /// Original native identity before topic creation.
    pub fn plan(&self) -> &TopicCreationPlan {
        &self.plan
    }
    /// Original exact signed bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Original native SHA-384 checked against signed bytes on decode.
    pub fn native_hash(&self) -> &[u8; 48] {
        &self.hash
    }
    /// Exact canonical public record, separate from private wallet custody.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Text(self.plan.network.namespace().into())),
            (3, Value::Text(self.plan.transaction_id.clone())),
            (4, Value::Bytes(self.bytes.clone())),
            (5, Value::Bytes(self.hash.to_vec())),
            (6, Value::Bytes(self.sender.to_vec())),
        ]))
        .map_err(|_| Error::InvalidObservation)
    }
    /// Untrusted bounded decode, native hash/header/body checks and exact
    /// re-encoding. Sender metadata alone never establishes native authority.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Self::decode_for_memo(bytes, TOPIC_MEMO)
    }
    pub(crate) fn decode_for_memo(bytes: &[u8], memo: &str) -> Result<Self, Error> {
        if bytes.len() > 20 * 1024 {
            return Err(Error::Limit);
        }
        let Value::Map(fields) =
            ark30_codec::decode(bytes).map_err(|_| Error::InvalidObservation)?
        else {
            return Err(Error::InvalidObservation);
        };
        if fields.len() != 6
            || fields
                .iter()
                .enumerate()
                .any(|(index, (key, _))| *key != index as u64 + 1)
            || fields[0].1 != Value::Unsigned(1)
        {
            return Err(Error::InvalidObservation);
        }
        let text = |index: usize| match &fields[index].1 {
            Value::Text(text) => Ok(text.as_str()),
            _ => Err(Error::InvalidObservation),
        };
        let blob = |index: usize| match &fields[index].1 {
            Value::Bytes(bytes) => Ok(bytes.as_slice()),
            _ => Err(Error::InvalidObservation),
        };
        let network = match text(1)? {
            "hedera:local" => Network::Local,
            "hedera:testnet" => Network::Testnet,
            "hedera:mainnet" => Network::Mainnet,
            _ => return Err(Error::InvalidObservation),
        };
        let saved = Self {
            plan: TopicCreationPlan::new(network, text(2)?)?,
            bytes: blob(3)?.to_vec(),
            hash: blob(4)?.try_into().map_err(|_| Error::InvalidObservation)?,
            sender: blob(5)?.try_into().map_err(|_| Error::InvalidObservation)?,
        };
        saved.inspect_for_memo(memo)?;
        if saved.encode()? != bytes {
            return Err(Error::InvalidObservation);
        }
        Ok(saved)
    }
    /// Extract only checked public creation semantics, never a private proof.
    pub fn inspect(&self) -> Result<TopicCreationInspection, Error> {
        self.inspect_for_memo(TOPIC_MEMO)
    }
    pub(crate) fn inspect_for_memo(&self, memo: &str) -> Result<TopicCreationInspection, Error> {
        let (body, pair) = crate::native_store::checked_native_body(
            &self.bytes,
            &self.hash,
            &self.plan.transaction_id,
        )?;
        let id = crate::mirror::canonical_id(&self.plan.transaction_id)?;
        let payer =
            NumericAccountId::new(id.account_id.shard, id.account_id.realm, id.account_id.num)?;
        let node = numeric(body.node_account_id.as_ref())?;
        if body.transaction_fee == 0
            || body.transaction_fee > i64::MAX as u64
            || !body.memo.is_empty()
            || body.transaction_valid_duration.as_ref().map(|d| d.seconds) != Some(120)
            || body.batch_key.is_some()
            || body.high_volume
            || !body.max_custom_fees.is_empty()
        {
            return Err(Error::BindingMismatch);
        }
        let Some(services::transaction_body::Data::ConsensusCreateTopic(topic)) = body.data else {
            return Err(Error::BindingMismatch);
        };
        if topic.memo != memo
            || topic.admin_key.is_some()
            || topic.fee_schedule_key.is_some()
            || !topic.custom_fees.is_empty()
            || !topic.fee_exempt_key_list.is_empty()
            || topic.auto_renew_period.as_ref().map(|d| d.seconds) != Some(TOPIC_RENEW_SECONDS)
            || numeric(topic.auto_renew_account.as_ref())? != payer
        {
            return Err(Error::BindingMismatch);
        }
        let key = topic
            .submit_key
            .and_then(|key| key.key)
            .ok_or(Error::BindingMismatch)?;
        let (submit_key, submit_algorithm) = match (key, pair.signature) {
            (
                services::key::Key::Ed25519(key),
                Some(services::signature_pair::Signature::Ed25519(_)),
            ) if key == pair.pub_key_prefix => (key, "Ed25519"),
            (
                services::key::Key::EcdsaSecp256k1(key),
                Some(services::signature_pair::Signature::EcdsaSecp256k1(_)),
            ) if key == pair.pub_key_prefix => (key, "ECDSA-secp256k1"),
            _ => return Err(Error::BindingMismatch),
        };
        Ok(TopicCreationInspection {
            payer,
            node,
            maximum_fee_tinybars: body.transaction_fee,
            submit_key,
            submit_algorithm,
            auto_renew_period_seconds: TOPIC_RENEW_SECONDS,
            topic_memo: memo.into(),
            admin_key_present: false,
        })
    }
}
fn numeric(account: Option<&services::AccountId>) -> Result<NumericAccountId, Error> {
    let account = account.ok_or(Error::BindingMismatch)?;
    let Some(services::account_id::Account::AccountNum(number)) = account.account else {
        return Err(Error::BindingMismatch);
    };
    Ok(NumericAccountId::new(
        u64::try_from(account.shard_num).map_err(|_| Error::BindingMismatch)?,
        u64::try_from(account.realm_num).map_err(|_| Error::BindingMismatch)?,
        u64::try_from(number).map_err(|_| Error::BindingMismatch)?,
    )?)
}
/// Blocking public journal contract. One immutable creation request per native
/// network/payer in this configured store prevents restart creating another ID.
pub trait TopicCreationStore: Send + Sync {
    /// Durable exact signed-byte save before native submission; never overwrite.
    fn save(&self, prepared: &PreparedTopicCreation) -> Result<(), Error>;
    /// Missing local journal is never proof that a previous creation did not run.
    fn load(&self, config: &NetworkConfig) -> Result<Option<SavedTopicCreation>, Error>;
}
/// Immutable protected local public creation journal, isolated from ARK topic
/// artifacts and private wallet snapshots. Opens an existing caller directory.
pub struct LocalTopicCreationStore {
    inner: PublicRecordStore,
}
impl LocalTopicCreationStore {
    /// Open explicitly selected protected public storage without credential I/O.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            inner: PublicRecordStore::open(directory)?,
        })
    }
    /// Five explicit durability-failure boundaries; retry only exact bytes.
    pub fn save_with_fault(
        &self,
        prepared: &PreparedTopicCreation,
        fault: &mut dyn FnMut(PublicPersistStep) -> bool,
    ) -> Result<(), Error> {
        let bytes = prepared.saved.encode()?;
        let saved = SavedTopicCreation::decode(&bytes)?;
        let intent = saved.inspect()?;
        Ok(self.inner.put_with_fault(
            &journal_key(saved.plan.network, intent.payer),
            &bytes,
            fault,
        )?)
    }
}
impl TopicCreationStore for LocalTopicCreationStore {
    fn save(&self, prepared: &PreparedTopicCreation) -> Result<(), Error> {
        self.save_with_fault(prepared, &mut |_| false)
    }
    fn load(&self, config: &NetworkConfig) -> Result<Option<SavedTopicCreation>, Error> {
        let Some(bytes) = self
            .inner
            .get(&journal_key(config.network, config.operator))?
        else {
            return Ok(None);
        };
        let saved = SavedTopicCreation::decode(&bytes)?;
        if saved.plan.network != config.network || saved.inspect()?.payer != config.operator {
            return Err(Error::BindingMismatch);
        }
        Ok(Some(saved))
    }
}
fn journal_key(network: Network, payer: NumericAccountId) -> [u8; 64] {
    ark30_crypto::hash_parts(&[
        b"HOL-ARK-30/HEDERA-TOPIC-CREATION/v1",
        network.namespace().as_bytes(),
        &payer.shard().to_be_bytes(),
        &payer.realm().to_be_bytes(),
        &payer.number().to_be_bytes(),
    ])
}
/// Native topic provisioning authority, separate from ChainAdapter/ARK wallet
/// verification. Constructors and builders perform no file/network discovery.
/// The embedding application must present exact semantics and approve sends.
pub struct TopicProvisioner {
    config: NetworkConfig,
    key: PrivateKey,
}
impl TopicProvisioner {
    /// Adopt explicit conventional operator authority before topic/Root exist.
    pub fn new(config: NetworkConfig, key: PrivateKey) -> Self {
        Self { config, key }
    }
    /// Exact independently selected native configuration.
    pub fn config(&self) -> &NetworkConfig {
        &self.config
    }
    /// Create an initial identity offline. On retry/restart use the journal's
    /// original identity; 404/expiry never authorize calling this again.
    pub fn prepare(&self, now: i64) -> Result<TopicCreationPlan, Error> {
        let seconds = now.checked_sub(5).filter(|s| *s >= 0).ok_or(Error::Limit)?;
        let nanos = u32::from_be_bytes(ark30_crypto::random_array::<4>().map_err(|_| Error::Sdk)?)
            % 1_000_000_000;
        let id = TransactionId {
            account_id: crate::transactions::account(self.config.operator),
            valid_start: OffsetDateTime::from_unix_timestamp(seconds)
                .and_then(|t| t.replace_nanosecond(nanos))
                .map_err(|_| Error::Limit)?,
            scheduled: false,
            nonce: None,
        };
        TopicCreationPlan::new(self.config.network, &id.to_string())
    }
    /// Freeze/sign exact one-node creation, operator submit key, no admin/custom
    /// fees, explicit payer/90-day renewal and the approved configured fee.
    pub fn build(
        &self,
        plan: &TopicCreationPlan,
        now: i64,
    ) -> Result<PreparedTopicCreation, Error> {
        Ok(PreparedTopicCreation {
            saved: self.build_for_memo(plan, now, TOPIC_MEMO)?,
        })
    }
    pub(crate) fn build_for_memo(
        &self,
        plan: &TopicCreationPlan,
        now: i64,
        memo: &str,
    ) -> Result<SavedTopicCreation, Error> {
        if memo.is_empty() || memo.len() > 100 {
            return Err(Error::Limit);
        }
        let id = self.check_plan(plan, now)?;
        let mut native = TopicCreateTransaction::new();
        native
            .transaction_id(id)
            .node_account_ids([crate::transactions::account(self.config.node)])
            .transaction_valid_duration(Duration::seconds(120))
            .max_transaction_fee(Hbar::from_tinybars(
                i64::try_from(self.config.maximum_fee.value()).map_err(|_| Error::Limit)?,
            ))
            .topic_memo(memo)
            .submit_key(self.key.public_key())
            .auto_renew_period(Duration::seconds(TOPIC_RENEW_SECONDS))
            .auto_renew_account_id(crate::transactions::account(self.config.operator));
        native
            .freeze()
            .map_err(|_| Error::Sdk)?
            .sign(self.key.clone());
        let saved = SavedTopicCreation {
            plan: plan.clone(),
            bytes: native.to_bytes().map_err(|_| Error::Sdk)?,
            hash: native.get_transaction_hash().map_err(|_| Error::Sdk)?.0,
            sender: self.fingerprint(),
        };
        saved.inspect_for_memo(memo)?;
        Ok(saved)
    }
    fn check_plan(&self, plan: &TopicCreationPlan, now: i64) -> Result<TransactionId, Error> {
        let id = crate::mirror::canonical_id(plan.transaction_id())?;
        if plan.network != self.config.network
            || id.account_id != crate::transactions::account(self.config.operator)
        {
            return Err(Error::BindingMismatch);
        }
        let start = i128::from(id.valid_start.unix_timestamp());
        if i128::from(now) < start || i128::from(now) > start + 120 {
            return Err(Error::Chain(ark30_chain::Error::InvalidConsensusTime));
        }
        Ok(id)
    }
    pub(crate) fn fingerprint(&self) -> [u8; 64] {
        let mut fields = Vec::new();
        for value in [
            self.config.network.namespace(),
            &self.config.consensus_endpoint,
            self.config.mirror.as_str(),
        ] {
            fields.extend_from_slice(&(value.len() as u64).to_be_bytes());
            fields.extend_from_slice(value.as_bytes());
        }
        ark30_crypto::hash_parts(&[
            b"HOL-ARK-30/HEDERA-TOPIC-SENDER/v1",
            &fields,
            &self.key.public_key().to_bytes(),
            &self.config.operator.shard().to_be_bytes(),
            &self.config.operator.realm().to_be_bytes(),
            &self.config.operator.number().to_be_bytes(),
            &self.config.node.shard().to_be_bytes(),
            &self.config.node.realm().to_be_bytes(),
            &self.config.node.number().to_be_bytes(),
            &self.config.maximum_fee.value().to_be_bytes(),
        ])
    }
    pub(crate) fn restore_for_memo(
        &self,
        saved: SavedTopicCreation,
        memo: &str,
    ) -> Result<SavedTopicCreation, Error> {
        if saved.sender != self.fingerprint() {
            return Err(Error::BindingMismatch);
        }
        let id = crate::mirror::canonical_id(saved.plan.transaction_id())?;
        let expected = self.build_for_memo(&saved.plan, id.valid_start.unix_timestamp(), memo)?;
        if expected.bytes != saved.bytes || expected.hash != saved.hash {
            return Err(Error::BindingMismatch);
        }
        Ok(saved)
    }
    /// Explicit approved native submission. Durable journal save runs on a
    /// bounded worker BEFORE the SDK path; returned acknowledgment is no proof.
    /// Independently query the original ID after every uncertain result.
    pub async fn submit(
        &self,
        prepared: PreparedTopicCreation,
        store: Arc<dyn TopicCreationStore>,
        workers: &BlockingPool,
        now: i64,
    ) -> Result<(), Error> {
        self.check_plan(prepared.plan(), now)?;
        if prepared.saved.sender != self.fingerprint() {
            return Err(Error::BindingMismatch);
        }
        let prepared = workers
            .run(move || Ok(store.save(&prepared).map(|_| prepared)))
            .await
            .map_err(|_| Error::Unavailable)??;
        if query_topic_creation(&self.config, prepared.saved.clone(), workers)
            .await?
            .is_some()
        {
            return Ok(());
        }
        self.send_creation(prepared.saved, TOPIC_MEMO, workers, now)
            .await
    }
    pub(crate) async fn send_creation(
        &self,
        saved: SavedTopicCreation,
        memo: &str,
        workers: &BlockingPool,
        now: i64,
    ) -> Result<(), Error> {
        self.check_plan(saved.plan(), now)?;
        if saved.sender != self.fingerprint() {
            return Err(Error::BindingMismatch);
        }
        let memo = memo.to_owned();
        let saved = workers
            .run(move || Ok(saved.inspect_for_memo(&memo).map(|_| saved)))
            .await
            .map_err(|_| Error::Unavailable)??;
        self.send_native(
            SignedNativeMessage {
                plan: saved.plan,
                bytes: saved.bytes,
                hash: saved.hash,
                sender: saved.sender,
            },
            workers,
            now,
        )
        .await
    }
    pub(crate) fn message_bytes(
        &self,
        plan: &TopicCreationPlan,
        topic: NumericAccountId,
        payload: &[u8],
        now: i64,
    ) -> Result<SignedNativeMessage, Error> {
        if payload.is_empty() || payload.len() > ark30_chain::MAX_RECEIPT || topic.number() == 0 {
            return Err(Error::Limit);
        }
        let id = self.check_plan(plan, now)?;
        let mut transaction = TopicMessageSubmitTransaction::new();
        transaction
            .transaction_id(id)
            .node_account_ids([crate::transactions::account(self.config.node)])
            .transaction_valid_duration(Duration::seconds(120))
            .regenerate_transaction_id(false)
            .max_transaction_fee(Hbar::from_tinybars(
                i64::try_from(self.config.maximum_fee.value()).map_err(|_| Error::Limit)?,
            ))
            .topic_id(TopicId::new(topic.shard(), topic.realm(), topic.number()))
            .message(payload.to_vec())
            .max_chunks(1)
            .chunk_size(1024);
        transaction
            .freeze()
            .map_err(|_| Error::Sdk)?
            .sign(self.key.clone());
        Ok(SignedNativeMessage {
            plan: plan.clone(),
            bytes: transaction.to_bytes().map_err(|_| Error::Sdk)?,
            hash: transaction
                .get_transaction_hash()
                .map_err(|_| Error::Sdk)?
                .0,
            sender: self.fingerprint(),
        })
    }
    pub(crate) async fn send_native(
        &self,
        saved: SignedNativeMessage,
        workers: &BlockingPool,
        now: i64,
    ) -> Result<(), Error> {
        self.check_plan(&saved.plan, now)?;
        if saved.sender != self.fingerprint() {
            return Err(Error::BindingMismatch);
        }
        let (mut native, saved) = workers
            .run(move || {
                let result: Result<_, Error> = (|| {
                    crate::native_store::checked_native_body(
                        &saved.bytes,
                        &saved.hash,
                        saved.plan.transaction_id(),
                    )?;
                    let mut native =
                        AnyTransaction::from_bytes(&saved.bytes).map_err(|_| Error::Sdk)?;
                    native.freeze().map_err(|_| Error::Sdk)?;
                    if native.get_transaction_hash().map_err(|_| Error::Sdk)?.0 != saved.hash
                        || native
                            .get_transaction_id()
                            .is_none_or(|id| id.to_string() != saved.plan.transaction_id())
                    {
                        return Err(Error::BindingMismatch);
                    }
                    Ok((native, saved))
                })();
                Ok(result)
            })
            .await
            .map_err(|_| Error::Unavailable)??;
        let client = Client::for_network(std::collections::HashMap::from([(
            self.config.consensus_endpoint.clone(),
            crate::transactions::account(self.config.node),
        )]))
        .map_err(|_| Error::Configuration)?;
        client.set_default_regenerate_transaction_id(false);
        client.set_max_attempts(1);
        client.set_operator(
            crate::transactions::account(self.config.operator),
            self.key.clone(),
        );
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
        if response.transaction_id.to_string() != saved.plan.transaction_id()
            || response.transaction_hash.0 != saved.hash
            || response.node_account_id != crate::transactions::account(self.config.node)
        {
            return Err(Error::SubmissionUncertain);
        }
        Ok(())
    }
}
/// Independently query the original creation identity without an operator key.
/// Parsing/hash/body work runs on caller-owned bounded workers. A 404 is merely
/// absent observation, never permission for a fresh creation identity or Root pin.
pub async fn query_topic_creation(
    config: &NetworkConfig,
    saved: SavedTopicCreation,
    workers: &BlockingPool,
) -> Result<Option<TopicCreationObservation>, Error> {
    query_creation_for_memo(config, saved, TOPIC_MEMO.into(), workers).await
}
pub(crate) async fn query_creation_for_memo(
    config: &NetworkConfig,
    saved: SavedTopicCreation,
    memo: String,
    workers: &BlockingPool,
) -> Result<Option<TopicCreationObservation>, Error> {
    if saved.plan.network != config.network {
        return Err(Error::BindingMismatch);
    }
    let mirror = crate::MirrorClient::for_network(config.clone())?;
    let bytes = match mirror.transaction(saved.plan.transaction_id()).await? {
        crate::MirrorResponse::NotObserved => return Ok(None),
        crate::MirrorResponse::Found(bytes) => bytes,
    };
    let config = config.clone();
    workers
        .run(move || {
            let outcome: Result<_, Error> = (|| {
                let records = crate::parse_transactions(&bytes)?;
                let Some(record) =
                    crate::select_transaction(&records, saved.plan.transaction_id())?
                else {
                    if records
                        .iter()
                        .any(|record| record.transaction_id == saved.plan.transaction_id())
                    {
                        return Err(Error::SubmissionUncertain);
                    }
                    return Ok(None);
                };
                observe_creation_for_memo(&config, &saved, &record, &memo).map(Some)
            })();
            Ok(outcome)
        })
        .await
        .map_err(|_| Error::Unavailable)?
}
/// Raw checked configured-mirror outcome, separate from ARK authorization or
/// Root genesis. A successful topic ID still requires deliberate configuration.
pub struct TopicCreationObservation {
    /// Original native identity.
    pub transaction_id: String,
    /// Independent native status; failed creation contains no created topic.
    pub status: ExecutionStatus,
    /// Created numeric topic only for a successful native creation.
    pub topic: Option<NumericAccountId>,
    /// Actual native fee.
    pub fee_tinybars: u64,
    /// Independently observed consensus time.
    pub consensus_time: ConsensusTime,
}
/// Compare original public bytes to independently retrieved native metadata.
/// This produces raw outcome evidence only; it does not mint ARK confirmation.
pub fn observe_topic_creation(
    config: &NetworkConfig,
    saved: &SavedTopicCreation,
    record: &crate::MirrorTransaction,
) -> Result<TopicCreationObservation, Error> {
    observe_creation_for_memo(config, saved, record, TOPIC_MEMO)
}
pub(crate) fn observe_creation_for_memo(
    config: &NetworkConfig,
    saved: &SavedTopicCreation,
    record: &crate::MirrorTransaction,
    memo: &str,
) -> Result<TopicCreationObservation, Error> {
    let intent = saved.inspect_for_memo(memo)?;
    let id = crate::mirror::canonical_id(saved.plan.transaction_id())?;
    if saved.plan.network != config.network
        || record.transaction_id != saved.plan.transaction_id
        || record.kind != "CONSENSUSCREATETOPIC"
        || record.native_hash != saved.hash
        || record.payer != config.operator
        || intent.payer != config.operator
        || record.node != config.node
        || intent.node != config.node
        || record.maximum_fee != intent.maximum_fee_tinybars
        || record.maximum_fee > config.maximum_fee.value()
        || record.charged_fee > record.maximum_fee
        || record.valid_duration != 120
        || !record.memo.is_empty()
        || record.valid_start.seconds != id.valid_start.unix_timestamp()
        || record.valid_start.nanos != id.valid_start.nanosecond()
    {
        return Err(Error::BindingMismatch);
    }
    let start = (
        i128::from(record.valid_start.seconds),
        record.valid_start.nanos,
    );
    let actual = (i128::from(record.time.seconds), record.time.nanos);
    if record.time.nanos >= 1_000_000_000 || actual <= start || actual > (start.0 + 120, start.1) {
        return Err(Error::Chain(ark30_chain::Error::InvalidConsensusTime));
    }
    if let Some(raw) = &record.raw_bytes {
        use prost::Message;
        let list = hiero_sdk_proto::sdk::TransactionList::decode(saved.bytes.as_slice())
            .map_err(|_| Error::InvalidObservation)?;
        if raw != &saved.bytes && *raw != list.transaction_list[0].encode_to_vec() {
            return Err(Error::BindingMismatch);
        }
    }
    let topic = match record.status {
        ExecutionStatus::Succeeded => Some(record.entity.ok_or(Error::BindingMismatch)?),
        ExecutionStatus::Failed(_) => {
            if record.entity.is_some() {
                return Err(Error::BindingMismatch);
            }
            None
        }
    };
    Ok(TopicCreationObservation {
        transaction_id: record.transaction_id.clone(),
        status: record.status.clone(),
        topic,
        fee_tinybars: record.charged_fee,
        consensus_time: record.time,
    })
}
