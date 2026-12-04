use crate::{Error, PreparedTransaction, TransactionKind};
use ark30_chain::{ChainScope, PublicPersistStep, PublicRecordStore, SubmissionPlan};
use ark30_codec::Value;
use hiero_sdk_proto::{sdk, services};
use prost::Message;
use sha2_native::{Digest, Sha384};
use std::path::Path;
const MAX_BYTES: usize = 16 * 1024;
const MAX_RECORD: usize = 20 * 1024;

/// Structurally checked public native bytes. Loading this type grants no send,
/// ARK verification or native outcome authority; independent ledger observation
/// and approved-body validation remain required. It contains no signing key.
pub struct SavedNativeTransaction {
    pub(crate) kind: TransactionKind,
    pub(crate) plan: SubmissionPlan,
    pub(crate) bytes: Vec<u8>,
    pub(crate) hash: [u8; 48],
    pub(crate) sender: [u8; 64],
    pub(crate) expires_at: Option<i64>,
}
impl SavedNativeTransaction {
    /// Exact original native plan, never regenerated on retrieval.
    pub fn plan(&self) -> &SubmissionPlan {
        &self.plan
    }
    /// Conventional native SHA-384, checked against canonical signed bytes.
    pub fn native_hash(&self) -> &[u8; 48] {
        &self.hash
    }
    /// Original public SDK single-node transaction-list bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Original record purpose, not a privately verified authorization.
    pub fn kind(&self) -> TransactionKind {
        self.kind
    }
    /// Exact bounded public record encoding; not a secret serialization.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let expiry = Value::Array(
            self.expires_at
                .map(|time| {
                    if time >= 0 {
                        Value::Unsigned(time as u64)
                    } else {
                        Value::Negative(time)
                    }
                })
                .into_iter()
                .collect(),
        );
        ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Unsigned(kind_id(self.kind))),
            (3, Value::Text(self.plan.scope().network().into())),
            (4, Value::Text(self.plan.scope().topic().into())),
            (5, Value::Text(self.plan.transaction_id().into())),
            (6, Value::Bytes(self.bytes.clone())),
            (7, Value::Bytes(self.hash.to_vec())),
            (8, Value::Bytes(self.sender.to_vec())),
            (9, expiry),
        ]))
        .map_err(|_| Error::InvalidObservation)
    }
    /// Bounded canonical untrusted decode and native hash/ID/type checks.
    /// This deliberately avoids SDK parsing of arbitrary native protobuf bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD {
            return Err(Error::Limit);
        }
        let Value::Map(fields) =
            ark30_codec::decode(bytes).map_err(|_| Error::InvalidObservation)?
        else {
            return Err(Error::InvalidObservation);
        };
        if fields.len() != 9
            || !fields
                .iter()
                .enumerate()
                .all(|(i, (key, _))| *key == i as u64 + 1)
            || unsigned(&fields[0].1)? != 1
        {
            return Err(Error::InvalidObservation);
        }
        let kind = match unsigned(&fields[1].1)? {
            1 => TransactionKind::Authorization,
            2 => TransactionKind::Transfer,
            3 => TransactionKind::ExecutionResult,
            _ => return Err(Error::InvalidObservation),
        };
        let plan = SubmissionPlan::new(
            ChainScope::new(text(&fields[2].1)?, text(&fields[3].1)?)?,
            text(&fields[4].1)?,
        )?;
        if !matches!(
            plan.scope().network(),
            "hedera:local" | "hedera:testnet" | "hedera:mainnet"
        ) {
            return Err(Error::InvalidObservation);
        }
        let topic = plan
            .scope()
            .topic()
            .parse::<ark30_chain::NumericAccountId>()?;
        if topic.to_string() != plan.scope().topic() {
            return Err(Error::InvalidObservation);
        }
        crate::mirror::canonical_id(plan.transaction_id())?;
        let native = blob(&fields[5].1)?;
        if native.is_empty() || native.len() > MAX_BYTES {
            return Err(Error::Limit);
        }
        let hash = blob(&fields[6].1)?
            .try_into()
            .map_err(|_| Error::InvalidObservation)?;
        let sender = blob(&fields[7].1)?
            .try_into()
            .map_err(|_| Error::InvalidObservation)?;
        let Value::Array(expiry) = &fields[8].1 else {
            return Err(Error::InvalidObservation);
        };
        let expires_at = match expiry.as_slice() {
            [] => None,
            [Value::Negative(time)] => Some(*time),
            [Value::Unsigned(time)] => {
                Some(i64::try_from(*time).map_err(|_| Error::InvalidObservation)?)
            }
            _ => return Err(Error::InvalidObservation),
        };
        if (kind == TransactionKind::ExecutionResult) != expires_at.is_none() {
            return Err(Error::InvalidObservation);
        }
        validate_native(native, &hash, &plan, kind)?;
        let saved = Self {
            kind,
            plan,
            bytes: native.to_vec(),
            hash,
            sender,
            expires_at,
        };
        if saved.encode()?.as_slice() != bytes {
            return Err(Error::InvalidObservation);
        }
        Ok(saved)
    }
    pub(crate) fn from_prepared(prepared: &PreparedTransaction) -> Self {
        Self {
            kind: prepared.kind,
            plan: prepared.plan.clone(),
            bytes: prepared.bytes.clone(),
            hash: prepared.hash,
            sender: prepared.sender,
            expires_at: prepared.expires_at,
        }
    }
}
/// Blocking exact native-byte persistence. Put accepts only the sealed verified-
/// only builder output; get returns untrusted public data, never a send token.
pub trait NativeByteStore: Send + Sync {
    /// Durable create-if-absent before any native send; collision rejects.
    fn put(&self, prepared: &PreparedTransaction) -> Result<(), Error>;
    /// Retrieve original scoped bytes. Missing local data never proves no send.
    fn get(&self, plan: &SubmissionPlan) -> Result<Option<SavedNativeTransaction>, Error>;
}
/// Protected immutable Unix public native records. Opens an existing caller-
/// selected directory and retains the same no-follow/durability invariants as
/// canonical artifact publication. No signing key or secret is persisted.
pub struct LocalNativeStore {
    inner: PublicRecordStore,
}
impl LocalNativeStore {
    /// Open an explicitly created protected directory, without credential access.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            inner: PublicRecordStore::open(directory)?,
        })
    }
    /// Cache canonical public native bytes for the exact original scoped plan.
    /// This grants no send capability or execution proof. Independent native
    /// hash/body/intent/outcome validation still applies on every recovery.
    pub fn import_record(&self, plan: &SubmissionPlan, bytes: &[u8]) -> Result<(), Error> {
        self.import_record_with_fault(plan, bytes, &mut |_| false)
    }
    /// Five immutable public-cache durability boundaries; conflicting existing
    /// records never overwrite. Missing bytes are unavailable, not nonexecution.
    pub fn import_record_with_fault(
        &self,
        plan: &SubmissionPlan,
        bytes: &[u8],
        fault: &mut dyn FnMut(PublicPersistStep) -> bool,
    ) -> Result<(), Error> {
        let saved = SavedNativeTransaction::decode(bytes)?;
        if saved.plan() != plan {
            return Err(Error::BindingMismatch);
        }
        Ok(self.inner.put_with_fault(&record_key(plan), bytes, fault)?)
    }
    /// Exact native record durability fault injection. Uncertain installation
    /// permits only identical-byte retry; never choose a replacement value ID.
    pub fn put_with_fault(
        &self,
        prepared: &PreparedTransaction,
        fault: &mut dyn FnMut(PublicPersistStep) -> bool,
    ) -> Result<(), Error> {
        let saved = SavedNativeTransaction::from_prepared(prepared);
        let bytes = saved.encode()?;
        SavedNativeTransaction::decode(&bytes)?;
        Ok(self
            .inner
            .put_with_fault(&record_key(&saved.plan), &bytes, fault)?)
    }
}
impl NativeByteStore for LocalNativeStore {
    fn put(&self, prepared: &PreparedTransaction) -> Result<(), Error> {
        self.put_with_fault(prepared, &mut |_| false)
    }
    fn get(&self, plan: &SubmissionPlan) -> Result<Option<SavedNativeTransaction>, Error> {
        crate::mirror::canonical_id(plan.transaction_id())?;
        let Some(bytes) = self.inner.get(&record_key(plan))? else {
            return Ok(None);
        };
        let saved = SavedNativeTransaction::decode(&bytes)?;
        if saved.plan != *plan {
            return Err(Error::BindingMismatch);
        }
        Ok(Some(saved))
    }
}
fn record_key(plan: &SubmissionPlan) -> [u8; 64] {
    let mut fields = Vec::new();
    for value in [
        plan.scope().network(),
        plan.scope().topic(),
        plan.transaction_id(),
    ] {
        fields.extend_from_slice(&(value.len() as u64).to_be_bytes());
        fields.extend_from_slice(value.as_bytes());
    }
    ark30_crypto::hash_parts(&[b"HOL-ARK-30/HEDERA-NATIVE-RECORD/v1", &fields])
}
fn kind_id(kind: TransactionKind) -> u64 {
    match kind {
        TransactionKind::Authorization => 1,
        TransactionKind::Transfer => 2,
        TransactionKind::ExecutionResult => 3,
    }
}
fn unsigned(value: &Value) -> Result<u64, Error> {
    if let Value::Unsigned(n) = value {
        Ok(*n)
    } else {
        Err(Error::InvalidObservation)
    }
}
fn text(value: &Value) -> Result<&str, Error> {
    if let Value::Text(text) = value {
        Ok(text)
    } else {
        Err(Error::InvalidObservation)
    }
}
fn blob(value: &Value) -> Result<&[u8], Error> {
    if let Value::Bytes(bytes) = value {
        Ok(bytes)
    } else {
        Err(Error::InvalidObservation)
    }
}
// SDK 0.45 can repeat identical body/signatures in deprecated wrapper fields.
// Reject conflicting alternatives while accepting only exact aliases.
#[allow(deprecated)]
pub(crate) fn checked_native_body(
    bytes: &[u8],
    hash: &[u8; 48],
    transaction_id: &str,
) -> Result<(services::TransactionBody, services::SignaturePair), Error> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::Limit);
    }
    let list = sdk::TransactionList::decode(bytes).map_err(|_| Error::InvalidObservation)?;
    if list.transaction_list.len() != 1 || list.encode_to_vec() != bytes {
        return Err(Error::InvalidObservation);
    }
    let transaction = &list.transaction_list[0];
    if transaction.body.is_some() || transaction.sigs.is_some() {
        return Err(Error::InvalidObservation);
    }
    let actual: [u8; 48] = Sha384::digest(&transaction.signed_transaction_bytes).into();
    if actual != *hash {
        return Err(Error::BindingMismatch);
    }
    let signed =
        services::SignedTransaction::decode(transaction.signed_transaction_bytes.as_slice())
            .map_err(|_| Error::InvalidObservation)?;
    if signed.encode_to_vec() != transaction.signed_transaction_bytes
        || signed.use_serialized_tx_message_hash_algorithm
        || (!transaction.body_bytes.is_empty() && transaction.body_bytes != signed.body_bytes)
        || transaction
            .sig_map
            .as_ref()
            .is_some_and(|map| Some(map) != signed.sig_map.as_ref())
        || signed
            .sig_map
            .as_ref()
            .is_none_or(|map| map.sig_pair.len() != 1)
    {
        return Err(Error::InvalidObservation);
    }
    let pair = &signed
        .sig_map
        .as_ref()
        .ok_or(Error::InvalidObservation)?
        .sig_pair[0];
    if !matches!(&pair.signature,
        Some(services::signature_pair::Signature::Ed25519(sig)) if sig.len()==64 && pair.pub_key_prefix.len()==32)
        && !matches!(&pair.signature,
        Some(services::signature_pair::Signature::EcdsaSecp256k1(sig)) if sig.len()==64 && pair.pub_key_prefix.len()==33)
    {
        return Err(Error::InvalidObservation);
    }
    let body = services::TransactionBody::decode(signed.body_bytes.as_slice())
        .map_err(|_| Error::InvalidObservation)?;
    if body.encode_to_vec() != signed.body_bytes {
        return Err(Error::InvalidObservation);
    }
    let id = crate::mirror::canonical_id(transaction_id)?;
    let body_id = body
        .transaction_id
        .as_ref()
        .ok_or(Error::InvalidObservation)?;
    let account = body_id
        .account_id
        .as_ref()
        .ok_or(Error::InvalidObservation)?;
    let time = body_id
        .transaction_valid_start
        .as_ref()
        .ok_or(Error::InvalidObservation)?;
    if body_id.scheduled
        || body_id.nonce != 0
        || account.shard_num
            != i64::try_from(id.account_id.shard).map_err(|_| Error::InvalidObservation)?
        || account.realm_num
            != i64::try_from(id.account_id.realm).map_err(|_| Error::InvalidObservation)?
        || account.account
            != Some(services::account_id::Account::AccountNum(
                i64::try_from(id.account_id.num).map_err(|_| Error::InvalidObservation)?,
            ))
        || time.seconds != id.valid_start.unix_timestamp()
        || time.nanos
            != i32::try_from(id.valid_start.nanosecond()).map_err(|_| Error::InvalidObservation)?
    {
        return Err(Error::BindingMismatch);
    }
    Ok((body, pair.clone()))
}

fn validate_native(
    bytes: &[u8],
    hash: &[u8; 48],
    plan: &SubmissionPlan,
    kind: TransactionKind,
) -> Result<(), Error> {
    let (body, _) = checked_native_body(bytes, hash, plan.transaction_id())?;
    if !matches!(
        (&body.data, kind),
        (
            Some(services::transaction_body::Data::CryptoTransfer(_)),
            TransactionKind::Transfer
        ) | (
            Some(services::transaction_body::Data::ConsensusSubmitMessage(_)),
            TransactionKind::Authorization | TransactionKind::ExecutionResult
        )
    ) {
        return Err(Error::BindingMismatch);
    }
    if let Some(services::transaction_body::Data::ConsensusSubmitMessage(message)) = &body.data {
        let topic = plan
            .scope()
            .topic()
            .parse::<ark30_chain::NumericAccountId>()?;
        let actual = message.topic_id.as_ref().ok_or(Error::InvalidObservation)?;
        if actual.shard_num
            != i64::try_from(topic.shard()).map_err(|_| Error::InvalidObservation)?
            || actual.realm_num
                != i64::try_from(topic.realm()).map_err(|_| Error::InvalidObservation)?
            || actual.topic_num
                != i64::try_from(topic.number()).map_err(|_| Error::InvalidObservation)?
        {
            return Err(Error::BindingMismatch);
        }
    }
    Ok(())
}
