//! Shared checked single-node native HCS bodies and original outcome binding.
use crate::{Error, MirrorTransaction, NetworkConfig, TopicCreationPlan};
use ark30_chain::{ConsensusTime, ExecutionStatus, NumericAccountId};
use hiero_sdk_proto::services;

pub(crate) fn account(account: &services::AccountId) -> Result<NumericAccountId, Error> {
    let Some(services::account_id::Account::AccountNum(number)) = account.account else {
        return Err(Error::BindingMismatch);
    };
    Ok(NumericAccountId::new(
        u64::try_from(account.shard_num).map_err(|_| Error::BindingMismatch)?,
        u64::try_from(account.realm_num).map_err(|_| Error::BindingMismatch)?,
        u64::try_from(number).map_err(|_| Error::BindingMismatch)?,
    )?)
}

pub(crate) fn body(
    bytes: &[u8],
    hash: &[u8; 48],
    id: &str,
    topic: NumericAccountId,
) -> Result<(services::TransactionBody, Vec<u8>), Error> {
    let (body, _) = crate::native_store::checked_native_body(bytes, hash, id)?;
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
    let Some(services::transaction_body::Data::ConsensusSubmitMessage(data)) = &body.data else {
        return Err(Error::BindingMismatch);
    };
    let target = data.topic_id.as_ref().ok_or(Error::BindingMismatch)?;
    let actual = NumericAccountId::new(
        u64::try_from(target.shard_num).map_err(|_| Error::BindingMismatch)?,
        u64::try_from(target.realm_num).map_err(|_| Error::BindingMismatch)?,
        u64::try_from(target.topic_num).map_err(|_| Error::BindingMismatch)?,
    )?;
    if actual != topic
        || data.chunk_info.is_some()
        || data.message.is_empty()
        || data.message.len() > ark30_chain::MAX_RECEIPT
    {
        return Err(Error::BindingMismatch);
    }
    let payload = data.message.clone();
    Ok((body, payload))
}
pub(crate) struct Evidence<'a> {
    pub plan: &'a TopicCreationPlan,
    pub bytes: &'a [u8],
    pub hash: &'a [u8; 48],
    pub topic: NumericAccountId,
    pub after: ConsensusTime,
}
pub(crate) fn check_outcome(
    config: &NetworkConfig,
    e: Evidence<'_>,
    record: &MirrorTransaction,
) -> Result<(), Error> {
    let (body, _) = body(e.bytes, e.hash, e.plan.transaction_id(), e.topic)?;
    let id = crate::mirror::canonical_id(e.plan.transaction_id())?;
    if e.plan.network() != config.network
        || id.account_id != crate::transactions::account(config.operator)
        || record.transaction_id != id.to_string()
        || record.kind != "CONSENSUSSUBMITMESSAGE"
        || record.native_hash != *e.hash
        || record.payer != config.operator
        || record.node != config.node
        || record.maximum_fee != body.transaction_fee
        || record.charged_fee > record.maximum_fee
        || record.valid_duration != 120
        || !record.memo.is_empty()
        || record.valid_start.seconds != id.valid_start.unix_timestamp()
        || record.valid_start.nanos != id.valid_start.nanosecond()
        || record.entity.is_some_and(|t| t != e.topic)
        || (record.status == ExecutionStatus::Succeeded && record.entity != Some(e.topic))
    {
        return Err(Error::BindingMismatch);
    }
    let start = (
        i128::from(record.valid_start.seconds),
        record.valid_start.nanos,
    );
    let time = (i128::from(record.time.seconds), record.time.nanos);
    if record.time.nanos >= 1_000_000_000
        || time <= start
        || time > (start.0 + 120, start.1)
        || (record.time.seconds, record.time.nanos) <= (e.after.seconds, e.after.nanos)
    {
        return Err(Error::InvalidObservation);
    }
    if let Some(raw) = &record.raw_bytes {
        use prost::Message;
        let list = hiero_sdk_proto::sdk::TransactionList::decode(e.bytes)
            .map_err(|_| Error::InvalidObservation)?;
        if raw.as_slice() != e.bytes && *raw != list.transaction_list[0].encode_to_vec() {
            return Err(Error::BindingMismatch);
        }
    }
    Ok(())
}
