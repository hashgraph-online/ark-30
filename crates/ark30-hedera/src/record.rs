use crate::{
    Error, HederaConfig, MirrorMessage,
    mirror_json::{decode_base64, strict_json, text},
    parse_timestamp,
};
use ark30_chain::{ConsensusTime, ExecutionStatus, NumericAccountId};
use serde_json::Value;

/// Strict independently retrieved native metadata. This remains raw evidence,
/// never a private authorization/rotation/execution proof by itself.
#[derive(Clone)]
pub struct MirrorTransaction {
    /// Canonical SDK transaction ID reconstructed from observed mirror ID.
    pub transaction_id: String,
    /// Observed numeric native payer, not taken from requested parameters.
    pub payer: NumericAccountId,
    /// Observed numeric node account.
    pub node: NumericAccountId,
    /// Observed integer consensus timestamp.
    pub time: ConsensusTime,
    /// Exact timestamp text for topic lookup.
    pub timestamp: String,
    /// Native transaction type, including CRYPTOTRANSFER/CONSENSUSSUBMITMESSAGE.
    pub kind: String,
    /// Native SUCCESS or a bounded uppercase failure code.
    pub status: ExecutionStatus,
    /// Actual charged tinybars, independent of the signed maximum.
    pub charged_fee: u64,
    /// Observed transaction fee ceiling in tinybars.
    pub maximum_fee: u64,
    /// Observed native valid-start timestamp.
    pub valid_start: ConsensusTime,
    /// Observed native valid duration, independently checked against the body.
    pub valid_duration: u64,
    /// Observed SHA-384 hash that binds saved public native signed bytes even
    /// when the configured mirror does not expose raw native bytes.
    pub native_hash: [u8; 48],
    /// Exact observed decoded memo.
    pub memo: Vec<u8>,
    /// Observed created/affected entity, checked for HCS topic linkage.
    pub entity: Option<NumericAccountId>,
    /// Optional public raw native bytes, never assumed to exist silently.
    pub raw_bytes: Option<Vec<u8>>,
}
/// Synchronous bounded duplicate-rejecting transaction decoder. Rejects
/// scheduled/child/batched/high-volume/custom-fee/token/NFT metadata. Native
/// outcome transfers include fees/staking and cannot reconstruct the requested
/// body; independent native-hash binding is required for that step.
pub fn parse_transactions(bytes: &[u8]) -> Result<Vec<MirrorTransaction>, Error> {
    let root = strict_json(bytes)?;
    let records = root
        .get("transactions")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidObservation)?;
    if records.len() > 100 {
        return Err(Error::Limit);
    }
    records.iter().map(parse_record).collect()
}
/// Select one exact requested ID; ambiguity/conflicting duplicates fail closed.
pub fn select_transaction(
    records: &[MirrorTransaction],
    id: &str,
) -> Result<Option<MirrorTransaction>, Error> {
    crate::mirror::canonical_id(id)?;
    let matching: Vec<_> = records.iter().filter(|r| r.transaction_id == id).collect();
    let duplicate = |r: &&MirrorTransaction| matches!(&r.status,ExecutionStatus::Failed(code) if code=="DUPLICATE_TRANSACTION");
    let mut matches = matching.iter().copied().filter(|r| !duplicate(r));
    let first = matches.next().cloned();
    if matches.next().is_some() {
        return Err(Error::InvalidObservation);
    }
    if let Some(original) = &first {
        if matching
            .iter()
            .filter(|r| duplicate(r))
            .any(|r| (r.time.seconds, r.time.nanos) <= (original.time.seconds, original.time.nanos))
        {
            return Err(Error::InvalidObservation);
        }
    }
    Ok(first)
}
/// Link HCS payload and independent native metadata at exactly the same
/// consensus time. No queried ID is copied onto an arbitrary topic message.
pub fn link_topic_transaction(
    message: &MirrorMessage,
    records: &[MirrorTransaction],
    config: &HederaConfig,
) -> Result<MirrorTransaction, Error> {
    if message.chunked {
        return Err(Error::InvalidObservation);
    }
    let mut matches = records.iter().filter(|r| {
        r.time == message.time
            && r.kind == "CONSENSUSSUBMITMESSAGE"
            && r.entity == Some(config.topic)
            && r.payer == message.payer
            && r.status == ExecutionStatus::Succeeded
    });
    let record = matches.next().cloned().ok_or(Error::Unavailable)?;
    if matches.next().is_some() {
        return Err(Error::InvalidObservation);
    }
    Ok(record)
}
fn parse_record(value: &Value) -> Result<MirrorTransaction, Error> {
    if value.get("scheduled").and_then(Value::as_bool) != Some(false)
        || value.get("nonce").and_then(Value::as_u64) != Some(0)
        || value
            .get("parent_consensus_timestamp")
            .is_some_and(|v| !v.is_null())
        || value.get("batch_key").is_some_and(|v| !v.is_null())
        || value
            .get("high_volume")
            .is_some_and(|v| v.as_bool() != Some(false))
    {
        return Err(Error::InvalidObservation);
    }
    for field in [
        "token_transfers",
        "nft_transfers",
        "assessed_custom_fees",
        "max_custom_fees",
    ] {
        if value
            .get(field)
            .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
        {
            return Err(Error::InvalidObservation);
        }
    }
    let raw_id = text(value, "transaction_id")?;
    if raw_id.len() > 256 {
        return Err(Error::Limit);
    }
    let (payer, start) = raw_id.split_once('-').ok_or(Error::InvalidObservation)?;
    let payer = payer
        .parse::<NumericAccountId>()
        .map_err(|_| Error::InvalidObservation)?;
    let (seconds, nanos) = start.split_once('-').ok_or(Error::InvalidObservation)?;
    let native_start = parse_timestamp(&format!("{seconds}.{nanos}"))?;
    let id = crate::mirror::canonical_id(&format!(
        "{payer}@{}.{}",
        native_start.seconds, native_start.nanos
    ))?;
    let expected = format!(
        "{}-{}-{:09}",
        payer,
        id.valid_start.unix_timestamp(),
        id.valid_start.nanosecond()
    );
    if expected != raw_id
        || id.scheduled
        || id.nonce.is_some()
        || id.valid_start.unix_timestamp() < 0
    {
        return Err(Error::InvalidObservation);
    }
    let valid_start = parse_timestamp(text(value, "valid_start_timestamp")?)?;
    if valid_start.seconds != id.valid_start.unix_timestamp()
        || valid_start.nanos != id.valid_start.nanosecond()
    {
        return Err(Error::BindingMismatch);
    }
    let timestamp = text(value, "consensus_timestamp")?;
    let time = parse_timestamp(timestamp)?;
    let result = text(value, "result")?;
    if result.is_empty()
        || result.len() > 64
        || !result
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(Error::InvalidObservation);
    }
    let status = if result == "SUCCESS" {
        ExecutionStatus::Succeeded
    } else {
        ExecutionStatus::Failed(result.into())
    };
    let native_hash = decode_base64(text(value, "transaction_hash")?, 48)?
        .try_into()
        .map_err(|_| Error::InvalidObservation)?;
    let maximum_fee = crate::mirror::canonical_u64(text(value, "max_fee")?)?;
    let valid_duration = crate::mirror::canonical_u64(text(value, "valid_duration_seconds")?)?;
    let charged_fee = value
        .get("charged_tx_fee")
        .and_then(Value::as_u64)
        .filter(|f| *f <= i64::MAX as u64)
        .ok_or(Error::InvalidObservation)?;
    if maximum_fee == 0 || maximum_fee > i64::MAX as u64 || !(1..=120).contains(&valid_duration) {
        return Err(Error::InvalidObservation);
    }
    let node = text(value, "node")?
        .parse()
        .map_err(|_| Error::InvalidObservation)?;
    let kind = text(value, "name")?;
    if kind.is_empty()
        || kind.len() > 64
        || !kind
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err(Error::InvalidObservation);
    }
    let memo = optional_bytes(value, "memo_base64", 100)?.unwrap_or_default();
    let raw_bytes = optional_bytes(value, "bytes", 32 * 1024)?;
    let entity = match value.get("entity_id") {
        Some(v) if v.is_null() => None,
        Some(v) => Some(
            v.as_str()
                .ok_or(Error::InvalidObservation)?
                .parse()
                .map_err(|_| Error::InvalidObservation)?,
        ),
        None => return Err(Error::InvalidObservation),
    };
    Ok(MirrorTransaction {
        transaction_id: id.to_string(),
        payer,
        node,
        time,
        timestamp: timestamp.into(),
        kind: kind.into(),
        status,
        charged_fee,
        maximum_fee,
        valid_start,
        valid_duration,
        native_hash,
        memo,
        entity,
        raw_bytes,
    })
}
fn optional_bytes(value: &Value, field: &str, maximum: usize) -> Result<Option<Vec<u8>>, Error> {
    match value.get(field) {
        Some(v) if v.is_null() => Ok(None),
        Some(v) => Ok(Some(decode_base64(
            v.as_str().ok_or(Error::InvalidObservation)?,
            maximum,
        )?)),
        None => Err(Error::InvalidObservation),
    }
}
