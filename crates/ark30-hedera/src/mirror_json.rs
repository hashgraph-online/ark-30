use crate::{Error, HederaConfig, MAX_MIRROR_RESPONSE};
use ark30_chain::{ConsensusTime, NumericAccountId};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// Strict parsed public HCS metadata; this is not a validated ARK anchor token.
#[derive(Clone)]
pub struct MirrorMessage {
    /// Actual configured-topic sequence, not a local counter.
    pub sequence: u64,
    /// Actual integer consensus timestamp.
    pub time: ConsensusTime,
    /// Exact canonical timestamp string for independent native record lookup.
    pub timestamp: String,
    /// Observed numeric payer, checked against native metadata later.
    pub payer: NumericAccountId,
    /// Exact decoded topic payload; oversized/non-ARK messages must be handled
    /// explicitly by replay policy rather than mistaken for accepted receipts.
    pub payload: Vec<u8>,
    /// Whether native chunk metadata is present. ARK builders produce none;
    /// canonical history must explicitly reject unsupported chunked payloads.
    pub chunked: bool,
}
/// Bounded page with strict next-link text. Transport validates origin/path;
/// canonical replay validates complete contiguous history from pinned genesis.
pub struct MirrorPage {
    /// At most 100 independently retrieved messages.
    pub messages: Vec<MirrorMessage>,
    /// Untrusted pagination text, never followed outside the selected topic.
    pub next: Option<String>,
}
/// Parse mirror timestamp without floats, signed casts, rounding or normalization.
pub fn parse_timestamp(text: &str) -> Result<ConsensusTime, Error> {
    let (seconds, nanos) = text.split_once('.').ok_or(Error::InvalidObservation)?;
    if nanos.len() != 9 || !nanos.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidObservation);
    }
    let seconds = i64::try_from(crate::mirror::canonical_u64(seconds)?)
        .map_err(|_| Error::InvalidObservation)?;
    let nanos = nanos
        .parse::<u32>()
        .map_err(|_| Error::InvalidObservation)?;
    Ok(ConsensusTime { seconds, nanos })
}
/// Synchronous strict/bounded parser for execution on a caller's CPU worker.
/// Rejects duplicate JSON keys at every depth, missing required fields,
/// noninteger/overflow sequences, wrong topic and noncanonical base64/timestamps.
pub fn parse_topic_page(bytes: &[u8], config: &HederaConfig) -> Result<MirrorPage, Error> {
    let root = strict_json(bytes)?;
    let messages = root
        .get("messages")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidObservation)?;
    if messages.len() > 100 {
        return Err(Error::Limit);
    }
    let messages = messages
        .iter()
        .map(|m| parse_message(m, config))
        .collect::<Result<Vec<_>, _>>()?;
    let next = root
        .get("links")
        .and_then(|l| l.get("next"))
        .ok_or(Error::InvalidObservation)?;
    let next = if next.is_null() {
        None
    } else {
        let link = next.as_str().ok_or(Error::InvalidObservation)?;
        if link.is_empty() || link.len() > 1024 {
            return Err(Error::Limit);
        }
        Some(link.to_owned())
    };
    Ok(MirrorPage { messages, next })
}
/// Parse one bounded HCS timestamp response with the same strict rules as pages.
pub fn parse_topic_message(bytes: &[u8], config: &HederaConfig) -> Result<MirrorMessage, Error> {
    parse_message(&strict_json(bytes)?, config)
}
pub(crate) fn parse_message(value: &Value, config: &HederaConfig) -> Result<MirrorMessage, Error> {
    if text(value, "topic_id")? != config.scope.topic() {
        return Err(Error::BindingMismatch);
    }
    let sequence = value
        .get("sequence_number")
        .and_then(Value::as_u64)
        .filter(|s| *s > 0 && *s <= i64::MAX as u64)
        .ok_or(Error::InvalidObservation)?;
    let timestamp = text(value, "consensus_timestamp")?;
    let time = parse_timestamp(timestamp)?;
    let payer = text(value, "payer_account_id")?
        .parse()
        .map_err(|_| Error::InvalidObservation)?;
    let payload = decode_base64(text(value, "message")?, 32 * 1024)?;
    let running = decode_base64(text(value, "running_hash")?, 48)?;
    if running.len() != 48
        || !value
            .get("running_hash_version")
            .and_then(Value::as_u64)
            .is_some_and(|v| (1..=3).contains(&v))
    {
        return Err(Error::InvalidObservation);
    }
    Ok(MirrorMessage {
        sequence,
        time,
        timestamp: timestamp.to_owned(),
        payer,
        payload,
        chunked: value.get("chunk_info").is_some_and(|v| !v.is_null()),
    })
}
pub(crate) fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, Error> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or(Error::InvalidObservation)
}
pub(crate) fn decode_base64(text: &str, maximum: usize) -> Result<Vec<u8>, Error> {
    if text.len() > maximum.saturating_add(2) / 3 * 4 {
        return Err(Error::Limit);
    }
    let bytes = STANDARD
        .decode(text)
        .map_err(|_| Error::InvalidObservation)?;
    if bytes.len() > maximum {
        return Err(Error::Limit);
    }
    if STANDARD.encode(&bytes) != text {
        return Err(Error::InvalidObservation);
    }
    Ok(bytes)
}
pub(crate) fn strict_json(bytes: &[u8]) -> Result<Value, Error> {
    if bytes.is_empty() || bytes.len() > MAX_MIRROR_RESPONSE {
        return Err(Error::Limit);
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = Strict::deserialize(&mut de)
        .map_err(|_| Error::InvalidObservation)?
        .0;
    de.end().map_err(|_| Error::InvalidObservation)?;
    Ok(value)
}
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Strict;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded JSON without duplicate keys")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict(Value::Bool(v)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
                Ok(Strict(Value::from(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Strict, E> {
                Ok(Strict(Value::from(v)))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Strict(Value::Number(n)))
                    .ok_or_else(|| E::custom("invalid number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Strict, E> {
                if v.len() > 48 * 1024 {
                    return Err(E::custom("string limit"));
                }
                Ok(Strict(Value::String(v.to_owned())))
            }
            fn visit_none<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
                let mut out = Vec::new();
                while let Some(value) = seq.next_element::<Strict>()? {
                    if out.len() == 128 {
                        return Err(de::Error::custom("array limit"));
                    }
                    out.push(value.0);
                }
                Ok(Strict(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
                let mut out = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if key.len() > 128 || out.len() == 64 || out.contains_key(&key) {
                        return Err(de::Error::custom("object limit or duplicate"));
                    }
                    out.insert(key, map.next_value::<Strict>()?.0);
                }
                Ok(Strict(Value::Object(out)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}
