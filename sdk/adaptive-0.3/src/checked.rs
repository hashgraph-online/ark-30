//! Bounded input for the local CLI, registry-backed adapter and invoice host.
use crate::{Checkpoint, Head, MAX_PAYLOAD, PROTOCOL, Proof};
use anyhow::{Result, ensure};
use ark30_core::{PublicKeyBundle, SignatureBundle};
use serde::{
    Deserialize, Deserializer,
    de::{self, DeserializeOwned, Visitor},
};
use std::{collections::BTreeSet, fmt};

/// Maximum serialized input to the Adaptive adapter.
pub const MAX_JSON: usize = 256 * 1024;

// Validate the original stream before typed decoding. Deserializing to Value
// first would silently discard repeated keys (including escaped equivalents).
struct Unique;
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(Unique)
    }
}
impl<'de> Visitor<'de> for Unique {
    type Value = Self;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an Adaptive JSON value with unique fields and integer numbers")
    }
    fn visit_unit<E>(self) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_str<E>(self, _: &str) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_u64<E>(self, _: u64) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_i64<E>(self, _: i64) -> std::result::Result<Self, E> {
        Ok(self)
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self, A::Error> {
        while seq.next_element::<Unique>()?.is_some() {}
        Ok(self)
    }
    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> std::result::Result<Self, A::Error> {
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            map.next_value::<Unique>()?;
        }
        Ok(self)
    }
}

/// Decode exactly one bounded document, rejecting duplicate fields recursively.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    decode_bounded(bytes, MAX_JSON)
}

pub(crate) fn decode_bounded<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T> {
    ensure!(bytes.len() <= limit, "oversized Adaptive document");
    serde_json::from_slice::<Unique>(bytes)?;
    Ok(serde_json::from_slice(bytes)?)
}

/// Import a prepared or completed proof, including strict suite-specific
/// bundle lengths and ordering. A successful parse confers no authority.
pub fn proof(bytes: &[u8]) -> Result<Proof> {
    let proof: Proof = decode(bytes)?;
    ensure!(
        proof.protocol == PROTOCOL
            && proof.payload.len() <= MAX_PAYLOAD
            && proof.nonce != [0; 32]
            && proof.expires_at > proof.issued_at
            && proof.expires_at - proof.issued_at <= 600,
        "invalid Adaptive envelope"
    );
    for signature in [&proof.account_signature, &proof.additional_signature] {
        ensure!(
            signature.is_empty() || (proof.profile.has_classical() && signature.len() == 64),
            "invalid detached signature length or profile"
        );
    }
    let suite = proof.profile.pq();
    ensure!(
        suite.is_empty() == proof.pq.is_none(),
        "unexpected PQ component set"
    );
    if let Some(rotation) = &proof.pq {
        let keys = PublicKeyBundle::decode(&rotation.public_keys)?;
        let signatures = SignatureBundle::decode(&rotation.signatures)?;
        ensure!(
            keys.entries
                .iter()
                .map(|e| e.algorithm)
                .eq(suite.iter().copied())
                && signatures
                    .entries
                    .iter()
                    .map(|e| e.algorithm)
                    .eq(suite.iter().copied()),
            "incorrect Adaptive algorithm set"
        );
    }
    Ok(proof)
}

/// Validate structural invariants of deserialized verifier state. An independent
/// pin and an authoritative current generation are still required for trust.
pub fn validate(state: &Checkpoint) -> Result<()> {
    #[derive(Deserialize)]
    struct View {
        heads: Vec<Head>,
    }
    let anchor = state.anchor();
    anchor.fingerprint()?;
    let view: View = serde_json::from_slice(&serde_json::to_vec(state)?)?;
    ensure!(
        anchor.genesis.len() == view.heads.len(),
        "incorrect head count"
    );
    let mut remaining = state.sequence();
    for (initial, live) in anchor.genesis.iter().zip(view.heads) {
        ensure!(
            live.profile == initial.profile
                && live.commitment != [0; 64]
                && (live.epoch != 0 || live == *initial)
                && live.epoch <= remaining,
            "invalid live commitment or epoch"
        );
        remaining -= live.epoch;
    }
    // Only an upgrade (which replaces all heads) or a classical action
    // can advance the global sequence without advancing a live PQ head.
    ensure!(
        remaining == 0
            || anchor.config.operations.iter().any(|rule| {
                rule.operation == crate::UPGRADE
                    || rule.profile.pq().is_empty()
                    || rule.step_up.iter().any(|profile| profile.pq().is_empty())
            }),
        "missing PQ rotations"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_ambiguous_or_oversized_inputs() {
        for input in [r#"{"map":{"a":1,"\u0061":2}}"#, "1.0", "1 2", "[1e30]"] {
            assert!(decode::<serde_json::Value>(input.as_bytes()).is_err());
        }
        assert!(decode::<serde_json::Value>(&vec![b' '; MAX_JSON + 1]).is_err());
    }
}
