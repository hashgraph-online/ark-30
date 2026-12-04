use crate::{Error, bounded_text};
use ark30_codec::Value;
use ark30_core::{AuthorizationEnvelope, PROTOCOL_VERSION, VerifiedAuthorization};

/// Maximum compact receipt payload for the PRD HCS path.
pub const MAX_RECEIPT: usize = 1024;

/// Exact provisional ten-field PRD receipt, with optional field eleven.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArkReceiptV1 {
    /// SHA3-512 of UTF-8 identity bytes.
    pub identity_id_hash: [u8; 64],
    /// Exact pinned policy ID.
    pub policy_id: [u8; 64],
    /// Signed ARK sequence (distinct from HCS topic sequence).
    pub sequence_number: u64,
    /// Current commitment opened by authorization.
    pub current_commitment: [u8; 64],
    /// Next commitment selected by authorization.
    pub next_commitment: [u8; 64],
    /// SHA3-512 of exact envelope bytes, without the signature domain prefix.
    pub envelope_hash: [u8; 64],
    /// SHA3-512 of canonical signature bundle.
    pub signature_bundle_hash: [u8; 64],
    /// SHA3-512 of the exact signed operation bytes.
    pub operation_hash: [u8; 64],
    /// Optional native execution reference; authorization anchor omits it.
    pub native_transaction_ref: Option<String>,
}
impl ArkReceiptV1 {
    /// Derive every binding from a verified token; no artifact-selected fields.
    pub fn from_verified(authorization: &VerifiedAuthorization) -> Result<Self, Error> {
        let env = authorization.envelope();
        Self::from_parts(env, authorization.signature_bundle_hash())
    }
    pub(crate) fn from_parts(
        env: &AuthorizationEnvelope,
        signature_bundle_hash: &[u8; 64],
    ) -> Result<Self, Error> {
        Ok(Self {
            identity_id_hash: ark30_crypto::hash_parts(&[env.identity_id.as_bytes()]),
            policy_id: env.policy_id,
            sequence_number: env.sequence_number,
            current_commitment: env.current_key_commitment,
            next_commitment: env.next_key_commitment,
            envelope_hash: ark30_crypto::hash_parts(&[&env.encode()?]),
            signature_bundle_hash: *signature_bundle_hash,
            operation_hash: ark30_crypto::hash_parts(&[&env.operation]),
            native_transaction_ref: None,
        })
    }
    /// Strict deterministic receipt encoding and size limit.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut fields = vec![
            (1, Value::Unsigned(1)),
            (2, Value::Unsigned(PROTOCOL_VERSION.into())),
            (3, Value::Bytes(self.identity_id_hash.to_vec())),
            (4, Value::Bytes(self.policy_id.to_vec())),
            (5, Value::Unsigned(self.sequence_number)),
            (6, Value::Bytes(self.current_commitment.to_vec())),
            (7, Value::Bytes(self.next_commitment.to_vec())),
            (8, Value::Bytes(self.envelope_hash.to_vec())),
            (9, Value::Bytes(self.signature_bundle_hash.to_vec())),
            (10, Value::Bytes(self.operation_hash.to_vec())),
        ];
        if let Some(reference) = &self.native_transaction_ref {
            bounded_text(reference, 256)?;
            fields.push((11, Value::Text(reference.clone())));
        }
        let bytes = ark30_codec::encode(&Value::Map(fields))?;
        if bytes.len() > MAX_RECEIPT {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    /// Decode a bounded exact-schema untrusted receipt; no consensus claim.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECEIPT {
            return Err(Error::Limit);
        }
        let Value::Map(fields) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidFormat);
        };
        if !(10..=11).contains(&fields.len())
            || fields
                .iter()
                .enumerate()
                .any(|(i, (key, _))| *key != i as u64 + 1)
            || number(&fields[0].1)? != 1
            || number(&fields[1].1)? != u64::from(PROTOCOL_VERSION)
        {
            return Err(Error::InvalidFormat);
        }
        let native_transaction_ref = if fields.len() == 11 {
            let Value::Text(reference) = &fields[10].1 else {
                return Err(Error::InvalidFormat);
            };
            bounded_text(reference, 256)?;
            Some(reference.clone())
        } else {
            None
        };
        Ok(Self {
            identity_id_hash: fixed(&fields[2].1)?,
            policy_id: fixed(&fields[3].1)?,
            sequence_number: number(&fields[4].1)?,
            current_commitment: fixed(&fields[5].1)?,
            next_commitment: fixed(&fields[6].1)?,
            envelope_hash: fixed(&fields[7].1)?,
            signature_bundle_hash: fixed(&fields[8].1)?,
            operation_hash: fixed(&fields[9].1)?,
            native_transaction_ref,
        })
    }
}
pub(crate) fn number(value: &Value) -> Result<u64, Error> {
    if let Value::Unsigned(n) = value {
        Ok(*n)
    } else {
        Err(Error::InvalidFormat)
    }
}
pub(crate) fn bytes(value: &Value) -> Result<&[u8], Error> {
    if let Value::Bytes(b) = value {
        Ok(b)
    } else {
        Err(Error::InvalidFormat)
    }
}
fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], Error> {
    bytes(value)?.try_into().map_err(|_| Error::InvalidFormat)
}
