//! Pure ARK-30 protocol model (SPEC-ASSUMPTIONS.md, A03–A08).
//! Structural validation is not cryptographic authorization.
#![forbid(unsafe_code)]
use ark30_codec::{Value, integer};
use std::fmt;
mod bundles;
mod id;
/// Experimental alpha policy and algorithm governance, separate from v1/v2 wire formats.
pub mod lifecycle;
mod policy;
mod recovery;
mod registration;
mod topology;
/// Separate ARK-30/2.0 grammar, SHA2 profiles and typed commitments.
pub mod v2;
mod verification;
pub use bundles::{
    PublicKeyBundle, PublicKeyEntry, SignatureBundle, SignatureEntry, SignedAuthorization,
    commitment_v1,
};
pub use id::Ark30Id;
pub use policy::{ArkPolicy, PolicyManifest};
pub use recovery::{
    RecoveryDisposition, RecoveryHook, RecoveryRequest, RecoveryReview, UnsupportedRecovery,
};
pub use registration::{PolicyRegistration, RegisteredPolicy, verify_policy_registration};
pub use topology::{MultipleSignerPolicy, SignerPolicy};
pub use verification::{
    IdentityState, VerificationContext, VerificationError, VerifiedAuthorization,
    verify_authorization,
};

/// Version of the provisional authorization envelope.
pub const PROTOCOL_VERSION: u16 = 1;
/// Maximum encoded authorization envelope.
pub const MAX_ENVELOPE: usize = 64 * 1024;
/// Maximum operation or context bytes.
pub const MAX_OPERATION: usize = 16 * 1024;
/// Signature domain, concatenated directly with envelope bytes.
pub const AUTH_DOMAIN: &[u8] = b"HOL-ARK-30/AUTH/v1";
/// Commitment domain.
pub const KEY_DOMAIN: &[u8] = b"HOL-ARK-30/KEY/v1";

/// Explicit provisional algorithm IDs shared with the provider boundary.
pub use ark30_crypto::AlgorithmId;

/// Initial immutable profile choices from the PRD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// Operational ML-DSA-65 authorization.
    Standard,
    /// ML-DSA-87 and SLH-DSA-SHAKE-192s authorization.
    Protected,
    /// ML-DSA-87 and SLH-DSA-SHAKE-256s root authorization.
    Root,
}
impl Profile {
    /// Exact algorithms, sorted in ascending registry order.
    pub const fn algorithms(self) -> &'static [AlgorithmId] {
        match self {
            Self::Standard => &[AlgorithmId::MlDsa65],
            Self::Protected => &[AlgorithmId::MlDsa87, AlgorithmId::SlhDsaShake192s],
            Self::Root => &[AlgorithmId::MlDsa87, AlgorithmId::SlhDsaShake256s],
        }
    }
}

/// Structural errors containing no secret or artifact bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Invalid deterministic encoding.
    Codec(ark30_codec::Error),
    /// Primitive provider failure.
    Crypto(ark30_crypto::Error),
    /// Missing, unknown or wrongly typed field.
    InvalidSchema,
    /// Unsupported protocol version.
    UnsupportedVersion,
    /// Unregistered mandatory algorithm.
    UnsupportedAlgorithm,
    /// Duplicate, unordered, empty or excessive algorithm set.
    AlgorithmSet,
    /// Invalid length or resource budget.
    Limit,
    /// Empty identity or binding string.
    EmptyBinding,
    /// An ARK-30 v1 public ID has a noncanonical encoding.
    InvalidIdentity,
    /// Expiration does not follow issuance.
    InvalidInterval,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => error.fmt(f),
            Self::Crypto(error) => error.fmt(f),
            Self::InvalidSchema => f.write_str("invalid ARK schema"),
            Self::UnsupportedVersion => f.write_str("unsupported ARK version"),
            Self::UnsupportedAlgorithm => f.write_str("unsupported ARK algorithm"),
            Self::AlgorithmSet => f.write_str("invalid ARK algorithm set"),
            Self::Limit => f.write_str("ARK resource limit exceeded"),
            Self::EmptyBinding => f.write_str("empty ARK binding"),
            Self::InvalidIdentity => f.write_str("expected a canonical ark30:v1: identity"),
            Self::InvalidInterval => f.write_str("invalid ARK validity interval"),
        }
    }
}
impl std::error::Error for Error {}
impl From<ark30_codec::Error> for Error {
    fn from(error: ark30_codec::Error) -> Self {
        Self::Codec(error)
    }
}
impl From<ark30_crypto::Error> for Error {
    fn from(error: ark30_crypto::Error) -> Self {
        match error {
            ark30_crypto::Error::UnsupportedAlgorithm => Self::UnsupportedAlgorithm,
            _ => Self::Crypto(error),
        }
    }
}

/// All seventeen signed fields using the exact provisional PRD numbers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationEnvelope {
    /// Field 1: protocol version.
    pub protocol_version: u16,
    /// Field 2: application domain.
    pub domain: String,
    /// Field 3: network namespace.
    pub network_id: String,
    /// Field 4: semantic authorization purpose.
    pub purpose: String,
    /// Field 5: bounded UTF-8 identity.
    pub identity_id: String,
    /// Field 6: SHA3-512 canonical policy identifier.
    pub policy_id: [u8; 64],
    /// Field 7: current operational key epoch.
    pub key_epoch: u64,
    /// Field 8: next sequence expected by verifier.
    pub sequence_number: u64,
    /// Field 9: random nonce.
    pub nonce: [u8; 32],
    /// Field 10: Unix issuance time.
    pub issued_at: i64,
    /// Field 11: Unix expiration time.
    pub expires_at: i64,
    /// Field 12: canonical application operation bytes.
    pub operation: Vec<u8>,
    /// Field 13: bound operation context.
    pub operation_context: Vec<u8>,
    /// Field 14: committed current public key bundle.
    pub current_key_commitment: [u8; 64],
    /// Field 15: committed staged next public key bundle.
    pub next_key_commitment: [u8; 64],
    /// Field 16: sorted duplicate-free mandatory IDs.
    pub mandatory_algorithms: Vec<AlgorithmId>,
    /// Field 17: current recovery epoch.
    pub recovery_epoch: u64,
}
impl AuthorizationEnvelope {
    /// Check structure and resource limits without claiming authorization.
    pub fn validate_structure(&self) -> Result<(), Error> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        for text in [
            &self.domain,
            &self.network_id,
            &self.purpose,
            &self.identity_id,
        ] {
            if text.is_empty() {
                return Err(Error::EmptyBinding);
            }
        }
        if self.domain.len() > 128
            || self.network_id.len() > 128
            || self.purpose.len() > 128
            || self.identity_id.len() > 256
            || self.operation.len() > MAX_OPERATION
            || self.operation_context.len() > MAX_OPERATION
        {
            return Err(Error::Limit);
        }
        if self.issued_at >= self.expires_at {
            return Err(Error::InvalidInterval);
        }
        if self.mandatory_algorithms.is_empty()
            || self.mandatory_algorithms.len() > 4
            || self
                .mandatory_algorithms
                .windows(2)
                .any(|p| p[0].wire_id() >= p[1].wire_id())
        {
            return Err(Error::AlgorithmSet);
        }
        Ok(())
    }
    /// Encode all fields deterministically.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate_structure()?;
        let values = Value::Map(vec![
            (1, Value::Unsigned(u64::from(self.protocol_version))),
            (2, Value::Text(self.domain.clone())),
            (3, Value::Text(self.network_id.clone())),
            (4, Value::Text(self.purpose.clone())),
            (5, Value::Text(self.identity_id.clone())),
            (6, Value::Bytes(self.policy_id.to_vec())),
            (7, Value::Unsigned(self.key_epoch)),
            (8, Value::Unsigned(self.sequence_number)),
            (9, Value::Bytes(self.nonce.to_vec())),
            (10, integer(self.issued_at)),
            (11, integer(self.expires_at)),
            (12, Value::Bytes(self.operation.clone())),
            (13, Value::Bytes(self.operation_context.clone())),
            (14, Value::Bytes(self.current_key_commitment.to_vec())),
            (15, Value::Bytes(self.next_key_commitment.to_vec())),
            (
                16,
                Value::Array(
                    self.mandatory_algorithms
                        .iter()
                        .map(|a| Value::Unsigned(u64::from(a.wire_id())))
                        .collect(),
                ),
            ),
            (17, Value::Unsigned(self.recovery_epoch)),
        ]);
        let bytes = ark30_codec::encode(&values)?;
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    /// Decode a complete canonical envelope with exactly the registered fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::Limit);
        }
        let Value::Map(fields) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidSchema);
        };
        if fields.len() != 17
            || fields
                .iter()
                .enumerate()
                .any(|(i, (key, _))| *key != i as u64 + 1)
        {
            return Err(Error::InvalidSchema);
        }
        let get = |key: usize| &fields[key - 1].1;
        let Value::Array(algorithms) = get(16) else {
            return Err(Error::InvalidSchema);
        };
        let envelope = Self {
            protocol_version: u16::try_from(unsigned(get(1))?)
                .map_err(|_| Error::UnsupportedVersion)?,
            domain: text(get(2))?,
            network_id: text(get(3))?,
            purpose: text(get(4))?,
            identity_id: text(get(5))?,
            policy_id: fixed(get(6))?,
            key_epoch: unsigned(get(7))?,
            sequence_number: unsigned(get(8))?,
            nonce: fixed(get(9))?,
            issued_at: signed(get(10))?,
            expires_at: signed(get(11))?,
            operation: blob(get(12))?,
            operation_context: blob(get(13))?,
            current_key_commitment: fixed(get(14))?,
            next_key_commitment: fixed(get(15))?,
            mandatory_algorithms: algorithms
                .iter()
                .map(|a| Ok(AlgorithmId::from_wire(unsigned(a)?)?))
                .collect::<Result<Vec<_>, Error>>()?,
            recovery_epoch: unsigned(get(17))?,
        };
        envelope.validate_structure()?;
        if envelope.encode()?.as_slice() != bytes {
            return Err(Error::Codec(ark30_codec::Error::NonCanonical));
        }
        Ok(envelope)
    }
    /// Exact domain-prefixed message, without prehashing.
    pub fn signing_message(&self) -> Result<Vec<u8>, Error> {
        let bytes = self.encode()?;
        let mut message = Vec::with_capacity(AUTH_DOMAIN.len() + bytes.len());
        message.extend_from_slice(AUTH_DOMAIN);
        message.extend_from_slice(&bytes);
        Ok(message)
    }
    /// Stable prepared-action ID, available before signatures exist.
    /// SHA3-512 over the exact domain-prefixed signing message.
    pub fn authorization_id(&self) -> Result<[u8; 64], Error> {
        Ok(ark30_crypto::hash_parts(&[&self.signing_message()?]))
    }
}
fn unsigned(value: &Value) -> Result<u64, Error> {
    if let Value::Unsigned(value) = value {
        Ok(*value)
    } else {
        Err(Error::InvalidSchema)
    }
}
fn signed(value: &Value) -> Result<i64, Error> {
    match value {
        Value::Unsigned(value) => i64::try_from(*value).map_err(|_| Error::InvalidSchema),
        Value::Negative(value) => Ok(*value),
        _ => Err(Error::InvalidSchema),
    }
}
fn text(value: &Value) -> Result<String, Error> {
    if let Value::Text(value) = value {
        Ok(value.clone())
    } else {
        Err(Error::InvalidSchema)
    }
}
fn blob(value: &Value) -> Result<Vec<u8>, Error> {
    if let Value::Bytes(value) = value {
        Ok(value.clone())
    } else {
        Err(Error::InvalidSchema)
    }
}
fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], Error> {
    if let Value::Bytes(value) = value {
        value
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidSchema)
    } else {
        Err(Error::InvalidSchema)
    }
}
