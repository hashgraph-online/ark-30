//! Experimental ARK-30/2.0 SDK with a durable, local reference host.
//!
//! The encrypted snapshot is the host's acceptance record: a local effect,
//! authority checkpoint, grant budget and outbox receipt commit together.
//! This adapter does not claim atomicity for an external service or ledger.
#![forbid(unsafe_code)]

mod archive;
mod keys;
mod model;
mod proof;
mod runtime;

pub use archive::{FileProofStore, MemoryProofStore, ProofStore};
pub use ark30_core::Ark30Id;
pub use ark30_keystore::{FileStore, KdfParameters, MemoryStore, SecretBytes, VaultMetadata};
pub use model::*;
pub use proof::{
    PublicEvent, PublicGenesis, PublicProof, verify_public_proof, verify_public_proof_pinned,
};
pub use runtime::AlphaRuntime;

/// File-backed convenience type; the same SDK also accepts another SnapshotStore.
pub type FileRuntime = AlphaRuntime<FileStore>;

/// Errors contain no passwords, signing keys, recovery credentials or action bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// The encrypted store rejected access or a durable commit.
    Storage(ark30_keystore::Error),
    /// A cryptographic provider failed.
    Crypto,
    /// A protocol object or persisted snapshot failed validation.
    Invalid,
    /// An authority, grant, business or operating-mode condition failed.
    Denied,
    /// The supplied ID differs from the exact pending action.
    ExactIdRequired,
    /// A pending action already exists.
    Pending,
    /// No pending action exists.
    NoPending,
    /// Explicit approval has not been recorded.
    ApprovalRequired,
    /// The action has expired.
    Expired,
    /// The runtime must be reopened after an uncertain or failed commit.
    ReopenRequired,
    /// A bounded alpha resource limit was reached.
    Limit,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Storage(_) => "encrypted alpha store rejected operation",
            Self::Crypto => "alpha cryptographic operation failed",
            Self::Invalid => "invalid alpha object or checkpoint",
            Self::Denied => "alpha authority or host policy denied action",
            Self::ExactIdRequired => "exact inspected action ID required",
            Self::Pending => "a pending action must be completed or cancelled",
            Self::NoPending => "no pending action",
            Self::ApprovalRequired => "explicit approval of this exact action ID required",
            Self::Expired => "prepared action expired",
            Self::ReopenRequired => "reopen and reconcile the alpha store before continuing",
            Self::Limit => "bounded alpha resource limit reached",
        })
    }
}
impl std::error::Error for Error {}
impl From<ark30_keystore::Error> for Error {
    fn from(error: ark30_keystore::Error) -> Self {
        Self::Storage(error)
    }
}
impl From<ark30_crypto::Error> for Error {
    fn from(_: ark30_crypto::Error) -> Self {
        Self::Crypto
    }
}
impl From<ark30_core::Error> for Error {
    fn from(_: ark30_core::Error) -> Self {
        Self::Invalid
    }
}
impl From<ark30_codec::Error> for Error {
    fn from(_: ark30_codec::Error) -> Self {
        Self::Invalid
    }
}
impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::Invalid
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}
pub(crate) fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
pub(crate) fn unb64(value: &str) -> Result<Vec<u8>, Error> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| Error::Invalid)
}
