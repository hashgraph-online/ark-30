//! Authenticated encrypted snapshots for ARK-30 software custody.
#![forbid(unsafe_code)]

mod kdf;
mod secret;
mod storage;
mod vault;
mod wrapping;
pub use kdf::{Calibration, KdfParameters};
pub use secret::{MAX_PLAINTEXT, SecretBytes, SecretReader, SecretWriter};
pub use storage::{FileStore, MemoryStore, PersistStep, SnapshotStore};
pub use vault::{Vault, VaultMetadata};
#[cfg(feature = "native-keyring")]
pub use wrapping::NativeWrappingKeys;
pub use wrapping::{MemoryWrappingKeys, WrappingKey, WrappingKeyStore};

/// Storage errors never reveal passwords, plaintext, keys or path contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Resource/length bounds exceeded.
    Limit,
    /// Invalid format, metadata or record.
    InvalidFormat,
    /// Wrong password/key or authenticated record tampering.
    Authentication,
    /// No unlocking key retained.
    Locked,
    /// Invalid or excessive password KDF parameters.
    KdfParameters,
    /// OS entropy or primitive failure.
    Crypto,
    /// Snapshot absent.
    NotFound,
    /// Existing snapshot/key must not be overwritten during creation.
    AlreadyExists,
    /// Another writer owns the vault or expected snapshot differs.
    Conflict,
    /// Unsafe permissions, symlink or nonregular target.
    UnsafePath,
    /// File/credential-store failure before commit.
    Storage,
    /// The replacement may be committed; unlock/reload before proceeding.
    CommitUncertain,
    /// Native wrapping key unavailable.
    KeyUnavailable,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Limit => "vault resource limit exceeded",
            Self::InvalidFormat => "invalid vault format or metadata",
            Self::Authentication => "vault authentication failed",
            Self::Locked => "vault locked",
            Self::KdfParameters => "invalid or excessive KDF parameters",
            Self::Crypto => "vault cryptographic operation failed",
            Self::NotFound => "vault not found",
            Self::AlreadyExists => "vault already exists",
            Self::Conflict => "vault writer or snapshot conflict",
            Self::UnsafePath => "unsafe vault path or permissions",
            Self::Storage => "vault storage operation failed",
            Self::CommitUncertain => "vault commit uncertain; reload required",
            Self::KeyUnavailable => "vault wrapping key unavailable",
        })
    }
}
impl std::error::Error for Error {}
impl From<ark30_crypto::Error> for Error {
    fn from(_: ark30_crypto::Error) -> Self {
        Self::Crypto
    }
}
impl From<ark30_codec::Error> for Error {
    fn from(_: ark30_codec::Error) -> Self {
        Self::InvalidFormat
    }
}
