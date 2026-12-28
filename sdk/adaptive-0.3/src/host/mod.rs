//! Reference application for bounded, durable Adaptive/1 approval.
//! The caller authenticates the tenant, supplies the independently enrolled
//! pin, a trusted clock and a single authoritative store for that scope.
//!
//! ```
//! use ark30_adaptive::{Profile, host::Invoice};
//! let mut invoice = Invoice {
//!     tenant: "north".into(), invoice: "1042".into(), revision: 1,
//!     beneficiary: "vendor7".into(), currency: "EUR".into(), amount_minor: 7500,
//!     effect: "approve-1042".into(), profile: Profile::HybridStandard,
//! };
//! let reviewed = invoice.action("request-1")?;
//! invoice.amount_minor += 1;
//! assert_ne!(reviewed, invoice.action("request-1")?);
//! # Ok::<(), ark30_adaptive::host::Error>(())
//! ```
#![forbid(unsafe_code)]

pub use crate::checked;
#[cfg(feature = "invoice")]
pub mod invoice;
pub mod issuer;
pub mod signing;
mod terms;
pub use terms::Invoice;
pub(crate) use terms::label;

pub use crate as sdk;
use ark30_keystore::Error as StoreError;
/// Storage implementations for the legacy host and durable signing journal.
pub use ark30_keystore::{FileStore, MemoryStore, SnapshotStore};

/// Machine-actionable outcomes. No provider or secret material is included.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum Error {
    /// Malformed, unauthorized or invalid signature.
    Rejected,
    /// The validity interval has ended.
    Expired,
    /// An enrolled account signature is missing.
    AwaitingSignature,
    /// The checkpoint or a concurrent writer advanced.
    StaleCheckpoint,
    /// Existing request, invoice or effect has different terms.
    Conflict,
    /// Work is permanently closed by an accounting decision.
    Cancelled,
    /// Pending approvals require a profile or signer the successor removes.
    UpgradeBlocked,
    /// A different live preparation is awaiting resolution.
    Busy,
    /// Cannot assert durability. Reopen and look up the original ID.
    CommitUncertain,
    /// Operator has paused new decisions.
    Suspended,
    /// Restore disagrees with the independent record.
    RecoveryRequired,
    /// A configured capacity limit would be exceeded.
    Capacity,
    /// Backend operation failed before acceptance.
    Storage,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::CommitUncertain => Self::CommitUncertain,
            StoreError::AlreadyExists => Self::Conflict,
            StoreError::Conflict => Self::StaleCheckpoint,
            StoreError::Limit => Self::Capacity,
            StoreError::Authentication | StoreError::InvalidFormat => Self::RecoveryRequired,
            _ => Self::Storage,
        }
    }
}
/// Host result with a stable error category.
pub type Result<T> = std::result::Result<T, Error>;

/// Unix seconds for Adaptive/1. Values supplied by the host's trusted clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnixSeconds(pub u64);
