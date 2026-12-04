//! Durable ARK-30 wallet state and staged-key write-ahead journal.
#![forbid(unsafe_code)]
mod execution;
mod model;
/// In-process simulated consensus and native outcomes for examples and tests.
#[cfg(feature = "simulation")]
#[doc(hidden)]
pub mod simulation;
mod snapshot;
mod wallet;
pub use execution::{
    ExecutionContext, ExecutionFinalizeOutcome, ExecutionPhase, ExecutionStatus, ExecutionSummary,
};
pub use model::{
    Checkpoint, FinalizeOutcome, InitialTrust, OperationRequest, PendingState, ProviderFactory,
    ReconcileOutcome, ReconciliationContext, RustCryptoFactory, WalletBinding, WalletStatus,
};
pub use wallet::Wallet;

/// Redacted wallet errors; an uncertain commit always requires reload/unlock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// No unlocked provider/session.
    Locked,
    /// Operational wallet has not received anchored Root registration.
    NotRegistered,
    /// Reopened/restored wallet needs authoritative checkpoint reconciliation.
    ReconciliationRequired,
    /// Existing pending action prevents another conflicting action.
    PendingAction,
    /// No journal action is available for this transition.
    NoPendingAction,
    /// Action must be signed before obtaining/persisting a submission plan.
    NotSigned,
    /// Signed or submitted actions cannot be abandoned after key disclosure.
    CancellationForbidden,
    /// Trust/profile/scope, journal, keyset or transition is inconsistent.
    InvalidSnapshot,
    /// Plan, artifact or observed confirmation differs from the pending action.
    BindingMismatch,
    /// Resource/epoch/sequence bounds exhausted.
    Limit,
    /// Signing/provider/entropy failure.
    Crypto(ark30_crypto::Error),
    /// Canonical protocol/schema failure.
    Protocol(ark30_core::Error),
    /// Trusted pure verification rejected the action.
    Verification(ark30_core::VerificationError),
    /// Snapshot storage/KDF/authentication failure.
    Storage(ark30_keystore::Error),
    /// Network/independent observation failure; never authorizes rollback.
    Chain(ark30_chain::Error),
    /// A wallet change is durably committed, but key retirement failed; wallet locked.
    RetirementAfterCommit,
    /// A native outcome/result journal must reconcile before a new authorization.
    ExecutionPending,
    /// No native execution journal exists (including signed audit-only actions).
    NoExecution,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Crypto(e) => e.fmt(f),
            Self::Protocol(e) => e.fmt(f),
            Self::Verification(e) => e.fmt(f),
            Self::Storage(e) => e.fmt(f),
            Self::Chain(e) => e.fmt(f),
            _ => f.write_str(match self {
                Self::Locked => "wallet locked",
                Self::NotRegistered => "wallet requires anchored Root registration",
                Self::ReconciliationRequired => "wallet requires authoritative reconciliation",
                Self::PendingAction => "wallet has a pending action",
                Self::NoPendingAction => "wallet has no pending action",
                Self::NotSigned => "pending action is not signed",
                Self::CancellationForbidden => "signed or submitted actions cannot be cancelled",
                Self::InvalidSnapshot => "invalid wallet snapshot",
                Self::BindingMismatch => "wallet transition binding mismatch",
                Self::Limit => "wallet resource or state exhausted",
                Self::RetirementAfterCommit => {
                    "wallet change committed; retirement failed and wallet locked"
                }
                Self::ExecutionPending => "native execution requires reconciliation",
                Self::NoExecution => "wallet has no native execution journal",
                _ => unreachable!(),
            }),
        }
    }
}
impl std::error::Error for Error {}
impl From<ark30_crypto::Error> for Error {
    fn from(e: ark30_crypto::Error) -> Self {
        Self::Crypto(e)
    }
}
impl From<ark30_core::Error> for Error {
    fn from(e: ark30_core::Error) -> Self {
        Self::Protocol(e)
    }
}
impl From<ark30_codec::Error> for Error {
    fn from(e: ark30_codec::Error) -> Self {
        Self::Protocol(ark30_core::Error::Codec(e))
    }
}
impl From<ark30_core::VerificationError> for Error {
    fn from(e: ark30_core::VerificationError) -> Self {
        Self::Verification(e)
    }
}
impl From<ark30_keystore::Error> for Error {
    fn from(e: ark30_keystore::Error) -> Self {
        Self::Storage(e)
    }
}
impl From<ark30_chain::Error> for Error {
    fn from(e: ark30_chain::Error) -> Self {
        Self::Chain(e)
    }
}
