//! Bounded Tokio orchestration. Wallet cryptography/storage never runs on async
//! executor threads; redacted events contain identifiers and public state only.
#![forbid(unsafe_code)]
mod approval;
mod pool;
mod service;
pub use approval::{
    ApprovalDecision, ApprovalMode, ApprovalTicket, AutomationPolicy, PreparedInspection,
};
pub use pool::{BlockingPool, WorkerLimits};
pub use service::{
    ArkClient, ClientConfig, ClientEvent, Clock, EventKind, OperationDraft, SecretPassword,
    SystemClock, WorkflowOutcome,
};

/// Structured redacted client errors; never contain secrets or raw signatures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Invalid explicit worker/service configuration.
    InvalidConfiguration,
    /// Bounded workers/queue or a mutation workflow is already saturated.
    Busy,
    /// Explicit service shutdown prevents new work.
    Closed,
    /// A Tokio runtime is required for this operation.
    RuntimeRequired,
    /// A worker panicked or could not finish; no panic payload is disclosed.
    WorkerFailed,
    /// Trusted clock unavailable or outside supported integer range.
    Clock,
    /// Approval rejected or noninteractive automation forbidden by configuration.
    ApprovalDenied,
    /// Approval no longer binds exact current prepared bytes/bindings.
    StaleApproval,
    /// Underlying authenticated wallet error.
    Wallet(ark30_wallet::Error),
    /// Underlying chain/storage/query error; no absence is inferred.
    Chain(ark30_chain::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wallet(error) => error.fmt(f),
            Self::Chain(error) => error.fmt(f),
            _ => f.write_str(match self {
                Self::InvalidConfiguration => "invalid client configuration",
                Self::Busy => "client work capacity exhausted",
                Self::Closed => "client closed",
                Self::RuntimeRequired => "Tokio runtime required",
                Self::WorkerFailed => "client worker failed",
                Self::Clock => "trusted clock unavailable",
                Self::ApprovalDenied => "approval denied or automation forbidden",
                Self::StaleApproval => "approval differs from current prepared action",
                _ => unreachable!(),
            }),
        }
    }
}
impl std::error::Error for Error {}
impl From<ark30_wallet::Error> for Error {
    fn from(error: ark30_wallet::Error) -> Self {
        Self::Wallet(error)
    }
}
impl From<ark30_chain::Error> for Error {
    fn from(error: ark30_chain::Error) -> Self {
        Self::Chain(error)
    }
}
