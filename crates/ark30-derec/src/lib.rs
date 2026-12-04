//! ARK-30 recovery adapter. DeRec transports recoverable data; ARK decides
//! authority. Prototype helper storage and delivery are isolated in memory.
#![forbid(unsafe_code)]
mod capsule;
mod memory;
mod prototype;
pub use capsule::RecoveryCapsule;
pub use prototype::{Action, Demo, DemoRequest, Prototype, Trace, run};

/// Redacted adapter failures; no upstream messages or secret values escape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Recovery metadata or capsule binding failed.
    InvalidCapsule,
    /// Request does not match the current workflow phase.
    Phase,
    /// Protocol, store, transport or bounds failed.
    Protocol,
    /// Missing/mismatched independent recovery quorum.
    RecoveryAuthority,
    /// Cryptographic authorization rejected.
    Authorization,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidCapsule => "invalid recovery capsule or binding",
            Self::Phase => "action unavailable in current prototype phase",
            Self::Protocol => "DeRec prototype protocol failed",
            Self::RecoveryAuthority => "independent recovery authority rejected",
            Self::Authorization => "ARK authorization rejected",
        })
    }
}
impl std::error::Error for Error {}
impl From<ark30_core::Error> for Error {
    fn from(_: ark30_core::Error) -> Self {
        Self::Authorization
    }
}
impl From<ark30_crypto::Error> for Error {
    fn from(_: ark30_crypto::Error) -> Self {
        Self::Authorization
    }
}
impl From<derec_library::Error> for Error {
    fn from(_: derec_library::Error) -> Self {
        Self::Protocol
    }
}

/// Exact upstream library profile used by this adapter.
pub const DEREC_PROFILE: &str = "derec-library/0.0.8";
