//! Terminal application with bounded public inputs, command-scoped custody,
//! semantic approval and versioned redacted JSON. Concrete network services are
//! injected independently; unavailable services never manufacture successful runs.
#![forbid(unsafe_code)]
mod app;
mod args;
mod catalogue;
mod e2e;
mod files;
mod hedera;
mod input;
mod output;
mod publication;
mod topic;
pub use app::version as build_provenance;
pub use app::{Application, NetworkServices};
pub use args::*;
pub use catalogue::{CatalogueProvisioningInput, CatalogueProvisioningServices};
pub use hedera::{HederaServices, HederaServicesInput, load_hedera_services};
pub use input::{Interaction, TerminalInteraction};
pub use output::CommandResult;
pub use output::{
    hex as public_hex, inspection as inspection_json, state as identity_state_json,
    status as wallet_status_json,
};
pub use publication::{
    PublicPublicationInput, PublicPublicationReview, PublicPublicationServices, PublicationContent,
    PublicationSelection,
};
use std::fmt;
pub use topic::{TopicCreationReview, TopicProvisioningInput, TopicProvisioningServices};

/// Redacted command failure, never formatted input, paths, passwords or signatures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Unknown/invalid arguments or exact schema mismatch.
    Arguments,
    /// Noncanonical/badly bound public input.
    InvalidInput,
    /// Bounded input budget exceeded.
    Limit,
    /// Filesystem/output failed or path/permissions unsafe.
    Filesystem,
    /// Existing output/configuration must not be overwritten.
    AlreadyExists,
    /// Required public configuration or network service not supplied.
    Prerequisite,
    /// Interactive confirmation declined or forbidden automation.
    ApprovalDenied,
    /// Command-scoped wallet/client failure.
    Client(ark30_client::Error),
    /// Authenticated custody/storage failure.
    Wallet(ark30_wallet::Error),
    /// Trusted pure artifact verification rejected the input.
    Verification(ark30_core::VerificationError),
    /// Worker/runtime failure.
    Worker,
    /// Public native precheck after an attempted send; outcome remains uncertain.
    NativeSubmissionPrecheck(i32),
    /// Public gRPC code only, with no underlying server/signing input.
    NativeSubmissionTransport(u8),
}
impl Error {
    /// Stable JSON error code, independent of Display wording.
    pub fn code(self) -> &'static str {
        match self {
            Self::Arguments => "arguments_invalid",
            Self::InvalidInput => "input_invalid",
            Self::Limit => "input_limit",
            Self::Filesystem => "filesystem_failed",
            Self::AlreadyExists => "already_exists",
            Self::Prerequisite => "prerequisite_missing",
            Self::ApprovalDenied => "approval_denied",
            Self::Client(_)
            | Self::NativeSubmissionPrecheck(_)
            | Self::NativeSubmissionTransport(_) => "client_failed",
            Self::Wallet(_) => "wallet_failed",
            Self::Verification(_) => "verification_rejected",
            Self::Worker => "worker_failed",
        }
    }
    /// Stable nonzero process status (2=input, 3=prerequisite, 4=denial, 5=other).
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Arguments | Self::InvalidInput | Self::Limit => 2,
            Self::Prerequisite => 3,
            Self::ApprovalDenied => 4,
            _ => 5,
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NativeSubmissionPrecheck(code) => write!(
                f,
                "native submission uncertain; precheck {code}; reconcile required"
            ),
            Self::NativeSubmissionTransport(code) => write!(
                f,
                "native submission uncertain; gRPC status {code}; reconcile required"
            ),
            Self::Client(e) => e.fmt(f),
            Self::Wallet(e) => e.fmt(f),
            Self::Verification(e) => e.fmt(f),
            _ => f.write_str(match self {
                Self::Arguments => "invalid arguments; use --help",
                Self::InvalidInput => "invalid public input or binding",
                Self::Limit => "bounded input exceeded",
                Self::Filesystem => "unsafe path or filesystem/output failure",
                Self::AlreadyExists => "destination already exists",
                Self::Prerequisite => "required configuration or network service unavailable",
                Self::ApprovalDenied => "semantic approval denied",
                Self::Worker => "worker failed",
                _ => unreachable!(),
            }),
        }
    }
}
impl std::error::Error for Error {}
impl From<ark30_client::Error> for Error {
    fn from(e: ark30_client::Error) -> Self {
        Self::Client(e)
    }
}
impl From<ark30_wallet::Error> for Error {
    fn from(e: ark30_wallet::Error) -> Self {
        Self::Wallet(e)
    }
}
impl From<ark30_keystore::Error> for Error {
    fn from(e: ark30_keystore::Error) -> Self {
        Self::Wallet(e.into())
    }
}
impl From<ark30_core::Error> for Error {
    fn from(_: ark30_core::Error) -> Self {
        Self::InvalidInput
    }
}
impl From<ark30_chain::Error> for Error {
    fn from(e: ark30_chain::Error) -> Self {
        match e {
            ark30_chain::Error::AuthorizationRejected(error) => Self::Verification(error),
            _ => Self::Client(e.into()),
        }
    }
}
impl From<ark30_codec::Error> for Error {
    fn from(_: ark30_codec::Error) -> Self {
        Self::InvalidInput
    }
}
