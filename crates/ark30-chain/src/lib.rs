//! Verified-only chain contracts. Concrete adapters are trusted I/O boundaries.
//! Consensus observation and application-level transition acceptance are distinct.
#![forbid(unsafe_code)]
mod artifact;
mod confirmation;
mod execution;
mod operation;
mod receipt;
mod replay;
mod storage;
use ark30_core::{IdentityState, VerifiedAuthorization};
pub use artifact::{ArtifactReference, AuthorizationArtifact};
pub use confirmation::{
    QueriedAnchor, ValidatedAnchor, ValidatedCheckpoint, confirm_anchor, confirm_checkpoint,
    query_anchor, validate_queried_anchor,
};
pub use execution::{
    ExecutionObservation, ExecutionReceipt, ExecutionResultObservation, ExecutionStatus,
    QueriedExecution, QueriedExecutionResult, ValidatedExecution, ValidatedExecutionResult,
    confirm_execution, confirm_execution_result, query_execution, query_execution_result,
    validate_queried_execution, validate_queried_execution_result,
};
pub use operation::{
    AuthorizedTransfer, ExecutionMode, NumericAccountId, Tinybars, TransferIntent,
    authorize_transfer,
};
pub use receipt::{ArkReceiptV1, MAX_RECEIPT};
pub use replay::{CanonicalReplay, ReplayLimits, ReplayOutcome, ReplayRejection, TopicMessage};
use std::{future::Future, pin::Pin};
pub use storage::{
    ArtifactPersistStep, ArtifactStore, LocalArtifactStore, PublicPersistStep, PublicRecordStore,
};

/// Bounded, redacted chain errors; no provider or native signing secrets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Encoding, fields or artifact are invalid.
    InvalidFormat,
    /// Payload, reference or response exceeds its bound.
    Limit,
    /// Observed scope/transaction/artifact/transition differs from expectation.
    BindingMismatch,
    /// Public artifact fails pure verification under canonical pinned trust.
    AuthorizationRejected(ark30_core::VerificationError),
    /// Observed consensus time lies outside the signed validity interval.
    InvalidConsensusTime,
    /// Network operation has an uncertain outcome; retain the durable intent.
    SubmissionUncertain,
    /// Backend is unavailable; this is never proof of absence.
    Unavailable,
    /// A restored/local checkpoint is behind or differs from authoritative state.
    StaleCheckpoint,
    /// Native operation is not supported or not authorized.
    OperationRejected,
    /// Artifact storage operation failed before a durable publication.
    Storage,
    /// Artifact publication may have completed; retry the same content address.
    PublicationUncertain,
    /// Artifact or receipt index is absent; this is not chain absence evidence.
    NotFound,
    /// Storage path is unsafe or its platform backend is unsupported.
    UnsafePath,
    /// Mirror history has a sequence gap, reordered item or regressing time.
    HistoryGap,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidFormat => "invalid chain record or artifact",
            Self::Limit => "chain resource limit exceeded",
            Self::BindingMismatch => "chain observation binding mismatch",
            Self::AuthorizationRejected(_) => "public authorization verification rejected",
            Self::InvalidConsensusTime => "invalid consensus time for authorization",
            Self::SubmissionUncertain => "chain submission uncertain; reconcile required",
            Self::Unavailable => "chain backend unavailable",
            Self::StaleCheckpoint => "authoritative checkpoint differs; recovery required",
            Self::OperationRejected => "native operation rejected",
            Self::Storage => "artifact storage failed",
            Self::PublicationUncertain => {
                "artifact publication uncertain; retry identical artifact"
            }
            Self::NotFound => "artifact not found",
            Self::UnsafePath => "unsafe or unsupported artifact storage path",
            Self::HistoryGap => "canonical topic history is incomplete or reordered",
        })
    }
}
impl std::error::Error for Error {}
impl From<ark30_codec::Error> for Error {
    fn from(_: ark30_codec::Error) -> Self {
        Self::InvalidFormat
    }
}
impl From<ark30_core::Error> for Error {
    fn from(_: ark30_core::Error) -> Self {
        Self::InvalidFormat
    }
}

/// Immutable configured network/topic scope, never selected by an artifact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainScope {
    network: String,
    topic: String,
}
impl ChainScope {
    /// Bind an explicitly configured network and consensus topic.
    pub fn new(network: &str, topic: &str) -> Result<Self, Error> {
        bounded_text(network, 128)?;
        bounded_text(topic, 128)?;
        Ok(Self {
            network: network.into(),
            topic: topic.into(),
        })
    }
    /// Exact configured network namespace.
    pub fn network(&self) -> &str {
        &self.network
    }
    /// Exact configured consensus topic.
    pub fn topic(&self) -> &str {
        &self.topic
    }
}
pub(crate) fn bounded_text(value: &str, maximum: usize) -> Result<(), Error> {
    if value.is_empty() || value.len() > maximum {
        return Err(Error::Limit);
    }
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidFormat);
    }
    Ok(())
}

/// Stable native submission identity generated BEFORE any network mutation.
/// Wallets persist it before sending; retries must keep the same transaction ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubmissionPlan {
    scope: ChainScope,
    transaction_id: String,
}
impl SubmissionPlan {
    /// Construct a bounded native identity in the adapter's trusted scope.
    pub fn new(scope: ChainScope, transaction_id: &str) -> Result<Self, Error> {
        bounded_text(transaction_id, 256)?;
        Ok(Self {
            scope,
            transaction_id: transaction_id.into(),
        })
    }
    /// Network/topic selected before submission.
    pub fn scope(&self) -> &ChainScope {
        &self.scope
    }
    /// Native transaction identity, not an invented success receipt.
    pub fn transaction_id(&self) -> &str {
        &self.transaction_id
    }
}

/// Trusted consensus timestamp supplied by an independently configured observer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsensusTime {
    /// Unix seconds.
    pub seconds: i64,
    /// Fractional nanoseconds, strictly less than one billion.
    pub nanos: u32,
}

/// Raw independently retrieved evidence; it is NOT a validated token.
/// The trusted adapter must replay canonical topic history and return only the
/// first valid ARK transition for a sequence, with its accepted prior/next state.
#[derive(Clone)]
pub struct AnchorObservation {
    /// Independently selected observer network/topic.
    pub scope: ChainScope,
    /// Actual observed consensus transaction identity.
    pub transaction_id: String,
    /// Actual topic sequence, starting at one.
    pub topic_sequence: u64,
    /// Authoritative consensus time.
    pub consensus_time: ConsensusTime,
    /// Exact HCS message bytes.
    pub receipt_bytes: Vec<u8>,
    /// Independently fetched complete content-addressed artifact bytes.
    pub artifact_bytes: Vec<u8>,
    /// State before the accepted transition according to canonical history.
    pub prior_state: IdentityState,
    /// State after that same accepted transition.
    pub next_state: IdentityState,
}

/// Latest canonical accepted identity state returned by the trusted observer.
#[derive(Clone, Debug)]
pub struct StateObservation {
    /// Observer network/topic, independent of incoming artifact claims.
    pub scope: ChainScope,
    /// Latest accepted state, derived from configured trusted genesis/history.
    pub state: IdentityState,
}

/// A transport response cannot authorize local rotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmissionOutcome {
    /// Submission acknowledged; independent lookup is still required.
    Acknowledged,
    /// Outcome unknown; independent lookup is required before any retry.
    Uncertain,
}

/// Native operation outcome remains separate from the anchored ARK transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecutionOutcome {
    /// Confirmed native execution with actual transaction identity and fee.
    Succeeded {
        /// Actual native transaction ID.
        transaction_id: String,
        /// Actual charged tinybars.
        fee_tinybars: u64,
    },
    /// Confirmed rejection; the ARK key transition stays authoritative.
    Failed,
    /// Native outcome unknown; reconcile rather than execute twice.
    Uncertain,
}

/// Object-safe asynchronous result; expensive crypto belongs on bounded workers.
pub type ChainFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;

/// Swappable trusted network/observer backend. No wallet signing-key capability.
/// Inputs to mutation methods are privately constructed verified tokens.
/// Implementors must enforce live expiry, canonical transition selection,
/// native transaction idempotency, fee/network gates and exact operation bytes.
pub trait ChainAdapter: Send + Sync {
    /// Explicit scope selected by application configuration.
    fn scope(&self) -> &ChainScope;
    /// Generate an idempotent native transaction identity without submission.
    fn prepare_anchor<'a>(
        &'a self,
        authorization: &'a VerifiedAuthorization,
        artifact: &'a ArtifactReference,
    ) -> ChainFuture<'a, SubmissionPlan>;
    /// Anchor only the exact verified authorization/artifact and persisted plan.
    fn anchor_authorization<'a>(
        &'a self,
        authorization: &'a VerifiedAuthorization,
        artifact: &'a ArtifactReference,
        plan: &'a SubmissionPlan,
    ) -> ChainFuture<'a, SubmissionOutcome>;
    /// Independently retrieve canonical accepted transition evidence. None means
    /// not observed yet; it is never proof that a prior submission cannot land.
    fn lookup_anchor<'a>(
        &'a self,
        authorization_id: &'a [u8; 64],
        plan: &'a SubmissionPlan,
        artifact: &'a ArtifactReference,
    ) -> ChainFuture<'a, Option<AnchorObservation>>;
    /// Obtain latest accepted state from trusted genesis and canonical history.
    fn lookup_state<'a>(
        &'a self,
        identity_id: &'a str,
        policy_id: &'a [u8; 64],
    ) -> ChainFuture<'a, Option<StateObservation>>;
    /// Execute the exact signed operation after anchoring; no separate untrusted
    /// recipient/amount input can substitute a different operation.
    fn execute_operation<'a>(
        &'a self,
        authorization: &'a VerifiedAuthorization,
        anchor: &'a ValidatedAnchor,
        plan: &'a SubmissionPlan,
    ) -> ChainFuture<'a, ExecutionOutcome>;
    /// Generate native execution identity offline, after canonical anchoring.
    /// It MUST remain identical for this canonical action across restored copies:
    /// derive its native valid-start/identity from the canonical anchor, never a
    /// fresh retry wall clock. Expired IDs require definitive reconciliation before
    /// any reviewed replanning. Default rejects unsupported capability.
    fn prepare_execution<'a>(
        &'a self,
        _authorization: &'a VerifiedAuthorization,
        _anchor: &'a ValidatedAnchor,
    ) -> ChainFuture<'a, SubmissionPlan> {
        Box::pin(async { Err(Error::OperationRejected) })
    }
    /// Independently query exact native body/outcome. None is never definitive
    /// absence. Implementors reject unsupported/extra native transfer fields.
    fn lookup_execution<'a>(
        &'a self,
        _authorization: &'a VerifiedAuthorization,
        _anchor: &'a ValidatedAnchor,
        _plan: &'a SubmissionPlan,
    ) -> ChainFuture<'a, Option<ExecutionObservation>> {
        Box::pin(async { Err(Error::OperationRejected) })
    }
    /// Generate linked result HCS identity offline; persist it before send.
    fn prepare_execution_result<'a>(
        &'a self,
        _execution: &'a ValidatedExecution,
    ) -> ChainFuture<'a, SubmissionPlan> {
        Box::pin(async { Err(Error::OperationRejected) })
    }
    /// Anchor only a privately validated native result, separate from rotation.
    fn anchor_execution_result<'a>(
        &'a self,
        _execution: &'a ValidatedExecution,
        _plan: &'a SubmissionPlan,
    ) -> ChainFuture<'a, SubmissionOutcome> {
        Box::pin(async { Err(Error::OperationRejected) })
    }
    /// Independently retrieve the exact linked result HCS record.
    fn lookup_execution_result<'a>(
        &'a self,
        _execution: &'a ValidatedExecution,
        _plan: &'a SubmissionPlan,
    ) -> ChainFuture<'a, Option<ExecutionResultObservation>> {
        Box::pin(async { Err(Error::OperationRejected) })
    }
}
