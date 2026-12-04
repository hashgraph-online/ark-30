use crate::{
    AnchorObservation, ArkReceiptV1, ArtifactReference, ChainAdapter, ChainScope, ConsensusTime,
    Error, SubmissionPlan,
};
use ark30_core::{IdentityState, VerifiedAuthorization};

/// Validated accepted transition from an independently queried trusted adapter.
/// No public constructor; a transport acknowledgement is insufficient.
///
/// ```compile_fail
/// use ark30_chain::ValidatedAnchor;
/// let forged = ValidatedAnchor {};
/// ```
#[derive(Clone, Debug)]
pub struct ValidatedAnchor {
    authorization: VerifiedAuthorization,
    scope: ChainScope,
    transaction_id: String,
    topic_sequence: u64,
    consensus_time: ConsensusTime,
    artifact: ArtifactReference,
}
impl ValidatedAnchor {
    /// Exact verified transition bound to the independently observed receipt.
    pub fn authorization(&self) -> &VerifiedAuthorization {
        &self.authorization
    }
    /// Independently observed network/topic.
    pub fn scope(&self) -> &ChainScope {
        &self.scope
    }
    /// Actual consensus transaction identity.
    pub fn transaction_id(&self) -> &str {
        &self.transaction_id
    }
    /// Actual HCS topic sequence.
    pub fn topic_sequence(&self) -> u64 {
        self.topic_sequence
    }
    /// Actual consensus timestamp.
    pub fn consensus_time(&self) -> ConsensusTime {
        self.consensus_time
    }
    /// Complete artifact reference verified against independently fetched bytes.
    pub fn artifact(&self) -> &ArtifactReference {
        &self.artifact
    }
}

/// Independently observed exact current checkpoint; safe to clear restore gate.
#[derive(Clone, Debug)]
pub struct ValidatedCheckpoint {
    state: IdentityState,
    scope: ChainScope,
}
impl ValidatedCheckpoint {
    /// Latest exact canonical identity state.
    pub fn state(&self) -> &IdentityState {
        &self.state
    }
    /// Observer scope.
    pub fn scope(&self) -> &ChainScope {
        &self.scope
    }
}

/// Ask the configured observer, then validate every observed binding and state.
/// None keeps the submission uncertain: it never authorizes rollback/replacement.
pub async fn confirm_anchor(
    adapter: &dyn ChainAdapter,
    authorization: &VerifiedAuthorization,
    artifact: &ArtifactReference,
    plan: &SubmissionPlan,
) -> Result<Option<ValidatedAnchor>, Error> {
    query_anchor(adapter, authorization, artifact, plan)
        .await?
        .map(validate_queried_anchor)
        .transpose()
}
/// Opaque independently queried anchor observation, still unvalidated. Split
/// query/validation lets async clients move bounded parsing/hashing to workers
/// without exposing a constructor that could forge queried evidence.
pub struct QueriedAnchor {
    scope: ChainScope,
    authorization: VerifiedAuthorization,
    artifact: ArtifactReference,
    plan: SubmissionPlan,
    observation: AnchorObservation,
}
/// Query an explicitly trusted adapter without parsing/hashing its observation.
/// None means not observed, never definitive absence. Validate on a CPU worker.
pub async fn query_anchor(
    adapter: &dyn ChainAdapter,
    authorization: &VerifiedAuthorization,
    artifact: &ArtifactReference,
    plan: &SubmissionPlan,
) -> Result<Option<QueriedAnchor>, Error> {
    if plan.scope() != adapter.scope()
        || adapter.scope().network() != authorization.envelope().network_id
    {
        return Err(Error::BindingMismatch);
    }
    let Some(observation) = adapter
        .lookup_anchor(authorization.authorization_id(), plan, artifact)
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(QueriedAnchor {
        scope: adapter.scope().clone(),
        authorization: authorization.clone(),
        artifact: artifact.clone(),
        plan: plan.clone(),
        observation,
    }))
}
/// Validate every canonical artifact/receipt/transition/time binding from an
/// opaque queried observation. This finite CPU work may run on a bounded worker.
pub fn validate_queried_anchor(queried: QueriedAnchor) -> Result<ValidatedAnchor, Error> {
    let QueriedAnchor {
        scope,
        authorization,
        artifact,
        plan,
        observation,
    } = queried;
    if observation.scope != scope
        || observation.transaction_id != plan.transaction_id()
        || observation.topic_sequence == 0
        || observation.consensus_time.nanos >= 1_000_000_000
    {
        return Err(Error::BindingMismatch);
    }
    let env = authorization.envelope();
    if observation.consensus_time.seconds > env.expires_at
        || i128::from(env.issued_at) > i128::from(observation.consensus_time.seconds) + 120
    {
        return Err(Error::InvalidConsensusTime);
    }
    if ArkReceiptV1::decode(&observation.receipt_bytes)?
        != ArkReceiptV1::from_verified(&authorization)?
    {
        return Err(Error::BindingMismatch);
    }
    artifact.verify_bytes(&authorization, &observation.artifact_bytes)?;
    let next = authorization
        .next_state(&observation.prior_state)
        .map_err(|_| Error::BindingMismatch)?;
    if next != observation.next_state {
        return Err(Error::BindingMismatch);
    }
    Ok(ValidatedAnchor {
        authorization,
        scope: observation.scope,
        transaction_id: observation.transaction_id,
        topic_sequence: observation.topic_sequence,
        consensus_time: observation.consensus_time,
        artifact,
    })
}

/// Obtain authoritative current state before permitting a reopened/restored wallet
/// to sign. Trusted adapters must reconstruct state from pinned genesis/history.
pub async fn confirm_checkpoint(
    adapter: &dyn ChainAdapter,
    expected: &IdentityState,
) -> Result<ValidatedCheckpoint, Error> {
    let observed = adapter
        .lookup_state(&expected.identity_id, &expected.policy_id)
        .await?
        .ok_or(Error::Unavailable)?;
    if &observed.scope != adapter.scope() || &observed.state != expected {
        return Err(Error::StaleCheckpoint);
    }
    Ok(ValidatedCheckpoint {
        state: observed.state,
        scope: observed.scope,
    })
}
