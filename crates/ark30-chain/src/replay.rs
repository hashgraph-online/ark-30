use crate::{
    AnchorObservation, ArkReceiptV1, ArtifactStore, AuthorizationArtifact, ChainScope,
    ConsensusTime, Error, MAX_RECEIPT, bounded_text,
};
use ark30_core::{
    ArkPolicy, IdentityState, Profile, VerificationContext, VerificationError,
    verify_authorization, verify_policy_registration,
};
use ark30_crypto::SignatureVerifier;
use std::{collections::BTreeMap, sync::Arc};

/// One independently retrieved HCS message. Native acceptance alone is not an
/// ARK transition. Mirror transport must authenticate/configure the scope and
/// retrieve complete ordered history; this structure supplies no consensus proof.
#[derive(Clone)]
pub struct TopicMessage {
    /// Independently configured observer network/topic.
    pub scope: ChainScope,
    /// Actual topic sequence, beginning at one.
    pub topic_sequence: u64,
    /// Actual consensus timestamp from the configured observer.
    pub consensus_time: ConsensusTime,
    /// Actual native transaction identity, never synthesized from an action ID.
    pub transaction_id: String,
    /// Exact bounded topic payload bytes.
    pub message: Vec<u8>,
}

/// Explicit memory/work limits for one full replay from pinned genesis.
#[derive(Clone, Copy, Debug)]
pub struct ReplayLimits {
    /// Maximum simultaneously known policies, including Root.
    pub policies: usize,
    /// Maximum retained accepted transitions.
    pub accepted_transitions: usize,
    /// Maximum total full-artifact bytes retained in accepted observations.
    pub artifact_bytes: usize,
}
impl Default for ReplayLimits {
    fn default() -> Self {
        Self {
            policies: 64,
            accepted_transitions: 256,
            artifact_bytes: 16 * 1024 * 1024,
        }
    }
}
impl ReplayLimits {
    fn validate(self) -> Result<(), Error> {
        if !(1..=1024).contains(&self.policies)
            || !(1..=4096).contains(&self.accepted_transitions)
            || !(ark30_codec::MAX_INPUT..=64 * 1024 * 1024).contains(&self.artifact_bytes)
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
}
/// Definite application-level rejection of one observed topic message.
/// Missing/unusable retrieval and resource limits are errors instead: replay
/// pauses without advancing rather than treating unavailable evidence as invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayRejection {
    /// Message does not have the strict compact authorization receipt schema.
    MalformedReceipt,
    /// Execution-linked receipt is not a second authorization transition.
    ExecutionReference,
    /// Receipt's policy was not established by a prior accepted Root action.
    UnknownPolicy,
    /// Full pure authorization verification failed under canonical current state.
    Authorization(VerificationError),
    /// Root-only registration semantics/signatures failed.
    Registration(VerificationError),
    /// A registration would replace/reset an already registered policy.
    DuplicatePolicy,
}
/// Result of one contiguous observed message, distinct from native HCS success.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplayOutcome {
    /// First valid transition accepted under the current canonical state.
    Accepted {
        /// Stable domain-prefixed envelope action ID.
        authorization_id: [u8; 64],
        /// Operational policy activated by a Root registration, if any.
        registered_policy: Option<[u8; 64]>,
    },
    /// Message definitively rejected; canonical ARK states remain unchanged.
    Rejected(ReplayRejection),
}

/// Bounded canonical first-valid replay from an explicit Root genesis pin.
/// This engine verifies ordered observed records; it does not fetch a mirror,
/// authenticate network endpoints or establish consensus itself. Concrete adapters
/// supply that independent I/O and run crypto/storage on bounded workers.
/// A sequence gap, unavailable artifact or exhausted limit never advances replay.
pub struct CanonicalReplay {
    scope: ChainScope,
    verifier: Arc<dyn SignatureVerifier>,
    policies: BTreeMap<[u8; 64], ArkPolicy>,
    states: BTreeMap<[u8; 64], IdentityState>,
    accepted: BTreeMap<[u8; 64], AnchorObservation>,
    last_sequence: u64,
    last_time: Option<ConsensusTime>,
    retained_bytes: usize,
    limits: ReplayLimits,
}
impl CanonicalReplay {
    /// Establish a caller-selected Root policy and epoch/sequence/recovery-zero
    /// genesis commitment. Artifact-selected policies cannot bootstrap trust.
    pub fn new(
        scope: ChainScope,
        root_policy: ArkPolicy,
        genesis: IdentityState,
        verifier: Arc<dyn SignatureVerifier>,
        limits: ReplayLimits,
    ) -> Result<Self, Error> {
        limits.validate()?;
        if root_policy.manifest().profile != Profile::Root
            || root_policy.manifest().network_id != scope.network()
            || genesis.identity_id != root_policy.manifest().identity_id
            || genesis.policy_id != *root_policy.policy_id()
            || genesis.current_commitment == [0; 64]
            || genesis.current_epoch != 0
            || genesis.next_sequence != 0
            || genesis.recovery_epoch != 0
        {
            return Err(Error::BindingMismatch);
        }
        Ok(Self {
            scope,
            verifier,
            policies: BTreeMap::from([(genesis.policy_id, root_policy)]),
            states: BTreeMap::from([(genesis.policy_id, genesis)]),
            accepted: BTreeMap::new(),
            last_sequence: 0,
            last_time: None,
            retained_bytes: 0,
            limits,
        })
    }
    /// Last completely processed topic sequence, including definite rejections.
    pub fn last_topic_sequence(&self) -> u64 {
        self.last_sequence
    }
    /// Latest accepted state for the exact identity/policy, not an artifact claim.
    pub fn state(&self, identity: &str, policy_id: &[u8; 64]) -> Option<&IdentityState> {
        self.states
            .get(policy_id)
            .filter(|state| state.identity_id == identity)
    }
    /// First accepted full observation for an action, if retained. Caller adapters
    /// return it through lookup; private confirmation still checks the exact plan.
    pub fn anchor(&self, authorization_id: &[u8; 64]) -> Option<&AnchorObservation> {
        self.accepted.get(authorization_id)
    }
    /// Retained first-valid transitions after complete replay. Iteration follows
    /// authorization-ID order; presentation code may sort by topic sequence.
    /// References are public observations, never private confirmation tokens.
    pub fn accepted_anchors(&self) -> impl Iterator<Item = &AnchorObservation> {
        self.accepted.values()
    }
    /// Current canonical states for all pinned/Root-registered policies.
    pub fn states(&self) -> impl Iterator<Item = &IdentityState> {
        self.states.values()
    }
    /// Verify public availability input under the pinned/Root-registered policy
    /// and canonical state. Already accepted exact bytes use their original
    /// prior state/consensus time; other candidates require live current-state
    /// verification. This does not observe, advance or confirm another action.
    /// Run crypto and serialization on a bounded worker in async callers.
    pub fn verify_public_artifact(
        &self,
        artifact: &AuthorizationArtifact,
        now: i64,
    ) -> Result<ark30_core::VerifiedAuthorization, Error> {
        let policy = self
            .policies
            .get(&artifact.receipt().policy_id)
            .ok_or(Error::BindingMismatch)?;
        self.check_candidate(artifact.receipt(), policy, artifact)?;
        if artifact.receipt().native_transaction_ref.is_some() {
            return Err(Error::BindingMismatch);
        }
        let envelope =
            ark30_core::AuthorizationEnvelope::decode(&artifact.signed().envelope_bytes)?;
        let id =
            ark30_crypto::hash_parts(&[b"HOL-ARK-30/AUTH/v1", &artifact.signed().envelope_bytes]);
        let (prior, time) = if let Some(accepted) = self.accepted.get(&id) {
            if accepted.artifact_bytes != artifact.encode()? {
                return Err(Error::BindingMismatch);
            }
            (&accepted.prior_state, accepted.consensus_time.seconds)
        } else {
            (
                self.states
                    .get(policy.policy_id())
                    .ok_or(Error::BindingMismatch)?,
                now,
            )
        };
        let verified = verify_authorization(
            self.verifier.as_ref(),
            policy,
            prior,
            artifact.signed(),
            VerificationContext::new(time, &envelope.purpose),
        )
        .map_err(Error::AuthorizationRejected)?;
        if envelope.purpose == "register-policy" {
            verify_policy_registration(
                self.verifier.as_ref(),
                policy,
                prior,
                artifact.signed(),
                time,
            )
            .map_err(Error::AuthorizationRejected)?;
        }
        Ok(verified)
    }
    /// Process exactly the next configured-topic message. Later messages cannot
    /// bypass a missing artifact or sequence gap. Definite malformed/invalid/replay
    /// records advance only the topic cursor, never ARK identity state.
    pub fn observe(
        &mut self,
        message: &TopicMessage,
        artifacts: &dyn ArtifactStore,
    ) -> Result<ReplayOutcome, Error> {
        self.validate_message(message)?;
        let receipt = match ArkReceiptV1::decode(&message.message) {
            Ok(receipt) => receipt,
            Err(_) => return Ok(self.reject(message, ReplayRejection::MalformedReceipt)),
        };
        if receipt.native_transaction_ref.is_some() {
            return Ok(self.reject(message, ReplayRejection::ExecutionReference));
        }
        let Some(policy) = self.policies.get(&receipt.policy_id) else {
            return Ok(self.reject(message, ReplayRejection::UnknownPolicy));
        };
        let prior = self
            .states
            .get(&receipt.policy_id)
            .ok_or(Error::BindingMismatch)?
            .clone();
        let artifact = artifacts.resolve_receipt(&receipt)?;
        self.check_candidate(&receipt, policy, &artifact)?;
        let env = ark30_core::AuthorizationEnvelope::decode(&artifact.signed().envelope_bytes)?;
        let checked = match verify_authorization(
            self.verifier.as_ref(),
            policy,
            &prior,
            artifact.signed(),
            VerificationContext::new(message.consensus_time.seconds, &env.purpose),
        ) {
            Ok(checked) => checked,
            Err(error) => return Ok(self.reject(message, ReplayRejection::Authorization(error))),
        };
        let registration = if env.purpose == "register-policy" {
            match verify_policy_registration(
                self.verifier.as_ref(),
                policy,
                &prior,
                artifact.signed(),
                message.consensus_time.seconds,
            ) {
                Ok(registration) => Some(registration),
                Err(error) => return Ok(self.reject(message, ReplayRejection::Registration(error))),
            }
        } else {
            None
        };
        if let Some(registration) = &registration {
            if self
                .policies
                .contains_key(registration.policy().policy_id())
            {
                return Ok(self.reject(message, ReplayRejection::DuplicatePolicy));
            }
            if self.policies.len() >= self.limits.policies {
                return Err(Error::Limit);
            }
        }
        let bytes = artifact.encode()?;
        let retained = self
            .retained_bytes
            .checked_add(bytes.len())
            .ok_or(Error::Limit)?;
        if self.accepted.len() >= self.limits.accepted_transitions
            || retained > self.limits.artifact_bytes
        {
            return Err(Error::Limit);
        }
        let next = checked
            .next_state(&prior)
            .map_err(|_| Error::BindingMismatch)?;
        let id = *checked.authorization_id();
        let registered_policy = registration
            .as_ref()
            .map(|registration| *registration.policy().policy_id());
        // No fallible work follows: Root advancement, registration and observation
        // enter this in-memory canonical snapshot together.
        self.states.insert(next.policy_id, next.clone());
        if let Some(registration) = registration {
            self.policies.insert(
                *registration.policy().policy_id(),
                registration.policy().clone(),
            );
            self.states.insert(
                *registration.policy().policy_id(),
                registration.initial_state().clone(),
            );
        }
        self.accepted.insert(
            id,
            AnchorObservation {
                scope: self.scope.clone(),
                transaction_id: message.transaction_id.clone(),
                topic_sequence: message.topic_sequence,
                consensus_time: message.consensus_time,
                receipt_bytes: message.message.clone(),
                artifact_bytes: bytes,
                prior_state: prior,
                next_state: next,
            },
        );
        self.retained_bytes = retained;
        self.advance(message);
        Ok(ReplayOutcome::Accepted {
            authorization_id: id,
            registered_policy,
        })
    }
    fn validate_message(&self, message: &TopicMessage) -> Result<(), Error> {
        if message.scope != self.scope {
            return Err(Error::BindingMismatch);
        }
        bounded_text(&message.transaction_id, 256)?;
        if message.message.len() > MAX_RECEIPT {
            return Err(Error::Limit);
        }
        if message.consensus_time.nanos >= 1_000_000_000 {
            return Err(Error::InvalidConsensusTime);
        }
        if self.last_sequence.checked_add(1) != Some(message.topic_sequence)
            || self.last_time.is_some_and(|previous| {
                (message.consensus_time.seconds, message.consensus_time.nanos)
                    <= (previous.seconds, previous.nanos)
            })
        {
            return Err(Error::HistoryGap);
        }
        Ok(())
    }
    fn check_candidate(
        &self,
        receipt: &ArkReceiptV1,
        policy: &ArkPolicy,
        artifact: &AuthorizationArtifact,
    ) -> Result<(), Error> {
        // An unavailable/corrupt candidate cannot be used as proof that a signed
        // receipt has no valid artifact. Pause, so repaired retrieval can retry.
        if artifact.receipt() != receipt || artifact.policy() != policy {
            return Err(Error::BindingMismatch);
        }
        artifact.validate_links()
    }
    fn advance(&mut self, message: &TopicMessage) {
        self.last_sequence = message.topic_sequence;
        self.last_time = Some(message.consensus_time);
    }
    fn reject(&mut self, message: &TopicMessage, reason: ReplayRejection) -> ReplayOutcome {
        self.advance(message);
        ReplayOutcome::Rejected(reason)
    }
}
