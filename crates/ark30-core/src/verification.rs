use crate::{
    AUTH_DOMAIN, ArkPolicy, AuthorizationEnvelope, Error, SignedAuthorization, commitment_v1,
};
use ark30_crypto::{SignatureVerifier, hash_parts};
use std::fmt;

/// Trusted current state maintained by the wallet/consensus consumer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityState {
    /// Exact identity namespace.
    pub identity_id: String,
    /// Pinned immutable policy identifier.
    pub policy_id: [u8; 64],
    /// Current operational epoch.
    pub current_epoch: u64,
    /// Exact sequence required for the next action.
    pub next_sequence: u64,
    /// Current hidden-public-key commitment.
    pub current_commitment: [u8; 64],
    /// Current recovery epoch.
    pub recovery_epoch: u64,
}

/// Application-supplied clock and semantic purpose; never read from the artifact.
#[derive(Clone, Copy, Debug)]
pub struct VerificationContext<'a> {
    /// Trusted Unix time.
    pub now: i64,
    /// Purpose the receiving application expects to execute.
    pub expected_purpose: &'a str,
    /// Future issuance allowance, default 120 seconds. Expiry has no grace.
    pub clock_skew_secs: u32,
}
impl<'a> VerificationContext<'a> {
    /// Default PRD skew and a caller-provided clock/purpose.
    pub fn new(now: i64, expected_purpose: &'a str) -> Self {
        Self {
            now,
            expected_purpose,
            clock_skew_secs: 120,
        }
    }
}

/// Fail-closed verification errors; no artifact, key or signature contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VerificationError {
    /// Invalid wire structure.
    Structure(Error),
    /// Policy ID, identity, domain, network or purpose mismatch.
    BindingMismatch,
    /// Mandatory public key/signature set differs from trusted profile.
    AlgorithmSetMismatch,
    /// Revealed key bundle does not open current commitment.
    CommitmentMismatch,
    /// Incorrect current operational epoch.
    EpochMismatch,
    /// Replayed sequence or a gap in sequence.
    ReplayOrSequenceGap,
    /// Recovery epoch differs from trusted state.
    RecoveryEpochMismatch,
    /// Authorization expired according to the trusted clock.
    Expired,
    /// Issuance lies beyond allowed clock skew.
    NotYetValid,
    /// Validity exceeds trusted policy's allowed lifetime.
    LifetimeExceeded,
    /// Invalid skew configuration.
    InvalidClockPolicy,
    /// Current state or proposed next commitment cannot rotate.
    StateExhausted,
    /// One required primitive signature failed.
    InvalidSignature,
    /// Attempt to apply a previously verified transition to different state.
    StateConflict,
}
impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Structure(error) => error.fmt(f),
            _ => f.write_str(match self {
                Self::BindingMismatch => "authorization binding mismatch",
                Self::AlgorithmSetMismatch => "required algorithm set mismatch",
                Self::CommitmentMismatch => "current commitment mismatch",
                Self::EpochMismatch => "epoch mismatch",
                Self::ReplayOrSequenceGap => "replay or sequence gap",
                Self::RecoveryEpochMismatch => "recovery epoch mismatch",
                Self::Expired => "authorization expired",
                Self::NotYetValid => "authorization not yet valid",
                Self::LifetimeExceeded => "authorization lifetime exceeded",
                Self::InvalidClockPolicy => "invalid clock skew policy",
                Self::StateExhausted => "state exhausted or nonrotating commitment",
                Self::InvalidSignature => "required signature invalid",
                Self::StateConflict => "verified transition state conflict",
                Self::Structure(_) => unreachable!(),
            }),
        }
    }
}
impl std::error::Error for VerificationError {}
impl From<Error> for VerificationError {
    fn from(error: Error) -> Self {
        Self::Structure(error)
    }
}

/// Proof that exact bytes passed policy, state, commitment and every signature.
/// There is no public constructor and access to the envelope is immutable.
///
/// ```compile_fail
/// use ark30_core::VerifiedAuthorization;
/// let forged = VerifiedAuthorization { };
/// ```
#[derive(Clone, Debug)]
pub struct VerifiedAuthorization {
    envelope: AuthorizationEnvelope,
    previous_state: IdentityState,
    authorization_id: [u8; 64],
    artifact_hash: [u8; 64],
    signature_bundle_hash: [u8; 64],
}
impl VerifiedAuthorization {
    /// Immutable verified operation and binding fields.
    pub fn envelope(&self) -> &AuthorizationEnvelope {
        &self.envelope
    }
    /// Stable domain-prefixed envelope ID, independent of signing randomness.
    pub fn authorization_id(&self) -> &[u8; 64] {
        &self.authorization_id
    }
    /// Hash of the complete signed object for artifact retrieval/verification.
    pub fn artifact_hash(&self) -> &[u8; 64] {
        &self.artifact_hash
    }
    /// Signature-bundle hash for compact consensus receipts.
    pub fn signature_bundle_hash(&self) -> &[u8; 64] {
        &self.signature_bundle_hash
    }
    /// Derive the next state only from the same verified state snapshot.
    /// The wallet must first obtain authoritative chain confirmation; this
    /// pure method cannot establish network confirmation by itself.
    pub fn next_state(&self, current: &IdentityState) -> Result<IdentityState, VerificationError> {
        if current != &self.previous_state {
            return Err(VerificationError::StateConflict);
        }
        let mut next = current.clone();
        next.current_epoch = current
            .current_epoch
            .checked_add(1)
            .ok_or(VerificationError::StateExhausted)?;
        next.next_sequence = current
            .next_sequence
            .checked_add(1)
            .ok_or(VerificationError::StateExhausted)?;
        next.current_commitment = self.envelope.next_key_commitment;
        Ok(next)
    }
}

/// Verify an untrusted authorization against trusted policy/state/context.
/// Performs bounded structural and binding checks before expensive primitives.
/// This function never modifies state, reads a clock or performs network I/O.
pub fn verify_authorization(
    crypto: &dyn SignatureVerifier,
    policy: &ArkPolicy,
    state: &IdentityState,
    signed: &SignedAuthorization,
    context: VerificationContext<'_>,
) -> Result<VerifiedAuthorization, VerificationError> {
    let env = AuthorizationEnvelope::decode(&signed.envelope_bytes)?;
    let manifest = policy.manifest();
    if context.clock_skew_secs > 3600 {
        return Err(VerificationError::InvalidClockPolicy);
    }
    if env.domain != manifest.domain
        || env.network_id != manifest.network_id
        || env.identity_id != manifest.identity_id
        || state.identity_id != manifest.identity_id
        || env.policy_id != *policy.policy_id()
        || state.policy_id != *policy.policy_id()
        || env.purpose != context.expected_purpose
        || !manifest
            .allowed_purposes
            .iter()
            .any(|p| p == context.expected_purpose)
    {
        return Err(VerificationError::BindingMismatch);
    }
    if env.key_epoch != state.current_epoch {
        return Err(VerificationError::EpochMismatch);
    }
    if env.sequence_number != state.next_sequence {
        return Err(VerificationError::ReplayOrSequenceGap);
    }
    if env.recovery_epoch != state.recovery_epoch {
        return Err(VerificationError::RecoveryEpochMismatch);
    }
    if context.now > env.expires_at {
        return Err(VerificationError::Expired);
    }
    if i128::from(env.issued_at) > i128::from(context.now) + i128::from(context.clock_skew_secs) {
        return Err(VerificationError::NotYetValid);
    }
    if i128::from(env.expires_at) - i128::from(env.issued_at)
        > i128::from(manifest.max_lifetime_secs)
    {
        return Err(VerificationError::LifetimeExceeded);
    }
    if state.current_epoch == u64::MAX
        || state.next_sequence == u64::MAX
        || env.next_key_commitment == [0; 64]
        || env.next_key_commitment == state.current_commitment
    {
        return Err(VerificationError::StateExhausted);
    }
    let required = manifest.profile.algorithms();
    if env.mandatory_algorithms != required
        || signed.public_keys.entries.len() != required.len()
        || signed.signatures.entries.len() != required.len()
        || signed
            .public_keys
            .entries
            .iter()
            .zip(required)
            .any(|(e, a)| e.algorithm != *a)
        || signed
            .signatures
            .entries
            .iter()
            .zip(required)
            .any(|(e, a)| e.algorithm != *a)
    {
        return Err(VerificationError::AlgorithmSetMismatch);
    }
    signed.public_keys.validate()?;
    signed.signatures.validate()?;
    let current = commitment_v1(
        &signed.public_keys,
        &signed.commitment_salt,
        state.current_epoch,
        policy.policy_id(),
    )?;
    if env.current_key_commitment != state.current_commitment || current != state.current_commitment
    {
        return Err(VerificationError::CommitmentMismatch);
    }
    let mut message = Vec::with_capacity(AUTH_DOMAIN.len() + signed.envelope_bytes.len());
    message.extend_from_slice(AUTH_DOMAIN);
    message.extend_from_slice(&signed.envelope_bytes);
    for (key, signature) in signed
        .public_keys
        .entries
        .iter()
        .zip(&signed.signatures.entries)
    {
        crypto
            .verify(
                key.algorithm,
                &key.public_key,
                &message,
                &signature.signature,
            )
            .map_err(|_| VerificationError::InvalidSignature)?;
    }
    Ok(VerifiedAuthorization {
        envelope: env,
        previous_state: state.clone(),
        authorization_id: signed.authorization_id()?,
        artifact_hash: signed.artifact_hash()?,
        signature_bundle_hash: hash_parts(&[&signed.signatures.encode()?]),
    })
}
