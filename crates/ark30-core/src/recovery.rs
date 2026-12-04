use crate::{ArkPolicy, Error, IdentityState, fixed, text, unsigned};
use ark30_codec::Value;

/// Bounded read-only recovery proposal tied to an exact target checkpoint.
/// It describes the next recovery epoch/commitment and public evidence digest;
/// it is neither a signed action nor a state transition authorization. The v0.1
/// SDK deliberately defines no governance, automatic approval or application rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRequest {
    domain: String,
    network_id: String,
    target: IdentityState,
    next_recovery_epoch: u64,
    proposed_commitment: [u8; 64],
    evidence_digest: [u8; 64],
}
impl RecoveryRequest {
    /// Bind a public proposal to caller-trusted policy/state. Recovery epoch must
    /// increase exactly once without overflow; proposed commitment must rotate.
    pub fn new(
        policy: &ArkPolicy,
        target: IdentityState,
        proposed_commitment: [u8; 64],
        evidence_digest: [u8; 64],
    ) -> Result<Self, Error> {
        if target.identity_id != policy.manifest().identity_id
            || target.policy_id != *policy.policy_id()
        {
            return Err(Error::InvalidSchema);
        }
        let request = Self {
            domain: policy.manifest().domain.clone(),
            network_id: policy.manifest().network_id.clone(),
            next_recovery_epoch: target.recovery_epoch.checked_add(1).ok_or(Error::Limit)?,
            target,
            proposed_commitment,
            evidence_digest,
        };
        request.validate()?;
        Ok(request)
    }
    /// Exact proposed target checkpoint, immutable after construction.
    pub fn target(&self) -> &IdentityState {
        &self.target
    }
    /// Application domain pinned by the selected target policy.
    pub fn domain(&self) -> &str {
        &self.domain
    }
    /// Network namespace pinned by the selected target policy.
    pub fn network_id(&self) -> &str {
        &self.network_id
    }
    /// Proposed recovery epoch; describes a proposal, not an accepted transition.
    pub fn next_recovery_epoch(&self) -> u64 {
        self.next_recovery_epoch
    }
    /// New hidden-public-key commitment proposed by an external recovery process.
    pub fn proposed_commitment(&self) -> &[u8; 64] {
        &self.proposed_commitment
    }
    /// Digest of public external evidence; no plaintext evidence/secrets retained.
    pub fn evidence_digest(&self) -> &[u8; 64] {
        &self.evidence_digest
    }
    /// Check exact caller-selected target, including epoch/sequence/recovery.
    pub fn matches(&self, policy: &ArkPolicy, state: &IdentityState) -> bool {
        self.domain == policy.manifest().domain
            && self.network_id == policy.manifest().network_id
            && self.target == *state
            && state.policy_id == *policy.policy_id()
            && state.identity_id == policy.manifest().identity_id
    }
    /// Stable public request identifier, distinct from an authorization ID.
    pub fn request_id(&self) -> Result<[u8; 64], Error> {
        Ok(ark30_crypto::hash_parts(&[
            b"HOL-ARK-30/RECOVERY-PROPOSAL/v1",
            &self.encode()?,
        ]))
    }
    /// Provisional read-only descriptor, not a ratified recovery operation.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Text(self.domain.clone())),
            (3, Value::Text(self.network_id.clone())),
            (4, Value::Text(self.target.identity_id.clone())),
            (5, Value::Bytes(self.target.policy_id.to_vec())),
            (6, Value::Unsigned(self.target.current_epoch)),
            (7, Value::Unsigned(self.target.next_sequence)),
            (8, Value::Bytes(self.target.current_commitment.to_vec())),
            (9, Value::Unsigned(self.target.recovery_epoch)),
            (10, Value::Unsigned(self.next_recovery_epoch)),
            (11, Value::Bytes(self.proposed_commitment.to_vec())),
            (12, Value::Bytes(self.evidence_digest.to_vec())),
        ]))?)
    }
    /// Decode untrusted bounded metadata. Trust requires an exact matches check
    /// against caller-selected policy/state; this never mints a verified token.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > 2048 {
            return Err(Error::Limit);
        }
        let Value::Map(fields) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidSchema);
        };
        if fields.len() != 12
            || fields
                .iter()
                .enumerate()
                .any(|(i, (key, _))| *key != i as u64 + 1)
            || unsigned(&fields[0].1)? != 1
        {
            return Err(Error::InvalidSchema);
        }
        let request = Self {
            domain: text(&fields[1].1)?,
            network_id: text(&fields[2].1)?,
            target: IdentityState {
                identity_id: text(&fields[3].1)?,
                policy_id: fixed(&fields[4].1)?,
                current_epoch: unsigned(&fields[5].1)?,
                next_sequence: unsigned(&fields[6].1)?,
                current_commitment: fixed(&fields[7].1)?,
                recovery_epoch: unsigned(&fields[8].1)?,
            },
            next_recovery_epoch: unsigned(&fields[9].1)?,
            proposed_commitment: fixed(&fields[10].1)?,
            evidence_digest: fixed(&fields[11].1)?,
        };
        request.validate()?;
        if request.encode()?.as_slice() != bytes {
            return Err(Error::Codec(ark30_codec::Error::NonCanonical));
        }
        Ok(request)
    }
    fn validate(&self) -> Result<(), Error> {
        for (value, maximum) in [
            (&self.domain, 128),
            (&self.network_id, 128),
            (&self.target.identity_id, 256),
        ] {
            if value.is_empty() || value.len() > maximum {
                return Err(Error::Limit);
            }
            if value.chars().any(char::is_control) {
                return Err(Error::InvalidSchema);
            }
        }
        if self.target.recovery_epoch.checked_add(1) != Some(self.next_recovery_epoch)
            || self.target.policy_id == [0; 64]
            || self.target.current_commitment == [0; 64]
            || self.proposed_commitment == [0; 64]
            || self.proposed_commitment == self.target.current_commitment
            || self.evidence_digest == [0; 64]
        {
            return Err(Error::InvalidSchema);
        }
        Ok(())
    }
}

/// Read-only hook outcome. No outcome permits signing, rotation or epoch changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryDisposition {
    /// Default SDK: no standardized recovery implementation is installed.
    Unsupported,
    /// External process requires additional evidence before its own decision.
    NeedsExternalEvidence,
    /// External process reviewed the request; the SDK still cannot apply it.
    ExternalReviewRecorded,
}
/// Public read-only review with no signer/custody/consensus proof capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryReview {
    /// Explicit descriptive result; never an authorization token.
    pub disposition: RecoveryDisposition,
    /// Optional digest of an external review record, never the record's secrets.
    pub review_digest: Option<[u8; 64]>,
}
/// Application extension point for recovery review. Receives only a validated
/// public request; no wallet mutability, key handle or private proof constructor.
/// The core verifier never calls hooks or performs recovery I/O. Applications
/// schedule hook work explicitly on bounded workers and supply governance.
pub trait RecoveryHook: Send + Sync {
    /// Inspect a proposal without applying it or claiming ARK authorization.
    fn review(&self, request: &RecoveryRequest) -> Result<RecoveryReview, Error>;
}
/// Fail-closed default extension: standardized recovery is deferred in v0.1.
#[derive(Default)]
pub struct UnsupportedRecovery;
impl RecoveryHook for UnsupportedRecovery {
    fn review(&self, _: &RecoveryRequest) -> Result<RecoveryReview, Error> {
        Ok(RecoveryReview {
            disposition: RecoveryDisposition::Unsupported,
            review_digest: None,
        })
    }
}
