//! Portable, read-only decision evidence. Neither the bundle nor a signature
//! establishes that a unique business decision was committed.
use super::{ActionSpec, Digest, Error, Result, Review, Terms, checked_proof, encode, hash};
use crate::{Anchor, Checkpoint, Proof, checked, host::label};
use serde::{Deserialize, Serialize};

/// Maximum JSON evidence artifact. Individual proofs retain checked::MAX_JSON.
pub const MAX_EVIDENCE: usize = 8 * 1024 * 1024;
pub(super) const MAX_TRANSITIONS: usize = 32;
const FORMAT: &str = "ARK-30/APPLICATION-EVIDENCE/1";

/// An authenticated, independently retained receipt is the trust input for
/// confirmation. Its predecessor, successor and proof hashes retain v1 semantics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// Application tenant.
    pub tenant: String,
    /// Authorized principal associated with the review.
    pub approver: String,
    /// Request persisted before the first attempt.
    pub request: String,
    /// Stable business effect.
    pub effect: String,
    /// Approved operation.
    pub operation: String,
    /// Decision time in Unix seconds.
    pub accepted_at: u64,
    /// Global sequence after this decision.
    pub sequence: u64,
    /// Active policy version at the decision.
    pub policy: u64,
    /// Digest of the typed signed proof, including detached signatures.
    #[serde(with = "hex::serde")]
    pub proof: Digest,
    /// Digest of the exact predecessor checkpoint.
    #[serde(with = "hex::serde")]
    pub predecessor: Digest,
    /// Digest of the verified successor checkpoint.
    #[serde(with = "hex::serde")]
    pub checkpoint: Digest,
    /// Initial policy pin.
    #[serde(with = "hex::serde")]
    pub genesis: Digest,
    /// Definition digest, including the delivery mode.
    #[serde(with = "hex::serde")]
    pub schema: Digest,
    /// Digest of signed policy transitions through this decision.
    #[serde(with = "hex::serde")]
    pub history: Digest,
}

impl Receipt {
    pub(super) fn new(
        review: &Review,
        next: &Checkpoint,
        accepted_at: u64,
        genesis: Digest,
        history: &[Transition],
    ) -> Result<Self> {
        Ok(Self {
            tenant: review.tenant.clone(),
            approver: review.approver.clone(),
            request: review.request.clone(),
            effect: review.terms.effect.clone(),
            operation: review.terms.operation.clone(),
            accepted_at,
            sequence: next.sequence(),
            policy: next.anchor().config.version,
            proof: hash(&review.proof)?,
            predecessor: hash(&review.predecessor)?,
            checkpoint: hash(next)?,
            genesis,
            schema: review.spec.digest()?,
            history: hash(&history)?,
        })
    }
}

/// Committed versus recovered approval. Both contain the original receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// Committed by this call.
    Accepted(Receipt),
    /// Recovered by exact proof identity.
    AlreadyAccepted(Receipt),
}
impl Outcome {
    /// Access the receipt without changing the delivery state.
    pub fn receipt(&self) -> &Receipt {
        match self {
            Self::Accepted(r) | Self::AlreadyAccepted(r) => r,
        }
    }
}

/// Retained governance transition. The successor pin was provided independently
/// to the host at acceptance and the receipt authenticates this history offline.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    /// Public state before governance.
    pub predecessor: Checkpoint,
    /// Signed upgrade proof.
    pub proof: Proof,
    /// Full new enrollment.
    pub successor: Anchor,
    /// Independently checked successor fingerprint.
    #[serde(with = "hex::serde")]
    pub pin: Digest,
    /// Time at the original decision.
    pub accepted_at: u64,
}
impl Transition {
    pub(super) fn verify(&self) -> Result<Checkpoint> {
        checked::validate(&self.predecessor).map_err(|_| Error::Rejected)?;
        checked_proof(&self.proof)?;
        self.predecessor
            .upgrade(
                &self.proof,
                self.successor.clone(),
                &self.pin,
                self.accepted_at,
            )
            .map_err(|_| Error::Rejected)
    }
}

/// Portable application evidence. It intentionally carries no delivery assertion.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// Application evidence format version.
    pub format: String,
    /// Registered decoder and delivery mode.
    pub spec: ActionSpec,
    /// Authoritative terms at decision time.
    pub terms: Terms,
    /// Complete predecessor including signing identity and live commitments.
    pub predecessor: Checkpoint,
    /// Completed proof.
    pub proof: Proof,
    /// Untrusted copy, compared with an independent receipt.
    pub receipt: Receipt,
    /// Historical governance proofs up to the decision.
    pub transitions: Vec<Transition>,
}

impl Evidence {
    pub(super) fn from_decision(
        review: &Review,
        receipt: &Receipt,
        history: &[Transition],
    ) -> Self {
        Self {
            format: FORMAT.into(),
            spec: review.spec.clone(),
            terms: review.terms.clone(),
            predecessor: review.predecessor.clone(),
            proof: review.proof.clone(),
            receipt: receipt.clone(),
            transitions: history
                .iter()
                .take_while(|t| t.predecessor.sequence() < review.predecessor.sequence())
                .cloned()
                .collect(),
        }
    }
    /// Export one bounded document. Transfer the authentic receipt separately.
    pub fn bytes(&self) -> Result<Vec<u8>> {
        let bytes = encode(self)?;
        if bytes.len() > MAX_EVIDENCE {
            return Err(Error::Capacity);
        }
        Ok(bytes)
    }
    /// Strict JSON verification with explicit out-of-band trust inputs.
    pub fn verify_bytes(bytes: &[u8], trusted: &Receipt, genesis: Digest) -> Result<Terms> {
        let evidence: Self =
            checked::decode_bounded(bytes, MAX_EVIDENCE).map_err(|_| Error::Rejected)?;
        evidence.verify(trusted, genesis)
    }
    /// Verify the historical proof and confirm the matching receipt. This never
    /// authorizes a new action and never signals a deployment or settlement.
    pub fn verify(&self, trusted: &Receipt, genesis: Digest) -> Result<Terms> {
        if self.format != FORMAT
            || &self.receipt != trusted
            || trusted.genesis != genesis
            || self.transitions.len() > MAX_TRANSITIONS
            || hash(&self.transitions)? != trusted.history
        {
            return Err(Error::Rejected);
        }
        label(&trusted.approver)?;
        let mut pin = genesis;
        let mut sequence = 0;
        let mut time = 0;
        for transition in &self.transitions {
            if transition.accepted_at < time
                || transition.predecessor.sequence() < sequence
                || transition
                    .predecessor
                    .anchor()
                    .fingerprint()
                    .map_err(|_| Error::Rejected)?
                    != pin
            {
                return Err(Error::Rejected);
            }
            let next = transition.verify()?;
            pin = transition.pin;
            sequence = next.sequence();
            time = transition.accepted_at;
        }
        if self
            .predecessor
            .anchor()
            .fingerprint()
            .map_err(|_| Error::Rejected)?
            != pin
            || self.predecessor.sequence() < sequence
            || trusted.accepted_at < time
        {
            return Err(Error::Rejected);
        }
        let review = Review {
            tenant: trusted.tenant.clone(),
            approver: trusted.approver.clone(),
            request: trusted.request.clone(),
            spec: self.spec.clone(),
            terms: self.terms.clone(),
            predecessor: self.predecessor.clone(),
            proof: self.proof.clone(),
        };
        verify_decision(&review, trusted, genesis, &self.transitions)?;
        Ok(self.terms.clone())
    }
}

pub(super) fn verify_decision(
    review: &Review,
    receipt: &Receipt,
    genesis: Digest,
    history: &[Transition],
) -> Result<Checkpoint> {
    checked::validate(&review.predecessor).map_err(|_| Error::Rejected)?;
    checked_proof(&review.proof)?;
    let payload = review
        .spec
        .payload(&review.tenant, &review.terms, &review.request)?;
    let next = review
        .predecessor
        .verify_as(
            &review.proof,
            &review.terms.operation,
            &payload,
            review.terms.profile,
            receipt.accepted_at,
        )
        .map_err(|_| Error::Rejected)?;
    if Receipt::new(review, &next, receipt.accepted_at, genesis, history)? != *receipt {
        return Err(Error::Rejected);
    }
    Ok(next)
}
