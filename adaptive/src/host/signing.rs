//! Wallet-facing slots and reviewable deployment policy.
use super::{Error, Result, UnixSeconds, checked, invoice::label};
use crate::{Anchor, Checkpoint, Classical, Profile, Proof, UPGRADE};
use ark30_crypto::hash_parts;
use serde::Serialize;

/// The algorithm and enrolled public key identify a required signing slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    /// Wallet algorithm.
    pub algorithm: Classical,
    /// Public key fingerprint.
    pub key_id: [u8; 64],
    /// True if a valid signature is already present.
    pub attached: bool,
}

/// A reviewed request bound to one checkpoint, operation, payload and profile.
pub struct SigningPlan {
    checkpoint: Checkpoint,
    proof: Proof,
    slots: Vec<Slot>,
    message: Vec<u8>,
}

/// Full signature verification succeeded. The host must still decide atomically.
pub struct CompleteProof(Proof);
impl CompleteProof {
    /// Borrow the verified artifact.
    pub fn proof(&self) -> &Proof {
        &self.0
    }
}

impl SigningPlan {
    /// Reconstruct the wallet message from independently reviewed terms.
    pub fn new(
        state: &Checkpoint,
        proof: Proof,
        operation: &str,
        payload: &[u8],
        profile: Profile,
        now: UnixSeconds,
    ) -> Result<Self> {
        checked::validate(state).map_err(|_| Error::RecoveryRequired)?;
        if profile != proof.profile || operation == UPGRADE {
            return Err(Error::Rejected);
        }
        if proof.sequence != state.sequence() {
            return Err(Error::StaleCheckpoint);
        }
        if now.0 >= proof.expires_at {
            return Err(Error::Expired);
        }
        let message = state
            .signing_message(&proof, operation, payload, now.0)
            .map_err(|_| Error::Rejected)?;
        let anchor = state.anchor();
        let keys = anchor.config.accounts_for(operation, profile);
        let mut slots = Vec::new();
        if let Some(first) = anchor.config.classical_algorithm {
            for (algorithm, key, signature) in [
                (first, &anchor.account_key, &proof.account_signature),
                (
                    first.other(),
                    &anchor.additional_key,
                    &proof.additional_signature,
                ),
            ] {
                let attached = !signature.is_empty();
                if keys.contains(&algorithm) {
                    if attached {
                        algorithm
                            .verify(key, &message, signature)
                            .map_err(|_| Error::Rejected)?;
                    }
                    slots.push(Slot {
                        algorithm,
                        key_id: hash_parts(&[key]),
                        attached,
                    });
                } else if attached {
                    return Err(Error::Rejected);
                }
            }
        } else if !proof.account_signature.is_empty() || !proof.additional_signature.is_empty() {
            return Err(Error::Rejected);
        }
        Ok(Self {
            checkpoint: state.clone(),
            proof,
            slots,
            message,
        })
    }

    /// Policy-derived slots, including completed ones.
    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }
    /// Exact message for the algorithm-specific external signing operation.
    pub fn message(&self) -> &[u8] {
        &self.message
    }
    /// Review identifier, never a substitute for the algorithm-specific message.
    pub fn digest(&self) -> [u8; 64] {
        hash_parts(&[&self.message])
    }
    /// Expected operation.
    pub fn operation(&self) -> &str {
        &self.proof.operation
    }
    /// Required protection.
    pub fn profile(&self) -> Profile {
        self.proof.profile
    }
    /// Exclusive expiry.
    pub fn expiry(&self) -> UnixSeconds {
        UnixSeconds(self.proof.expires_at)
    }

    /// Check a detached signature before consuming the corresponding slot.
    pub fn attach(
        &mut self,
        algorithm: Classical,
        signature: &[u8],
        now: UnixSeconds,
    ) -> Result<()> {
        if now >= self.expiry() {
            return Err(Error::Expired);
        }
        if now.0 < self.proof.issued_at {
            return Err(Error::Rejected);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.algorithm == algorithm && !s.attached)
            .ok_or(Error::Rejected)?;
        let anchor = self.checkpoint.anchor();
        let (key, target) = if Some(algorithm) == anchor.config.classical_algorithm {
            (&anchor.account_key, &mut self.proof.account_signature)
        } else {
            (&anchor.additional_key, &mut self.proof.additional_signature)
        };
        algorithm
            .verify(key, &self.message, signature)
            .map_err(|_| Error::Rejected)?;
        target.extend_from_slice(signature);
        slot.attached = true;
        Ok(())
    }

    /// Check all signatures, including the PQ bundle. Does not consume a sequence.
    pub fn complete(&self, now: UnixSeconds) -> Result<CompleteProof> {
        if now >= self.expiry() {
            return Err(Error::Expired);
        }
        if self.slots.iter().any(|s| !s.attached) {
            return Err(Error::AwaitingSignature);
        }
        self.checkpoint
            .verify_as(
                &self.proof,
                self.operation(),
                &self.proof.payload,
                self.profile(),
                now.0,
            )
            .map_err(|_| Error::Rejected)?;
        Ok(CompleteProof(self.proof.clone()))
    }
}

/// Explicit lifecycle choice for an enrollment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifecycle {
    /// Retirement requires independent re-enrollment.
    Fixed,
    /// Governance can authorize a routine upgrade.
    Governed,
}

/// Validate the declared upgrade path, retirement record ID and independent pin.
pub fn deployment(
    anchor: &Anchor,
    pin: &[u8; 64],
    lifecycle: Lifecycle,
    retirement_record: &str,
) -> Result<()> {
    label(retirement_record)?;
    let governed = anchor
        .config
        .operations
        .iter()
        .any(|r| r.operation == UPGRADE);
    if anchor.fingerprint().map_err(|_| Error::Rejected)? != *pin
        || governed != (lifecycle == Lifecycle::Governed)
    {
        return Err(Error::Rejected);
    }
    Ok(())
}

/// Field-level public differences for a governance review. Includes the complete
/// changed lists so changes to ordering and omitted defaults stay visible.
#[derive(Serialize)]
pub struct Change {
    /// Top-level enrollment or configuration field.
    pub field: String,
    /// Current public value.
    pub before: serde_json::Value,
    /// Proposed public value.
    pub after: serde_json::Value,
}

/// Compare two validated public anchors. The actual upgrade verifier still
/// enforces successor rules, independent trust and governance signatures.
pub fn policy_changes(old: &Anchor, new: &Anchor) -> Result<Vec<Change>> {
    let mut changes = Vec::new();
    old.fingerprint().map_err(|_| Error::Rejected)?;
    new.fingerprint().map_err(|_| Error::Rejected)?;
    let a = serde_json::to_value(old).map_err(|_| Error::Rejected)?;
    let b = serde_json::to_value(new).map_err(|_| Error::Rejected)?;
    for (name, x, y) in [("", &a, &b), ("config.", &a["config"], &b["config"])] {
        let fields = |v: &serde_json::Value| {
            v.as_object()
                .map(|o| o.keys().cloned().collect::<Vec<_>>())
                .ok_or(Error::Rejected)
        };
        let keys: std::collections::BTreeSet<_> =
            fields(x)?.into_iter().chain(fields(y)?).collect();
        for key in keys {
            if key != "config" && x[&key] != y[&key] {
                changes.push(Change {
                    field: format!("{name}{key}"),
                    before: x[&key].clone(),
                    after: y[&key].clone(),
                });
            }
        }
    }
    Ok(changes)
}
