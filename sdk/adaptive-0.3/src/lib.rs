//! Experimental ARK-30 adaptive authorization. A verifier starts from an
//! independently enrolled public checkpoint and an application-supplied action.
//!
//! A verifier can parse its reviewed policy without enabling the CLI.
//! Use [checked::proof] at the JSON boundary, [Checkpoint::verify_as] for
//! an exact required profile and [Checkpoint::upgrade] for governance.
//! Persist a verified successor atomically with its business decision.
//!
//! ```
//! use ark30_adaptive::{Config, Profile, checked};
//! let config: Config = checked::decode(br#"{
//!     "protocol":"ARK-30/ADAPTIVE/1","domain":"billing.example","network":"local",
//!     "identity":"ap","version":1,"max_age_seconds":60,
//!     "operations":[{"operation":"invoice.approve","profile":"standard"}]
//! }"#)?;
//! config.validate()?;
//! assert_eq!(config.select("invoice.approve", None)?, Profile::Standard);
//! assert!(config.select("invoice.approve", Some(Profile::Classical)).is_err());
//! # Ok::<(), anyhow::Error>(())
//! ```
#![forbid(unsafe_code)]

#[cfg(feature = "app")]
pub mod app;
pub mod checked;
mod classical;
#[cfg(feature = "app")]
pub mod host;
mod policy;
mod signer;
pub use ark30_core::Ark30Id;
pub use classical::Classical;
pub use policy::{AccountRequirement, Config, PROTOCOL, Profile, Rule, UPGRADE};
pub use signer::Issuer;

use anyhow::{Context, Result, ensure};
use ark30_codec::Value::{Array, Bytes, Text, Unsigned};
use ark30_core::{PublicKeyBundle, SignatureBundle, v2};
use ark30_crypto::{RustCryptoProvider, SignatureVerifier, hash_parts};
use serde::{Deserialize, Serialize};

/// Maximum application payload, in bytes.
pub const MAX_PAYLOAD: usize = 16 * 1024;
const AUTH_DOMAIN: &[u8] = b"HOL-ARK-30/ADAPTIVE/AUTH/v1\0";

/// One PQ profile's committed public-key epoch.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    /// Profile with its own independently generated keys.
    pub profile: Profile,
    /// Monotonic within this profile and enrollment.
    pub epoch: u64,
    /// ARK-30/2 structured commitment to this epoch's bundle.
    #[serde(with = "hex::serde")]
    pub commitment: [u8; 64],
}

/// Public enrollment artifact. The relying party authenticates its fingerprint out of band.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    /// Human-readable operation policy.
    pub config: Config,
    /// Raw Ed25519 or compressed SEC1 key, absent for a post-quantum-only enrollment.
    #[serde(default, with = "hex::serde", skip_serializing_if = "Vec::is_empty")]
    pub account_key: Vec<u8>,
    /// Optional public key of the other classical algorithm, enrolled for specific profiles.
    #[serde(default, with = "hex::serde", skip_serializing_if = "Vec::is_empty")]
    pub additional_key: Vec<u8>,
    /// Unique enrollment ID, including for a classical-only setup.
    #[serde(with = "hex::serde")]
    pub enrollment: [u8; 16],
    /// Initial commitments in profile ID order.
    pub genesis: Vec<Head>,
}

impl Anchor {
    fn validate_accounts(&self) -> Result<()> {
        self.config.validate()?;
        if let Some(primary) = self.config.classical_algorithm {
            primary.validate_key(&self.account_key)?;
            if self.config.needs_additional_key() {
                primary.other().validate_key(&self.additional_key)?;
            } else {
                ensure!(
                    self.additional_key.is_empty(),
                    "unreferenced additional account key"
                );
            }
        } else {
            ensure!(
                self.account_key.is_empty() && self.additional_key.is_empty(),
                "unexpected classical key in a post-quantum enrollment"
            );
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        self.validate_accounts()?;
        ensure!(self.enrollment != [0; 16], "empty enrollment ID");
        ensure!(
            self.genesis
                .iter()
                .map(|h| h.profile)
                .eq(self.config.pq_profiles())
                && self
                    .genesis
                    .iter()
                    .all(|h| h.epoch == 0 && h.commitment != [0; 64]),
            "invalid initial PQ commitments"
        );
        Ok(())
    }

    fn policy_id(&self) -> Result<[u8; 64]> {
        let fields = Array(vec![
            self.config.value(),
            Bytes(self.account_key.clone()),
            Bytes(self.additional_key.clone()),
            Bytes(self.enrollment.to_vec()),
        ]);
        Ok(hash_parts(&[
            b"HOL-ARK-30/ADAPTIVE/POLICY/v1\0",
            &ark30_codec::encode(&fields)?,
        ]))
    }

    fn commitment(
        &self,
        profile: Profile,
        epoch: u64,
        keys: &PublicKeyBundle,
        salt: &[u8; 32],
    ) -> Result<[u8; 64]> {
        let scope = hash_parts(&[
            b"HOL-ARK-30/ADAPTIVE/PROFILE/v1\0",
            &self.policy_id()?,
            &profile.id().to_be_bytes(),
        ]);
        Ok(v2::commitment(keys, salt, epoch, &scope)?)
    }

    /// Content fingerprint of the complete validated setup, including every initial PQ pin.
    pub fn fingerprint(&self) -> Result<[u8; 64]> {
        self.validate()?;
        let pins = self
            .genesis
            .iter()
            .map(|h| Array(vec![Unsigned(h.profile.id()), Bytes(h.commitment.to_vec())]))
            .collect();
        Ok(hash_parts(&[
            b"HOL-ARK-30/ADAPTIVE/ANCHOR/v1\0",
            &self.policy_id()?,
            &ark30_codec::encode(&Array(pins))?,
        ]))
    }
}

/// Public opening, successor commitment and PQ signature bundle for one action.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    /// Current key epoch.
    pub epoch: u64,
    /// Opens the pinned commitment with the canonical public key bundle.
    #[serde(with = "hex::serde")]
    pub salt: [u8; 32],
    /// Exact ark30-core public bundle encoding.
    #[serde(with = "hex::serde")]
    pub public_keys: Vec<u8>,
    /// Commitment to the already staged next epoch.
    #[serde(with = "hex::serde")]
    pub next: [u8; 64],
    /// Exact ark30-core signature bundle encoding.
    #[serde(with = "hex::serde")]
    pub signatures: Vec<u8>,
}

/// Untrusted transport object. Only a successful checkpoint verification authorizes an action.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    /// Adaptive wire identifier.
    pub protocol: String,
    /// Complete trusted enrollment fingerprint.
    #[serde(with = "hex::serde")]
    pub anchor_id: [u8; 64],
    /// One sequence across all actions on the identity.
    pub sequence: u64,
    /// Application operation.
    pub operation: String,
    /// Requested profile subject to the operation's rule.
    pub profile: Profile,
    /// Exact application bytes.
    #[serde(with = "hex::serde")]
    pub payload: Vec<u8>,
    /// Inclusive issuance time, Unix seconds.
    pub issued_at: u64,
    /// Exclusive expiration time, Unix seconds.
    pub expires_at: u64,
    /// Fresh random nonce.
    #[serde(with = "hex::serde")]
    pub nonce: [u8; 32],
    /// Required for PQ signatures. Absent on classical-only actions.
    pub pq: Option<Rotation>,
    /// Detached classical signature, empty for a prepared request or PQ-only suite.
    #[serde(with = "hex::serde")]
    pub account_signature: Vec<u8>,
    /// Signature by the second account key when required by the selected profile.
    #[serde(default, with = "hex::serde", skip_serializing_if = "Vec::is_empty")]
    pub additional_signature: Vec<u8>,
}

/// Locally trusted verifier state. Serialize and atomically persist with the business effect.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    anchor: Anchor,
    sequence: u64,
    heads: Vec<Head>,
}

impl Checkpoint {
    /// Bootstrap only after comparing the independently obtained fingerprint.
    pub fn install(anchor: Anchor, expected_pin: &[u8; 64]) -> Result<Self> {
        ensure!(
            anchor.fingerprint()? == *expected_pin,
            "enrollment fingerprint mismatch"
        );
        Ok(Self {
            heads: anchor.genesis.clone(),
            anchor,
            sequence: 0,
        })
    }

    /// Current trusted enrollment.
    pub fn anchor(&self) -> &Anchor {
        &self.anchor
    }
    /// Sequence required on the next action.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    /// Live commitment for a configured PQ profile.
    pub fn head(&self, profile: Profile) -> Result<&Head> {
        self.heads
            .iter()
            .find(|h| h.profile == profile)
            .context("missing PQ profile commitment")
    }

    /// Reconstruct and check the exact bytes a wallet will sign against its expected action.
    /// Also verifies the commitment opening. Detached signatures are checked by `verify`.
    pub fn signing_message(
        &self,
        proof: &Proof,
        operation: &str,
        payload: &[u8],
        now: u64,
    ) -> Result<Vec<u8>> {
        let cfg = &self.anchor.config;
        ensure!(
            proof.protocol == PROTOCOL && proof.anchor_id == self.anchor.fingerprint()?,
            "wrong protocol or enrollment"
        );
        ensure!(
            proof.operation == operation
                && proof.payload.len() <= MAX_PAYLOAD
                && proof.payload == payload,
            "action differs from expected operation or payload"
        );
        cfg.select(operation, Some(proof.profile))?;
        ensure!(
            operation != UPGRADE || payload.len() == 64,
            "policy.upgrade payload must be a 64-byte successor fingerprint"
        );
        ensure!(
            proof.sequence == self.sequence && self.sequence < u64::MAX,
            "stale or exhausted sequence"
        );
        ensure!(
            proof.issued_at <= now
                && now < proof.expires_at
                && proof.expires_at - proof.issued_at <= cfg.max_age_seconds,
            "outside allowed validity interval"
        );
        ensure!(proof.nonce != [0; 32], "empty nonce");
        let pq_fields = match &proof.pq {
            None => {
                ensure!(
                    proof.profile.pq().is_empty(),
                    "missing mandatory PQ components"
                );
                vec![]
            }
            Some(r) => {
                let head = self.head(proof.profile)?;
                ensure!(
                    r.epoch == head.epoch
                        && r.epoch < u64::MAX
                        && r.next != [0; 64]
                        && r.next != head.commitment,
                    "invalid PQ rotation"
                );
                let keys = PublicKeyBundle::decode(&r.public_keys)?;
                ensure!(
                    keys.entries
                        .iter()
                        .map(|k| k.algorithm)
                        .eq(proof.profile.pq().iter().copied()),
                    "incorrect public key suite"
                );
                ensure!(
                    self.anchor
                        .commitment(proof.profile, head.epoch, &keys, &r.salt)?
                        == head.commitment,
                    "public keys do not open the trusted commitment"
                );
                vec![
                    Unsigned(r.epoch),
                    Bytes(head.commitment.to_vec()),
                    Bytes(r.next.to_vec()),
                ]
            }
        };
        let algorithms = cfg
            .accounts_for(operation, proof.profile)
            .into_iter()
            .map(Classical::id)
            .chain(proof.profile.pq().iter().map(|a| a.wire_id()))
            .map(|id| Unsigned(id.into()))
            .collect();
        let envelope = Array(vec![
            Text(PROTOCOL.into()),
            Text(cfg.domain.clone()),
            Text(cfg.network.clone()),
            Text(cfg.identity.clone()),
            Unsigned(cfg.version),
            Bytes(proof.anchor_id.to_vec()),
            Text(operation.to_owned()),
            Unsigned(proof.profile.id()),
            Array(algorithms),
            Unsigned(self.sequence),
            Unsigned(proof.issued_at),
            Unsigned(proof.expires_at),
            Bytes(proof.nonce.to_vec()),
            Bytes(payload.to_vec()),
            Array(pq_fields),
        ]);
        let mut message = AUTH_DOMAIN.to_vec();
        message.extend(ark30_codec::encode(&envelope)?);
        Ok(message)
    }

    fn authenticated_next(
        &self,
        proof: &Proof,
        operation: &str,
        payload: &[u8],
        now: u64,
    ) -> Result<Self> {
        let message = self.signing_message(proof, operation, payload, now)?;
        let required = self.anchor.config.accounts_for(operation, proof.profile);
        if let Some(primary) = self.anchor.config.classical_algorithm {
            for (algo, key, signature) in [
                (primary, &self.anchor.account_key, &proof.account_signature),
                (
                    primary.other(),
                    &self.anchor.additional_key,
                    &proof.additional_signature,
                ),
            ] {
                if required.contains(&algo) {
                    algo.verify(key, &message, signature)?;
                } else {
                    ensure!(signature.is_empty(), "unexpected account signature");
                }
            }
        } else {
            ensure!(
                proof.account_signature.is_empty() && proof.additional_signature.is_empty(),
                "unexpected account signature"
            );
        }
        let mut next = self.clone();
        if let Some(r) = &proof.pq {
            let keys = PublicKeyBundle::decode(&r.public_keys)?;
            let signatures = SignatureBundle::decode(&r.signatures)?;
            ensure!(
                signatures.entries.iter().map(|s| s.algorithm).eq(proof
                    .profile
                    .pq()
                    .iter()
                    .copied()),
                "incorrect signature suite"
            );
            let verifier = RustCryptoProvider::new();
            for (key, sig) in keys.entries.iter().zip(signatures.entries) {
                verifier.verify(key.algorithm, &key.public_key, &message, &sig.signature)?;
            }
            let head = next
                .heads
                .iter_mut()
                .find(|h| h.profile == proof.profile)
                .context("missing profile")?;
            head.epoch += 1;
            head.commitment = r.next;
        }
        next.sequence += 1;
        Ok(next)
    }

    /// Verify every required signature and return the successor checkpoint for atomic acceptance.
    pub fn verify(&self, proof: &Proof, operation: &str, payload: &[u8], now: u64) -> Result<Self> {
        ensure!(
            operation != UPGRADE,
            "policy.upgrade requires the upgrade verifier"
        );
        self.authenticated_next(proof, operation, payload, now)
    }

    /// Enforce a particular policy-permitted step-up demanded by the application for this action.
    pub fn verify_as(
        &self,
        proof: &Proof,
        operation: &str,
        payload: &[u8],
        profile: Profile,
        now: u64,
    ) -> Result<Self> {
        ensure!(
            proof.profile == profile,
            "proof does not meet the requested profile"
        );
        self.verify(proof, operation, payload, now)
    }

    // Shared structural validation. This cannot authorize a transition.
    fn pinned_successor(&self, successor: Anchor, expected_pin: &[u8; 64]) -> Result<Self> {
        let replacement = Self::install(successor, expected_pin)?;
        ensure!(
            (self.anchor.account_key.is_empty()
                || self.anchor.account_key == replacement.anchor.account_key)
                && (self.anchor.additional_key.is_empty()
                    || self.anchor.additional_key == replacement.anchor.additional_key),
            "successor changes the enrolled account key"
        );
        self.anchor
            .config
            .check_successor(&replacement.anchor.config)?;
        Ok(replacement)
    }

    /// Verify governance over the successor fingerprint, then install the new PQ commitments.
    pub fn upgrade(
        &self,
        proof: &Proof,
        successor: Anchor,
        expected_pin: &[u8; 64],
        now: u64,
    ) -> Result<Self> {
        let mut replacement = self.pinned_successor(successor, expected_pin)?;
        replacement.sequence = self
            .authenticated_next(proof, UPGRADE, expected_pin, now)?
            .sequence;
        Ok(replacement)
    }
}
