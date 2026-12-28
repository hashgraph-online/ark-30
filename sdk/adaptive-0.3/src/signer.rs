use crate::{Anchor, Checkpoint, Config, Head, MAX_PAYLOAD, PROTOCOL, Profile, Proof, Rotation};
use anyhow::{Context, Result, ensure};
use ark30_core::{PublicKeyBundle, PublicKeyEntry, SignatureBundle, SignatureEntry};
use ark30_crypto::{
    GeneratedKey, RustCryptoProvider, SecretKeyMaterial, SignatureProvider, SoftwareCustody,
    random_array,
};
use ark30_keystore::{SecretBytes, SecretReader, SecretWriter};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// A PQ epoch owns its provider so replacing the epoch drops all its handles and stored secrets.
struct Epoch {
    provider: RustCryptoProvider,
    keys: Vec<GeneratedKey>,
    salt: [u8; 32],
}

impl Epoch {
    fn generate(profile: Profile) -> Result<Self> {
        let provider = RustCryptoProvider::new();
        let keys = profile
            .pq()
            .iter()
            .map(|a| provider.generate(*a))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            provider,
            keys,
            salt: random_array()?,
        })
    }
    fn public(&self) -> PublicKeyBundle {
        PublicKeyBundle {
            entries: self
                .keys
                .iter()
                .map(|k| PublicKeyEntry {
                    algorithm: k.handle.algorithm(),
                    public_key: k.public_key.clone(),
                })
                .collect(),
        }
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let entries = self
            .keys
            .iter()
            .map(|k| {
                Ok(SignatureEntry {
                    algorithm: k.handle.algorithm(),
                    signature: self.provider.sign(&k.handle, message)?,
                })
            })
            .collect::<Result<_>>()?;
        Ok(SignatureBundle { entries }.encode()?)
    }
    fn write(&self, writer: &mut SecretWriter) -> Result<()> {
        writer.fixed(&self.salt)?;
        for k in &self.keys {
            self.provider
                .export_key(&k.handle)?
                .with_bytes(|secret| writer.blob(secret))?;
        }
        Ok(())
    }
    fn read(reader: &mut SecretReader<'_>, profile: Profile) -> Result<Self> {
        let salt = reader.fixed(32)?.try_into()?;
        let provider = RustCryptoProvider::new();
        let mut keys = Vec::new();
        for &a in profile.pq() {
            let material = SecretKeyMaterial::new(a, Zeroizing::new(reader.blob(128)?.to_vec()))?;
            keys.push(provider.import_key(material)?);
        }
        Ok(Self {
            provider,
            keys,
            salt,
        })
    }
}

struct Keys {
    epoch: u64,
    current: Epoch,
    staged: Epoch,
}

impl Keys {
    fn for_checkpoint(&mut self, anchor: &Anchor, head: &Head) -> Result<()> {
        let commitment = |epoch: &Epoch| {
            anchor.commitment(head.profile, head.epoch, &epoch.public(), &epoch.salt)
        };
        if head.epoch == self.epoch {
            ensure!(
                commitment(&self.current)? == head.commitment,
                "current PQ keys differ from the verifier pin"
            );
        } else {
            ensure!(
                self.epoch.checked_add(1) == Some(head.epoch)
                    && commitment(&self.staged)? == head.commitment,
                "issuer and verifier checkpoints have diverged"
            );
            let fresh = Epoch::generate(head.profile)?;
            self.current = std::mem::replace(&mut self.staged, fresh);
            self.epoch = head.epoch;
        }
        Ok(())
    }
}

/// Reference PQ co-signer. The existing classical secret always stays with its owner.
pub struct Issuer {
    anchor_id: [u8; 64],
    keys: BTreeMap<Profile, Keys>,
}

impl Issuer {
    /// Generate only the PQ profiles authorized by the supplied config.
    pub fn enroll(config: Config, account_key: Vec<u8>) -> Result<(Anchor, Self)> {
        Self::enroll_accounts(config, account_key, vec![])
    }

    /// Enroll the primary and optional second account public key for a mixed-wallet setup.
    pub fn enroll_accounts(
        config: Config,
        account_key: Vec<u8>,
        additional_key: Vec<u8>,
    ) -> Result<(Anchor, Self)> {
        let mut anchor = Anchor {
            config,
            account_key,
            additional_key,
            enrollment: random_array()?,
            genesis: vec![],
        };
        anchor.validate_accounts()?;
        let mut keys = BTreeMap::new();
        for profile in anchor.config.pq_profiles() {
            let current = Epoch::generate(profile)?;
            let commitment = anchor.commitment(profile, 0, &current.public(), &current.salt)?;
            anchor.genesis.push(Head {
                profile,
                epoch: 0,
                commitment,
            });
            keys.insert(
                profile,
                Keys {
                    epoch: 0,
                    current,
                    staged: Epoch::generate(profile)?,
                },
            );
        }
        let issuer = Self {
            anchor_id: anchor.fingerprint()?,
            keys,
        };
        Ok((anchor, issuer))
    }

    /// Export into a zeroizing plaintext for the authenticated ARK vault.
    pub fn snapshot(&self) -> Result<SecretBytes> {
        let mut writer = SecretWriter::new();
        writer.fixed(b"ARKADP01")?;
        writer.fixed(&self.anchor_id)?;
        writer.u64(self.keys.len() as u64)?;
        for (profile, keys) in &self.keys {
            writer.u64(profile.id())?;
            writer.u64(keys.epoch)?;
            keys.current.write(&mut writer)?;
            keys.staged.write(&mut writer)?;
        }
        Ok(writer.finish())
    }

    /// Move the entire Root authority into a separate issuer for offline custody.
    pub fn separate_root(&mut self) -> Option<Self> {
        self.keys.remove(&Profile::Root).map(|root| Self {
            anchor_id: self.anchor_id,
            keys: BTreeMap::from([(Profile::Root, root)]),
        })
    }

    /// Import an authenticated private snapshot against an independent public enrollment.
    pub fn restore(anchor: &Anchor, snapshot: &SecretBytes) -> Result<Self> {
        let anchor_id = anchor.fingerprint()?;
        snapshot.with_bytes(|bytes| {
            let mut reader = SecretReader::new(bytes)?;
            ensure!(
                reader.fixed(8)? == b"ARKADP01" && reader.fixed(64)? == anchor_id,
                "issuer snapshot scope mismatch"
            );
            let mut keys = BTreeMap::new();
            let profiles = anchor.config.pq_profiles();
            let count = reader.u64()?;
            ensure!(count <= profiles.len() as u64, "too many issuer profiles");
            let mut previous = 0;
            for _ in 0..count {
                let id = reader.u64()?;
                let profile = profiles
                    .iter()
                    .find(|p| p.id() == id)
                    .copied()
                    .context("unknown issuer profile")?;
                ensure!(id > previous, "out-of-order issuer profiles");
                previous = id;
                keys.insert(
                    profile,
                    Keys {
                        epoch: reader.u64()?,
                        current: Epoch::read(&mut reader, profile)?,
                        staged: Epoch::read(&mut reader, profile)?,
                    },
                );
            }
            reader.finish()?;
            Ok(Self { anchor_id, keys })
        })
    }
}

impl Checkpoint {
    /// Prepare the exact policy-selected proof with every PQ signature. An external account
    /// signs the returned transcript if required. Persist updated issuer custody before release.
    pub fn prepare(
        &self,
        operation: &str,
        payload: &[u8],
        requested: Option<Profile>,
        now: u64,
        issuer: Option<&mut Issuer>,
    ) -> Result<(Proof, Vec<u8>)> {
        let anchor = self.anchor();
        let profile = anchor.config.select(operation, requested)?;
        ensure!(
            payload.len() <= MAX_PAYLOAD,
            "action payload exceeds 16 KiB"
        );
        let mut proof = Proof {
            protocol: PROTOCOL.into(),
            anchor_id: anchor.fingerprint()?,
            sequence: self.sequence(),
            operation: operation.into(),
            profile,
            payload: payload.to_vec(),
            issued_at: now,
            expires_at: now
                .checked_add(anchor.config.max_age_seconds)
                .context("time overflow")?,
            nonce: random_array()?,
            pq: None,
            account_signature: vec![],
            additional_signature: vec![],
        };
        let mut signing_epoch = None;
        if !profile.pq().is_empty() {
            let issuer = issuer.context("this operation requires a PQ issuer")?;
            ensure!(issuer.anchor_id == proof.anchor_id, "wrong PQ issuer");
            let keys = issuer
                .keys
                .get_mut(&profile)
                .context("required PQ profile unavailable")?;
            let head = self.head(profile)?;
            keys.for_checkpoint(anchor, head)?;
            let next_epoch = keys.epoch.checked_add(1).context("exhausted PQ epoch")?;
            proof.pq = Some(Rotation {
                epoch: keys.epoch,
                salt: keys.current.salt,
                public_keys: keys.current.public().encode()?,
                next: anchor.commitment(
                    profile,
                    next_epoch,
                    &keys.staged.public(),
                    &keys.staged.salt,
                )?,
                signatures: vec![],
            });
            signing_epoch = Some(&keys.current);
        }
        let message = self.signing_message(&proof, operation, payload, now)?;
        if let (Some(r), Some(keys)) = (&mut proof.pq, signing_epoch) {
            r.signatures = keys.sign(&message)?;
        }
        Ok((proof, message))
    }
}
