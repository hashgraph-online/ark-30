//! The capsule is secret-bearing. Never Debug, Clone, serde or publish it.
use crate::Error;
use ark30_codec::Value;
use ark30_crypto::hash_parts;
use zeroize::{Zeroize, Zeroizing};

/// Strict POC recovery capsule for independently committed recovery credentials.
pub struct RecoveryCapsule {
    /// Stable public ARK identity.
    pub identity: Vec<u8>,
    /// Monotonic independent recovery epoch at backup.
    pub recovery_epoch: u64,
    /// Pinned canonical policy SHA3-512.
    pub policy_id: [u8; 64],
    /// Historical key epoch at backup, never current authority on restore.
    pub key_epoch_at_backup: u64,
    /// Creation Unix milliseconds.
    pub created_at_ms: u64,
    credential: Zeroizing<[u8; 32]>,
}
impl RecoveryCapsule {
    /// Construct a credential capsule, explicitly independent of live root keys.
    pub fn credential(
        identity: Vec<u8>,
        recovery_epoch: u64,
        policy_id: [u8; 64],
        key_epoch: u64,
        created_at_ms: u64,
        credential: Zeroizing<[u8; 32]>,
    ) -> Result<Self, Error> {
        if identity.is_empty() || identity.len() > 256 {
            return Err(Error::InvalidCapsule);
        }
        Ok(Self {
            identity,
            recovery_epoch,
            policy_id,
            key_epoch_at_backup: key_epoch,
            created_at_ms,
            credential,
        })
    }
    /// Secret-bearing canonical bytes; caller must never publish these.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut value = Value::Map(vec![
            (0, Value::Unsigned(1)),
            (1, Value::Bytes(self.identity.clone())),
            (2, Value::Unsigned(self.recovery_epoch)),
            (3, Value::Bytes(self.policy_id.to_vec())),
            (4, Value::Unsigned(self.key_epoch_at_backup)),
            (5, Value::Unsigned(4)),
            (6, Value::Bytes(self.credential.to_vec())),
            (7, Value::Unsigned(self.created_at_ms)),
        ]);
        let result = ark30_codec::encode(&value)
            .map(Zeroizing::new)
            .map_err(|_| Error::InvalidCapsule);
        if let Value::Map(fields) = &mut value {
            if let Value::Bytes(bytes) = &mut fields[6].1 {
                bytes.zeroize();
            }
        }
        result
    }
    /// Strict bounded restoration; caller supplies trusted expected metadata.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > 2048 {
            return Err(Error::InvalidCapsule);
        }
        let Value::Map(mut f) = ark30_codec::decode(bytes).map_err(|_| Error::InvalidCapsule)?
        else {
            return Err(Error::InvalidCapsule);
        };
        // Wipe any byte values on every exit, including malformed capsules.
        let result = (|| {
            if f.len() != 8 || f.iter().enumerate().any(|(i, (k, _))| *k != i as u64) {
                return Err(Error::InvalidCapsule);
            }
            let n = |i: usize| {
                if let Value::Unsigned(n) = f[i].1 {
                    Ok(n)
                } else {
                    Err(Error::InvalidCapsule)
                }
            };
            let b = |i: usize| {
                if let Value::Bytes(b) = &f[i].1 {
                    Ok(b.as_slice())
                } else {
                    Err(Error::InvalidCapsule)
                }
            };
            if n(0)? != 1 || n(5)? != 4 {
                return Err(Error::InvalidCapsule);
            }
            Self::credential(
                b(1)?.to_vec(),
                n(2)?,
                b(3)?.try_into().map_err(|_| Error::InvalidCapsule)?,
                n(4)?,
                n(7)?,
                Zeroizing::new(b(6)?.try_into().map_err(|_| Error::InvalidCapsule)?),
            )
        })();
        for (_, v) in &mut f {
            if let Value::Bytes(b) = v {
                b.zeroize();
            }
        }
        result
    }
    /// Public content hash over canonical capsule bytes, not the credential.
    pub fn digest(&self) -> Result<[u8; 64], Error> {
        Ok(hash_parts(&[&self.encode()?]))
    }
    pub(crate) fn credential_commitment(&self) -> [u8; 64] {
        hash_parts(&[
            b"HOL-ARK-30/RECOVERY-CREDENTIAL/v1",
            self.credential.as_ref(),
        ])
    }
    pub(crate) fn renewed(
        &self,
        recovery_epoch: u64,
        key_epoch: u64,
        now: u64,
    ) -> Result<Self, Error> {
        Self::credential(
            self.identity.clone(),
            recovery_epoch,
            self.policy_id,
            key_epoch,
            now,
            Zeroizing::new(*self.credential),
        )
    }
}
