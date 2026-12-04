use crate::Error;
use ark30_core::{AlgorithmId, PublicKeyBundle, PublicKeyEntry, SignatureBundle, SignatureEntry};
use ark30_crypto::{
    GeneratedKey, RustCryptoProvider, SecretKeyMaterial, SignatureProvider, SoftwareCustody,
};
use ark30_keystore::{SecretBytes, SecretReader, SecretWriter};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Private key inventory deliberately has no Debug, Clone or serde implementation.
pub(crate) struct KeyInventory {
    pub provider: RustCryptoProvider,
    pub slots: BTreeMap<String, Vec<GeneratedKey>>,
}
impl KeyInventory {
    pub fn new() -> Self {
        Self {
            provider: RustCryptoProvider::new(),
            slots: BTreeMap::new(),
        }
    }
    pub fn generate(
        &mut self,
        slot: &str,
        algorithms: &[AlgorithmId],
    ) -> Result<PublicKeyBundle, Error> {
        if self.slots.contains_key(slot) {
            return Err(Error::Invalid);
        }
        let keys = algorithms
            .iter()
            .map(|a| self.provider.generate(*a).map_err(Error::from))
            .collect::<Result<Vec<_>, _>>()?;
        let public = PublicKeyBundle {
            entries: keys
                .iter()
                .map(|k| PublicKeyEntry {
                    algorithm: k.handle.algorithm(),
                    public_key: k.public_key.clone(),
                })
                .collect(),
        };
        self.slots.insert(slot.into(), keys);
        Ok(public)
    }
    pub fn public(&self, slot: &str) -> Result<PublicKeyBundle, Error> {
        Ok(PublicKeyBundle {
            entries: self
                .slots
                .get(slot)
                .ok_or(Error::Invalid)?
                .iter()
                .map(|k| PublicKeyEntry {
                    algorithm: k.handle.algorithm(),
                    public_key: k.public_key.clone(),
                })
                .collect(),
        })
    }
    pub fn sign(&self, slot: &str, message: &[u8]) -> Result<SignatureBundle, Error> {
        Ok(SignatureBundle {
            entries: self
                .slots
                .get(slot)
                .ok_or(Error::Invalid)?
                .iter()
                .map(|key| {
                    Ok(SignatureEntry {
                        algorithm: key.handle.algorithm(),
                        signature: self.provider.sign(&key.handle, message)?,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?,
        })
    }
    pub fn remove(&mut self, slot: &str) -> Result<(), Error> {
        if let Some(keys) = self.slots.remove(slot) {
            for key in keys {
                self.provider.retire(&key.handle)?;
            }
        }
        Ok(())
    }
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), Error> {
        self.remove(to)?;
        let keys = self.slots.remove(from).ok_or(Error::Invalid)?;
        self.slots.insert(to.into(), keys);
        Ok(())
    }
    pub fn write(&self, writer: &mut SecretWriter) -> Result<(), Error> {
        writer.u64(self.slots.len() as u64)?;
        for (slot, keys) in &self.slots {
            writer.blob(slot.as_bytes())?;
            writer.u64(keys.len() as u64)?;
            for key in keys {
                writer.u64(key.handle.algorithm().wire_id().into())?;
                let secret = self.provider.export_key(&key.handle)?;
                secret.with_bytes(|bytes| writer.blob(bytes))?;
            }
        }
        Ok(())
    }
    pub fn read(reader: &mut SecretReader<'_>) -> Result<Self, Error> {
        let mut inventory = Self::new();
        let count = reader.u64()?;
        if count > 32 {
            return Err(Error::Limit);
        }
        for _ in 0..count {
            let slot = std::str::from_utf8(reader.blob(160)?)
                .map_err(|_| Error::Invalid)?
                .to_owned();
            crate::model::text(&slot, 160)?;
            if inventory.slots.contains_key(&slot) {
                return Err(Error::Invalid);
            }
            let n = reader.u64()?;
            if n == 0 || n > 4 {
                return Err(Error::Limit);
            }
            let mut keys = Vec::new();
            for _ in 0..n {
                let algorithm = AlgorithmId::from_wire(reader.u64()?)?;
                let material =
                    SecretKeyMaterial::new(algorithm, Zeroizing::new(reader.blob(256)?.to_vec()))?;
                keys.push(inventory.provider.import_key(material)?);
            }
            inventory.slots.insert(slot, keys);
        }
        Ok(inventory)
    }
    pub fn export_credential(
        &self,
        slot: &str,
        identity: &str,
        epoch: u64,
    ) -> Result<SecretBytes, Error> {
        let mut writer = SecretWriter::new();
        writer.fixed(b"ARKA-RECOVERY-1")?;
        writer.blob(identity.as_bytes())?;
        writer.u64(epoch)?;
        let keys = self.slots.get(slot).ok_or(Error::Denied)?;
        writer.u64(keys.len() as u64)?;
        for key in keys {
            writer.u64(key.handle.algorithm().wire_id().into())?;
            self.provider
                .export_key(&key.handle)?
                .with_bytes(|bytes| writer.blob(bytes))?;
        }
        Ok(writer.finish())
    }
    pub fn import_credential(
        &mut self,
        slot: &str,
        credential: &SecretBytes,
        identity: &str,
        epoch: u64,
    ) -> Result<(), Error> {
        credential.with_bytes(|bytes| {
            let mut reader = SecretReader::new(bytes)?;
            if reader.fixed(b"ARKA-RECOVERY-1".len())? != b"ARKA-RECOVERY-1"
                || reader.blob(128)? != identity.as_bytes()
                || reader.u64()? != epoch
            {
                return Err(Error::Denied);
            }
            let n = reader.u64()?;
            if n != 2 {
                return Err(Error::Denied);
            }
            let mut keys = Vec::new();
            for _ in 0..n {
                let algorithm = AlgorithmId::from_wire(reader.u64()?)?;
                let material =
                    SecretKeyMaterial::new(algorithm, Zeroizing::new(reader.blob(256)?.to_vec()))?;
                keys.push(self.provider.import_key(material)?);
            }
            reader.finish()?;
            self.remove(slot)?;
            self.slots.insert(slot.into(), keys);
            Ok(())
        })
    }
}
