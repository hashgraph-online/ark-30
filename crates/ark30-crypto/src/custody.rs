//! Explicit software-custody export/import boundary; no ordinary serialization.
use crate::{AlgorithmId, Error, GeneratedKey, KeyHandle, SignatureProvider};
use zeroize::Zeroizing;

/// Zeroizing secret key material for authenticated custody/backup only.
/// No Debug, Display, Clone or serde implementation.
pub struct SecretKeyMaterial {
    algorithm: AlgorithmId,
    bytes: Zeroizing<Vec<u8>>,
}
impl SecretKeyMaterial {
    /// Validate the software provider's seed/serialized-key length.
    pub fn new(algorithm: AlgorithmId, bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        let expected = match algorithm {
            AlgorithmId::MlDsa65 | AlgorithmId::MlDsa87 => 32,
            AlgorithmId::SlhDsaShake192s | AlgorithmId::SlhDsaSha2192s => 96,
            AlgorithmId::SlhDsaShake256s | AlgorithmId::SlhDsaSha2256s => 128,
        };
        if bytes.len() != expected {
            return Err(Error::InvalidLength);
        }
        Ok(Self { algorithm, bytes })
    }
    /// Public algorithm associated with this material.
    pub fn algorithm(&self) -> AlgorithmId {
        self.algorithm
    }
    /// Deliberate, scoped exposure to a custody encoder/provider.
    pub fn with_bytes<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        operation(&self.bytes)
    }
}

/// Capability separate from signing: software backup needs explicit export.
/// A nonexportable HSM remains compatible with SignatureProvider itself.
pub trait SoftwareCustody: SignatureProvider {
    /// Export only into a non-Debug zeroizing object.
    fn export_key(&self, handle: &KeyHandle) -> Result<SecretKeyMaterial, Error>;
    /// Validate and import a seed/key under a fresh provider-local handle.
    fn import_key(&self, material: SecretKeyMaterial) -> Result<GeneratedKey, Error>;
}
