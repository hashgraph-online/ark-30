use crate::{
    AlgorithmId, Error, GeneratedKey, KeyHandle, SignatureProvider, SignatureVerifier, random_array,
};
use ml_dsa::{KeyExport, KeyInit, Keypair, Signer, Verifier};
use slh_dsa::signature::Keypair as SlhKeypair;
use std::{collections::BTreeMap, sync::Mutex};
use zeroize::{Zeroize, Zeroizing};

const MAX_KEYS: usize = 128;
impl crate::SoftwareCustody for RustCryptoProvider {
    fn export_key(&self, handle: &KeyHandle) -> Result<crate::SecretKeyMaterial, Error> {
        let keys = self.keys.lock().map_err(|_| Error::ProviderUnavailable)?;
        let key = keys.get(handle.identifier()).ok_or(Error::KeyUnavailable)?;
        if key.algorithm != handle.algorithm() {
            return Err(Error::KeyUnavailable);
        }
        crate::SecretKeyMaterial::new(key.algorithm, Zeroizing::new(key.bytes.to_vec()))
    }
    fn import_key(&self, material: crate::SecretKeyMaterial) -> Result<GeneratedKey, Error> {
        let algorithm = material.algorithm();
        let public_key = material.with_bytes(|bytes| -> Result<Vec<u8>, Error> {
            match algorithm {
                AlgorithmId::MlDsa65 => {
                    Ok(ml_dsa::SigningKey::<ml_dsa::MlDsa65>::new_from_slice(bytes)
                        .map_err(|_| Error::InvalidLength)?
                        .verifying_key()
                        .to_bytes()
                        .to_vec())
                }
                AlgorithmId::MlDsa87 => {
                    Ok(ml_dsa::SigningKey::<ml_dsa::MlDsa87>::new_from_slice(bytes)
                        .map_err(|_| Error::InvalidLength)?
                        .verifying_key()
                        .to_bytes()
                        .to_vec())
                }
                AlgorithmId::SlhDsaShake192s => {
                    // Recompute the public root from exact-length persisted seeds.
                    // The public primitive does the FIPS arithmetic; no custom math.
                    let key = slh_dsa::SigningKey::<slh_dsa::Shake192s>::slh_keygen_internal(
                        &bytes[..24],
                        &bytes[24..48],
                        &bytes[48..72],
                    );
                    if key.to_bytes().as_slice() != bytes {
                        return Err(Error::InvalidLength);
                    }
                    Ok(key.verifying_key().to_bytes().to_vec())
                }
                AlgorithmId::SlhDsaSha2192s => {
                    // Recompute the public root from exact-length persisted seeds.
                    // The public primitive does the FIPS arithmetic; no custom math.
                    let key = slh_dsa::SigningKey::<slh_dsa::Sha2_192s>::slh_keygen_internal(
                        &bytes[..24],
                        &bytes[24..48],
                        &bytes[48..72],
                    );
                    if key.to_bytes().as_slice() != bytes {
                        return Err(Error::InvalidLength);
                    }
                    Ok(key.verifying_key().to_bytes().to_vec())
                }
                AlgorithmId::SlhDsaShake256s => {
                    let key = slh_dsa::SigningKey::<slh_dsa::Shake256s>::slh_keygen_internal(
                        &bytes[..32],
                        &bytes[32..64],
                        &bytes[64..96],
                    );
                    if key.to_bytes().as_slice() != bytes {
                        return Err(Error::InvalidLength);
                    }
                    Ok(key.verifying_key().to_bytes().to_vec())
                }
                AlgorithmId::SlhDsaSha2256s => {
                    let key = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
                        &bytes[..32],
                        &bytes[32..64],
                        &bytes[64..96],
                    );
                    if key.to_bytes().as_slice() != bytes {
                        return Err(Error::InvalidLength);
                    }
                    Ok(key.verifying_key().to_bytes().to_vec())
                }
            }
        })?;
        let mut keys = self.keys.lock().map_err(|_| Error::ProviderUnavailable)?;
        if keys.len() >= MAX_KEYS {
            return Err(Error::Limit);
        }
        let id = random_array()?;
        if keys.contains_key(&id) {
            return Err(Error::ProviderUnavailable);
        }
        keys.insert(
            id,
            StoredKey {
                algorithm,
                bytes: material.with_bytes(|bytes| Zeroizing::new(bytes.to_vec())),
            },
        );
        Ok(GeneratedKey {
            handle: KeyHandle::new(id, algorithm),
            public_key,
        })
    }
}
const MAX_MESSAGE: usize = 256 * 1024;
struct StoredKey {
    algorithm: AlgorithmId,
    bytes: Zeroizing<Vec<u8>>,
}

/// Reference RustCrypto provider. No Debug or secret logging; explicit software
/// custody export is available only through a dedicated zeroizing secret object.
/// Each instance owns distinct random handles. Verification does not access
/// the key store. Stored seeds/serialized secrets zeroize on drop/retirement.
#[derive(Default)]
pub struct RustCryptoProvider {
    keys: Mutex<BTreeMap<[u8; 32], StoredKey>>,
}
impl RustCryptoProvider {
    /// Empty isolated provider instance.
    pub fn new() -> Self {
        Self::default()
    }
}

impl SignatureProvider for RustCryptoProvider {
    fn generate(&self, algorithm: AlgorithmId) -> Result<GeneratedKey, Error> {
        // Lock also bounds concurrent expensive key generation per provider.
        let mut keys = self.keys.lock().map_err(|_| Error::ProviderUnavailable)?;
        if keys.len() >= MAX_KEYS {
            return Err(Error::Limit);
        }
        let id = random_array()?;
        if keys.contains_key(&id) {
            return Err(Error::ProviderUnavailable);
        }
        let (secret, public_key) = match algorithm {
            AlgorithmId::MlDsa65 => {
                let seed = Zeroizing::new(random_array::<32>()?);
                let key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::new_from_slice(seed.as_ref())
                    .map_err(|_| Error::InvalidLength)?;
                (
                    Zeroizing::new(seed.to_vec()),
                    key.verifying_key().to_bytes().to_vec(),
                )
            }
            AlgorithmId::MlDsa87 => {
                let seed = Zeroizing::new(random_array::<32>()?);
                let key = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::new_from_slice(seed.as_ref())
                    .map_err(|_| Error::InvalidLength)?;
                (
                    Zeroizing::new(seed.to_vec()),
                    key.verifying_key().to_bytes().to_vec(),
                )
            }
            AlgorithmId::SlhDsaShake192s => {
                let mut rng = KeygenEntropy::new()?;
                let key = slh_dsa::SigningKey::<slh_dsa::Shake192s>::new(&mut rng);
                (
                    Zeroizing::new(key.to_vec()),
                    key.verifying_key().to_bytes().to_vec(),
                )
            }
            AlgorithmId::SlhDsaSha2192s => {
                let mut rng = KeygenEntropy::new()?;
                let key = slh_dsa::SigningKey::<slh_dsa::Sha2_192s>::new(&mut rng);
                (
                    Zeroizing::new(key.to_vec()),
                    key.verifying_key().to_bytes().to_vec(),
                )
            }
            AlgorithmId::SlhDsaShake256s => {
                let mut rng = KeygenEntropy::new()?;
                let key = slh_dsa::SigningKey::<slh_dsa::Shake256s>::new(&mut rng);
                (
                    Zeroizing::new(key.to_vec()),
                    key.verifying_key().to_bytes().to_vec(),
                )
            }
            AlgorithmId::SlhDsaSha2256s => {
                let mut rng = KeygenEntropy::new()?;
                let key = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::new(&mut rng);
                (
                    Zeroizing::new(key.to_vec()),
                    key.verifying_key().to_bytes().to_vec(),
                )
            }
        };
        keys.insert(
            id,
            StoredKey {
                algorithm,
                bytes: secret,
            },
        );
        Ok(GeneratedKey {
            handle: KeyHandle::new(id, algorithm),
            public_key,
        })
    }

    fn sign(&self, handle: &KeyHandle, message: &[u8]) -> Result<Vec<u8>, Error> {
        if message.len() > MAX_MESSAGE {
            return Err(Error::Limit);
        }
        let keys = self.keys.lock().map_err(|_| Error::ProviderUnavailable)?;
        let stored = keys.get(handle.identifier()).ok_or(Error::KeyUnavailable)?;
        if stored.algorithm != handle.algorithm() {
            return Err(Error::KeyUnavailable);
        }
        match stored.algorithm {
            AlgorithmId::MlDsa65 => {
                let key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::new_from_slice(&stored.bytes)
                    .map_err(|_| Error::InvalidLength)?;
                Ok(key
                    .try_sign(message)
                    .map_err(|_| Error::InvalidSignature)?
                    .encode()
                    .to_vec())
            }
            AlgorithmId::MlDsa87 => {
                let key = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::new_from_slice(&stored.bytes)
                    .map_err(|_| Error::InvalidLength)?;
                Ok(key
                    .try_sign(message)
                    .map_err(|_| Error::InvalidSignature)?
                    .encode()
                    .to_vec())
            }
            AlgorithmId::SlhDsaShake192s => {
                let key =
                    slh_dsa::SigningKey::<slh_dsa::Shake192s>::try_from(stored.bytes.as_slice())
                        .map_err(|_| Error::InvalidLength)?;
                let randomizer = Zeroizing::new(random_array::<24>()?);
                Ok(key
                    .try_sign_with_context(message, &[], Some(randomizer.as_ref()))
                    .map_err(|_| Error::InvalidSignature)?
                    .to_bytes()
                    .to_vec())
            }
            AlgorithmId::SlhDsaSha2192s => {
                let key =
                    slh_dsa::SigningKey::<slh_dsa::Sha2_192s>::try_from(stored.bytes.as_slice())
                        .map_err(|_| Error::InvalidLength)?;
                let randomizer = Zeroizing::new(random_array::<24>()?);
                Ok(key
                    .try_sign_with_context(message, &[], Some(randomizer.as_ref()))
                    .map_err(|_| Error::InvalidSignature)?
                    .to_bytes()
                    .to_vec())
            }
            AlgorithmId::SlhDsaShake256s => {
                let key =
                    slh_dsa::SigningKey::<slh_dsa::Shake256s>::try_from(stored.bytes.as_slice())
                        .map_err(|_| Error::InvalidLength)?;
                let randomizer = Zeroizing::new(random_array::<32>()?);
                Ok(key
                    .try_sign_with_context(message, &[], Some(randomizer.as_ref()))
                    .map_err(|_| Error::InvalidSignature)?
                    .to_bytes()
                    .to_vec())
            }
            AlgorithmId::SlhDsaSha2256s => {
                let key =
                    slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::try_from(stored.bytes.as_slice())
                        .map_err(|_| Error::InvalidLength)?;
                let randomizer = Zeroizing::new(random_array::<32>()?);
                Ok(key
                    .try_sign_with_context(message, &[], Some(randomizer.as_ref()))
                    .map_err(|_| Error::InvalidSignature)?
                    .to_bytes()
                    .to_vec())
            }
        }
    }

    fn retire(&self, handle: &KeyHandle) -> Result<(), Error> {
        let mut keys = self.keys.lock().map_err(|_| Error::ProviderUnavailable)?;
        let key = keys.get(handle.identifier()).ok_or(Error::KeyUnavailable)?;
        if key.algorithm != handle.algorithm() {
            return Err(Error::KeyUnavailable);
        }
        keys.remove(handle.identifier());
        Ok(())
    }
}

impl SignatureVerifier for RustCryptoProvider {
    fn verify(
        &self,
        algorithm: AlgorithmId,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        if message.len() > MAX_MESSAGE {
            return Err(Error::Limit);
        }
        if public_key.len() != algorithm.public_key_len()
            || signature.len() != algorithm.signature_len()
        {
            return Err(Error::InvalidLength);
        }
        match algorithm {
            AlgorithmId::MlDsa65 => {
                let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::new_from_slice(public_key)
                    .map_err(|_| Error::InvalidLength)?;
                let signature = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signature)
                    .map_err(|_| Error::InvalidSignature)?;
                key.verify(message, &signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            AlgorithmId::MlDsa87 => {
                let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::new_from_slice(public_key)
                    .map_err(|_| Error::InvalidLength)?;
                let signature = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(signature)
                    .map_err(|_| Error::InvalidSignature)?;
                key.verify(message, &signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            AlgorithmId::SlhDsaShake192s => {
                let key = slh_dsa::VerifyingKey::<slh_dsa::Shake192s>::try_from(public_key)
                    .map_err(|_| Error::InvalidLength)?;
                let signature = slh_dsa::Signature::<slh_dsa::Shake192s>::try_from(signature)
                    .map_err(|_| Error::InvalidSignature)?;
                slh_dsa::signature::Verifier::verify(&key, message, &signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            AlgorithmId::SlhDsaSha2192s => {
                let key = slh_dsa::VerifyingKey::<slh_dsa::Sha2_192s>::try_from(public_key)
                    .map_err(|_| Error::InvalidLength)?;
                let signature = slh_dsa::Signature::<slh_dsa::Sha2_192s>::try_from(signature)
                    .map_err(|_| Error::InvalidSignature)?;
                slh_dsa::signature::Verifier::verify(&key, message, &signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            AlgorithmId::SlhDsaShake256s => {
                let key = slh_dsa::VerifyingKey::<slh_dsa::Shake256s>::try_from(public_key)
                    .map_err(|_| Error::InvalidLength)?;
                let signature = slh_dsa::Signature::<slh_dsa::Shake256s>::try_from(signature)
                    .map_err(|_| Error::InvalidSignature)?;
                slh_dsa::signature::Verifier::verify(&key, message, &signature)
                    .map_err(|_| Error::InvalidSignature)
            }
            AlgorithmId::SlhDsaSha2256s => {
                let key = slh_dsa::VerifyingKey::<slh_dsa::Sha2_256s>::try_from(public_key)
                    .map_err(|_| Error::InvalidLength)?;
                let signature = slh_dsa::Signature::<slh_dsa::Sha2_256s>::try_from(signature)
                    .map_err(|_| Error::InvalidSignature)?;
                slh_dsa::signature::Verifier::verify(&key, message, &signature)
                    .map_err(|_| Error::InvalidSignature)
            }
        }
    }
}

// The pinned SLH keygen consumes exactly three N-byte seeds (N<=32).
// Read all entropy fallibly before entering its legacy infallible RNG API.
// These bytes come directly from the OS, not from a shared derivation seed.
struct KeygenEntropy {
    bytes: Zeroizing<[u8; 96]>,
    position: usize,
}
impl KeygenEntropy {
    fn new() -> Result<Self, Error> {
        Ok(Self {
            bytes: Zeroizing::new(random_array()?),
            position: 0,
        })
    }
}
impl rand_core_06::CryptoRng for KeygenEntropy {}
impl rand_core_06::RngCore for KeygenEntropy {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }
    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        let end = self.position + destination.len();
        // A violation indicates a reviewed dependency contract has changed.
        destination.copy_from_slice(&self.bytes[self.position..end]);
        self.bytes[self.position..end].zeroize();
        self.position = end;
    }
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(destination);
        Ok(())
    }
}
