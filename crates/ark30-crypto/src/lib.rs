//! Replaceable post-quantum providers for ARK-30.
//! Software-owned secret buffers zeroize on drop and never implement Debug.
//! SLH-DSA 0.1.0 does not zeroize its internal ephemeral key objects; see the
//! provider security notes. This reference provider is for research/testnet.
#![forbid(unsafe_code)]
mod custody;
mod rustcrypto;
pub use custody::{SecretKeyMaterial, SoftwareCustody};
pub use rustcrypto::RustCryptoProvider;
use sha3::{Digest, Sha3_512};
use std::fmt;

/// Explicit provisional algorithm registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AlgorithmId {
    /// FIPS 204 ML-DSA-65.
    MlDsa65,
    /// FIPS 204 ML-DSA-87.
    MlDsa87,
    /// FIPS 205 SLH-DSA-SHAKE-192s.
    SlhDsaShake192s,
    /// FIPS 205 SLH-DSA-SHAKE-256s.
    SlhDsaShake256s,
    /// FIPS 205 SLH-DSA-SHA2-192s, new v2 identifier.
    SlhDsaSha2192s,
    /// FIPS 205 SLH-DSA-SHA2-256s, new v2 identifier.
    SlhDsaSha2256s,
}
impl AlgorithmId {
    /// Explicit stable wire ID; never an enum ordinal.
    pub const fn wire_id(self) -> u16 {
        match self {
            Self::MlDsa65 => 0x0101,
            Self::MlDsa87 => 0x0102,
            Self::SlhDsaShake192s => 0x0201,
            Self::SlhDsaShake256s => 0x0202,
            Self::SlhDsaSha2192s => 0x0203,
            Self::SlhDsaSha2256s => 0x0204,
        }
    }
    /// Fail closed on unknown mandatory IDs.
    pub fn from_wire(id: u64) -> Result<Self, Error> {
        match id {
            0x0101 => Ok(Self::MlDsa65),
            0x0102 => Ok(Self::MlDsa87),
            0x0201 => Ok(Self::SlhDsaShake192s),
            0x0202 => Ok(Self::SlhDsaShake256s),
            0x0203 => Ok(Self::SlhDsaSha2192s),
            0x0204 => Ok(Self::SlhDsaSha2256s),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }
    /// Required public key bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::SlhDsaShake192s | Self::SlhDsaSha2192s => 48,
            Self::SlhDsaShake256s | Self::SlhDsaSha2256s => 64,
        }
    }
    /// Required signature bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::SlhDsaShake192s | Self::SlhDsaSha2192s => 16224,
            Self::SlhDsaShake256s | Self::SlhDsaSha2256s => 29792,
        }
    }
}

/// Public errors never contain key, message or signature bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// OS entropy unavailable.
    Entropy,
    /// Unsupported algorithm ID.
    UnsupportedAlgorithm,
    /// Wrong primitive key/signature length.
    InvalidLength,
    /// Signature verification failed.
    InvalidSignature,
    /// Key handle unavailable, retired or owned by another provider.
    KeyUnavailable,
    /// Provider lock poisoned.
    ProviderUnavailable,
    /// Key resource or message size limit exceeded.
    Limit,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Entropy => "OS entropy unavailable",
            Self::UnsupportedAlgorithm => "unsupported cryptographic algorithm",
            Self::InvalidLength => "invalid cryptographic input length",
            Self::InvalidSignature => "invalid signature",
            Self::KeyUnavailable => "key unavailable",
            Self::ProviderUnavailable => "cryptographic provider unavailable",
            Self::Limit => "cryptographic resource limit exceeded",
        })
    }
}
impl std::error::Error for Error {}

/// Non-Debug opaque custody identifier; it never contains signing key bytes.
#[derive(Clone)]
pub struct KeyHandle {
    id: [u8; 32],
    algorithm: AlgorithmId,
}
impl KeyHandle {
    /// Create an opaque handle for an external provider implementation.
    pub fn new(id: [u8; 32], algorithm: AlgorithmId) -> Self {
        Self { id, algorithm }
    }
    /// Algorithm carried by this handle.
    pub fn algorithm(&self) -> AlgorithmId {
        self.algorithm
    }
    /// Provider-local opaque ID for external provider implementations.
    pub fn identifier(&self) -> &[u8; 32] {
        &self.id
    }
}

/// Generated public material and its opaque custody handle.
pub struct GeneratedKey {
    /// Secret-free provider handle.
    pub handle: KeyHandle,
    /// Public key bytes.
    pub public_key: Vec<u8>,
}

/// Stateless verification boundary used by the synchronous protocol engine.
pub trait SignatureVerifier: Send + Sync {
    /// Strictly verify a pure (not prehashed) signature with empty FIPS context.
    fn verify(
        &self,
        algorithm: AlgorithmId,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;
}

/// Provider boundary compatible with software and future HSM handles.
pub trait SignatureProvider: SignatureVerifier {
    /// Independently sample OS entropy and generate an operational/root key.
    fn generate(&self, algorithm: AlgorithmId) -> Result<GeneratedKey, Error>;
    /// Sign message bytes directly; no additional application prehash.
    fn sign(&self, handle: &KeyHandle, message: &[u8]) -> Result<Vec<u8>, Error>;
    /// Retire owned key material. Subsequent signing with the handle must fail.
    fn retire(&self, handle: &KeyHandle) -> Result<(), Error>;
}

/// SHA3-512 over an ordered sequence of byte slices.
pub fn hash_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut hash = Sha3_512::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// Fallible direct OS entropy, independent on every call.
pub fn random_array<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Entropy)?;
    Ok(bytes)
}
