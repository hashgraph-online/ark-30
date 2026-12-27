//! Stateless public verification for the portable Adaptive SDK.
//!
//! The registry, hash function and verification implementation are compiled
//! from the same sources as the reference RustCrypto provider.
use ml_dsa::{KeyInit, Verifier};

include!(concat!(env!("OUT_DIR"), "/public.rs"));

/// Verifier with no keys, custody or entropy source.
#[derive(Default)]
pub struct RustCryptoProvider;

impl RustCryptoProvider {
    /// Create a stateless verifier.
    pub fn new() -> Self {
        Self
    }
}

/// The registry core calls this only from its optional ID generator.
/// This build never issues identities. Fail explicitly without consulting an OS.
pub fn random_array<const N: usize>() -> Result<[u8; N], Error> {
    Err(Error::Entropy)
}
