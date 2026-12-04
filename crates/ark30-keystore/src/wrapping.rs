use crate::Error;
use std::{collections::BTreeMap, sync::Mutex};
use zeroize::Zeroizing;

/// Random 256-bit AES wrapping key; no Debug/Clone/serialization.
pub struct WrappingKey(Zeroizing<[u8; 32]>);
impl WrappingKey {
    /// Generate independently from the OS entropy source.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self(Zeroizing::new(ark30_crypto::random_array()?)))
    }
    /// Import a wrapping key from a deliberate zeroizing custody boundary.
    pub fn new(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }
    /// Deliberate scoped access for AEAD or native storage.
    pub fn with_bytes<T>(&self, operation: impl FnOnce(&[u8; 32]) -> T) -> T {
        operation(&self.0)
    }
}

/// Small wrapping keys belong in credential stores; PQ secrets remain in AEAD vaults.
pub trait WrappingKeyStore: Send + Sync {
    /// Create a new wallet-specific key, refusing existing entries.
    fn create(&self, wallet_id: &[u8; 16]) -> Result<WrappingKey, Error>;
    /// Load the exact wallet-specific wrapping key.
    fn load(&self, wallet_id: &[u8; 16]) -> Result<WrappingKey, Error>;
}

/// Explicitly ephemeral wrapping-key backend for memory-only wallets and tests.
#[derive(Default)]
pub struct MemoryWrappingKeys {
    keys: Mutex<BTreeMap<[u8; 16], Zeroizing<[u8; 32]>>>,
}
impl MemoryWrappingKeys {
    /// Empty memory-only key store.
    pub fn new() -> Self {
        Self::default()
    }
}
impl WrappingKeyStore for MemoryWrappingKeys {
    fn create(&self, wallet_id: &[u8; 16]) -> Result<WrappingKey, Error> {
        let mut keys = self.keys.lock().map_err(|_| Error::KeyUnavailable)?;
        if keys.contains_key(wallet_id) {
            return Err(Error::AlreadyExists);
        }
        if keys.len() >= 128 {
            return Err(Error::Limit);
        }
        let key = WrappingKey::generate()?;
        key.with_bytes(|bytes| keys.insert(*wallet_id, Zeroizing::new(*bytes)));
        Ok(key)
    }
    fn load(&self, wallet_id: &[u8; 16]) -> Result<WrappingKey, Error> {
        let keys = self.keys.lock().map_err(|_| Error::KeyUnavailable)?;
        Ok(WrappingKey::new(Zeroizing::new(
            **keys.get(wallet_id).ok_or(Error::KeyUnavailable)?,
        )))
    }
}

/// Platform-native credential adapter. Constructing it does not access credentials.
/// Provisioning requires the caller to hold its wallet's exclusive writer lock.
#[cfg(feature = "native-keyring")]
pub struct NativeWrappingKeys {
    service: String,
}
#[cfg(feature = "native-keyring")]
impl NativeWrappingKeys {
    /// Bind an application namespace, without contacting the platform keychain.
    pub fn new(service: &str) -> Result<Self, Error> {
        if service.is_empty() || service.len() > 128 || service.chars().any(char::is_control) {
            return Err(Error::InvalidFormat);
        }
        Ok(Self {
            service: service.into(),
        })
    }
    fn entry(&self, wallet_id: &[u8; 16]) -> Result<keyring::Entry, Error> {
        let account: String = wallet_id.iter().map(|b| format!("{b:02x}")).collect();
        keyring::Entry::new(&self.service, &account).map_err(|_| Error::KeyUnavailable)
    }
}
#[cfg(feature = "native-keyring")]
impl WrappingKeyStore for NativeWrappingKeys {
    fn create(&self, wallet_id: &[u8; 16]) -> Result<WrappingKey, Error> {
        let entry = self.entry(wallet_id)?;
        match entry.get_secret() {
            Err(keyring::Error::NoEntry) => (),
            Ok(secret) => {
                let _wipe = Zeroizing::new(secret);
                return Err(Error::AlreadyExists);
            }
            Err(_) => return Err(Error::KeyUnavailable),
        }
        let key = WrappingKey::generate()?;
        key.with_bytes(|bytes| entry.set_secret(bytes))
            .map_err(|_| Error::KeyUnavailable)?;
        Ok(key)
    }
    fn load(&self, wallet_id: &[u8; 16]) -> Result<WrappingKey, Error> {
        let secret = Zeroizing::new(
            self.entry(wallet_id)?
                .get_secret()
                .map_err(|_| Error::KeyUnavailable)?,
        );
        let mut key = Zeroizing::new([0; 32]);
        if secret.len() != key.len() {
            return Err(Error::KeyUnavailable);
        }
        key.copy_from_slice(&secret);
        Ok(WrappingKey::new(key))
    }
}
