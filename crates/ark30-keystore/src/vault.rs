use crate::{Error, KdfParameters, PersistStep, SecretBytes, SnapshotStore, WrappingKey};
use crate::{secret::MAX_PLAINTEXT, storage::fingerprint};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::AeadInPlace};
use ark30_codec::Value;
use zeroize::Zeroizing;

// Conservatively bound sequential generations with random 96-bit nonces.
// This is not a global invocation counter: failed writes and restored copies
// need key-lifetime management above this layer, and generations do not prevent rollback.
const MAX_GENERATIONS: u64 = 1 << 32;

/// Public bindings authenticated as AEAD associated data in every snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultMetadata {
    /// Random wallet identifier, distinct from the chain identity.
    pub wallet_id: [u8; 16],
    /// ARK identity selected by the caller.
    pub identity: String,
    /// Exact trusted immutable policy identifier.
    pub policy_id: [u8; 64],
    /// Exact network binding (for example local or testnet).
    pub network: String,
}
impl VaultMetadata {
    /// Validate public metadata bounds before writing or deriving a key.
    pub fn validate(&self) -> Result<(), Error> {
        if self.wallet_id == [0; 16]
            || self.policy_id == [0; 64]
            || self.identity.is_empty()
            || self.identity.len() > 256
            || self.network.is_empty()
            || self.network.len() > 128
            || self.identity.chars().any(char::is_control)
            || self.network.chars().any(char::is_control)
        {
            return Err(Error::InvalidFormat);
        }
        Ok(())
    }
}
#[derive(Clone)]
struct Header {
    metadata: VaultMetadata,
    generation: u64,
    mode: Mode,
    nonce: [u8; 12],
}
#[derive(Clone, Copy)]
enum Mode {
    Password {
        salt: [u8; 16],
        parameters: KdfParameters,
    },
    Wrapping,
}
impl Header {
    fn encode(&self) -> Result<Vec<u8>, Error> {
        self.metadata.validate()?;
        let (mode, salt, parameters) = match self.mode {
            Mode::Password { salt, parameters } => {
                parameters.validate()?;
                (1, salt.to_vec(), parameters)
            }
            Mode::Wrapping => (
                2,
                vec![],
                KdfParameters {
                    memory_kib: 0,
                    iterations: 0,
                    lanes: 0,
                },
            ),
        };
        Ok(ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.metadata.wallet_id.to_vec())),
            (3, Value::Text(self.metadata.identity.clone())),
            (4, Value::Bytes(self.metadata.policy_id.to_vec())),
            (5, Value::Text(self.metadata.network.clone())),
            (6, Value::Unsigned(self.generation)),
            (7, Value::Unsigned(mode)),
            (8, Value::Bytes(salt)),
            (9, Value::Unsigned(parameters.memory_kib.into())),
            (10, Value::Unsigned(parameters.iterations.into())),
            (11, Value::Unsigned(parameters.lanes.into())),
            (12, Value::Bytes(self.nonce.to_vec())),
        ]))?)
    }
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > 1024 {
            return Err(Error::Limit);
        }
        let Value::Map(fields) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidFormat);
        };
        if fields.len() != 12
            || fields
                .iter()
                .enumerate()
                .any(|(i, (key, _))| *key != i as u64 + 1)
        {
            return Err(Error::InvalidFormat);
        }
        if number(&fields[0].1)? != 1 {
            return Err(Error::InvalidFormat);
        }
        let metadata = VaultMetadata {
            wallet_id: fixed(&fields[1].1)?,
            identity: text(&fields[2].1)?.to_owned(),
            policy_id: fixed(&fields[3].1)?,
            network: text(&fields[4].1)?.to_owned(),
        };
        metadata.validate()?;
        let parameters = KdfParameters {
            memory_kib: u32::try_from(number(&fields[8].1)?).map_err(|_| Error::KdfParameters)?,
            iterations: u32::try_from(number(&fields[9].1)?).map_err(|_| Error::KdfParameters)?,
            lanes: u32::try_from(number(&fields[10].1)?).map_err(|_| Error::KdfParameters)?,
        };
        let mode = match number(&fields[6].1)? {
            1 => {
                parameters.validate()?;
                Mode::Password {
                    salt: fixed(&fields[7].1)?,
                    parameters,
                }
            }
            2 if blob(&fields[7].1)?.is_empty()
                && parameters
                    == (KdfParameters {
                        memory_kib: 0,
                        iterations: 0,
                        lanes: 0,
                    }) =>
            {
                Mode::Wrapping
            }
            _ => return Err(Error::InvalidFormat),
        };
        let generation = number(&fields[5].1)?;
        if generation >= MAX_GENERATIONS {
            return Err(Error::Limit);
        }
        Ok(Self {
            metadata,
            generation,
            mode,
            nonce: fixed(&fields[11].1)?,
        })
    }
}
fn number(value: &Value) -> Result<u64, Error> {
    if let Value::Unsigned(n) = value {
        Ok(*n)
    } else {
        Err(Error::InvalidFormat)
    }
}
fn text(value: &Value) -> Result<&str, Error> {
    if let Value::Text(s) = value {
        Ok(s)
    } else {
        Err(Error::InvalidFormat)
    }
}
fn blob(value: &Value) -> Result<&[u8], Error> {
    if let Value::Bytes(b) = value {
        Ok(b)
    } else {
        Err(Error::InvalidFormat)
    }
}
fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], Error> {
    blob(value)?.try_into().map_err(|_| Error::InvalidFormat)
}
fn unpack(record: &[u8]) -> Result<(Header, Vec<u8>, Vec<u8>), Error> {
    let Value::Map(fields) = ark30_codec::decode(record)? else {
        return Err(Error::InvalidFormat);
    };
    if fields.len() != 2 || fields[0].0 != 1 || fields[1].0 != 2 {
        return Err(Error::InvalidFormat);
    }
    let aad = blob(&fields[0].1)?;
    let ciphertext = blob(&fields[1].1)?;
    if !(16..=MAX_PLAINTEXT + 16).contains(&ciphertext.len()) {
        return Err(Error::Limit);
    }
    Ok((Header::decode(aad)?, aad.to_vec(), ciphertext.to_vec()))
}
fn seal(header: &Header, key: &[u8; 32], plaintext: &SecretBytes) -> Result<Vec<u8>, Error> {
    let aad = header.encode()?;
    // Reserve tag space before introducing plaintext, avoiding secret reallocation.
    let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + 16));
    plaintext.with_bytes(|bytes| buffer.extend_from_slice(bytes));
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
    cipher
        .encrypt_in_place(Nonce::from_slice(&header.nonce), &aad, &mut *buffer)
        .map_err(|_| Error::Crypto)?;
    // The contents are now ciphertext and can enter the public codec.
    Ok(ark30_codec::encode(&Value::Map(vec![
        (1, Value::Bytes(aad)),
        (2, Value::Bytes(buffer.to_vec())),
    ]))?)
}
fn unseal(
    header: &Header,
    aad: &[u8],
    ciphertext: Vec<u8>,
    key: &[u8; 32],
) -> Result<SecretBytes, Error> {
    let mut buffer = Zeroizing::new(ciphertext);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
    cipher
        .decrypt_in_place(Nonce::from_slice(&header.nonce), aad, &mut *buffer)
        .map_err(|_| Error::Authentication)?;
    SecretBytes::new(buffer)
}

/// Authenticated whole-snapshot vault with an explicit locked/unlocked session.
/// Keys, state and journals can therefore share one durable replacement.
/// AEAD authenticates bytes; external chain checkpoints must detect old backups.
pub struct Vault<S: SnapshotStore> {
    store: S,
    header: Header,
    fingerprint: [u8; 64],
    key: Option<Zeroizing<[u8; 32]>>,
}
impl<S: SnapshotStore> Vault<S> {
    /// Create a password vault without replacing an existing snapshot.
    pub fn create_password(
        store: S,
        metadata: VaultMetadata,
        password: &[u8],
        parameters: KdfParameters,
        plaintext: &SecretBytes,
    ) -> Result<Self, Error> {
        Self::create_password_at(store, metadata, password, parameters, plaintext, 0)
    }
    fn create_password_at(
        store: S,
        metadata: VaultMetadata,
        password: &[u8],
        parameters: KdfParameters,
        plaintext: &SecretBytes,
        generation: u64,
    ) -> Result<Self, Error> {
        metadata.validate()?;
        parameters.validate()?;
        if store.read()?.is_some() {
            return Err(Error::AlreadyExists);
        }
        let salt = ark30_crypto::random_array()?;
        let key = parameters.derive(password, &salt)?;
        let header = Header {
            metadata,
            generation,
            mode: Mode::Password { salt, parameters },
            nonce: ark30_crypto::random_array()?,
        };
        Self::create(store, header, key, plaintext)
    }
    /// Create a vault using a random native/memory wrapping key.
    pub fn create_wrapped(
        store: S,
        metadata: VaultMetadata,
        wrapping_key: WrappingKey,
        plaintext: &SecretBytes,
    ) -> Result<Self, Error> {
        metadata.validate()?;
        if store.read()?.is_some() {
            return Err(Error::AlreadyExists);
        }
        let key = wrapping_key.with_bytes(|bytes| Zeroizing::new(*bytes));
        let header = Header {
            metadata,
            generation: 0,
            mode: Mode::Wrapping,
            nonce: ark30_crypto::random_array()?,
        };
        Self::create(store, header, key, plaintext)
    }
    fn create(
        mut store: S,
        header: Header,
        key: Zeroizing<[u8; 32]>,
        plaintext: &SecretBytes,
    ) -> Result<Self, Error> {
        let record = seal(&header, &key, plaintext)?;
        store.commit(None, &record, &mut |_| false)?;
        Ok(Self {
            store,
            header,
            fingerprint: fingerprint(&record),
            key: Some(key),
        })
    }
    /// Open locked, with caller-supplied expected metadata. Header is untrusted
    /// until unlock succeeds; its lengths/work factors are still bounded here.
    pub fn open(store: S, expected: &VaultMetadata) -> Result<Self, Error> {
        expected.validate()?;
        let record = store.read()?.ok_or(Error::NotFound)?;
        let (header, _, _) = unpack(&record)?;
        if &header.metadata != expected {
            return Err(Error::InvalidFormat);
        }
        Ok(Self {
            store,
            header,
            fingerprint: fingerprint(&record),
            key: None,
        })
    }
    /// Metadata is the binding explicitly supplied or created by the caller.
    pub fn metadata(&self) -> &VaultMetadata {
        &self.header.metadata
    }
    /// Return the authenticated generation only during an unlocked session.
    pub fn generation(&self) -> Option<u64> {
        self.key.as_ref().map(|_| self.header.generation)
    }
    /// Whether a session key is retained in a zeroizing allocation.
    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }
    /// Wipe the retained unlocking key. Callers must separately drop plaintext.
    pub fn lock(&mut self) {
        self.key = None;
    }
    /// Authenticate a password record, then retain the session key and return
    /// zeroizing plaintext. Even a failed unlock first clears an existing session.
    pub fn unlock_password(&mut self, password: &[u8]) -> Result<SecretBytes, Error> {
        self.lock();
        let record = self.store.read()?.ok_or(Error::NotFound)?;
        let (header, aad, ciphertext) = unpack(&record)?;
        self.check_metadata(&header)?;
        let Mode::Password { salt, parameters } = header.mode else {
            return Err(Error::InvalidFormat);
        };
        let key = parameters.derive(password, &salt)?;
        let plaintext = unseal(&header, &aad, ciphertext, &key)?;
        self.adopt(header, &record, key);
        Ok(plaintext)
    }
    /// Authenticate a wrapped record using the exact caller-supplied wrapping key.
    pub fn unlock_wrapped(&mut self, wrapping_key: WrappingKey) -> Result<SecretBytes, Error> {
        self.lock();
        let record = self.store.read()?.ok_or(Error::NotFound)?;
        let (header, aad, ciphertext) = unpack(&record)?;
        self.check_metadata(&header)?;
        if !matches!(header.mode, Mode::Wrapping) {
            return Err(Error::InvalidFormat);
        }
        let key = wrapping_key.with_bytes(|bytes| Zeroizing::new(*bytes));
        let plaintext = unseal(&header, &aad, ciphertext, &key)?;
        self.adopt(header, &record, key);
        Ok(plaintext)
    }
    fn adopt(&mut self, header: Header, record: &[u8], key: Zeroizing<[u8; 32]>) {
        self.header = header;
        self.fingerprint = fingerprint(record);
        self.key = Some(key);
    }
    fn check_metadata(&self, header: &Header) -> Result<(), Error> {
        if header.metadata != self.header.metadata {
            Err(Error::InvalidFormat)
        } else {
            Ok(())
        }
    }
    /// Authenticate and read the current snapshot using the retained session key.
    /// A changed snapshot requires a fresh unlock rather than silent adoption.
    pub fn read_plaintext(&mut self) -> Result<SecretBytes, Error> {
        let result = (|| {
            let key = self.key.as_ref().ok_or(Error::Locked)?;
            let record = self.store.read()?.ok_or(Error::NotFound)?;
            if fingerprint(&record) != self.fingerprint {
                return Err(Error::Conflict);
            }
            let (header, aad, ciphertext) = unpack(&record)?;
            self.check_metadata(&header)?;
            unseal(&header, &aad, ciphertext, key)
        })();
        if result.is_err() {
            self.lock();
        }
        result
    }
    /// Save one whole snapshot with a fresh nonce and checked generation.
    pub fn save(&mut self, plaintext: &SecretBytes) -> Result<(), Error> {
        self.save_with_fault(plaintext, &mut |_| false)
    }
    /// Same save operation with deterministic durability-boundary fault injection.
    /// Every failed save locks the session; uncertain commits require reload.
    pub fn save_with_fault(
        &mut self,
        plaintext: &SecretBytes,
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), Error> {
        let result = (|| {
            let key = self.key.as_ref().ok_or(Error::Locked)?;
            let mut header = self.header.clone();
            header.generation = header.generation.checked_add(1).ok_or(Error::Limit)?;
            if header.generation >= MAX_GENERATIONS {
                return Err(Error::Limit);
            }
            header.nonce = ark30_crypto::random_array()?;
            if header.nonce == self.header.nonce {
                return Err(Error::Crypto);
            }
            let record = seal(&header, key, plaintext)?;
            self.store.commit(Some(self.fingerprint), &record, fault)?;
            self.header = header;
            self.fingerprint = fingerprint(&record);
            Ok(())
        })();
        if result.is_err() {
            self.lock();
        }
        result
    }
    /// Make an authenticated portable password backup into an absent destination.
    /// Preserve the snapshot generation; wallet/chain state still needs reconciliation
    /// before a restored backup may authorize an operation.
    pub fn backup_to_password<T: SnapshotStore>(
        &mut self,
        target: T,
        password: &[u8],
        parameters: KdfParameters,
    ) -> Result<Vault<T>, Error> {
        let plaintext = self.read_plaintext()?;
        Vault::create_password_at(
            target,
            self.header.metadata.clone(),
            password,
            parameters,
            &plaintext,
            self.header.generation,
        )
    }
}
