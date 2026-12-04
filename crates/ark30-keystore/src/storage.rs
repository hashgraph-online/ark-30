use crate::Error;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

pub(crate) const MAX_RECORD: usize = 128 * 1024 + 4096;
pub(crate) fn fingerprint(bytes: &[u8]) -> [u8; 64] {
    ark30_crypto::hash_parts(&[b"HOL-ARK-30/VAULT-CAS/v1", bytes])
}

/// Durability boundaries where tests can inject a process/storage failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistStep {
    /// Before creating/writing the temporary ciphertext.
    BeforeWrite,
    /// Ciphertext write completed, before file synchronization.
    AfterWrite,
    /// Temporary file synchronized, before atomic replacement.
    AfterFileSync,
    /// Target replaced, before parent-directory synchronization.
    AfterReplace,
    /// Parent directory synchronized; caller may still lose the response.
    AfterDirectorySync,
}

/// Backend for encrypted bytes only. Implementations must serialize writers.
/// A commit succeeds only when durable; post-replacement failures are uncertain.
pub trait SnapshotStore: Send {
    /// Read one bounded opaque record, or None when absent. Vault callers must
    /// supply encrypted contents; storage itself does not encrypt raw bytes.
    fn read(&self) -> Result<Option<Vec<u8>>, Error>;
    /// Compare the previous record fingerprint and persist its replacement.
    /// None means create-if-absent. Fault callbacks return true to fail that step.
    fn commit(
        &mut self,
        expected: Option<[u8; 64]>,
        ciphertext: &[u8],
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), Error>;
}

/// Shared memory-only encrypted snapshots; clones refer to the same atomic store.
#[derive(Clone, Default)]
pub struct MemoryStore {
    record: Arc<Mutex<Option<Vec<u8>>>>,
}
impl MemoryStore {
    /// Create an absent memory-only snapshot.
    pub fn new() -> Self {
        Self::default()
    }
}
impl SnapshotStore for MemoryStore {
    fn read(&self) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.record.lock().map_err(|_| Error::Storage)?.clone())
    }
    fn commit(
        &mut self,
        expected: Option<[u8; 64]>,
        ciphertext: &[u8],
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), Error> {
        if ciphertext.len() > MAX_RECORD {
            return Err(Error::Limit);
        }
        let mut record = self.record.lock().map_err(|_| Error::Storage)?;
        check_expected(record.as_deref(), expected)?;
        for step in [
            PersistStep::BeforeWrite,
            PersistStep::AfterWrite,
            PersistStep::AfterFileSync,
        ] {
            if fault(step) {
                return Err(Error::Storage);
            }
        }
        *record = Some(ciphertext.to_vec());
        for step in [PersistStep::AfterReplace, PersistStep::AfterDirectorySync] {
            if fault(step) {
                return Err(Error::CommitUncertain);
            }
        }
        Ok(())
    }
}
fn check_expected(record: Option<&[u8]>, expected: Option<[u8; 64]>) -> Result<(), Error> {
    match (record, expected) {
        (None, None) => Ok(()),
        (Some(_), None) => Err(Error::AlreadyExists),
        (Some(bytes), Some(expected)) if fingerprint(bytes) == expected => Ok(()),
        _ => Err(Error::Conflict),
    }
}

/// Private bounded Unix record protected by a separate stable writer-lock inode.
/// Vault callers supply encrypted bytes; public configuration may reuse the
/// atomic storage backend without claiming its public contents are encrypted.
/// The parent must already exist and must not be writable by group/others.
/// Non-Unix platforms fail closed until their ACL/durability backend is verified.
pub struct FileStore {
    path: PathBuf,
    parent: PathBuf,
    _lock: File,
}
impl FileStore {
    /// Exact opaque-record CAS fingerprint. This is a storage identity, not
    /// decryption, authentication, wallet verification or chain authority.
    pub fn record_fingerprint(bytes: &[u8]) -> [u8; 64] {
        fingerprint(bytes)
    }
    /// Acquire an exclusive nonblocking writer lock without reading plaintext.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref();
        let name = path.file_name().ok_or(Error::UnsafePath)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(Error::UnsafePath)?;
        let parent = parent.canonicalize().map_err(|_| Error::UnsafePath)?;
        validate_parent(&parent)?;
        let path = parent.join(name);
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        let lock_path = parent.join(lock_name);
        let lock = match private_open(&lock_path, true) {
            Ok(file) => file,
            Err(Error::AlreadyExists) => private_open(&lock_path, false)?,
            Err(error) => return Err(error),
        };
        validate_file(&lock, &parent, true)?;
        fs2::FileExt::try_lock_exclusive(&lock).map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                Error::Conflict
            } else {
                Error::Storage
            }
        })?;
        let store = Self {
            path,
            parent,
            _lock: lock,
        };
        // Validate an existing target before returning a writable backend.
        store.read()?;
        Ok(store)
    }
}
impl SnapshotStore for FileStore {
    fn read(&self) -> Result<Option<Vec<u8>>, Error> {
        validate_parent(&self.parent)?;
        let mut file = match private_read(&self.path) {
            Ok(file) => file,
            Err(Error::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        // Ciphertext can retain its create_new temporary hard link if creation
        // lost power between link and unlink. Reads stay bounded/authenticated;
        // replacement never modifies either inode in place. Locks stay single-link.
        validate_file(&file, &self.parent, false)?;
        if file.metadata().map_err(|_| Error::Storage)?.len() > MAX_RECORD as u64 {
            return Err(Error::Limit);
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_RECORD as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Storage)?;
        if bytes.len() > MAX_RECORD {
            return Err(Error::Limit);
        }
        Ok(Some(bytes))
    }
    fn commit(
        &mut self,
        expected: Option<[u8; 64]>,
        ciphertext: &[u8],
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), Error> {
        if ciphertext.len() > MAX_RECORD {
            return Err(Error::Limit);
        }
        let previous = self.read()?;
        check_expected(previous.as_deref(), expected)?;
        if fault(PersistStep::BeforeWrite) {
            return Err(Error::Storage);
        }
        let random = ark30_crypto::random_array::<16>()?;
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let mut temp_name = self
            .path
            .file_name()
            .ok_or(Error::UnsafePath)?
            .to_os_string();
        temp_name.push(format!(".{suffix}.tmp"));
        let temporary = self.parent.join(temp_name);
        let mut file = private_open(&temporary, true)?;
        let mut replaced = false;
        let result = (|| {
            validate_file(&file, &self.parent, true)?;
            file.write_all(ciphertext).map_err(|_| Error::Storage)?;
            if fault(PersistStep::AfterWrite) {
                return Err(Error::Storage);
            }
            file.sync_all().map_err(|_| Error::Storage)?;
            if fault(PersistStep::AfterFileSync) {
                return Err(Error::Storage);
            }
            // Creation must never replace an unexpected existing target.
            if expected.is_none() {
                std::fs::hard_link(&temporary, &self.path).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        Error::AlreadyExists
                    } else {
                        Error::Storage
                    }
                })?;
                replaced = true;
                std::fs::remove_file(&temporary).map_err(|_| Error::CommitUncertain)?;
            } else {
                std::fs::rename(&temporary, &self.path).map_err(|_| Error::Storage)?;
                replaced = true;
            }
            if fault(PersistStep::AfterReplace) {
                return Err(Error::CommitUncertain);
            }
            File::open(&self.parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|_| Error::CommitUncertain)?;
            if fault(PersistStep::AfterDirectorySync) {
                return Err(Error::CommitUncertain);
            }
            Ok(())
        })();
        // Only our random, create_new ciphertext file is eligible for cleanup.
        if !replaced && std::fs::remove_file(&temporary).is_err() {
            return Err(Error::Storage);
        }
        result
    }
}

#[cfg(unix)]
fn validate_parent(parent: &Path) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    let metadata = parent.metadata().map_err(|_| Error::UnsafePath)?;
    if !metadata.is_dir() || metadata.mode() & 0o022 != 0 {
        return Err(Error::UnsafePath);
    }
    Ok(())
}
#[cfg(not(unix))]
fn validate_parent(_: &Path) -> Result<(), Error> {
    Err(Error::UnsafePath)
}
#[cfg(unix)]
fn validate_file(file: &File, parent: &Path, single_link: bool) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata().map_err(|_| Error::UnsafePath)?;
    let parent = parent.metadata().map_err(|_| Error::UnsafePath)?;
    if !metadata.is_file()
        || metadata.mode() & 0o077 != 0
        || (single_link && metadata.nlink() != 1)
        || metadata.uid() != parent.uid()
    {
        return Err(Error::UnsafePath);
    }
    Ok(())
}
#[cfg(not(unix))]
fn validate_file(_: &File, _: &Path, _: bool) -> Result<(), Error> {
    Err(Error::UnsafePath)
}
fn private_open(path: &Path, create: bool) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    if create {
        options.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    options.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => Error::AlreadyExists,
        std::io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::UnsafePath,
    })
}
fn private_read(path: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::NotFound
        } else {
            Error::UnsafePath
        }
    })
}
