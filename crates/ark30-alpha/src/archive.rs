use crate::{Error, hex};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
const MAX_OBJECT: usize = 512 * 1024;

/// Public immutable proof archive. `put` must be durable before returning.
/// Objects written before a failed acceptance are harmless, unaccepted orphans.
/// Only references in the authenticated snapshot are accepted history.
pub trait ProofStore: Send + Sync {
    /// Durably store exact public bytes under their SHA3-512 content digest.
    fn put(&self, bytes: &[u8]) -> Result<String, Error>;
    /// Read exact bytes and check their content digest.
    fn get(&self, digest: &str) -> Result<Vec<u8>, Error>;
}
pub(crate) fn digest(bytes: &[u8]) -> String {
    hex(&ark30_crypto::hash_parts(&[
        b"ARK-30/ALPHA/PROOF/v1",
        bytes,
    ]))
}
fn valid_digest(value: &str) -> bool {
    value.len() == 128
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn checked(bytes: Vec<u8>, expected: &str) -> Result<Vec<u8>, Error> {
    if bytes.len() > MAX_OBJECT || !valid_digest(expected) || digest(&bytes) != expected {
        return Err(Error::Invalid);
    }
    Ok(bytes)
}

/// Memory-only archive for focused tests and embedding a caller-owned store.
#[derive(Default)]
pub struct MemoryProofStore {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
}
impl MemoryProofStore {
    /// Create an empty archive.
    pub fn new() -> Self {
        Self::default()
    }
}
impl ProofStore for MemoryProofStore {
    fn put(&self, bytes: &[u8]) -> Result<String, Error> {
        if bytes.len() > MAX_OBJECT {
            return Err(Error::Limit);
        }
        let id = digest(bytes);
        let mut objects = self.objects.lock().map_err(|_| Error::Invalid)?;
        if let Some(old) = objects.get(&id) {
            if old != bytes {
                return Err(Error::Invalid);
            }
        } else {
            objects.insert(id.clone(), bytes.to_vec());
        }
        Ok(id)
    }
    fn get(&self, id: &str) -> Result<Vec<u8>, Error> {
        let bytes = self
            .objects
            .lock()
            .map_err(|_| Error::Invalid)?
            .get(id)
            .cloned()
            .ok_or(Error::Invalid)?;
        checked(bytes, id)
    }
}

/// Content-addressed public proof directory. It never contains signing keys.
pub struct FileProofStore {
    directory: PathBuf,
}
impl FileProofStore {
    /// Open or create a caller-selected public archive directory.
    /// Symlink archive roots and proof objects are rejected.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, Error> {
        let path = directory.as_ref();
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(Error::Invalid);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(path).map_err(|_| Error::Invalid)?;
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                File::open(parent)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| Error::Invalid)?;
            }
            Err(_) => return Err(Error::Invalid),
        }
        Ok(Self {
            directory: path.to_path_buf(),
        })
    }
    fn path(&self, id: &str) -> Result<PathBuf, Error> {
        if !valid_digest(id) {
            return Err(Error::Invalid);
        }
        Ok(self.directory.join(format!("{id}.arkproof")))
    }
}
impl ProofStore for FileProofStore {
    fn put(&self, bytes: &[u8]) -> Result<String, Error> {
        if bytes.len() > MAX_OBJECT {
            return Err(Error::Limit);
        }
        let id = digest(bytes);
        let path = self.path(&id)?;
        let temporary = self.directory.join(format!(
            ".{}.tmp",
            hex(&ark30_crypto::random_array::<16>()?)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&temporary).map_err(|_| Error::Invalid)?;
        let result = (|| {
            file.write_all(bytes).map_err(|_| Error::Invalid)?;
            file.sync_all().map_err(|_| Error::Invalid)?;
            // A hard link publishes complete immutable bytes without replacing
            // an existing digest. A process crash can leave only an orphan temp.
            match std::fs::hard_link(&temporary, &path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if self.get(&id)? != bytes {
                        return Err(Error::Invalid);
                    }
                }
                Err(_) => return Err(Error::Invalid),
            }
            std::fs::remove_file(&temporary).map_err(|_| Error::Invalid)?;
            File::open(&self.directory)
                .and_then(|f| f.sync_all())
                .map_err(|_| Error::Invalid)?;
            Ok(())
        })();
        if result.is_err() {
            let _cleanup = std::fs::remove_file(&temporary);
        }
        result?;
        Ok(id)
    }
    fn get(&self, id: &str) -> Result<Vec<u8>, Error> {
        let path = self.path(id)?;
        let meta = std::fs::symlink_metadata(&path).map_err(|_| Error::Invalid)?;
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_OBJECT as u64 {
            return Err(Error::Invalid);
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let file = options.open(path).map_err(|_| Error::Invalid)?;
        let mut bytes = Vec::new();
        file.take(MAX_OBJECT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Invalid)?;
        checked(bytes, id)
    }
}
