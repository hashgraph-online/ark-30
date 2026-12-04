use crate::{ArkReceiptV1, ArtifactReference, AuthorizationArtifact, Error};
use ark30_core::VerifiedAuthorization;
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const LOCATOR_PREFIX: &str = "ark30:local:sha3-512:";

/// Blocking public artifact storage. Call from a bounded I/O worker in async
/// applications. Publication never obtains custody or unverified signing input.
pub trait ArtifactStore: Send + Sync {
    /// Durably publish the complete verified artifact and its receipt index.
    /// Success guarantees both are retrievable. Repeating identical content is safe.
    fn publish(
        &self,
        verified: &VerifiedAuthorization,
        artifact: &AuthorizationArtifact,
    ) -> Result<ArtifactReference, Error>;
    /// Retrieve by verified content reference and check all public links again.
    fn fetch(
        &self,
        verified: &VerifiedAuthorization,
        reference: &ArtifactReference,
    ) -> Result<Vec<u8>, Error>;
    /// Resolve a compact receipt to an UNTRUSTED artifact. Checks canonical bytes,
    /// content hashes, receipt equality and public links; the caller must still
    /// verify signatures under trusted policy/state and independently observe HCS.
    fn resolve_receipt(&self, receipt: &ArkReceiptV1) -> Result<AuthorizationArtifact, Error>;
}

/// Artifact/index durability boundaries for explicit storage/crash testing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactPersistStep {
    /// Before writing the full artifact's temporary file.
    BeforeArtifactWrite,
    /// Full artifact written, before file synchronization.
    AfterArtifactWrite,
    /// Full artifact file synchronized, before immutable installation.
    AfterArtifactSync,
    /// Full artifact installed, before directory synchronization.
    AfterArtifactInstall,
    /// Full artifact and directory synchronized; index is not yet installed.
    AfterArtifactDirectorySync,
    /// Before writing the receipt index's temporary file.
    BeforeIndexWrite,
    /// Receipt index written, before file synchronization.
    AfterIndexWrite,
    /// Receipt index synchronized, before immutable installation.
    AfterIndexSync,
    /// Receipt index installed, before directory synchronization.
    AfterIndexInstall,
    /// Complete publication durable; its response may still be lost.
    AfterIndexDirectorySync,
}

/// Immutable local content-addressed public artifacts in a configured directory.
/// Filenames derive exclusively from fixed-size hashes, never imported locators.
/// Files are regular, bounded and never replaced. A receipt-hash index is installed
/// only after its full artifact is durable. Unix rejects writable-by-other roots,
/// symlink files and replaced directory identities; other platforms fail closed
/// until their no-follow/durability backend is verified.
pub struct LocalArtifactStore {
    root: PathBuf,
    identity: DirectoryIdentity,
}
impl LocalArtifactStore {
    /// Open an existing explicitly configured artifact directory. No directory,
    /// network resource or credential is implicitly created or consulted.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, Error> {
        let root = directory
            .as_ref()
            .canonicalize()
            .map_err(|_| Error::UnsafePath)?;
        let identity = directory_identity(&root)?;
        Ok(Self { root, identity })
    }
    /// Canonical configured directory; it is not taken from an incoming locator.
    pub fn directory(&self) -> &Path {
        &self.root
    }
    /// Cache an independently fetched UNTRUSTED complete public artifact under
    /// its exact compact receipt. Canonical encoding/public links must match;
    /// this returns no verified reference, authorization or consensus proof.
    /// CanonicalReplay still verifies signatures under externally pinned trust.
    pub fn import_receipt_artifact(
        &self,
        receipt: &ArkReceiptV1,
        data: &[u8],
    ) -> Result<(), Error> {
        self.import_receipt_artifact_with_fault(receipt, data, &mut |_| false)
    }
    /// Inject public-cache durability failures. Retrying identical bytes is safe;
    /// conflicting receipt indexes/artifacts never overwrite existing data.
    pub fn import_receipt_artifact_with_fault(
        &self,
        receipt: &ArkReceiptV1,
        data: &[u8],
        fault: &mut dyn FnMut(ArtifactPersistStep) -> bool,
    ) -> Result<(), Error> {
        if data.len() > ark30_codec::MAX_INPUT {
            return Err(Error::Limit);
        }
        let artifact = AuthorizationArtifact::decode(data)?;
        artifact.validate_links()?;
        if artifact.encode()?.as_slice() != data || artifact.receipt() != receipt {
            return Err(Error::BindingMismatch);
        }
        let hash = ark30_crypto::hash_parts(&[data]);
        self.install(
            &format!("{}.cbor", hex(&hash)),
            data,
            [
                ArtifactPersistStep::BeforeArtifactWrite,
                ArtifactPersistStep::AfterArtifactWrite,
                ArtifactPersistStep::AfterArtifactSync,
                ArtifactPersistStep::AfterArtifactInstall,
                ArtifactPersistStep::AfterArtifactDirectorySync,
            ],
            fault,
        )?;
        let receipt_hash = ark30_crypto::hash_parts(&[&receipt.encode()?]);
        self.install(
            &format!("{}.ref", hex(&receipt_hash)),
            &hash,
            [
                ArtifactPersistStep::BeforeIndexWrite,
                ArtifactPersistStep::AfterIndexWrite,
                ArtifactPersistStep::AfterIndexSync,
                ArtifactPersistStep::AfterIndexInstall,
                ArtifactPersistStep::AfterIndexDirectorySync,
            ],
            fault,
        )
    }
    /// Publish with explicit injected failures. Any error permits only an
    /// identical-content retry; existing artifacts/indexes are never overwritten.
    pub fn publish_with_fault(
        &self,
        verified: &VerifiedAuthorization,
        artifact: &AuthorizationArtifact,
        fault: &mut dyn FnMut(ArtifactPersistStep) -> bool,
    ) -> Result<ArtifactReference, Error> {
        let data = artifact.encode()?;
        let hash = ark30_crypto::hash_parts(&[&data]);
        let locator = format!("{LOCATOR_PREFIX}{}", hex(&hash));
        let reference = artifact.reference(verified, &locator)?;
        reference.verify_bytes(verified, &data)?;
        self.install(
            &format!("{}.cbor", hex(&hash)),
            &data,
            [
                ArtifactPersistStep::BeforeArtifactWrite,
                ArtifactPersistStep::AfterArtifactWrite,
                ArtifactPersistStep::AfterArtifactSync,
                ArtifactPersistStep::AfterArtifactInstall,
                ArtifactPersistStep::AfterArtifactDirectorySync,
            ],
            fault,
        )?;
        let receipt_hash = ark30_crypto::hash_parts(&[&artifact.receipt().encode()?]);
        // The only index payload is the exact 64-byte full-artifact hash.
        self.install(
            &format!("{}.ref", hex(&receipt_hash)),
            &hash,
            [
                ArtifactPersistStep::BeforeIndexWrite,
                ArtifactPersistStep::AfterIndexWrite,
                ArtifactPersistStep::AfterIndexSync,
                ArtifactPersistStep::AfterIndexInstall,
                ArtifactPersistStep::AfterIndexDirectorySync,
            ],
            fault,
        )?;
        Ok(reference)
    }
    fn validate_root(&self) -> Result<(), Error> {
        if directory_identity(&self.root)? != self.identity {
            return Err(Error::UnsafePath);
        }
        Ok(())
    }
    fn read(&self, name: &str, maximum: usize) -> Result<Vec<u8>, Error> {
        self.validate_root()?;
        let mut file = open_file(&self.root.join(name), false)?;
        validate_file(&file.metadata().map_err(|_| Error::Storage)?, self.identity)?;
        if file.metadata().map_err(|_| Error::Storage)?.len() > maximum as u64 {
            return Err(Error::Limit);
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(maximum as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Storage)?;
        if bytes.len() > maximum {
            return Err(Error::Limit);
        }
        self.validate_root()?;
        Ok(bytes)
    }
    fn sync_directory(&self) -> Result<(), Error> {
        self.validate_root()?;
        File::open(&self.root)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| Error::PublicationUncertain)
    }
    fn existing(&self, name: &str, data: &[u8]) -> Result<bool, Error> {
        match self.read(name, data.len()) {
            Ok(bytes) if bytes == data => {
                // A prior process may have installed the link without syncing.
                let file = open_file(&self.root.join(name), false)?;
                validate_file(&file.metadata().map_err(|_| Error::Storage)?, self.identity)?;
                file.sync_all().map_err(|_| Error::PublicationUncertain)?;
                self.sync_directory()?;
                Ok(true)
            }
            Ok(_) => Err(Error::BindingMismatch),
            Err(Error::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }
    fn install(
        &self,
        name: &str,
        data: &[u8],
        steps: [ArtifactPersistStep; 5],
        fault: &mut dyn FnMut(ArtifactPersistStep) -> bool,
    ) -> Result<(), Error> {
        self.validate_root()?;
        if data.len() > ark30_codec::MAX_INPUT {
            return Err(Error::Limit);
        }
        if self.existing(name, data)? {
            return Ok(());
        }
        if fault(steps[0]) {
            return Err(Error::Storage);
        }
        let random = ark30_crypto::random_array::<16>().map_err(|_| Error::Storage)?;
        let temporary = self.root.join(format!(".ark30-{}.tmp", hex(&random)));
        let mut file = open_file(&temporary, true)?;
        let mut installed = false;
        let result = (|| {
            validate_file(&file.metadata().map_err(|_| Error::Storage)?, self.identity)?;
            file.write_all(data).map_err(|_| Error::Storage)?;
            if fault(steps[1]) {
                return Err(Error::Storage);
            }
            file.sync_all().map_err(|_| Error::Storage)?;
            if fault(steps[2]) {
                return Err(Error::Storage);
            }
            self.validate_root()?;
            // Atomic create-if-absent across separate store instances/processes.
            match std::fs::hard_link(&temporary, self.root.join(name)) {
                Ok(()) => installed = true,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if !self.existing(name, data)? {
                        return Err(Error::Storage);
                    }
                    installed = true;
                }
                Err(_) => return Err(Error::Storage),
            }
            if fault(steps[3]) {
                return Err(Error::PublicationUncertain);
            }
            self.sync_directory()?;
            if fault(steps[4]) {
                return Err(Error::PublicationUncertain);
            }
            Ok(())
        })();
        // This process owns only its random create_new temporary. Actual crashes
        // can leave it behind; retrieval never enumerates or follows temporaries.
        if std::fs::remove_file(&temporary).is_err() {
            return Err(if installed {
                Error::PublicationUncertain
            } else {
                Error::Storage
            });
        }
        result
    }
}
impl ArtifactStore for LocalArtifactStore {
    fn publish(
        &self,
        verified: &VerifiedAuthorization,
        artifact: &AuthorizationArtifact,
    ) -> Result<ArtifactReference, Error> {
        self.publish_with_fault(verified, artifact, &mut |_| false)
    }
    fn fetch(
        &self,
        verified: &VerifiedAuthorization,
        reference: &ArtifactReference,
    ) -> Result<Vec<u8>, Error> {
        let expected_locator = format!("{LOCATOR_PREFIX}{}", hex(reference.hash()));
        if reference.locator() != expected_locator {
            return Err(Error::BindingMismatch);
        }
        let bytes = self.read(
            &format!("{}.cbor", hex(reference.hash())),
            ark30_codec::MAX_INPUT,
        )?;
        reference.verify_bytes(verified, &bytes)?;
        Ok(bytes)
    }
    fn resolve_receipt(&self, receipt: &ArkReceiptV1) -> Result<AuthorizationArtifact, Error> {
        let receipt_hash = ark30_crypto::hash_parts(&[&receipt.encode()?]);
        let hash: [u8; 64] = self
            .read(&format!("{}.ref", hex(&receipt_hash)), 64)?
            .try_into()
            .map_err(|_| Error::InvalidFormat)?;
        let bytes = self.read(&format!("{}.cbor", hex(&hash)), ark30_codec::MAX_INPUT)?;
        if ark30_crypto::hash_parts(&[&bytes]) != hash {
            return Err(Error::BindingMismatch);
        }
        let artifact = AuthorizationArtifact::decode(&bytes)?;
        artifact.validate_links()?;
        if artifact.receipt() != receipt {
            return Err(Error::BindingMismatch);
        }
        Ok(artifact)
    }
}

/// Five durability boundaries for immutable public records. These contain no
/// custody secrets and do not assert artifact verification or chain authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicPersistStep {
    /// Before creating/writing an owned temporary.
    BeforeWrite,
    /// Complete write, before file synchronization.
    AfterWrite,
    /// File synchronized, before create-if-absent installation.
    AfterFileSync,
    /// Immutable installation complete, before directory synchronization.
    AfterInstall,
    /// Directory synchronized; the response can still be lost.
    AfterDirectorySync,
}
/// Bounded immutable public records keyed by a caller-derived fixed hash.
/// Uses the same protected no-follow/create-if-absent/durability backend as
/// artifact publication, with a separate .public suffix. No raw write can create
/// an artifact receipt index or privately verified/confirmed capability.
pub struct PublicRecordStore {
    inner: LocalArtifactStore,
}
impl PublicRecordStore {
    /// Open an existing protected directory; never discover or create a path.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            inner: LocalArtifactStore::open(directory)?,
        })
    }
    /// Read one bounded raw public record; absence is not ledger nonexecution.
    pub fn get(&self, key: &[u8; 64]) -> Result<Option<Vec<u8>>, Error> {
        match self
            .inner
            .read(&format!("{}.public", hex(key)), ark30_codec::MAX_INPUT)
        {
            Ok(bytes) => Ok(Some(bytes)),
            Err(Error::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }
    /// Durably install exact bytes once. Identical retries synchronize/recheck;
    /// an existing different record rejects rather than replacing anything.
    pub fn put(&self, key: &[u8; 64], bytes: &[u8]) -> Result<(), Error> {
        self.put_with_fault(key, bytes, &mut |_| false)
    }
    /// Explicit storage/crash injection; uncertain installation permits only
    /// identical-byte retry. Temporary files are never retrieval candidates.
    pub fn put_with_fault(
        &self,
        key: &[u8; 64],
        bytes: &[u8],
        fault: &mut dyn FnMut(PublicPersistStep) -> bool,
    ) -> Result<(), Error> {
        self.inner.install(
            &format!("{}.public", hex(key)),
            bytes,
            [
                ArtifactPersistStep::BeforeArtifactWrite,
                ArtifactPersistStep::AfterArtifactWrite,
                ArtifactPersistStep::AfterArtifactSync,
                ArtifactPersistStep::AfterArtifactInstall,
                ArtifactPersistStep::AfterArtifactDirectorySync,
            ],
            &mut |step| match step {
                ArtifactPersistStep::BeforeArtifactWrite => fault(PublicPersistStep::BeforeWrite),
                ArtifactPersistStep::AfterArtifactWrite => fault(PublicPersistStep::AfterWrite),
                ArtifactPersistStep::AfterArtifactSync => fault(PublicPersistStep::AfterFileSync),
                ArtifactPersistStep::AfterArtifactInstall => fault(PublicPersistStep::AfterInstall),
                ArtifactPersistStep::AfterArtifactDirectorySync => {
                    fault(PublicPersistStep::AfterDirectorySync)
                }
                _ => false,
            },
        )
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
    owner: u32,
}
#[cfg(unix)]
fn directory_identity(path: &Path) -> Result<DirectoryIdentity, Error> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).map_err(|_| Error::UnsafePath)?;
    if !meta.is_dir() || meta.mode() & 0o022 != 0 {
        return Err(Error::UnsafePath);
    }
    Ok(DirectoryIdentity {
        device: meta.dev(),
        inode: meta.ino(),
        owner: meta.uid(),
    })
}
#[cfg(not(unix))]
fn directory_identity(_: &Path) -> Result<DirectoryIdentity, Error> {
    Err(Error::UnsafePath)
}
#[cfg(unix)]
fn validate_file(meta: &Metadata, identity: DirectoryIdentity) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    if !meta.is_file() || meta.uid() != identity.owner || meta.mode() & 0o022 != 0 {
        return Err(Error::UnsafePath);
    }
    Ok(())
}
#[cfg(not(unix))]
fn validate_file(_: &Metadata, _: DirectoryIdentity) -> Result<(), Error> {
    Err(Error::UnsafePath)
}
fn open_file(path: &Path, create: bool) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.read(true);
    if create {
        options.write(true).create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    options.open(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::UnsafePath,
    })
}
