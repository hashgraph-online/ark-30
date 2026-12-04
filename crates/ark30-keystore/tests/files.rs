//! Unix private-file, stable-lock and durable-replacement evidence.
#![cfg(unix)]
use ark30_keystore::{
    Error, FileStore, MemoryStore, MemoryWrappingKeys, PersistStep, SecretBytes, SnapshotStore,
    Vault, VaultMetadata, WrappingKeyStore,
};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::PathBuf,
};
use zeroize::Zeroizing;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let suffix: String = ark30_crypto::random_array::<16>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let path = std::env::temp_dir().join(format!("ark30-owned-test-{suffix}"));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&path).unwrap();
        Self(path)
    }
    fn vault_path(&self) -> PathBuf {
        self.0.join("wallet.vault")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove this test's own directory");
    }
}
fn metadata() -> VaultMetadata {
    VaultMetadata {
        wallet_id: [1; 16],
        identity: "ark:file-test".into(),
        policy_id: [2; 64],
        network: "local".into(),
    }
}
fn plaintext(value: &[u8]) -> SecretBytes {
    SecretBytes::new(Zeroizing::new(value.to_vec())).unwrap()
}

#[test]
fn private_files_and_exclusive_stable_writer_lock() {
    let directory = Directory::new();
    let path = directory.vault_path();
    let store = FileStore::open(&path).unwrap();
    assert!(matches!(FileStore::open(&path), Err(Error::Conflict)));
    let keys = MemoryWrappingKeys::new();
    let mut vault = Vault::create_wrapped(
        store,
        metadata(),
        keys.create(&metadata().wallet_id).unwrap(),
        &plaintext(b"epoch0"),
    )
    .unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(directory.0.join("wallet.vault.lock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    vault.save(&plaintext(b"epoch1")).unwrap();
    assert!(matches!(FileStore::open(&path), Err(Error::Conflict)));
    drop(vault);
    let mut reopened = Vault::open(FileStore::open(&path).unwrap(), &metadata()).unwrap();
    reopened
        .unlock_wrapped(keys.load(&metadata().wallet_id).unwrap())
        .unwrap()
        .with_bytes(|bytes| assert_eq!(bytes, b"epoch1"));
}

#[test]
fn file_failure_boundaries_reload_one_complete_snapshot() {
    for step in [
        PersistStep::BeforeWrite,
        PersistStep::AfterWrite,
        PersistStep::AfterFileSync,
        PersistStep::AfterReplace,
        PersistStep::AfterDirectorySync,
    ] {
        let directory = Directory::new();
        let keys = MemoryWrappingKeys::new();
        let mut vault = Vault::create_wrapped(
            FileStore::open(directory.vault_path()).unwrap(),
            metadata(),
            keys.create(&metadata().wallet_id).unwrap(),
            &plaintext(b"epoch0/key0/pending"),
        )
        .unwrap();
        let result =
            vault.save_with_fault(&plaintext(b"epoch1/key1/cleared"), &mut |at| at == step);
        let committed = matches!(
            step,
            PersistStep::AfterReplace | PersistStep::AfterDirectorySync
        );
        assert_eq!(
            result,
            Err(if committed {
                Error::CommitUncertain
            } else {
                Error::Storage
            })
        );
        assert!(!vault.is_unlocked());
        drop(vault);
        assert_eq!(
            fs::read_dir(&directory.0).unwrap().count(),
            2,
            "unexpected encrypted temporary file after handled failure"
        );
        let mut reopened = Vault::open(
            FileStore::open(directory.vault_path()).unwrap(),
            &metadata(),
        )
        .unwrap();
        reopened
            .unlock_wrapped(keys.load(&metadata().wallet_id).unwrap())
            .unwrap()
            .with_bytes(|bytes| {
                assert_eq!(
                    bytes,
                    if committed {
                        b"epoch1/key1/cleared".as_slice()
                    } else {
                        b"epoch0/key0/pending".as_slice()
                    }
                );
            });
        assert_eq!(reopened.generation(), Some(u64::from(committed)));
    }
}

#[test]
fn unsafe_permissions_and_symlink_targets_fail_closed() {
    let directory = Directory::new();
    let path = directory.vault_path();
    fs::write(&path, b"public malformed fixture").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(FileStore::open(&path), Err(Error::UnsafePath)));
    fs::remove_file(&path).unwrap();
    let target = directory.0.join("own-test-target");
    fs::write(&target, b"public test target").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target, &path).unwrap();
    assert!(matches!(FileStore::open(&path), Err(Error::UnsafePath)));
    let other = Directory::new();
    fs::set_permissions(&other.0, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        FileStore::open(other.vault_path()),
        Err(Error::UnsafePath)
    ));
    fs::set_permissions(&other.0, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn leftover_ciphertext_creation_link_is_recoverable_without_in_place_writes() {
    let directory = Directory::new();
    let keys = MemoryWrappingKeys::new();
    let source = MemoryStore::new();
    let view = source.clone();
    let _vault = Vault::create_wrapped(
        source,
        metadata(),
        keys.create(&metadata().wallet_id).unwrap(),
        &plaintext(b"original creation"),
    )
    .unwrap();
    let record = view.read().unwrap().unwrap();
    let temporary = directory.0.join("own-simulated-creation.tmp");
    fs::write(&temporary, &record).unwrap();
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&temporary, directory.vault_path()).unwrap();
    let mut reopened = Vault::open(
        FileStore::open(directory.vault_path()).unwrap(),
        &metadata(),
    )
    .unwrap();
    reopened
        .unlock_wrapped(keys.load(&metadata().wallet_id).unwrap())
        .unwrap()
        .with_bytes(|bytes| assert_eq!(bytes, b"original creation"));
    reopened.save(&plaintext(b"recovered replacement")).unwrap();
    assert_eq!(
        fs::read(&temporary).unwrap(),
        record,
        "replacement changed another inode link"
    );
}
