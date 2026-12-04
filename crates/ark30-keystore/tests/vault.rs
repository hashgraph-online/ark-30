//! Authentication, bounded-work, nonce, backup and interrupted-write regressions.
use ark30_codec::Value;
use ark30_keystore::{
    Error, KdfParameters, MemoryStore, MemoryWrappingKeys, PersistStep, SecretBytes, SecretReader,
    SecretWriter, SnapshotStore, Vault, VaultMetadata, WrappingKey, WrappingKeyStore,
};
use zeroize::Zeroizing;

fn metadata() -> VaultMetadata {
    VaultMetadata {
        wallet_id: [1; 16],
        identity: "ark:test-wallet".into(),
        policy_id: [2; 64],
        network: "local".into(),
    }
}
fn parameters() -> KdfParameters {
    KdfParameters {
        memory_kib: 32 * 1024,
        iterations: 2,
        lanes: 1,
    }
}
fn plaintext(value: &[u8]) -> SecretBytes {
    SecretBytes::new(Zeroizing::new(value.to_vec())).unwrap()
}
fn copied_store(record: &[u8]) -> MemoryStore {
    let mut store = MemoryStore::new();
    store.commit(None, record, &mut |_| false).unwrap();
    store
}
fn header(record: &[u8]) -> Vec<(u64, Value)> {
    let Value::Map(outer) = ark30_codec::decode(record).unwrap() else {
        panic!("outer schema");
    };
    let Value::Bytes(bytes) = &outer[0].1 else {
        panic!("header schema");
    };
    let Value::Map(fields) = ark30_codec::decode(bytes).unwrap() else {
        panic!("header schema");
    };
    fields
}
fn change_header(record: &[u8], index: usize, value: Value) -> Vec<u8> {
    let Value::Map(mut outer) = ark30_codec::decode(record).unwrap() else {
        panic!("outer schema");
    };
    let mut fields = header(record);
    fields[index].1 = value;
    outer[0].1 = Value::Bytes(ark30_codec::encode(&Value::Map(fields)).unwrap());
    ark30_codec::encode(&Value::Map(outer)).unwrap()
}

#[test]
fn password_authentication_lock_and_nonce_rotation() {
    let store = MemoryStore::new();
    let view = store.clone();
    let mut vault = Vault::create_password(
        store,
        metadata(),
        b"public test password",
        parameters(),
        &plaintext(b"seed/state/journal"),
    )
    .unwrap();
    let first = view.read().unwrap().unwrap();
    assert_eq!(vault.generation(), Some(0));
    vault.save(&plaintext(b"seed/state/journal")).unwrap();
    let second = view.read().unwrap().unwrap();
    assert_ne!(first, second);
    assert_ne!(header(&first)[11], header(&second)[11]);
    assert_eq!(vault.generation(), Some(1));
    vault.lock();
    assert_eq!(vault.generation(), None);
    assert!(matches!(vault.read_plaintext(), Err(Error::Locked)));
    assert!(matches!(
        vault.unlock_password(b"wrong public test password"),
        Err(Error::Authentication)
    ));
    assert!(!vault.is_unlocked());
    let restored = vault.unlock_password(b"public test password").unwrap();
    restored.with_bytes(|bytes| assert_eq!(bytes, b"seed/state/journal"));
    // A wrong unlock must not retain a previously unlocked session.
    assert!(vault.unlock_password(b"wrong again").is_err());
    assert!(!vault.is_unlocked());
    drop(vault);
    let mut reopened = Vault::open(view, &metadata()).unwrap();
    assert!(!reopened.is_unlocked());
    reopened
        .unlock_password(b"public test password")
        .unwrap()
        .with_bytes(|bytes| assert_eq!(bytes, b"seed/state/journal"));
    assert_eq!(reopened.generation(), Some(1));
}

#[test]
fn every_aad_field_and_ciphertext_tampering_rejects() {
    let store = MemoryStore::new();
    let view = store.clone();
    let _vault = Vault::create_password(
        store,
        metadata(),
        b"public test password",
        parameters(),
        &plaintext(b"never returned on authentication failure"),
    )
    .unwrap();
    let original = view.read().unwrap().unwrap();
    let changes = [
        (0, Value::Unsigned(2)),
        (1, Value::Bytes(vec![3; 16])),
        (2, Value::Text("ark:other".into())),
        (3, Value::Bytes(vec![3; 64])),
        (4, Value::Text("testnet".into())),
        (5, Value::Unsigned(9)),
        (6, Value::Unsigned(2)),
        (7, Value::Bytes(vec![3; 16])),
        (8, Value::Unsigned(64 * 1024)),
        (9, Value::Unsigned(3)),
        (10, Value::Unsigned(2)),
        (11, Value::Bytes(vec![3; 12])),
    ];
    for (index, value) in changes {
        let record = change_header(&original, index, value);
        let mut expected = metadata();
        match index {
            1 => expected.wallet_id = [3; 16],
            2 => expected.identity = "ark:other".into(),
            3 => expected.policy_id = [3; 64],
            4 => expected.network = "testnet".into(),
            _ => (),
        }
        // Even if a caller follows a substituted binding, AEAD must reject it.
        if let Ok(mut vault) = Vault::open(copied_store(&record), &expected) {
            assert!(
                matches!(
                    vault.unlock_password(b"public test password"),
                    Err(Error::Authentication)
                ),
                "accepted header field {}",
                index + 1
            );
            assert!(!vault.is_unlocked());
        }
    }
    let Value::Map(mut outer) = ark30_codec::decode(&original).unwrap() else {
        panic!("outer");
    };
    let Value::Bytes(ciphertext) = &mut outer[1].1 else {
        panic!("ciphertext");
    };
    ciphertext[0] ^= 1;
    let record = ark30_codec::encode(&Value::Map(outer)).unwrap();
    let mut vault = Vault::open(copied_store(&record), &metadata()).unwrap();
    assert!(matches!(
        vault.unlock_password(b"public test password"),
        Err(Error::Authentication)
    ));
    for index in 0..original.len() {
        assert!(Vault::open(copied_store(&original[..index]), &metadata()).is_err());
    }
}

#[test]
fn hostile_kdf_work_and_plaintext_lengths_reject_before_derivation() {
    assert!(matches!(
        KdfParameters::calibrate(b"test", 32 * 1024, std::time::Duration::from_millis(10)),
        Err(Error::KdfParameters)
    ));
    assert!(matches!(
        KdfParameters::calibrate(b"test", 32 * 1024, std::time::Duration::from_secs(3)),
        Err(Error::KdfParameters)
    ));
    for bad in [
        KdfParameters {
            memory_kib: u32::MAX,
            ..parameters()
        },
        KdfParameters {
            iterations: u32::MAX,
            ..parameters()
        },
        KdfParameters {
            lanes: u32::MAX,
            ..parameters()
        },
        KdfParameters {
            memory_kib: 1024,
            ..parameters()
        },
        KdfParameters {
            iterations: 1,
            ..parameters()
        },
    ] {
        assert_eq!(bad.validate(), Err(Error::KdfParameters));
    }
    let store = MemoryStore::new();
    let view = store.clone();
    let _vault = Vault::create_password(
        store,
        metadata(),
        b"test",
        parameters(),
        &plaintext(b"secret"),
    )
    .unwrap();
    let original = view.read().unwrap().unwrap();
    for index in 8..=10 {
        let record = change_header(&original, index, Value::Unsigned(u64::MAX));
        assert!(matches!(
            Vault::open(copied_store(&record), &metadata()),
            Err(Error::KdfParameters)
        ));
    }
    assert!(SecretBytes::new(Zeroizing::new(vec![0; ark30_keystore::MAX_PLAINTEXT + 1])).is_err());
    let mut writer = SecretWriter::new();
    writer.fixed(b"private-format-v1").unwrap();
    writer.u64(u64::MAX).unwrap();
    writer.i64(i64::MIN).unwrap();
    writer.blob(b"seed").unwrap();
    let encoded = writer.finish();
    encoded.with_bytes(|bytes| {
        let mut reader = SecretReader::new(bytes).unwrap();
        assert_eq!(reader.fixed(17).unwrap(), b"private-format-v1");
        assert_eq!(reader.u64().unwrap(), u64::MAX);
        assert_eq!(reader.i64().unwrap(), i64::MIN);
        assert_eq!(reader.blob(4).unwrap(), b"seed");
        reader.finish().unwrap();
        let hostile_length = u64::MAX.to_be_bytes();
        let mut hostile = SecretReader::new(&hostile_length).unwrap();
        assert!(matches!(hostile.blob(128), Err(Error::Limit)));
    });
}

#[test]
fn portable_backup_authenticates_and_never_overwrites() {
    let keys = MemoryWrappingKeys::new();
    let store = MemoryStore::new();
    let view = store.clone();
    let mut vault = Vault::create_wrapped(
        store,
        metadata(),
        keys.create(&metadata().wallet_id).unwrap(),
        &plaintext(b"seed and durable pending action"),
    )
    .unwrap();
    assert!(matches!(
        keys.create(&metadata().wallet_id),
        Err(Error::AlreadyExists)
    ));
    vault
        .save(&plaintext(b"promoted seed and checkpoint"))
        .unwrap();
    let backup_store = MemoryStore::new();
    let backup_view = backup_store.clone();
    let backup = vault
        .backup_to_password(backup_store, b"portable test backup", parameters())
        .unwrap();
    assert_eq!(backup.generation(), Some(1));
    drop(backup);
    let mut reopened = Vault::open(backup_view.clone(), &metadata()).unwrap();
    assert!(reopened.unlock_password(b"wrong backup password").is_err());
    reopened
        .unlock_password(b"portable test backup")
        .unwrap()
        .with_bytes(|bytes| assert_eq!(bytes, b"promoted seed and checkpoint"));
    assert!(matches!(
        vault.backup_to_password(backup_view, b"any", parameters()),
        Err(Error::AlreadyExists)
    ));
    drop(vault);
    let mut original = Vault::open(view, &metadata()).unwrap();
    assert!(
        original
            .unlock_wrapped(WrappingKey::generate().unwrap())
            .is_err()
    );
    original
        .unlock_wrapped(keys.load(&metadata().wallet_id).unwrap())
        .unwrap()
        .with_bytes(|bytes| assert_eq!(bytes, b"promoted seed and checkpoint"));
}

#[test]
fn memory_failure_boundaries_reload_one_complete_snapshot() {
    for step in [
        PersistStep::BeforeWrite,
        PersistStep::AfterWrite,
        PersistStep::AfterFileSync,
        PersistStep::AfterReplace,
        PersistStep::AfterDirectorySync,
    ] {
        let keys = MemoryWrappingKeys::new();
        let store = MemoryStore::new();
        let view = store.clone();
        let mut vault = Vault::create_wrapped(
            store,
            metadata(),
            keys.create(&metadata().wallet_id).unwrap(),
            &plaintext(b"epoch0/current0/pending-signed"),
        )
        .unwrap();
        let result = vault.save_with_fault(&plaintext(b"epoch1/current1/no-pending"), &mut |at| {
            at == step
        });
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
        let mut reopened = Vault::open(view, &metadata()).unwrap();
        reopened
            .unlock_wrapped(keys.load(&metadata().wallet_id).unwrap())
            .unwrap()
            .with_bytes(|bytes| {
                assert_eq!(
                    bytes,
                    if committed {
                        b"epoch1/current1/no-pending".as_slice()
                    } else {
                        b"epoch0/current0/pending-signed".as_slice()
                    }
                );
            });
        assert_eq!(reopened.generation(), Some(u64::from(committed)));
    }
}

#[test]
fn conflicting_snapshot_locks_stale_writer() {
    let keys = MemoryWrappingKeys::new();
    let store = MemoryStore::new();
    let view = store.clone();
    let mut first = Vault::create_wrapped(
        store,
        metadata(),
        keys.create(&metadata().wallet_id).unwrap(),
        &plaintext(b"old"),
    )
    .unwrap();
    let mut second = Vault::open(view, &metadata()).unwrap();
    second
        .unlock_wrapped(keys.load(&metadata().wallet_id).unwrap())
        .unwrap();
    first.save(&plaintext(b"first committed")).unwrap();
    assert_eq!(
        second.save(&plaintext(b"stale overwrite")),
        Err(Error::Conflict)
    );
    assert!(!second.is_unlocked());
    second
        .unlock_wrapped(keys.load(&metadata().wallet_id).unwrap())
        .unwrap()
        .with_bytes(|bytes| assert_eq!(bytes, b"first committed"));
}

#[cfg(feature = "native-keyring")]
#[test]
fn native_adapter_namespace_validation_does_not_contact_keychain() {
    assert!(ark30_keystore::NativeWrappingKeys::new("ark30.test.no-access").is_ok());
    assert!(ark30_keystore::NativeWrappingKeys::new("").is_err());
    assert!(ark30_keystore::NativeWrappingKeys::new("bad\nnamespace").is_err());
}
