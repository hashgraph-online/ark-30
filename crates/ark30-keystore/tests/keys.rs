//! A real PQ keyset survives encrypted custody while old handles are retired.
use ark30_crypto::{
    AlgorithmId, RustCryptoProvider, SecretKeyMaterial, SignatureProvider, SignatureVerifier,
    SoftwareCustody,
};
use ark30_keystore::{
    MemoryStore, MemoryWrappingKeys, SecretReader, SecretWriter, Vault, VaultMetadata,
    WrappingKeyStore,
};
use zeroize::Zeroizing;

#[test]
fn encrypted_snapshot_restores_all_four_real_key_algorithms() {
    let metadata = VaultMetadata {
        wallet_id: [1; 16],
        identity: "ark:actual-key-test".into(),
        policy_id: [2; 64],
        network: "local".into(),
    };
    let algorithms = [
        AlgorithmId::MlDsa65,
        AlgorithmId::MlDsa87,
        AlgorithmId::SlhDsaShake192s,
        AlgorithmId::SlhDsaShake256s,
    ];
    let provider = RustCryptoProvider::new();
    let mut writer = SecretWriter::new();
    let mut public = vec![];
    writer.fixed(b"ARK-TEST-KEYS-v1").unwrap();
    writer.u64(4).unwrap();
    for algorithm in algorithms {
        let key = provider.generate(algorithm).unwrap();
        let secret = provider.export_key(&key.handle).unwrap();
        writer.u64(algorithm.wire_id().into()).unwrap();
        secret.with_bytes(|bytes| writer.blob(bytes)).unwrap();
        public.push(key.public_key);
        provider.retire(&key.handle).unwrap();
        assert!(provider.sign(&key.handle, b"retired").is_err());
    }
    let plaintext = writer.finish();
    let wrapping = MemoryWrappingKeys::new();
    let store = MemoryStore::new();
    let mut vault = Vault::create_wrapped(
        store.clone(),
        metadata.clone(),
        wrapping.create(&metadata.wallet_id).unwrap(),
        &plaintext,
    )
    .unwrap();
    drop(plaintext);
    vault.lock();
    drop(vault);
    drop(provider);
    let mut reopened = Vault::open(store, &metadata).unwrap();
    let authenticated = reopened
        .unlock_wrapped(wrapping.load(&metadata.wallet_id).unwrap())
        .unwrap();
    let restored = RustCryptoProvider::new();
    authenticated.with_bytes(|bytes| {
        let mut reader = SecretReader::new(bytes).unwrap();
        assert_eq!(reader.fixed(16).unwrap(), b"ARK-TEST-KEYS-v1");
        assert_eq!(reader.u64().unwrap(), 4);
        for (index, expected) in algorithms.into_iter().enumerate() {
            let algorithm = AlgorithmId::from_wire(reader.u64().unwrap()).unwrap();
            assert_eq!(algorithm, expected);
            let material = SecretKeyMaterial::new(
                algorithm,
                Zeroizing::new(reader.blob(128).unwrap().to_vec()),
            )
            .unwrap();
            let key = restored.import_key(material).unwrap();
            assert_eq!(key.public_key, public[index]);
            let signature = restored
                .sign(&key.handle, b"authenticated restored custody")
                .unwrap();
            restored
                .verify(
                    algorithm,
                    &key.public_key,
                    b"authenticated restored custody",
                    &signature,
                )
                .unwrap();
        }
        reader.finish().unwrap();
    });
}
