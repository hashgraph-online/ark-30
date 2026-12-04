//! Explicit zeroizing software-custody roundtrips and validation.
use ark30_crypto::{
    AlgorithmId, Error, KeyHandle, RustCryptoProvider, SecretKeyMaterial, SignatureProvider,
    SignatureVerifier, SoftwareCustody,
};
use zeroize::Zeroizing;

#[test]
fn every_algorithm_restores_and_signs_under_fresh_handles() {
    for algorithm in [
        AlgorithmId::MlDsa65,
        AlgorithmId::MlDsa87,
        AlgorithmId::SlhDsaShake192s,
        AlgorithmId::SlhDsaShake256s,
        AlgorithmId::SlhDsaSha2192s,
        AlgorithmId::SlhDsaSha2256s,
    ] {
        let source = RustCryptoProvider::new();
        let generated = source.generate(algorithm).unwrap();
        let exported = source.export_key(&generated.handle).unwrap();
        let restored = RustCryptoProvider::new();
        let imported = restored.import_key(exported).unwrap();
        assert_eq!(imported.public_key, generated.public_key);
        assert_ne!(imported.handle.identifier(), generated.handle.identifier());
        source.retire(&generated.handle).unwrap();
        assert!(matches!(
            source.export_key(&generated.handle),
            Err(Error::KeyUnavailable)
        ));
        assert!(matches!(
            restored.sign(&generated.handle, b"test"),
            Err(Error::KeyUnavailable)
        ));
        let signature = restored
            .sign(&imported.handle, b"custody roundtrip")
            .unwrap();
        restored
            .verify(
                algorithm,
                &imported.public_key,
                b"custody roundtrip",
                &signature,
            )
            .unwrap();
        restored.retire(&imported.handle).unwrap();
        assert!(matches!(
            restored.sign(&imported.handle, b"test"),
            Err(Error::KeyUnavailable)
        ));
    }
}

#[test]
fn malformed_secret_and_inconsistent_slh_root_reject() {
    let provider = RustCryptoProvider::new();
    for algorithm in [
        AlgorithmId::MlDsa65,
        AlgorithmId::MlDsa87,
        AlgorithmId::SlhDsaShake192s,
        AlgorithmId::SlhDsaShake256s,
        AlgorithmId::SlhDsaSha2192s,
        AlgorithmId::SlhDsaSha2256s,
    ] {
        assert!(matches!(
            SecretKeyMaterial::new(algorithm, Zeroizing::new(vec![])),
            Err(Error::InvalidLength)
        ));
    }
    for algorithm in [AlgorithmId::SlhDsaShake192s, AlgorithmId::SlhDsaShake256s] {
        let key = provider.generate(algorithm).unwrap();
        let material = provider.export_key(&key.handle).unwrap();
        let corrupted = material.with_bytes(|bytes| {
            let mut result = Zeroizing::new(bytes.to_vec());
            let last = result.len() - 1;
            result[last] ^= 1;
            result
        });
        let corrupted = SecretKeyMaterial::new(algorithm, corrupted).unwrap();
        assert!(matches!(
            provider.import_key(corrupted),
            Err(Error::InvalidLength)
        ));
        let wrong_algorithm = if algorithm == AlgorithmId::SlhDsaShake192s {
            AlgorithmId::SlhDsaShake256s
        } else {
            AlgorithmId::SlhDsaShake192s
        };
        let forged = KeyHandle::new(*key.handle.identifier(), wrong_algorithm);
        assert!(matches!(
            provider.export_key(&forged),
            Err(Error::KeyUnavailable)
        ));
    }
}
