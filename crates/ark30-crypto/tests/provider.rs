//! Real primitive-provider lifecycle and tampering tests.
use ark30_crypto::{
    AlgorithmId, Error, RustCryptoProvider, SignatureProvider, SignatureVerifier, hash_parts,
};

#[test]
fn all_required_primitives_sign_verify_reject_and_retire() {
    let provider = RustCryptoProvider::new();
    let other = RustCryptoProvider::new();
    let message = b"HOL-ARK-30/AUTH/v1 actual test message";
    for algorithm in [
        AlgorithmId::MlDsa65,
        AlgorithmId::MlDsa87,
        AlgorithmId::SlhDsaShake192s,
        AlgorithmId::SlhDsaShake256s,
        AlgorithmId::SlhDsaSha2192s,
        AlgorithmId::SlhDsaSha2256s,
    ] {
        let key = provider.generate(algorithm).unwrap();
        assert_eq!(key.public_key.len(), algorithm.public_key_len());
        let signature = provider.sign(&key.handle, message).unwrap();
        assert_eq!(signature.len(), algorithm.signature_len());
        // Verification is independent of the signing provider's custody store.
        other
            .verify(algorithm, &key.public_key, message, &signature)
            .unwrap();
        assert_eq!(other.sign(&key.handle, message), Err(Error::KeyUnavailable));
        assert!(
            provider
                .verify(algorithm, &key.public_key, b"different", &signature)
                .is_err()
        );
        let mut bad_signature = signature.clone();
        bad_signature[0] ^= 1;
        assert!(
            provider
                .verify(algorithm, &key.public_key, message, &bad_signature)
                .is_err()
        );
        assert_eq!(
            provider.verify(
                algorithm,
                &key.public_key,
                message,
                &signature[..signature.len() - 1]
            ),
            Err(Error::InvalidLength)
        );
        provider.retire(&key.handle).unwrap();
        assert_eq!(
            provider.sign(&key.handle, message),
            Err(Error::KeyUnavailable)
        );
        assert_eq!(provider.retire(&key.handle), Err(Error::KeyUnavailable));
    }
}

#[test]
fn sha3_512_known_answer_abc() {
    // FIPS SHA3-512 example, also reproducible with Python hashlib.sha3_512.
    let expected = "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0";
    let actual = hash_parts(&[b"a", b"bc"])
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(actual, expected);
}
