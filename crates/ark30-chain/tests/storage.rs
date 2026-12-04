//! Real public-file storage with real PQ signatures; no network simulation here.
#![cfg(unix)]
use ark30_chain::{
    ArtifactPersistStep as Step, ArtifactStore, AuthorizationArtifact, Error, LocalArtifactStore,
};
use ark30_core::{
    ArkPolicy, AuthorizationEnvelope, IdentityState, PolicyManifest, Profile, PublicKeyBundle,
    PublicKeyEntry, SignatureBundle, SignatureEntry, SignedAuthorization, VerificationContext,
    VerifiedAuthorization, commitment_v1, verify_authorization,
};
use ark30_crypto::{RustCryptoProvider, SignatureProvider};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf, sync::Arc};

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let suffix: String = ark30_crypto::random_array::<16>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let path = std::env::temp_dir().join(format!("ark30-artifact-test-{suffix}"));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn fixture() -> (VerifiedAuthorization, AuthorizationArtifact) {
    let crypto = RustCryptoProvider::new();
    let policy = ArkPolicy::new(PolicyManifest {
        profile: Profile::Standard,
        domain: "artifact.test".into(),
        network_id: "local".into(),
        identity_id: "ark:public-fixture".into(),
        allowed_purposes: vec!["audit".into()],
        root_authority: [9; 64],
        max_lifetime_secs: 600,
    })
    .unwrap();
    let key = crypto.generate(Profile::Standard.algorithms()[0]).unwrap();
    let public_keys = PublicKeyBundle {
        entries: vec![PublicKeyEntry {
            algorithm: key.handle.algorithm(),
            public_key: key.public_key,
        }],
    };
    let salt = ark30_crypto::random_array::<32>().unwrap();
    let current = commitment_v1(&public_keys, &salt, 0, policy.policy_id()).unwrap();
    let state = IdentityState {
        identity_id: policy.manifest().identity_id.clone(),
        policy_id: *policy.policy_id(),
        current_epoch: 0,
        next_sequence: 0,
        current_commitment: current,
        recovery_epoch: 0,
    };
    let envelope = AuthorizationEnvelope {
        protocol_version: 1,
        domain: policy.manifest().domain.clone(),
        network_id: "local".into(),
        purpose: "audit".into(),
        identity_id: state.identity_id.clone(),
        policy_id: state.policy_id,
        key_epoch: 0,
        sequence_number: 0,
        nonce: ark30_crypto::random_array::<32>().unwrap(),
        issued_at: 1_700_000_000,
        expires_at: 1_700_000_600,
        operation: vec![0xa0],
        operation_context: vec![],
        current_key_commitment: current,
        next_key_commitment: [8; 64],
        mandatory_algorithms: Profile::Standard.algorithms().to_vec(),
        recovery_epoch: 0,
    };
    let signature = crypto
        .sign(&key.handle, &envelope.signing_message().unwrap())
        .unwrap();
    let signed = SignedAuthorization {
        envelope_bytes: envelope.encode().unwrap(),
        public_keys,
        commitment_salt: salt,
        signatures: SignatureBundle {
            entries: vec![SignatureEntry {
                algorithm: key.handle.algorithm(),
                signature,
            }],
        },
    };
    let verified = verify_authorization(
        &crypto,
        &policy,
        &state,
        &signed,
        VerificationContext::new(envelope.issued_at, "audit"),
    )
    .unwrap();
    let artifact = AuthorizationArtifact::new(policy, signed, &verified).unwrap();
    (verified, artifact)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn artifact_path(store: &LocalArtifactStore, bytes: &[u8]) -> PathBuf {
    store
        .directory()
        .join(format!("{}.cbor", hex(&ark30_crypto::hash_parts(&[bytes]))))
}
fn index_path(store: &LocalArtifactStore, artifact: &AuthorizationArtifact) -> PathBuf {
    store.directory().join(format!(
        "{}.ref",
        hex(&ark30_crypto::hash_parts(&[&artifact
            .receipt()
            .encode()
            .unwrap()]))
    ))
}

#[test]
fn imported_public_artifacts_survive_all_durability_failures_and_concurrent_retries() {
    let (verified, artifact) = fixture();
    let bytes = artifact.encode().unwrap();
    for step in [
        Step::BeforeArtifactWrite,
        Step::AfterArtifactWrite,
        Step::AfterArtifactSync,
        Step::AfterArtifactInstall,
        Step::AfterArtifactDirectorySync,
        Step::BeforeIndexWrite,
        Step::AfterIndexWrite,
        Step::AfterIndexSync,
        Step::AfterIndexInstall,
        Step::AfterIndexDirectorySync,
    ] {
        let directory = Directory::new();
        let store = LocalArtifactStore::open(&directory.0).unwrap();
        assert!(
            store
                .import_receipt_artifact_with_fault(artifact.receipt(), &bytes, &mut |at| at
                    == step)
                .is_err()
        );
        if matches!(
            step,
            Step::AfterIndexInstall | Step::AfterIndexDirectorySync
        ) {
            assert_eq!(
                store
                    .resolve_receipt(artifact.receipt())
                    .unwrap()
                    .encode()
                    .unwrap(),
                bytes
            );
        } else {
            assert!(store.resolve_receipt(artifact.receipt()).is_err());
        }
        let reopened = Arc::new(LocalArtifactStore::open(&directory.0).unwrap());
        std::thread::scope(|scope| {
            let handles = (0..8)
                .map(|_| {
                    let store = reopened.clone();
                    let bytes = &bytes;
                    let receipt = artifact.receipt();
                    scope.spawn(move || store.import_receipt_artifact(receipt, bytes))
                })
                .collect::<Vec<_>>();
            for handle in handles {
                handle.join().unwrap().unwrap();
            }
        });
        let reference = artifact
            .reference(
                &verified,
                &format!(
                    "ark30:local:sha3-512:{}",
                    hex(&ark30_crypto::hash_parts(&[&bytes]))
                ),
            )
            .unwrap();
        assert_eq!(reopened.fetch(&verified, &reference).unwrap(), bytes);
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
        let (_, wrong) = fixture();
        assert!(
            reopened
                .import_receipt_artifact(wrong.receipt(), &bytes)
                .is_err()
        );
        assert_eq!(reopened.fetch(&verified, &reference).unwrap(), bytes);
    }
}

#[test]
fn structurally_linked_public_cache_does_not_authorize_an_invalid_signature() {
    let directory = Directory::new();
    let store = LocalArtifactStore::open(&directory.0).unwrap();
    let (verified, artifact) = fixture();
    let mut signed = artifact.signed().clone();
    signed.signatures.entries[0].signature[0] ^= 1;
    let mut receipt = artifact.receipt().clone();
    receipt.signature_bundle_hash =
        ark30_crypto::hash_parts(&[&signed.signatures.encode().unwrap()]);
    let bytes = ark30_codec::encode(&ark30_codec::Value::Map(vec![
        (1, ark30_codec::Value::Unsigned(1)),
        (
            2,
            ark30_codec::Value::Bytes(artifact.policy().encode().unwrap()),
        ),
        (3, ark30_codec::Value::Bytes(signed.encode().unwrap())),
        (4, ark30_codec::Value::Bytes(receipt.encode().unwrap())),
    ]))
    .unwrap();
    store.import_receipt_artifact(&receipt, &bytes).unwrap();
    let public = store.resolve_receipt(&receipt).unwrap();
    let env = verified.envelope();
    let state = IdentityState {
        identity_id: env.identity_id.clone(),
        policy_id: env.policy_id,
        current_epoch: env.key_epoch,
        next_sequence: env.sequence_number,
        current_commitment: env.current_key_commitment,
        recovery_epoch: env.recovery_epoch,
    };
    assert!(
        verify_authorization(
            &RustCryptoProvider::new(),
            artifact.policy(),
            &state,
            public.signed(),
            VerificationContext::new(env.issued_at, &env.purpose)
        )
        .is_err()
    );
    let original = artifact
        .reference(
            &verified,
            &format!(
                "ark30:local:sha3-512:{}",
                hex(&ark30_crypto::hash_parts(&[&bytes]))
            ),
        )
        .unwrap();
    assert!(original.verify_bytes(&verified, &bytes).is_err());
}

#[test]
fn concurrent_publication_is_immutable_durable_and_resolvable_after_reopen() {
    let directory = Directory::new();
    let (verified, artifact) = fixture();
    let expected = artifact.encode().unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let references: Vec<_> = std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for _ in 0..8 {
            let store = LocalArtifactStore::open(&directory.0).unwrap();
            let barrier = barrier.clone();
            let verified = &verified;
            let artifact = &artifact;
            workers.push(scope.spawn(move || {
                barrier.wait();
                store.publish(verified, artifact).unwrap()
            }));
        }
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect()
    });
    assert!(
        references
            .iter()
            .all(|reference| reference == &references[0])
    );
    let store = LocalArtifactStore::open(&directory.0).unwrap();
    assert_eq!(store.fetch(&verified, &references[0]).unwrap(), expected);
    assert_eq!(
        store
            .resolve_receipt(artifact.receipt())
            .unwrap()
            .encode()
            .unwrap(),
        expected
    );
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
    assert_eq!(store.publish(&verified, &artifact).unwrap(), references[0]);
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
    let foreign = artifact
        .reference(&verified, "/private/tmp/../../untrusted-path")
        .unwrap();
    assert!(matches!(
        store.fetch(&verified, &foreign),
        Err(Error::BindingMismatch)
    ));
}

#[test]
fn every_publication_failure_retries_without_a_dangling_visible_index() {
    let (verified, artifact) = fixture();
    let expected = artifact.encode().unwrap();
    for step in [
        Step::BeforeArtifactWrite,
        Step::AfterArtifactWrite,
        Step::AfterArtifactSync,
        Step::AfterArtifactInstall,
        Step::AfterArtifactDirectorySync,
        Step::BeforeIndexWrite,
        Step::AfterIndexWrite,
        Step::AfterIndexSync,
        Step::AfterIndexInstall,
        Step::AfterIndexDirectorySync,
    ] {
        let directory = Directory::new();
        let store = LocalArtifactStore::open(&directory.0).unwrap();
        let error = store
            .publish_with_fault(&verified, &artifact, &mut |observed| observed == step)
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Storage | Error::PublicationUncertain
        ));
        if matches!(
            step,
            Step::AfterIndexInstall | Step::AfterIndexDirectorySync
        ) {
            assert_eq!(
                store
                    .resolve_receipt(artifact.receipt())
                    .unwrap()
                    .encode()
                    .unwrap(),
                expected
            );
        } else {
            assert!(matches!(
                store.resolve_receipt(artifact.receipt()),
                Err(Error::NotFound)
            ));
        }
        drop(store);
        let reopened = LocalArtifactStore::open(&directory.0).unwrap();
        let reference = reopened.publish(&verified, &artifact).unwrap();
        assert_eq!(reopened.fetch(&verified, &reference).unwrap(), expected);
        assert_eq!(
            reopened
                .resolve_receipt(artifact.receipt())
                .unwrap()
                .encode()
                .unwrap(),
            expected
        );
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
    }
}

#[test]
fn altered_oversized_symlink_and_wrong_receipt_records_fail_closed_without_overwrite() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (verified, artifact) = fixture();
    let bytes = artifact.encode().unwrap();
    let directory = Directory::new();
    let store = LocalArtifactStore::open(&directory.0).unwrap();
    let reference = store.publish(&verified, &artifact).unwrap();
    let path = artifact_path(&store, &bytes);
    let original_index = fs::read(index_path(&store, &artifact)).unwrap();
    let mut altered = bytes.clone();
    let middle = altered.len() / 2;
    altered[middle] ^= 1;
    fs::write(&path, &altered).unwrap();
    assert!(matches!(
        store.fetch(&verified, &reference),
        Err(Error::BindingMismatch)
    ));
    assert!(store.resolve_receipt(artifact.receipt()).is_err());
    assert!(store.publish(&verified, &artifact).is_err());
    assert_eq!(fs::read(&path).unwrap(), altered);
    fs::write(&path, &bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(matches!(
        store.fetch(&verified, &reference),
        Err(Error::UnsafePath)
    ));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&path).unwrap();
    let unrelated = directory.0.join("unrelated-public-fixture");
    fs::write(&unrelated, &bytes).unwrap();
    symlink(&unrelated, &path).unwrap();
    assert!(matches!(
        store.fetch(&verified, &reference),
        Err(Error::UnsafePath)
    ));
    assert!(store.publish(&verified, &artifact).is_err());
    assert_eq!(fs::read(&unrelated).unwrap(), bytes);
    fs::remove_file(&path).unwrap();
    fs::write(&path, vec![0; ark30_codec::MAX_INPUT + 1]).unwrap();
    assert!(matches!(
        store.fetch(&verified, &reference),
        Err(Error::Limit)
    ));
    fs::write(&path, &bytes).unwrap();
    let index = index_path(&store, &artifact);
    for malformed in [vec![0; 63], vec![0; 65], vec![0; 64]] {
        fs::write(&index, &malformed).unwrap();
        assert!(store.resolve_receipt(artifact.receipt()).is_err());
        assert!(store.publish(&verified, &artifact).is_err());
        assert_eq!(fs::read(&index).unwrap(), malformed);
    }
    fs::write(&index, &original_index).unwrap();
    let mut other = artifact.receipt().clone();
    other.sequence_number += 1;
    fs::write(index_path_for_receipt(&store, &other), &original_index).unwrap();
    assert!(matches!(
        store.resolve_receipt(&other),
        Err(Error::BindingMismatch)
    ));
}
fn index_path_for_receipt(
    store: &LocalArtifactStore,
    receipt: &ark30_chain::ArkReceiptV1,
) -> PathBuf {
    store.directory().join(format!(
        "{}.ref",
        hex(&ark30_crypto::hash_parts(&[&receipt.encode().unwrap()]))
    ))
}

#[test]
fn replacing_root_directory_invalidates_an_open_store() {
    use std::os::unix::fs::PermissionsExt;
    let directory = Directory::new();
    let child = directory.0.join("store");
    fs::DirBuilder::new().mode(0o700).create(&child).unwrap();
    let store = LocalArtifactStore::open(&child).unwrap();
    let (verified, artifact) = fixture();
    fs::rename(&child, directory.0.join("old-store")).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&child).unwrap();
    assert!(matches!(
        store.publish(&verified, &artifact),
        Err(Error::UnsafePath)
    ));
    fs::set_permissions(&child, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        LocalArtifactStore::open(&child),
        Err(Error::UnsafePath)
    ));
}
