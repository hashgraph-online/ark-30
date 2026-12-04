//! Public native persistence using real SDK signatures and public archived ARK
//! inputs. No native ledger, user credentials or custody secrets are accessed.
use ark30_chain::{AuthorizationArtifact, PublicPersistStep, SubmissionPlan};
use ark30_codec::Value;
use ark30_core::{ArkPolicy, IdentityState, VerificationContext, verify_authorization};
use ark30_crypto::RustCryptoProvider;
use ark30_hedera::*;
use serde_json::Value as Json;
use std::{path::PathBuf, sync::Arc};
const NOW: i64 = 1_700_000_000;
fn unhex(text: &str) -> Vec<u8> {
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(value: &Json) -> [u8; N] {
    unhex(value.as_str().unwrap()).try_into().unwrap()
}
fn state(v: &Json) -> IdentityState {
    IdentityState {
        identity_id: v["identity_id"].as_str().unwrap().into(),
        policy_id: fixed(&v["policy_id"]),
        current_epoch: v["current_epoch"].as_u64().unwrap(),
        next_sequence: v["next_sequence"].as_u64().unwrap(),
        current_commitment: fixed(&v["current_commitment"]),
        recovery_epoch: v["recovery_epoch"].as_u64().unwrap(),
    }
}
fn build(key: hiero_sdk::PrivateKey, plan: Option<&SubmissionPlan>) -> PreparedTransaction {
    let manifest: Json = serde_json::from_str(include_str!(
        "../../../vectors/ark30/signed-v1/manifest.json"
    ))
    .unwrap();
    let case = manifest["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "root-audit")
        .unwrap();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/ark30/signed-v1")
        .join(case["file"].as_str().unwrap());
    let artifact =
        AuthorizationArtifact::decode(&unhex(&std::fs::read_to_string(path).unwrap())).unwrap();
    let policy = ArkPolicy::decode(&unhex(case["trusted_policy_hex"].as_str().unwrap())).unwrap();
    let token = verify_authorization(
        &RustCryptoProvider::new(),
        &policy,
        &state(&case["trusted_state"]),
        artifact.signed(),
        VerificationContext::new(NOW, "audit"),
    )
    .unwrap();
    let reference = artifact.reference(&token, "fixture:public").unwrap();
    let config = HederaConfig::new(ConfigInput::local(
        "0.0.111".parse().unwrap(),
        "0.0.2".parse().unwrap(),
    ))
    .unwrap();
    let native = NativeTransactions::new(config, key);
    let selected = plan
        .cloned()
        .unwrap_or_else(|| native.prepare_anchor(&token, NOW).unwrap());
    native
        .build_anchor(&token, &reference, &selected, NOW)
        .unwrap()
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ark30-public-native-{}",
            ark30_crypto::random_array::<16>()
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
#[test]
fn native_records_roundtrip_concurrently_and_same_identity_never_replaces_other_bytes() {
    let directory = Scratch::new();
    let prepared = Arc::new(build(hiero_sdk::PrivateKey::generate_ed25519(), None));
    let store = Arc::new(LocalNativeStore::open(&directory.0).unwrap());
    assert!(store.get(prepared.plan()).unwrap().is_none());
    std::thread::scope(|scope| {
        let handles = (0..8)
            .map(|_| {
                let store = store.clone();
                let prepared = prepared.clone();
                scope.spawn(move || store.put(&prepared))
            })
            .collect::<Vec<_>>();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
    });
    let saved = store.get(prepared.plan()).unwrap().unwrap();
    assert_eq!(saved.plan(), prepared.plan());
    assert_eq!(saved.native_hash(), prepared.native_hash());
    assert_eq!(saved.bytes(), prepared.bytes());
    assert_eq!(saved.kind(), prepared.kind());
    assert_eq!(
        SavedNativeTransaction::decode(&saved.encode().unwrap())
            .unwrap()
            .bytes(),
        prepared.bytes()
    );
    let different = build(
        hiero_sdk::PrivateKey::generate_ecdsa(),
        Some(prepared.plan()),
    );
    assert!(store.put(&different).is_err());
    assert_eq!(
        store.get(prepared.plan()).unwrap().unwrap().bytes(),
        prepared.bytes()
    );
    for (field, replacement) in [
        (0, Value::Unsigned(2)),
        (1, Value::Unsigned(2)),
        (4, Value::Text("0.0.2@1700000000.0".into())),
        (5, Value::Bytes(vec![0; 17000])),
        (6, Value::Bytes(vec![0; 48])),
        (8, Value::Array(vec![])),
    ] {
        let Value::Map(mut value) = ark30_codec::decode(&saved.encode().unwrap()).unwrap() else {
            panic!("map")
        };
        value[field].1 = replacement;
        assert!(
            SavedNativeTransaction::decode(&ark30_codec::encode(&Value::Map(value)).unwrap())
                .is_err()
        );
    }
    for cut in [0, 1, 32, saved.encode().unwrap().len() - 1] {
        assert!(SavedNativeTransaction::decode(&saved.encode().unwrap()[..cut]).is_err());
    }
    let mut trailing = saved.encode().unwrap();
    trailing.push(0);
    assert!(SavedNativeTransaction::decode(&trailing).is_err());
    let file = std::fs::read_dir(&directory.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "public"))
        .unwrap();
    let original = std::fs::read(&file).unwrap();
    let Value::Map(mut fields) = ark30_codec::decode(&original).unwrap() else {
        panic!("map")
    };
    fields[6].1 = Value::Bytes(vec![0; 48]);
    let corrupted = ark30_codec::encode(&Value::Map(fields)).unwrap();
    std::fs::write(&file, &corrupted).unwrap();
    assert!(store.get(prepared.plan()).is_err());
    assert!(store.put(&prepared).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), corrupted);
}
#[test]
fn all_native_record_durability_failures_reopen_and_retry_only_exact_original_bytes() {
    let prepared = build(hiero_sdk::PrivateKey::generate_ed25519(), None);
    for (index, step) in [
        PublicPersistStep::BeforeWrite,
        PublicPersistStep::AfterWrite,
        PublicPersistStep::AfterFileSync,
        PublicPersistStep::AfterInstall,
        PublicPersistStep::AfterDirectorySync,
    ]
    .into_iter()
    .enumerate()
    {
        let directory = Scratch::new();
        let store = LocalNativeStore::open(&directory.0).unwrap();
        assert!(
            store
                .put_with_fault(&prepared, &mut |at| at == step)
                .is_err()
        );
        let reopened = LocalNativeStore::open(&directory.0).unwrap();
        assert_eq!(reopened.get(prepared.plan()).unwrap().is_some(), index >= 3);
        reopened.put(&prepared).unwrap();
        assert_eq!(
            reopened.get(prepared.plan()).unwrap().unwrap().bytes(),
            prepared.bytes()
        );
    }
}
