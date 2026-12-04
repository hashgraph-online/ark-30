//! Genuine offline SDK/native signature bytes and PQ verification. Ledger
//! confirmations below are explicitly simulated, never real consensus evidence.
use ark30_chain::*;
use ark30_core::{ArkPolicy, IdentityState, VerificationContext, verify_authorization};
use ark30_crypto::RustCryptoProvider;
use ark30_hedera::*;
use ark30_keystore::{MemoryStore, MemoryWrappingKeys, WrappingKeyStore};
use ark30_wallet::simulation as support;
use ark30_wallet::{InitialTrust, RustCryptoFactory, Wallet};
use hiero_sdk::{AnyTransaction, PrivateKey};
use hiero_sdk_proto::{sdk, services};
use prost::Message;
use serde_json::Value;
use std::sync::Arc;
use support::{NOW, block_on, native};
fn config() -> HederaConfig {
    HederaConfig::new(ConfigInput::local(
        "0.0.111".parse().unwrap(),
        "0.0.2".parse().unwrap(),
    ))
    .unwrap()
}
fn body(prepared: &PreparedTransaction) -> services::TransactionBody {
    let list = sdk::TransactionList::decode(prepared.bytes()).unwrap();
    assert_eq!(list.transaction_list.len(), 1);
    let signed = services::SignedTransaction::decode(
        list.transaction_list[0].signed_transaction_bytes.as_slice(),
    )
    .unwrap();
    assert_eq!(signed.sig_map.unwrap().sig_pair.len(), 1);
    let body = services::TransactionBody::decode(signed.body_bytes.as_slice()).unwrap();
    assert_eq!(body.transaction_fee, 100_000_000);
    let duration = body.transaction_valid_duration.as_ref().unwrap().seconds;
    if prepared.kind() == TransactionKind::Transfer {
        assert!((30..=120).contains(&duration));
    } else {
        assert_eq!(duration, 120);
    }
    assert!(body.batch_key.is_none() && body.max_custom_fees.is_empty() && !body.high_volume);
    let id = body.transaction_id.as_ref().unwrap();
    assert!(!id.scheduled);
    assert_eq!(id.nonce, 0);
    assert_eq!(
        id.account_id.as_ref().unwrap().account,
        Some(services::account_id::Account::AccountNum(2))
    );
    assert_eq!(
        body.node_account_id.as_ref().unwrap().account,
        Some(services::account_id::Account::AccountNum(3))
    );
    let mut restored = AnyTransaction::from_bytes(prepared.bytes()).unwrap();
    restored.freeze().unwrap();
    assert_eq!(
        restored.get_transaction_id().unwrap().to_string(),
        prepared.plan().transaction_id()
    );
    assert_eq!(
        restored.get_transaction_hash().unwrap().0,
        *prepared.native_hash()
    );
    assert_eq!(restored.to_bytes().unwrap(), prepared.bytes());
    // Persist all authorization/transfer/result/profile fixtures through the
    // same public record decoder, including historical result publication.
    let directory = std::env::temp_dir().join(format!(
        "ark30-native-body-{}",
        ark30_crypto::random_array::<16>()
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&directory).unwrap();
    let store = LocalNativeStore::open(&directory).unwrap();
    store.put(prepared).unwrap();
    let saved = store.get(prepared.plan()).unwrap().unwrap();
    assert_eq!(saved.bytes(), prepared.bytes());
    assert_eq!(saved.kind(), prepared.kind());
    assert_eq!(saved.native_hash(), prepared.native_hash());
    std::fs::remove_dir_all(directory).unwrap();
    body
}
#[test]
fn execute_builder_binds_queried_anchor_exact_transfer_and_result_without_network_io() {
    let mut binding = native::binding();
    binding.chain_scope = config().scope().clone();
    let store = MemoryStore::new();
    let keys = MemoryWrappingKeys::new();
    let mut wallet = Wallet::create_wrapped(
        store,
        binding.clone(),
        keys.create(&binding.metadata.wallet_id).unwrap(),
        InitialTrust::RootBootstrap,
        Arc::new(RustCryptoFactory),
    )
    .unwrap();
    let chain =
        native::NativeChain::new(binding.chain_scope, wallet.status().unwrap().state.unwrap());
    wallet
        .prepare(native::request(ExecutionMode::Execute))
        .unwrap();
    wallet.sign_prepared(NOW).unwrap();
    let (verified, reference, simulation_plan) = chain.inner.install(&mut wallet);
    block_on(chain.anchor_authorization(&verified, &reference, &simulation_plan)).unwrap();
    let anchor = block_on(confirm_anchor(
        &chain,
        &verified,
        &reference,
        &simulation_plan,
    ))
    .unwrap()
    .unwrap();
    let key = PrivateKey::generate_ed25519();
    let sender = NativeTransactions::new(config(), key.clone());
    let hcs_plan = sender.prepare_anchor(&verified, NOW).unwrap();
    let hcs = sender
        .build_anchor(&verified, &reference, &hcs_plan, NOW)
        .unwrap();
    let services::transaction_body::Data::ConsensusSubmitMessage(message) =
        body(&hcs).data.unwrap()
    else {
        panic!("wrong native type")
    };
    assert_eq!(
        message.message,
        ArkReceiptV1::from_verified(&verified)
            .unwrap()
            .encode()
            .unwrap()
    );
    assert!(message.message.len() <= 1024 && message.chunk_info.is_none());
    assert_eq!(message.topic_id.unwrap().topic_num, 111);
    let plan = sender.prepare_transfer(&verified, &anchor, NOW).unwrap();
    assert_eq!(
        plan,
        sender
            .prepare_transfer(&verified, &anchor, NOW + 10)
            .unwrap()
    );
    let restored_sender = NativeTransactions::new(config(), key);
    assert_eq!(
        plan,
        restored_sender
            .prepare_transfer(&verified, &anchor, NOW + 20)
            .unwrap()
    );
    let transfer = sender
        .build_transfer(&verified, &anchor, &plan, NOW)
        .unwrap();
    assert_eq!(
        transfer.bytes(),
        restored_sender
            .build_transfer(&verified, &anchor, &plan, NOW)
            .unwrap()
            .bytes()
    );
    let native_body = body(&transfer);
    assert_eq!(
        native_body
            .transaction_valid_duration
            .as_ref()
            .unwrap()
            .seconds,
        120
    );
    assert_eq!(native_body.memo, "ARK simulated fixture");
    let services::transaction_body::Data::CryptoTransfer(operation) = native_body.data.unwrap()
    else {
        panic!("wrong native type")
    };
    assert!(operation.token_transfers.is_empty());
    let entries = operation.transfers.unwrap().account_amounts;
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .all(|e| !e.is_approval && e.hook_call.is_none())
    );
    let map = entries
        .into_iter()
        .map(|e| (e.account_id.unwrap().account.unwrap(), e.amount))
        .collect::<Vec<_>>();
    assert!(map.contains(&(services::account_id::Account::AccountNum(2), -100_000_000)));
    assert!(map.contains(&(services::account_id::Account::AccountNum(1234), 100_000_000)));
    let native_id: hiero_sdk::TransactionId = plan.transaction_id().parse().unwrap();
    let record = MirrorTransaction {
        transaction_id: plan.transaction_id().into(),
        payer: "0.0.2".parse().unwrap(),
        node: "0.0.3".parse().unwrap(),
        time: ConsensusTime {
            seconds: anchor.consensus_time().seconds,
            nanos: anchor.consensus_time().nanos + 1,
        },
        timestamp: "simulated record".into(),
        kind: "CRYPTOTRANSFER".into(),
        status: ExecutionStatus::Failed("INSUFFICIENT_ACCOUNT_BALANCE".into()),
        charged_fee: 1000,
        maximum_fee: 100_000_000,
        valid_start: ConsensusTime {
            seconds: native_id.valid_start.unix_timestamp(),
            nanos: native_id.valid_start.nanosecond(),
        },
        valid_duration: 120,
        native_hash: *transfer.native_hash(),
        memo: b"ARK simulated fixture".to_vec(),
        entity: None,
        raw_bytes: None,
    };
    let observed = sender.observe_transfer(&transfer, &record).unwrap();
    assert_eq!(observed.operation_bytes, verified.envelope().operation);
    assert_eq!(observed.status, record.status);
    let mut with_raw = record.clone();
    with_raw.raw_bytes = Some(transfer.bytes().to_vec());
    assert!(sender.observe_transfer(&transfer, &with_raw).is_ok());
    let mut single = record.clone();
    single.raw_bytes = Some(
        sdk::TransactionList::decode(transfer.bytes())
            .unwrap()
            .transaction_list[0]
            .encode_to_vec(),
    );
    assert!(sender.observe_transfer(&transfer, &single).is_ok());
    let mut hostile = record.clone();
    hostile.raw_bytes = Some(vec![0x0a, 0xff, 0xff, 0xff]);
    assert!(sender.observe_transfer(&transfer, &hostile).is_err());
    for mutation in 0..10 {
        let mut bad = record.clone();
        match mutation {
            0 => bad.native_hash[0] ^= 1,
            1 => bad.maximum_fee += 1,
            2 => bad.charged_fee = 100_000_001,
            3 => bad.memo.push(b'x'),
            4 => bad.node = "0.0.4".parse().unwrap(),
            5 => bad.payer = "0.0.4".parse().unwrap(),
            6 => {
                bad.time = ConsensusTime {
                    seconds: NOW + 1000,
                    nanos: 0,
                }
            }
            7 => bad.kind = "CONSENSUSSUBMITMESSAGE".into(),
            8 => bad.valid_duration = 119,
            9 => bad.raw_bytes = Some(hcs.bytes().to_vec()),
            _ => unreachable!(),
        }
        assert!(
            sender.observe_transfer(&transfer, &bad).is_err(),
            "mutation {mutation}"
        );
    }
    let ecdsa = NativeTransactions::new(config(), PrivateKey::generate_ecdsa());
    let once = ecdsa
        .build_transfer(&verified, &anchor, &plan, NOW)
        .unwrap();
    assert_eq!(
        once.bytes(),
        ecdsa
            .build_transfer(&verified, &anchor, &plan, NOW)
            .unwrap()
            .bytes()
    );
    body(&once);
    assert!(sender.check_prepared(&transfer, NOW).is_ok());
    assert!(sender.check_prepared(&transfer, NOW + 121).is_err());
    assert!(sender.check_prepared(&hcs, NOW + 601).is_err());
    let other = NativeTransactions::new(config(), PrivateKey::generate_ed25519());
    assert!(matches!(
        other.check_prepared(&transfer, NOW),
        Err(ark30_hedera::Error::BindingMismatch)
    ));
    assert!(
        sender
            .build_transfer(&verified, &anchor, &hcs_plan, NOW)
            .is_err()
    );
    let simulation_native = block_on(chain.prepare_execution(&verified, &anchor)).unwrap();
    block_on(chain.execute_operation(&verified, &anchor, &simulation_native)).unwrap();
    let execution = block_on(confirm_execution(
        &chain,
        &verified,
        &anchor,
        &simulation_native,
    ))
    .unwrap()
    .unwrap();
    let result_plan = sender.prepare_result(&execution, NOW + 1000).unwrap();
    let result = sender
        .build_result(&execution, &result_plan, NOW + 1000)
        .unwrap();
    let services::transaction_body::Data::ConsensusSubmitMessage(message) =
        body(&result).data.unwrap()
    else {
        panic!("wrong native type")
    };
    assert_eq!(message.message, execution.receipt().encode().unwrap());
    assert!(message.chunk_info.is_none());
}
#[test]
fn native_validity_cannot_extend_signed_expiry_and_too_short_windows_never_build() {
    for lifetime in [45, 20] {
        let mut binding = native::binding();
        binding.chain_scope = config().scope().clone();
        let keys = MemoryWrappingKeys::new();
        let mut wallet = Wallet::create_wrapped(
            MemoryStore::new(),
            binding.clone(),
            keys.create(&binding.metadata.wallet_id).unwrap(),
            InitialTrust::RootBootstrap,
            Arc::new(RustCryptoFactory),
        )
        .unwrap();
        let chain =
            native::NativeChain::new(binding.chain_scope, wallet.status().unwrap().state.unwrap());
        let mut request = native::request(ExecutionMode::Execute);
        request.expires_at = NOW + lifetime;
        wallet.prepare(request).unwrap();
        wallet.sign_prepared(NOW).unwrap();
        let (verified, reference, simulation) = chain.inner.install(&mut wallet);
        block_on(chain.anchor_authorization(&verified, &reference, &simulation)).unwrap();
        let anchor = block_on(confirm_anchor(&chain, &verified, &reference, &simulation))
            .unwrap()
            .unwrap();
        let sender = NativeTransactions::new(config(), PrivateKey::generate_ed25519());
        let plan = sender.prepare_transfer(&verified, &anchor, NOW).unwrap();
        let prepared = sender.build_transfer(&verified, &anchor, &plan, NOW);
        if lifetime == 20 {
            assert!(prepared.is_err());
            continue;
        }
        let prepared = prepared.unwrap();
        let body = body(&prepared);
        let start = body
            .transaction_id
            .unwrap()
            .transaction_valid_start
            .unwrap();
        let duration = body.transaction_valid_duration.unwrap().seconds;
        assert_eq!(duration, 46);
        assert_eq!(start.seconds + duration, verified.envelope().expires_at);
        assert!((0..1_000_000_000).contains(&start.nanos));
        assert_eq!(
            prepared.bytes(),
            sender
                .build_transfer(&verified, &anchor, &plan, NOW + 20)
                .unwrap()
                .bytes()
        );
    }
}
fn unhex(text: &str) -> Vec<u8> {
    text.trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value.as_str().unwrap()).try_into().unwrap()
}
fn state(value: &Value) -> IdentityState {
    IdentityState {
        identity_id: value["identity_id"].as_str().unwrap().into(),
        policy_id: fixed(&value["policy_id"]),
        current_epoch: value["current_epoch"].as_u64().unwrap(),
        next_sequence: value["next_sequence"].as_u64().unwrap(),
        current_commitment: fixed(&value["current_commitment"]),
        recovery_epoch: value["recovery_epoch"].as_u64().unwrap(),
    }
}
#[test]
fn all_three_pq_profiles_anchor_only_compact_receipts_with_generated_native_test_key() {
    let manifest: Value = serde_json::from_str(include_str!(
        "../../../vectors/ark30/signed-v1/manifest.json"
    ))
    .unwrap();
    let sender = NativeTransactions::new(config(), PrivateKey::generate_ed25519());
    let mut count = 0;
    for case in manifest["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["expected"] == "valid")
    {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/ark30/signed-v1")
            .join(case["file"].as_str().unwrap());
        let artifact =
            AuthorizationArtifact::decode(&unhex(&std::fs::read_to_string(file).unwrap())).unwrap();
        let policy =
            ArkPolicy::decode(&unhex(case["trusted_policy_hex"].as_str().unwrap())).unwrap();
        let now = case["now"].as_i64().unwrap();
        let verified = verify_authorization(
            &RustCryptoProvider::new(),
            &policy,
            &state(&case["trusted_state"]),
            artifact.signed(),
            VerificationContext::new(now, case["expected_purpose"].as_str().unwrap()),
        )
        .unwrap();
        let reference = artifact
            .reference(&verified, "archive:public-test-fixtures")
            .unwrap();
        for malformed in [
            "0.0.2@253402300799.9223372036854775807",
            "0.0.2@9223372036854775807.0",
            "0.0.2@1.1000000000",
            "0.0.2@1.01",
            "0.0.2@1.1?scheduled",
            "0.0.2@1.1/1",
        ] {
            let malformed = SubmissionPlan::new(config().scope().clone(), malformed).unwrap();
            assert!(
                sender
                    .build_anchor(&verified, &reference, &malformed, now)
                    .is_err()
            );
        }
        let plan = sender.prepare_anchor(&verified, now).unwrap();
        let prepared = sender
            .build_anchor(&verified, &reference, &plan, now)
            .unwrap();
        let services::transaction_body::Data::ConsensusSubmitMessage(message) =
            body(&prepared).data.unwrap()
        else {
            panic!("wrong native type")
        };
        assert_eq!(message.message, artifact.receipt().encode().unwrap());
        assert!(message.message.len() <= 1024 && message.chunk_info.is_none());
        count += 1;
    }
    assert_eq!(count, 5);
}
