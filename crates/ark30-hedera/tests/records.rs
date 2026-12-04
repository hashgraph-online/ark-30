//! Synthetic native metadata tests; never actual consensus evidence.
use ark30_chain::ExecutionStatus;
use ark30_hedera::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
fn record() -> Value {
    json!({"transaction_id":"0.0.2-1700000000-000000001","node":"0.0.3","name":"CONSENSUSSUBMITMESSAGE", "scheduled":false,"nonce":0,
        "parent_consensus_timestamp":null,"batch_key":null,"high_volume":false,
        "consensus_timestamp":"1700000001.000000001","valid_start_timestamp":"1700000000.000000001","valid_duration_seconds":"120",
        "max_fee":"100000000","charged_tx_fee":1000,"result":"SUCCESS","transaction_hash":STANDARD.encode([7;48]),"memo_base64":null,"bytes":null,
        "entity_id":"0.0.111","token_transfers":[],"nft_transfers":[],"assessed_custom_fees":[],"max_custom_fees":[]})
}
fn decode(record: Value) -> Result<Vec<MirrorTransaction>, Error> {
    parse_transactions(&serde_json::to_vec(&json!({"transactions":[record]})).unwrap())
}
#[test]
fn record_fields_are_strict_and_duplicate_native_retries_select_only_original_outcome() {
    let good = decode(record()).unwrap().remove(0);
    assert_eq!(good.transaction_id, "0.0.2@1700000000.1");
    assert_eq!(good.charged_fee, 1000);
    assert!(
        select_transaction(std::slice::from_ref(&good), &good.transaction_id)
            .unwrap()
            .is_some()
    );
    assert!(select_transaction(&[good.clone(), good.clone()], &good.transaction_id).is_err());
    let mut duplicate = good.clone();
    duplicate.status = ExecutionStatus::Failed("DUPLICATE_TRANSACTION".into());
    duplicate.time.seconds += 1;
    assert_eq!(
        select_transaction(&[duplicate.clone(), good.clone()], &good.transaction_id)
            .unwrap()
            .unwrap()
            .status,
        ExecutionStatus::Succeeded
    );
    assert!(
        select_transaction(&[duplicate.clone()], &good.transaction_id)
            .unwrap()
            .is_none()
    );
    duplicate.time = good.time;
    assert!(select_transaction(&[duplicate, good.clone()], &good.transaction_id).is_err());
    for (field, bad) in [
        ("transaction_id", json!("0.0.2-1700000000-1000000000")),
        (
            "transaction_id",
            json!("0.0.2-253402300799-9223372036854775807"),
        ),
        (
            "transaction_id",
            json!("0.0.2-9223372036854775807-999999999"),
        ),
        ("scheduled", json!(true)),
        ("nonce", json!(1)),
        ("node", json!("0.0.03")),
        ("max_fee", json!(1000)),
        ("max_fee", json!("0")),
        ("charged_tx_fee", json!(-1)),
        ("result", json!("success")),
        ("valid_duration_seconds", json!("121")),
        ("valid_start_timestamp", json!("1700000000.000000002")),
        ("transaction_hash", json!("YQ==")),
        ("batch_key", json!({"key":"ab"})),
        ("token_transfers", json!([{"account":"0.0.2","amount":1}])),
        ("nft_transfers", json!([{}])),
        ("assessed_custom_fees", json!([{}])),
        ("high_volume", json!(true)),
        ("parent_consensus_timestamp", json!("1700000001.000000000")),
    ] {
        let mut value = record();
        value[field] = bad;
        assert!(decode(value).is_err(), "{field}");
    }
    let raw = serde_json::to_string(&json!({"transactions":[record()]}))
        .unwrap()
        .replace("\"nonce\":0", "\"nonce\":0,\"nonce\":0");
    assert!(parse_transactions(raw.as_bytes()).is_err());
}
#[test]
fn topic_link_requires_exact_time_payer_topic_type_and_unique_success() {
    let cfg = HederaConfig::new(ConfigInput::local(
        "0.0.111".parse().unwrap(),
        "0.0.2".parse().unwrap(),
    ))
    .unwrap();
    let message = json!({"topic_id":"0.0.111","sequence_number":1,"consensus_timestamp":"1700000001.000000001",
        "payer_account_id":"0.0.2","message":"oA==","running_hash":STANDARD.encode([1;48]),"running_hash_version":3});
    let mut message = parse_topic_message(&serde_json::to_vec(&message).unwrap(), &cfg).unwrap();
    let record = decode(record()).unwrap().remove(0);
    assert_eq!(
        link_topic_transaction(&message, std::slice::from_ref(&record), &cfg)
            .unwrap()
            .transaction_id,
        record.transaction_id
    );
    for mutation in 0..5 {
        let mut bad = record.clone();
        match mutation {
            0 => bad.time.nanos += 1,
            1 => bad.payer = "0.0.4".parse().unwrap(),
            2 => bad.entity = Some("0.0.112".parse().unwrap()),
            3 => bad.kind = "CRYPTOTRANSFER".into(),
            4 => bad.status = ExecutionStatus::Failed("INVALID_TOPIC_ID".into()),
            _ => unreachable!(),
        }
        assert!(link_topic_transaction(&message, &[bad], &cfg).is_err());
    }
    assert!(link_topic_transaction(&message, &[record.clone(), record.clone()], &cfg).is_err());
    message.chunked = true;
    assert!(link_topic_transaction(&message, &[record], &cfg).is_err());
}
