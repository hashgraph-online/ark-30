//! Sign two HCS transactions with fresh Protected ARK authorizations.
//! Run offline by default, or use `--testnet` for submission and mirror confirmation.
mod authorization;
mod testnet;

use base64::{Engine, engine::general_purpose::STANDARD};
use hiero_sdk::{
    AccountId, AnyTransaction, Hbar, PrivateKey, PublicKey, TopicId, TopicMessageSubmitTransaction,
    TransactionId,
};
use hiero_sdk_proto::services;
use prost::Message;
use serde_json::json;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const NODE: AccountId = AccountId::new(0, 0, 3);

// Restore only the public signed bytes. This also gives HAPI an envelope with
// a single signed_transaction_bytes field and no deprecated outer signatures.
fn from_signed(bytes: Vec<u8>) -> hiero_sdk::Result<AnyTransaction> {
    AnyTransaction::from_bytes(
        &services::Transaction {
            signed_transaction_bytes: bytes,
            ..Default::default()
        }
        .encode_to_vec(),
    )
}

fn checked_transaction(
    topic: TopicId,
    id: TransactionId,
    message: &[u8; 64],
    payer: &PrivateKey,
    signer: &PrivateKey,
    wrong_key: PublicKey,
) -> Result<AnyTransaction> {
    let mut tx = TopicMessageSubmitTransaction::new();
    tx.transaction_id(id)
        .node_account_ids([NODE])
        .topic_id(topic)
        .message(message.to_vec())
        .max_chunks(1)
        .max_transaction_fee(Hbar::new(1))
        .freeze()?
        .sign(payer.clone())
        .sign(signer.clone());

    let signed_bytes = tx.to_signed_transaction_bytes()?;
    let mut original = from_signed(signed_bytes.clone())?;
    // Verify after deserialization so the SDK checks the wire signatures
    // without access to the signing callbacks used to build the transaction.
    let public_key = signer.public_key();
    public_key.verify_transaction(&mut original)?;
    payer.public_key().verify_transaction(&mut original)?;
    if !matches!(
        wrong_key.verify_transaction(&mut original),
        Err(hiero_sdk::Error::SignatureVerify(_))
    ) {
        return Err("expected the different public key to fail verification".into());
    }

    // Keep both original signatures and change one byte of the valid HCS body.
    let mut signed = services::SignedTransaction::decode(signed_bytes.as_slice())?;
    let mut body = services::TransactionBody::decode(signed.body_bytes.as_slice())?;
    let Some(services::transaction_body::Data::ConsensusSubmitMessage(submit)) = &mut body.data
    else {
        return Err("expected an HCS message".into());
    };
    if submit.message != message || original.get_transaction_id() != Some(id) {
        return Err("signed transaction differs from the intended ID or message".into());
    }
    submit.message[0] ^= 1;
    signed.body_bytes = body.encode_to_vec();
    let mut altered = from_signed(signed.encode_to_vec())?;
    if !matches!(
        public_key.verify_transaction(&mut altered),
        Err(hiero_sdk::Error::SignatureVerify(_))
    ) {
        return Err("expected the altered transaction to fail verification".into());
    }
    Ok(original)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let signers = [PrivateKey::generate_ed25519(), PrivateKey::generate_ecdsa()];
    let (payer, payer_key, topic, testnet) = match args.as_slice() {
        [] => (
            AccountId::new(0, 0, 1001),
            PrivateKey::generate_ed25519(),
            TopicId::new(0, 0, 42),
            None,
        ),
        [flag] if flag == "--testnet" => {
            let (payer, payer_key) = testnet::operator()?;
            let network = testnet::Testnet::new(payer)?;
            let topic = network
                .create_topic(
                    payer,
                    &payer_key,
                    signers.each_ref().map(PrivateKey::public_key),
                )
                .await?;
            (payer, payer_key, topic, Some(network))
        }
        _ => return Err("usage: native_signers [--testnet]".into()),
    };
    let network = if testnet.is_some() {
        "hedera:testnet"
    } else {
        "example:offline"
    };
    for signer in signers {
        let key = signer.public_key();
        let (algorithm, wrong_key) = if key.is_ed25519() {
            ("Ed25519", PrivateKey::generate_ed25519())
        } else {
            ("ECDSA-secp256k1", PrivateKey::generate_ecdsa())
        };
        let id = TransactionId::generate(payer);
        let message = authorization::message(network, topic, id, key)?;
        let mut tx = checked_transaction(
            topic,
            id,
            &message,
            &payer_key,
            &signer,
            wrong_key.public_key(),
        )?;
        let mut report = json!({
            "network": network, "signer": algorithm, "submit_public_key": key.to_string_der(),
            "ark_profile": "Protected", "topic_id": topic.to_string(), "transaction_id": id.to_string(),
            "message_base64": STANDARD.encode(message), "native_hash_base64": STANDARD.encode(tx.get_transaction_hash()?.0),
            "altered_transaction_rejected": true, "mismatched_key_rejected": true, "mirror": null
        });
        if let Some(testnet) = &testnet {
            eprintln!(
                "Submitting {algorithm} transaction {id} with message {}",
                STANDARD.encode(message)
            );
            let (record, observed) = testnet.confirm(&mut tx, topic, &message).await?;
            report["mirror"] = json!({
                "origin": testnet::MIRROR, "transaction_id": record.transaction_id,
                "consensus_timestamp": observed.timestamp, "sequence_number": observed.sequence,
                "message_base64": STANDARD.encode(observed.payload),
            });
        }
        println!("{report}");
    }
    Ok(())
}
