//! Explicit free receipt diagnostic for the task-owned loopback node. No key,
//! paid query, transaction submission or replacement identity is used.
use hiero_sdk::{AccountBalanceQuery, Client, TransactionId, TransactionReceiptQuery};
use std::{collections::HashMap, time::Duration};

fn classification(error: &hiero_sdk::Error) -> String {
    match error {
        hiero_sdk::Error::TimedOut(inner) => format!("timeout: {}", classification(inner)),
        hiero_sdk::Error::GrpcStatus(status) => format!("grpc: {:?}", status.code()),
        hiero_sdk::Error::QueryPreCheckStatus { status, .. }
        | hiero_sdk::Error::QueryNoPaymentPreCheckStatus { status }
        | hiero_sdk::Error::TransactionPreCheckStatus { status, .. } => {
            format!("precheck: {status:?}")
        }
        // SDK errors may contain caller input. Emit only a fixed class.
        _ => "other SDK error (details withheld)".into(),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = std::env::args()
        .nth(1)
        .ok_or("explicit original ID required")?;
    let id: TransactionId = input.parse()?;
    if id.to_string() != input || id.account_id.to_string() != "0.0.2" {
        return Err("requires original canonical local development payer ID".into());
    }
    let client = Client::for_network(HashMap::from([(
        "127.0.0.1:35211".into(),
        "0.0.3".parse()?,
    )]))?;
    client.set_max_attempts(1);
    match AccountBalanceQuery::new()
        .account_id("0.0.2".parse::<hiero_sdk::AccountId>()?)
        .execute_with_timeout(&client, Duration::from_secs(10))
        .await
    {
        Ok(balance) => println!(
            "free local payer balance: {} tinybars",
            balance.hbars.to_tinybars()
        ),
        Err(error) => println!("free local balance diagnostic: {}", classification(&error)),
    }
    let result = TransactionReceiptQuery::new()
        .transaction_id(id)
        .validate_status(false)
        .execute_with_timeout(&client, Duration::from_secs(10))
        .await;
    match result {
        Ok(receipt) => println!(
            "original receipt status: {:?}; topic: {:?}",
            receipt.status, receipt.topic_id
        ),
        Err(error) => {
            println!("original receipt diagnostic: {}", classification(&error));
            std::process::exit(1);
        }
    }
    Ok(())
}
