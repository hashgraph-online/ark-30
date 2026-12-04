//! Runnable local headless alpha proof. It never accesses a network or real funds.
use ark30_alpha::*;
use std::sync::Arc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = AlphaConfig::default();
    let metadata = config.metadata()?;
    let archive: Arc<dyn ProofStore> = Arc::new(MemoryProofStore::new());
    // An embedding host supplies its password without placing it in a command,
    // public response or transcript. This fixed password is example-only.
    let password = b"headless-example-only";
    let mut runtime =
        AlphaRuntime::create(MemoryStore::new(), metadata, password, config, archive)?;
    let prepared = runtime.prepare(
        Command::Transfer {
            actor: "human".into(),
            recipient: "headless-lab".into(),
            amount: 7,
            tool: "wallet.transfer".into(),
            scope: "lab".into(),
            grant_id: None,
        },
        1000,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&runtime.inspect(&prepared.id)?)?
    );
    // A real caller obtains explicit human consent for the entire inspected ID.
    runtime.approve(&prepared.id)?;
    let receipt = runtime.execute(&prepared.id, 1001)?;
    let proof = runtime.export_proof()?;
    let pins = proof.root_pins()?;
    let replayed = verify_public_proof_pinned(&proof, &pins)?;
    assert_eq!(replayed.balance, 999_993);
    println!(
        "accepted {} at sequence {}; independent replay balance {}",
        receipt.id, receipt.sequence, replayed.balance
    );
    Ok(())
}
