//! Enroll an ARK-30 ID, approve one invoice under Standard, and reject replay.
use std::time::{SystemTime, UNIX_EPOCH};

use ark30_adaptive::{Ark30Id, Checkpoint, Config, Issuer, PROTOCOL, Profile, Rule};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let id = Ark30Id::generate()?;
    let operation = "invoice.approve";
    let payload = b"invoice 1042 / EUR 75.00";
    let config = Config {
        protocol: PROTOCOL.into(),
        domain: "billing.example".into(),
        network: "local".into(),
        identity: id.to_string(),
        version: 1,
        classical_algorithm: None,
        account_requirements: Vec::new(),
        operation_accounts: Default::default(),
        max_age_seconds: 300,
        operations: vec![Rule {
            operation: operation.into(),
            profile: Profile::Standard,
            step_up: Vec::new(),
        }],
    };

    // This process performs trusted enrollment. A separate verifier obtains the
    // pin through its authenticated enrollment channel before it installs the anchor.
    let (anchor, mut issuer) = Issuer::enroll(config, Vec::new())?;
    let pin = anchor.fingerprint()?;
    let checkpoint = Checkpoint::install(anchor, &pin)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (proof, _) = checkpoint.prepare(operation, payload, None, now, Some(&mut issuer))?;
    let successor = checkpoint.verify_as(&proof, operation, payload, Profile::Standard, now)?;

    // A durable service commits this checkpoint and the invoice approval atomically.
    assert!(successor.verify(&proof, operation, payload, now).is_err());
    println!(
        "{id} approved invoice 1042 at sequence {}. Replay rejected.",
        proof.sequence
    );
    Ok(())
}
