//! Adopt an account already held by a Hiero wallet. Run with `--example hiero_account`.
use anyhow::Result;
use ark30_adaptive::{Checkpoint, Classical, Config, Issuer, Profile};
use hiero_sdk::PrivateKey;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn approve_invoice(
    account: &PrivateKey,
    issuer: &mut Issuer,
    verifier: &Checkpoint,
    invoice: &[u8],
) -> Result<Checkpoint> {
    let (mut request, transcript) =
        verifier.prepare("invoice.approve", invoice, None, now()?, Some(issuer))?;
    // This call belongs in the existing wallet. Only these 64 public signature bytes return to ARK.
    request.account_signature = account.sign(&transcript);
    verifier.verify_as(
        &request,
        "invoice.approve",
        invoice,
        Profile::HybridStandard,
        now()?,
    )
}

fn main() -> Result<()> {
    for (algorithm, account) in [
        (Classical::Ed25519, PrivateKey::generate_ed25519()),
        (Classical::Secp256k1, PrivateKey::generate_ecdsa()),
    ] {
        let mut config: Config = serde_json::from_str(include_str!("../config/example.json"))?;
        config.classical_algorithm = Some(algorithm);
        let (anchor, mut issuer) = Issuer::enroll(config, account.public_key().to_bytes_raw())?;
        // This one-process example is its own enrollment authority.
        let pin = anchor.fingerprint()?;
        let verifier = Checkpoint::install(anchor, &pin)?;
        let next = approve_invoice(
            &account,
            &mut issuer,
            &verifier,
            b"invoice 1042 / EUR 75.00",
        )?;
        println!(
            "{algorithm:?} + ML-DSA-65 accepted at sequence {}",
            next.sequence() - 1
        );
    }
    Ok(())
}
