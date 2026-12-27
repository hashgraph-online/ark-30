//! Make one public, synthetic compatibility vector with the original 0.3 host.
//! Wallet and PQ keys are disposable and stay in memory.
use ark30_adaptive::{
    AccountRequirement, Classical, Config, Issuer, PROTOCOL, Profile, Rule,
    app::{ActionSpec, Actor, DurableIssuer, Host, Memory, Role, Terms, UnixSeconds},
    host::MemoryStore,
};
use serde_json::json;
use std::{env, fs::File, io::Write};

#[rustfmt::skip]
#[path = "../../../../adaptive-0.3/tests/support/mod.rs"]
mod support;
use support::Wallet;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    let primary = match args.get(1).map(String::as_str) {
        Some("ed25519") => Classical::Ed25519,
        Some("ecdsa-secp256k1") => Classical::Secp256k1,
        _ => return Err("expected primary algorithm and new output path".into()),
    };
    let output = args.get(2).ok_or("expected a new output path")?;
    let ed = Wallet::generate_ed25519();
    let ec = Wallet::generate_ecdsa();
    let (first, second) = match primary {
        Classical::Ed25519 => (&ed, &ec),
        Classical::Secp256k1 => (&ec, &ed),
    };

    let profile = Profile::HybridStandard;
    let spec = ActionSpec::preview();
    let config = Config {
        protocol: PROTOCOL.into(),
        domain: "preview.example".into(),
        network: "local".into(),
        identity: "dual-wallet".into(),
        version: 1,
        classical_algorithm: Some(primary),
        account_requirements: vec![AccountRequirement {
            profile,
            require: vec![primary, primary.other()],
        }],
        operation_accounts: Default::default(),
        max_age_seconds: 60,
        operations: vec![Rule {
            operation: spec.operation.clone(),
            profile,
            step_up: vec![],
        }],
    };
    let (anchor, source) = Issuer::enroll_accounts(config, first.public(), second.public())?;
    let pin = anchor.fingerprint()?;
    let mut issuer =
        DurableIssuer::create(MemoryStore::new(), &anchor, &source, false, b"synthetic")?;
    let actor = |principal: &str, role| Actor {
        tenant: "sandbox".into(),
        principal: principal.into(),
        role,
    };
    let approver = actor("maintainer", Role::Approver);
    let now = UnixSeconds(1_800_000_000);
    let terms = Terms {
        operation: spec.operation.clone(),
        schema_version: 1,
        resource: "814".into(),
        revision: 1,
        effect: "job-814".into(),
        profile,
        fields: [
            ("project".into(), "docs".into()),
            ("artifact".into(), "ab".repeat(32)),
            ("environment".into(), "preview".into()),
            ("requestedBy".into(), "agent-7".into()),
        ]
        .into(),
    };
    let host = Host::install(
        Memory::default(),
        "sandbox",
        anchor,
        pin,
        vec![spec.clone()],
    )?;
    let checkpoint = host.checkpoint(&approver)?;
    let effect = host.register(&actor("agent-7", Role::Proposer), terms.clone())?;
    let review = host.prepare_with_issuer(&approver, &effect, "req-814", now, &mut issuer)?;
    let mut plan = review.plan(&checkpoint, &spec, &terms, now)?;
    let ed_sig = ed.sign(plan.message());
    let ec_sig = ec.sign(plan.message());
    plan.attach(Classical::Ed25519, &ed_sig, now)?;
    plan.attach(Classical::Secp256k1, &ec_sig, now)?;
    host.accept(
        &approver,
        &review.request,
        plan.complete(now)?.proof(),
        || now,
    )?;

    // Keep only public artifacts. create_new preserves the frozen comparison inputs.
    let value = json!({
        "review": review, "checkpoint": checkpoint, "pin": hex::encode(pin), "now": now.0,
        "signatures": {"ed25519": hex::encode(ed_sig), "ecdsa-secp256k1": hex::encode(ec_sig)},
        "message": hex::encode(plan.message()), "after": host.checkpoint(&approver)?,
    });
    writeln!(
        File::create_new(output)?,
        "{}",
        serde_json::to_string_pretty(&value)?
    )?;
    Ok(())
}
