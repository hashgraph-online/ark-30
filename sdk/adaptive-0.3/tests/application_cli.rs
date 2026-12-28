//! External CLI verification uses two independent trust inputs and no database.
use anyhow::Result;
use ark30_adaptive::{Classical, Config, Issuer, Profile, app::*};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, to_vec};
use std::{fs, process::Command};

#[test]
fn external_receipt_check_and_diagnostics() -> Result<()> {
    let wallet = SigningKey::from_bytes(&[73; 32]);
    let cfg: Config = serde_json::from_value(json!({
        "domain":"reports.example","network":"local","identity":"alice","protocol":"ARK-30/ADAPTIVE/1",
        "operations":[{"operation":"report.export","profile":"classical"}],
        "classical_algorithm":"ed25519","version":1,"max_age_seconds":60
    }))?;
    let (anchor, _) = Issuer::enroll(cfg, wallet.verifying_key().to_bytes().to_vec())?;
    let pin = anchor.fingerprint()?;
    let spec = ActionSpec {
        operation: "report.export".into(),
        schema_version: 1,
        queued: false,
        fields: vec![Field {
            name: "limit".into(),
            kind: Kind::Uint("rows".into()),
        }],
    };
    let terms = Terms {
        operation: spec.operation.clone(),
        schema_version: 1,
        resource: "items".into(),
        revision: 1,
        effect: "export-1".into(),
        profile: Profile::Classical,
        fields: [("limit".into(), "100".into())].into(),
    };
    let host = Host::install(
        Memory::default(),
        "north",
        anchor.clone(),
        pin,
        vec![spec.clone()],
    )?;
    let actor = |id: &str, role| Actor {
        principal: id.into(),
        tenant: "north".into(),
        role,
    };
    let owner = actor("alice", Role::Approver);
    let effect = host.register(&actor("staff", Role::Proposer), terms.clone())?;
    let at = UnixSeconds(1_800_000_000);
    let review = host.prepare(&owner, &effect, "req", at)?;
    let mut plan = review.plan(&host.checkpoint(&owner)?, &spec, &terms, at)?;
    plan.attach(
        Classical::Ed25519,
        &wallet.sign(plan.message()).to_bytes(),
        at,
    )?;
    let decision = host.accept(&owner, "req", plan.complete(at)?.proof(), || at)?;
    let bundle = host.evidence(&owner, "req")?;
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    fs::write(root.join("anchor"), to_vec(&anchor)?)?;
    fs::write(root.join("spec"), to_vec(&spec)?)?;
    fs::write(root.join("terms"), to_vec(&terms)?)?;
    fs::write(root.join("receipt"), to_vec(decision.receipt())?)?;
    fs::write(root.join("evidence"), bundle.bytes()?)?;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ark30-adaptive"))
            .current_dir(root)
            .arg("--json")
            .args(args)
            .output()
    };
    let trust = hex::encode(pin);
    let check = run(&[
        "app-check",
        "--spec",
        "spec",
        "--terms",
        "terms",
        "--tenant",
        "north",
        "--request",
        "req",
        "--anchor",
        "anchor",
        "--pin",
        &trust,
    ])?;
    assert!(check.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&check.stdout)?["data"]["schema"],
        hex::encode(spec.digest()?)
    );
    let verify = |p: &str| {
        run(&[
            "app-verify",
            "--receipt",
            "receipt",
            "--evidence",
            "evidence",
            "--pin",
            p,
        ])
    };
    let valid = verify(&trust)?;
    assert!(valid.status.success());
    let data: serde_json::Value = serde_json::from_slice(&valid.stdout)?;
    assert_eq!(data["data"]["historical"], true);
    assert_eq!(data["data"]["delivery"], "unknown");
    assert!(!verify(&"00".repeat(64))?.status.success());
    let mut fake = decision.receipt().clone();
    fake.effect = "unrelated".into();
    fs::write(root.join("receipt"), to_vec(&fake)?)?;
    let bad = verify(&trust)?;
    assert!(!bad.status.success() && bad.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bad.stderr)?["code"],
        "Rejected"
    );
    Ok(())
}
