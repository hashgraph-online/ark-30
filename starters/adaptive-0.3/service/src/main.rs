//! Loopback-only, single-tenant Adaptive/1 application starter.
//! Commands consume one bounded JSON document on stdin. Only the local parent
//! process receives ephemeral capabilities. Wallet private keys never enter here.
#![forbid(unsafe_code)]
mod http;
use anyhow::{Result, ensure};
use ark30_adaptive::{
    Anchor, Ark30Id, Checkpoint, Classical, Config, Issuer, PROTOCOL, Profile, Rule, UPGRADE,
    app::{
        ActionSpec, Digest, Evidence, Host, Position, Receipt, Review, Sqlite, Terms, UnixSeconds,
    },
    checked,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const TENANT: &str = "sandbox";
const APPROVER: &str = "maintainer";

fn now() -> UnixSeconds {
    UnixSeconds(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_secs(),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provision {
    public_key: String,
    specs: Vec<ActionSpec>,
}

fn provision(input: Provision) -> Result<Value> {
    ensure!(!input.specs.is_empty() && input.specs.len() < 32);
    let mut operations = Vec::new();
    for spec in &input.specs {
        spec.digest()?;
        operations.push(Rule {
            operation: spec.operation.clone(),
            profile: Profile::Classical,
            step_up: vec![],
        });
    }
    operations.push(Rule {
        operation: UPGRADE.into(),
        profile: Profile::Classical,
        step_up: vec![],
    });
    let config = Config {
        protocol: PROTOCOL.into(),
        domain: "preview.example".into(),
        network: "local".into(),
        identity: Ark30Id::generate()?.to_string(),
        version: 1,
        classical_algorithm: Some(Classical::Ed25519),
        account_requirements: vec![],
        operation_accounts: Default::default(),
        max_age_seconds: 300,
        operations,
    };
    let (anchor, _) = Issuer::enroll(config, hex::decode(input.public_key)?)?;
    let pin = anchor.fingerprint()?;
    let state = Checkpoint::install(anchor.clone(), &pin)?;
    // Fixture governance only changes the validity window. Provision the
    // successor out of band, never from an HTTP caller.
    let mut next = anchor.config.clone();
    next.max_age_seconds = 120;
    next.version = 2;
    let (successor, _) = Issuer::enroll(next, anchor.account_key.clone())?;
    Ok(
        json!({"anchor":anchor,"pin":hex::encode(pin),"checkpoint":serde_json::to_string(&state)?,
        "successor":{"anchor":successor,"pin":hex::encode(successor.fingerprint()?)}}),
    )
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Successor {
    anchor: Anchor,
    #[serde(with = "hex::serde")]
    pin: Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Governance {
    checkpoint: String,
    #[serde(with = "hex::serde")]
    pin: Digest,
    successor: Successor,
}
fn governance(input: Governance) -> Result<Value> {
    let cp: Checkpoint = checked::decode(input.checkpoint.as_bytes())?;
    checked::validate(&cp)?;
    ensure!(cp.anchor().fingerprint()? == input.pin);
    let mut expected = cp.anchor().config.clone();
    expected.version = 2;
    expected.max_age_seconds = 120;
    let next = input.successor;
    ensure!(
        cp.anchor().config.version == 1
            && next.anchor.account_key == cp.anchor().account_key
            && serde_json::to_vec(&expected)? == serde_json::to_vec(&next.anchor.config)?
            && next.anchor.fingerprint()? == next.pin
    );
    let (proof, message) =
        cp.prepare(UPGRADE, &next.pin, Some(Profile::Classical), now().0, None)?;
    Ok(json!({"proof":serde_json::to_string(&proof)?,"message":hex::encode(message)}))
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Settings {
    database: PathBuf,
    anchor: Anchor,
    #[serde(with = "hex::serde")]
    pin: Digest,
    specs: Vec<ActionSpec>,
    #[serde(default)]
    witness: Option<Position>,
    successor: Option<Successor>,
}

impl Settings {
    fn open(&self) -> Result<Host<Sqlite>> {
        ensure!(self.database.is_file(), "missing database");
        Ok(Host::open(
            Sqlite::open(&self.database)?,
            TENANT,
            self.pin,
            self.specs.clone(),
        )?)
    }

    fn start(&self, create: bool) -> Result<Host<Sqlite>> {
        let cfg = &self.anchor.config;
        ensure!(
            cfg.network == "local"
                && cfg.domain == "preview.example"
                && cfg.classical_algorithm == Some(Classical::Ed25519)
                && cfg
                    .operations
                    .iter()
                    .all(|r| r.profile == Profile::Classical && r.step_up.is_empty())
        );
        ensure!(self.anchor.fingerprint()? == self.pin);
        if let Some(next) = &self.successor {
            ensure!(
                next.anchor.fingerprint()? == next.pin
                    && next
                        .anchor
                        .config
                        .operations
                        .iter()
                        .all(|r| r.profile == Profile::Classical && r.step_up.is_empty())
            );
        }
        for spec in &self.specs {
            spec.digest()?;
            cfg.select(&spec.operation, Some(Profile::Classical))?;
        }
        if create {
            ensure!(
                self.witness.is_none() && !self.database.exists(),
                "fresh private file required"
            );
            let mut opts = std::fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            drop(opts.open(&self.database)?);
            Ok(Host::install(
                Sqlite::open(&self.database)?,
                TENANT,
                self.anchor.clone(),
                self.pin,
                self.specs.clone(),
            )?)
        } else if let Some(expected) = &self.witness {
            ensure!(self.database.is_file());
            Ok(Host::open_at(
                Sqlite::open(&self.database)?,
                TENANT,
                self.pin,
                self.specs.clone(),
                expected,
            )?)
        } else {
            self.open()
        }
    }
}

/// Supplied independently by the wallet. A response from the signing service
/// alone cannot establish the expected fields, pin or current checkpoint.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletInput {
    #[serde(with = "hex::serde")]
    pin: Digest,
    checkpoint: String,
    spec: ActionSpec,
    expected: http::Record,
    request: String,
    review: String,
    signature: Option<String>,
}

fn wallet(input: WalletInput) -> Result<Value> {
    let cp: Checkpoint = checked::decode(input.checkpoint.as_bytes())?;
    checked::validate(&cp)?;
    ensure!(cp.anchor().fingerprint()? == input.pin);
    let review: Review = checked::decode(input.review.as_bytes())?;
    ensure!(
        review.tenant == TENANT && review.approver == APPROVER && review.request == input.request
    );
    let expected: Terms = input.expected.terms()?;
    let mut plan = review.plan(&cp, &input.spec, &expected, now())?;
    ensure!(
        plan.slots().len() == 1
            && plan.slots()[0].algorithm == Classical::Ed25519
            && !plan.slots()[0].attached
            && plan.profile() == Profile::Classical
    );
    if let Some(sig) = input.signature {
        plan.attach(Classical::Ed25519, &hex::decode(sig)?, now())?;
        let proof = plan.complete(now())?;
        return Ok(json!({"proof":serde_json::to_string(proof.proof())?}));
    }
    Ok(
        json!({"message":hex::encode(plan.message()),"key":hex::encode(plan.slots()[0].key_id),
        "operation":expected.operation,"fields":expected.fields,"resource":expected.resource,
        "revision":expected.revision.to_string(),"effect":expected.effect,
        "identity":cp.anchor().config.identity, "request":input.request,"expires":plan.expiry().0.to_string()}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verify {
    #[serde(with = "hex::serde")]
    pin: Digest,
    receipt: String,
    evidence: String,
}

fn verify(input: Verify) -> Result<Value> {
    let receipt: Receipt = checked::decode(input.receipt.as_bytes())?;
    let terms = Evidence::verify_bytes(input.evidence.as_bytes(), &receipt, input.pin)?;
    Ok(
        json!({"code":"Verified","historical":true,"operation":terms.operation,"effect":terms.effect,
        "sequence":receipt.sequence.to_string(),"delivery":"unknown"}),
    )
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let command = std::env::args().nth(1).unwrap_or_default();
    if command == "--version" {
        println!("ark30-app {VERSION}");
        return Ok(());
    }
    if command == "specs" {
        println!("{}", json!([ActionSpec::preview(), ActionSpec::invoice()]));
        return Ok(());
    }
    let mut data = Vec::new();
    io::stdin()
        .take(checked::MAX_JSON as u64 + 1)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= checked::MAX_JSON, "oversized starter input");
    let out = match command.as_str() {
        "provision" => provision(checked::decode(&data)?)?,
        "wallet" => wallet(checked::decode(&data)?)?,
        "governance" => governance(checked::decode(&data)?)?,
        "verify" => verify(checked::decode(&data)?)?,
        "create" | "serve" => {
            let settings: Settings = checked::decode(&data)?;
            let host = settings.start(command == "create")?;
            return http::serve(settings, host).await;
        }
        _ => anyhow::bail!(
            "choose specs, provision, create, serve, wallet, governance, verify or --version"
        ),
    };
    println!("{out}");
    Ok(())
}
