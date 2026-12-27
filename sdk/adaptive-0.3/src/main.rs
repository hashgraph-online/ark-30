//! Command-line reference issuer and independently pinned verifier.
#![forbid(unsafe_code)]
use ark30_adaptive::checked;
mod cli_store;
mod demo;

use anyhow::{Context, Result, ensure};
use ark30_adaptive::{Anchor, Ark30Id, Checkpoint, Classical, MAX_PAYLOAD, Profile, Proof};
use clap::{Args, Parser, Subcommand};
use cli_store::{json, load, now, read, save, store, write_json, write_new};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    path::PathBuf,
};

#[derive(Parser)]
#[command(
    name = "ark30-adaptive",
    version,
    about = "ARK-30 signatures with policy-selected classical and post-quantum profiles"
)]
struct Cli {
    /// Read requested vault passphrases as bounded newline-terminated stdin bytes.
    #[arg(long, global = true)]
    password_stdin: bool,
    /// Return a stable, redacted JSON outcome on operational failure.
    #[arg(long, global = true)]
    json_errors: bool,
    /// Emit one ARK-30/CLI/1 decision. Use --password-stdin for automation.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Action {
    /// Locally trusted verifier checkpoint.
    #[arg(long)]
    state: PathBuf,
    /// Operation expected by the application.
    #[arg(long)]
    operation: String,
    /// File containing the exact application payload bytes.
    #[arg(long)]
    payload: PathBuf,
}

#[derive(Args)]
struct Check {
    #[command(flatten)]
    action: Action,
    /// Completed proof (or a prepared request for message).
    #[arg(long)]
    proof: PathBuf,
    /// Require this exact profile for this individual request.
    #[arg(long, value_enum)]
    require_profile: Option<Profile>,
}

#[derive(Subcommand)]
enum Command {
    /// Show package and wire versions, including in JSON mode.
    Version,
    /// Validate a registered application action without modifying a store.
    #[cfg(feature = "app")]
    AppCheck {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        terms: PathBuf,
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        request: String,
        /// Independently enrolled anchor.
        #[arg(long)]
        anchor: PathBuf,
        #[arg(long)]
        pin: String,
    },
    /// Verify historical application evidence against a separately trusted receipt and pin.
    #[cfg(feature = "app")]
    AppVerify {
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        receipt: PathBuf,
        #[arg(long)]
        pin: String,
    },
    /// Generate a public ARK-30 ID independently of signing keys.
    NewId,
    /// Run locally with fresh disposable keys and real signatures.
    Demo {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Demonstrate migration from this predecessor configuration.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Choose the disposable account type for this demo.
        #[arg(long, value_enum)]
        algorithm: Option<Classical>,
    },
    /// Provision the configured keys. A post-quantum-only policy needs no classical public key.
    Init {
        #[arg(long)]
        config: PathBuf,
        /// Raw Ed25519 or compressed SEC1 secp256k1 public key, hex.
        #[arg(long)]
        public_key: Option<String>,
        /// Public key of the other account algorithm, when required by the config.
        #[arg(long)]
        additional_public_key: Option<String>,
        /// New enrollment directory. The parent must exist.
        #[arg(long)]
        out: PathBuf,
    },
    /// Display the validated public enrollment fingerprint.
    Fingerprint {
        #[arg(long)]
        anchor: PathBuf,
        /// Write 64 binary bytes to stdout for a policy.upgrade payload.
        #[arg(long)]
        raw: bool,
    },
    /// Create a verifier checkpoint after checking an independent fingerprint.
    Trust {
        #[arg(long)]
        anchor: PathBuf,
        #[arg(long)]
        pin: String,
        /// New owner-private checkpoint file.
        #[arg(long)]
        state: PathBuf,
    },
    /// Select the configured suite and prepare a public signing request.
    Prepare {
        #[command(flatten)]
        action: Action,
        /// Explicit policy-permitted step-up.
        #[arg(long, value_enum)]
        profile: Option<Profile>,
        /// Required for PQ profiles. Prompts for the vault passphrase.
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Reconstruct the exact binary wallet message against the expected action.
    Message {
        #[command(flatten)]
        check: Check,
        #[arg(long)]
        out: PathBuf,
    },
    /// Attach the external wallet's raw 64-byte signature to a prepared request.
    Attach {
        /// Check slot, transcript and signature against this current checkpoint.
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        /// Attach the signature of the enrolled additional account key.
        #[arg(long)]
        additional: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a proof against current state without consuming its sequence.
    Verify(Check),
    /// Verify and durably consume the next sequence and applicable PQ epoch.
    Accept(Check),
    /// Verify governance and atomically activate an independently pinned successor.
    Upgrade {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        anchor: PathBuf,
        #[arg(long)]
        pin: String,
    },
}

fn pin(value: &str) -> Result<[u8; 64]> {
    let mut pin = [0u8; 64];
    hex::decode_to_slice(value, &mut pin).context("expected a 64-byte hex fingerprint")?;
    Ok(pin)
}

fn check(input: Check, accept: bool, out: &mut dyn Write) -> Result<Reply> {
    let mut database = store(&input.action.state)?;
    let (state, previous) = load(&database)?;
    let payload = read(&input.action.payload, MAX_PAYLOAD)?;
    let proof = checked::proof(&read(&input.proof, checked::MAX_JSON)?)?;
    let start = check_current(&state, &proof)?;
    let next = match input.require_profile {
        Some(profile) => {
            state.verify_as(&proof, &input.action.operation, &payload, profile, start)?
        }
        None => state.verify(&proof, &input.action.operation, &payload, start)?,
    };
    if accept {
        decision_time(proof.issued_at, proof.expires_at, start, now()?)?;
        save(&mut database, Some(previous), &next)?;
    }
    let outcome = if accept { "Accepted" } else { "Verified" };
    writeln!(
        out,
        "{outcome} {} at sequence {} with {:?}",
        proof.operation, proof.sequence, proof.profile
    )?;
    Ok((
        outcome,
        json!({"operation":proof.operation,"sequence":proof.sequence,
        "profile":proof.profile,"committed":accept,"next_sequence":next.sequence()}),
    ))
}

#[derive(Debug)]
struct Decision(&'static str);
impl std::fmt::Display for Decision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Decision {}

fn check_current(state: &Checkpoint, proof: &Proof) -> Result<u64> {
    if proof.sequence != state.sequence() || proof.anchor_id != state.anchor().fingerprint()? {
        return Err(Decision("StaleCheckpoint").into());
    }
    let start = now()?;
    decision_time(proof.issued_at, proof.expires_at, start, start)?;
    Ok(start)
}

fn decision_time(issued: u64, expires: u64, start: u64, decision: u64) -> Result<()> {
    if decision >= expires {
        return Err(Decision("Expired").into());
    }
    ensure!(
        issued <= start && start <= decision,
        "clock outside authorization interval"
    );
    Ok(())
}

#[test]
fn reject_clock_regression_at_commit() {
    assert!(decision_time(5, 10, 5, 9).is_ok());
    assert!(decision_time(5, 10, 5, 10).is_err());
    assert!(decision_time(5, 10, 8, 7).is_err());
    assert!(decision_time(5, 10, 4, 5).is_err());
}

type Reply = (&'static str, Value);

fn envelope(ok: bool, code: &str, data: Value) -> Value {
    json!({"schema":"ARK-30/CLI/1","version":env!("CARGO_PKG_VERSION"),
        "protocol":ark30_adaptive::PROTOCOL,"ok":ok,"code":code,"data":data})
}

fn main() -> Result<()> {
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        if error.use_stderr() && std::env::args_os().any(|arg| arg == "--json") {
            eprintln!("{}", envelope(false, "InvalidArguments", Value::Null));
            std::process::exit(2);
        }
        error.exit()
    });
    let machine = cli.json;
    let legacy = cli.json_errors;
    let mut sink = io::sink();
    let mut stdout = io::stdout();
    let out: &mut dyn Write = if machine { &mut sink } else { &mut stdout };
    match run(cli, out) {
        Ok((code, data)) => {
            if machine {
                println!("{}", envelope(true, code, data));
            }
        }
        Err(error) => {
            if !machine && !legacy {
                return Err(error);
            }
            use ark30_keystore::Error;
            let code = match error.downcast_ref::<Error>() {
                Some(Error::CommitUncertain) => "CommitUncertain",
                Some(Error::Conflict) => "Busy",
                Some(Error::Storage | Error::KeyUnavailable) => "Unavailable",
                _ if error.is::<io::Error>() => "Unavailable",
                _ => error
                    .downcast_ref::<Decision>()
                    .map_or("Rejected", |decision| decision.0),
            };
            let result = if machine {
                envelope(false, code, Value::Null)
            } else {
                json!({"code":code})
            };
            eprintln!("{result}");
            std::process::exit(1);
        }
    }
    Ok(())
}

fn run(cli: Cli, output: &mut dyn Write) -> Result<Reply> {
    Ok(match cli.command {
        #[cfg(feature = "app")]
        Command::AppCheck {
            spec,
            terms,
            tenant,
            request,
            anchor,
            pin: expected,
        } => {
            use ark30_adaptive::app::{ActionSpec, Terms};
            let definition: ActionSpec = json(&spec)?;
            let terms: Terms = json(&terms)?;
            let state = Checkpoint::install(json(&anchor)?, &pin(&expected)?)?;
            state
                .anchor()
                .config
                .select(&terms.operation, Some(terms.profile))?;
            let payload = definition.payload(&tenant, &terms, &request)?;
            let digest = hex::encode(definition.digest()?);
            writeln!(
                output,
                "Validated {} v{} against the enrollment. No decision committed.",
                terms.operation, terms.schema_version
            )?;
            (
                "Validated",
                json!({"operation":terms.operation,"schema":digest,"payload_bytes":payload.len(),
                "profile":terms.profile,"committed":false,"sqlite":cfg!(feature="sqlite")}),
            )
        }
        #[cfg(feature = "app")]
        Command::AppVerify {
            evidence,
            receipt,
            pin: expected,
        } => {
            use ark30_adaptive::app::{Evidence, MAX_EVIDENCE, Receipt};
            let trusted: Receipt = json(&receipt)?;
            let terms =
                Evidence::verify_bytes(&read(&evidence, MAX_EVIDENCE)?, &trusted, pin(&expected)?)?;
            writeln!(
                output,
                "Verified historical {} approval at sequence {}. Delivery unknown.",
                terms.operation, trusted.sequence
            )?;
            (
                "Verified",
                json!({"operation":terms.operation,"sequence":trusted.sequence,
                "historical":true, "committed":false, "delivery":"unknown"}),
            )
        }
        Command::Version => {
            writeln!(
                output,
                "ark30-adaptive {} {}",
                env!("CARGO_PKG_VERSION"),
                ark30_adaptive::PROTOCOL
            )?;
            ("Version", json!({"package":env!("CARGO_PKG_NAME")}))
        }
        Command::NewId => {
            let identity = Ark30Id::generate()?.to_string();
            writeln!(output, "{identity}")?;
            ("Generated", json!({"identity":identity}))
        }
        Command::Demo {
            config,
            from,
            algorithm,
        } => {
            let config = match config {
                Some(file) => json(&file)?,
                None => serde_json::from_str(include_str!("../config/example.json"))?,
            };
            let sequence = demo::run(
                config,
                from.as_deref().map(json).transpose()?,
                algorithm,
                output,
            )?;
            ("DemoCompleted", json!({"sequence":sequence}))
        }
        Command::Init {
            config,
            public_key,
            additional_public_key,
            out,
        } => {
            let fingerprint = cli_store::enroll(
                json(&config)?,
                public_key.map(hex::decode).transpose()?.unwrap_or_default(),
                additional_public_key
                    .map(hex::decode)
                    .transpose()?
                    .unwrap_or_default(),
                &out,
                cli.password_stdin,
            )?;
            writeln!(output, "Enrollment fingerprint {fingerprint}")?;
            ("Enrolled", json!({"fingerprint":fingerprint}))
        }
        Command::Fingerprint { anchor, raw } => {
            ensure!(!(raw && cli.json), "choose either --raw or --json");
            let fingerprint = json::<Anchor>(&anchor)?.fingerprint()?;
            if raw {
                output.write_all(&fingerprint)?;
            } else {
                writeln!(output, "{}", hex::encode(fingerprint))?;
            }
            (
                "Fingerprint",
                json!({"fingerprint":hex::encode(fingerprint)}),
            )
        }
        Command::Trust {
            anchor,
            pin: expected,
            state,
        } => {
            let initial = Checkpoint::install(json(&anchor)?, &pin(&expected)?)?;
            save(&mut store(&state)?, None, &initial)?;
            writeln!(
                output,
                "Installed revision {} at sequence 0",
                initial.anchor().config.version
            )?;
            (
                "Installed",
                json!({"revision":initial.anchor().config.version,"sequence":0}),
            )
        }
        Command::Prepare {
            action,
            profile,
            vault,
            out,
        } => {
            let database = store(&action.state)?;
            let (state, _) = load(&database)?;
            let payload = read(&action.payload, MAX_PAYLOAD)?;
            let selected = state.anchor().config.select(&action.operation, profile)?;
            let proof = if selected.pq().is_empty() {
                state
                    .prepare(&action.operation, &payload, profile, now()?, None)?
                    .0
            } else {
                let path = vault.context("selected profile requires --vault")?;
                let (mut vault, mut issuer) =
                    cli_store::unlock(state.anchor(), &path, cli.password_stdin)?;
                let (proof, _) = state.prepare(
                    &action.operation,
                    &payload,
                    profile,
                    now()?,
                    Some(&mut issuer),
                )?;
                vault.save(&issuer.snapshot()?)?;
                proof
            };
            write_json(&out, &proof)?;
            writeln!(
                output,
                "Prepared {} at sequence {} with {:?}",
                proof.operation, proof.sequence, selected
            )?;
            (
                "Prepared",
                json!({"operation":proof.operation,"sequence":proof.sequence,"profile":selected}),
            )
        }
        Command::Message { check, out } => {
            let (state, _) = load(&store(&check.action.state)?)?;
            let proof = checked::proof(&read(&check.proof, checked::MAX_JSON)?)?;
            if let Some(profile) = check.require_profile {
                ensure!(proof.profile == profile, "unexpected signing profile");
            }
            let payload = read(&check.action.payload, MAX_PAYLOAD)?;
            let message =
                state.signing_message(&proof, &check.action.operation, &payload, now()?)?;
            write_new(&out, &message)?;
            ("Message", json!({"bytes":message.len()}))
        }
        Command::Attach {
            state,
            request,
            signature,
            additional,
            out,
        } => {
            let mut proof = checked::proof(&read(&request, checked::MAX_JSON)?)?;
            let signature = read(&signature, 64)?;
            ensure!(signature.len() == 64, "expected 64 raw signature bytes");
            let validated = state.is_some();
            if let Some(path) = state {
                let (checkpoint, _) = load(&store(&path)?)?;
                check_current(&checkpoint, &proof)?;
                let anchor = checkpoint.anchor();
                let primary = anchor
                    .config
                    .classical_algorithm
                    .context("PQ-only policy")?;
                let (algorithm, key) = if additional {
                    (primary.other(), &anchor.additional_key)
                } else {
                    (primary, &anchor.account_key)
                };
                ensure!(
                    anchor
                        .config
                        .accounts_for(&proof.operation, proof.profile)
                        .contains(&algorithm),
                    "unrequested account signature"
                );
                let message =
                    checkpoint.signing_message(&proof, &proof.operation, &proof.payload, now()?)?;
                algorithm.verify(key, &message, &signature)?;
            }
            let slot = if additional {
                &mut proof.additional_signature
            } else {
                &mut proof.account_signature
            };
            ensure!(
                proof.profile.has_classical() && slot.is_empty(),
                "no open account signature slot"
            );
            *slot = signature;
            write_json(&out, &proof)?;
            (
                "Attached",
                json!({"validated":validated,"additional":additional}),
            )
        }
        Command::Verify(input) => check(input, false, output)?,
        Command::Accept(input) => check(input, true, output)?,
        Command::Upgrade {
            state,
            proof,
            anchor,
            pin: expected,
        } => {
            let mut database = store(&state)?;
            let (current, previous) = load(&database)?;
            let proof = checked::proof(&read(&proof, checked::MAX_JSON)?)?;
            let start = check_current(&current, &proof)?;
            let next = current.upgrade(&proof, json(&anchor)?, &pin(&expected)?, start)?;
            decision_time(proof.issued_at, proof.expires_at, start, now()?)?;
            save(&mut database, Some(previous), &next)?;
            writeln!(
                output,
                "Installed revision {} at sequence {}",
                next.anchor().config.version,
                next.sequence()
            )?;
            (
                "Upgraded",
                json!({"revision":next.anchor().config.version,"sequence":next.sequence()}),
            )
        }
    })
}
