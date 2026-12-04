//! Command-line reference issuer and independently pinned verifier.
#![forbid(unsafe_code)]
mod cli_store;
mod demo;

use anyhow::{Context, Result, ensure};
use ark30_adaptive::{Anchor, Ark30Id, Checkpoint, Classical, MAX_PAYLOAD, Profile, Proof};
use clap::{Args, Parser, Subcommand};
use cli_store::{json, load, now, read, save, store, write_json, write_new};
use std::{
    io::{self, Write},
    path::PathBuf,
};

#[derive(Parser)]
#[command(
    name = "ark30-adaptive",
    about = "ARK-30 signatures with policy-selected classical and post-quantum profiles"
)]
struct Cli {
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

fn check(input: Check, accept: bool) -> Result<()> {
    let mut database = store(&input.action.state)?;
    let (state, previous) = load(&database)?;
    let payload = read(&input.action.payload, MAX_PAYLOAD)?;
    let proof: Proof = json(&input.proof)?;
    let next = match input.require_profile {
        Some(profile) => {
            state.verify_as(&proof, &input.action.operation, &payload, profile, now()?)?
        }
        None => state.verify(&proof, &input.action.operation, &payload, now()?)?,
    };
    if accept {
        ensure!(
            (proof.issued_at..proof.expires_at).contains(&now()?),
            "authorization expired during verification"
        );
        save(&mut database, Some(previous), &next)?;
    }
    let outcome = if accept { "Accepted" } else { "Verified" };
    println!(
        "{outcome} {} at sequence {} with {:?}",
        proof.operation, proof.sequence, proof.profile
    );
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::NewId => println!("{}", Ark30Id::generate()?),
        Command::Demo {
            config,
            from,
            algorithm,
        } => {
            let config = match config {
                Some(file) => json(&file)?,
                None => serde_json::from_str(include_str!("../config/example.json"))?,
            };
            demo::run(config, from.as_deref().map(json).transpose()?, algorithm)?;
        }
        Command::Init {
            config,
            public_key,
            additional_public_key,
            out,
        } => cli_store::enroll(
            json(&config)?,
            public_key.map(hex::decode).transpose()?.unwrap_or_default(),
            additional_public_key
                .map(hex::decode)
                .transpose()?
                .unwrap_or_default(),
            &out,
        )?,
        Command::Fingerprint { anchor, raw } => {
            let fingerprint = json::<Anchor>(&anchor)?.fingerprint()?;
            if raw {
                io::stdout().lock().write_all(&fingerprint)?;
            } else {
                println!("{}", hex::encode(fingerprint));
            }
        }
        Command::Trust {
            anchor,
            pin: expected,
            state,
        } => {
            let initial = Checkpoint::install(json(&anchor)?, &pin(&expected)?)?;
            save(&mut store(&state)?, None, &initial)?;
            println!(
                "Installed revision {} at sequence 0",
                initial.anchor().config.version
            );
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
                let (mut vault, mut issuer) = cli_store::unlock(state.anchor(), &path)?;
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
            println!(
                "Prepared {} at sequence {} with {:?}",
                proof.operation, proof.sequence, selected
            );
        }
        Command::Message { check, out } => {
            let (state, _) = load(&store(&check.action.state)?)?;
            let proof: Proof = json(&check.proof)?;
            if let Some(profile) = check.require_profile {
                ensure!(proof.profile == profile, "unexpected signing profile");
            }
            let payload = read(&check.action.payload, MAX_PAYLOAD)?;
            let message =
                state.signing_message(&proof, &check.action.operation, &payload, now()?)?;
            write_new(&out, &message)?;
        }
        Command::Attach {
            request,
            signature,
            additional,
            out,
        } => {
            let mut proof: Proof = json(&request)?;
            let slot = if additional {
                &mut proof.additional_signature
            } else {
                &mut proof.account_signature
            };
            ensure!(
                proof.profile.has_classical() && slot.is_empty(),
                "no open account signature slot"
            );
            *slot = read(&signature, 64)?;
            ensure!(slot.len() == 64, "expected 64 raw signature bytes");
            write_json(&out, &proof)?;
        }
        Command::Verify(input) => check(input, false)?,
        Command::Accept(input) => check(input, true)?,
        Command::Upgrade {
            state,
            proof,
            anchor,
            pin: expected,
        } => {
            let mut database = store(&state)?;
            let (current, previous) = load(&database)?;
            let proof: Proof = json(&proof)?;
            let next = current.upgrade(&proof, json(&anchor)?, &pin(&expected)?, now()?)?;
            ensure!(
                (proof.issued_at..proof.expires_at).contains(&now()?),
                "upgrade expired during verification"
            );
            save(&mut database, Some(previous), &next)?;
            println!(
                "Installed revision {} at sequence {}",
                next.anchor().config.version,
                next.sequence()
            );
        }
    }
    Ok(())
}
