//! Clap help documents every command and field in the terminal contract.
#![allow(missing_docs)]
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "ark",
    version,
    about = "ARK-30 wallet, authorization and chain tools"
)]
pub struct Cli {
    /// Emit one stable ark30.cli/v1 JSON result; prompts use the terminal/stderr.
    #[arg(long, global = true)]
    pub json: bool,
    /// Explicit project data directory (no implicit home/credential/env search).
    #[arg(long, global = true, default_value = ".ark30")]
    pub data_dir: PathBuf,
    /// Wallet name: ASCII letters/digits/hyphen/underscore, maximum 64 characters.
    #[arg(long, global = true, default_value = "default")]
    pub wallet: String,
    /// Read bounded password lines from stdin; never pass passwords as arguments.
    #[arg(long, global = true)]
    pub password_stdin: bool,
    /// Request noninteractive approval; critical permissions remain separate.
    #[arg(long, global = true)]
    pub yes: bool,
    #[arg(long, global = true)]
    pub allow_root_automation: bool,
    #[arg(long, global = true)]
    pub allow_policy_automation: bool,
    #[arg(long, global = true)]
    pub allow_recovery_automation: bool,
    #[arg(long, global = true)]
    pub allow_other_automation: bool,
    /// Runtime mainnet permission, also requiring the mainnet compile feature.
    #[arg(long, global = true)]
    pub allow_mainnet: bool,
    /// Enable official SDK services. Wallet/observer commands require pinned
    /// Root inputs; native topic setup precedes topic/Root creation.
    #[arg(long, global = true)]
    pub hedera: bool,
    /// Public canonical Root policy CBOR; never a secret or an artifact-selected pin.
    #[arg(long, global = true, requires = "hedera")]
    pub observer_root_policy: Option<PathBuf>,
    /// Public independently pinned epoch-zero Root state JSON.
    #[arg(long, global = true, requires = "hedera")]
    pub observer_root_genesis: Option<PathBuf>,
    /// Explicit single-node host:port. Public networks require this input.
    #[arg(long, global = true, requires = "hedera")]
    pub consensus_endpoint: Option<String>,
    /// Explicit mirror origin. Local defaults use loopback; public networks require HTTPS.
    #[arg(long, global = true, requires = "hedera")]
    pub mirror_endpoint: Option<String>,
    /// Explicit numeric consensus node, default 0.0.3 on local only.
    #[arg(long, global = true, requires = "hedera")]
    pub node: Option<String>,
    /// Read native operator DER key hex as the FIRST bounded stdin line.
    /// Wallet passwords follow. Omit for a read-only observer; no env/file fallback.
    #[arg(long, global = true, requires = "hedera")]
    pub operator_key_stdin: bool,
    #[command(subcommand)]
    pub command: Command,
}
#[derive(Subcommand)]
pub enum Command {
    Wallet {
        #[command(subcommand)]
        command: WalletCommand,
    },
    Identity {
        #[command(subcommand)]
        command: ShowCommand,
    },
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    Operation {
        #[command(subcommand)]
        command: OperationCommand,
    },
    Rotate {
        #[command(subcommand)]
        command: RotateCommand,
    },
    Chain {
        #[command(subcommand)]
        command: ChainCommand,
    },
    Demo {
        #[command(subcommand)]
        command: DemoCommand,
    },
    Benchmark {
        #[command(subcommand)]
        command: BenchmarkCommand,
    },
    /// Report measured/configured readiness; missing checks never become passed.
    Doctor,
    /// Report build, policy, provider and lock provenance without opening custody.
    Version,
}
#[derive(ValueEnum, Clone, Copy)]
pub enum ProfileArg {
    Standard,
    Protected,
    Root,
}
#[derive(ValueEnum, Clone, Copy)]
pub enum NetworkArg {
    Local,
    Testnet,
    Mainnet,
}
impl NetworkArg {
    pub fn namespace(self) -> &'static str {
        match self {
            Self::Local => "hedera:local",
            Self::Testnet => "hedera:testnet",
            Self::Mainnet => "hedera:mainnet",
        }
    }
}
impl ProfileArg {
    pub fn profile(self) -> ark30_core::Profile {
        match self {
            Self::Standard => ark30_core::Profile::Standard,
            Self::Protected => ark30_core::Profile::Protected,
            Self::Root => ark30_core::Profile::Root,
        }
    }
}
#[derive(Subcommand)]
pub enum WalletCommand {
    /// Create absent encrypted custody; operational profiles await Root registration.
    Init {
        #[arg(long, value_enum, default_value = "standard")]
        profile: ProfileArg,
        #[arg(long, default_value = "hol:ark:local:wallet")]
        identity: String,
        #[arg(long, default_value = "HOL-ARK-30")]
        domain: String,
        /// Explicit authorizing Root commitment for operational genesis.
        #[arg(long)]
        root_authority: Option<String>,
        /// Deliberate out-of-band Root bootstrap (required for Root profile).
        #[arg(long)]
        bootstrap_root: bool,
        /// Password vault instead of the native wrapping-key default.
        #[arg(long)]
        portable: bool,
        /// Reuse an exact saved initialization binding only when no vault exists.
        #[arg(long)]
        resume_initialization: bool,
    },
    Status {
        /// Authenticate status for this invocation, then lock on exit.
        #[arg(long)]
        authenticate: bool,
    },
    /// Lock this command's provider/session. No cross-process cancellation is implied.
    Lock,
    /// Authenticate for this invocation. All secrets drop when the process exits.
    Unlock,
    Backup {
        #[arg(long)]
        file: PathBuf,
    },
    Restore {
        #[arg(long)]
        file: PathBuf,
    },
}
#[derive(Subcommand)]
pub enum ShowCommand {
    Show,
}
#[derive(Subcommand)]
pub enum PolicyCommand {
    /// Show configured manifest; optionally export its canonical public bytes.
    Show {
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Export unsigned operational genesis registration for explicit Root approval.
    Registration {
        #[arg(long)]
        file: PathBuf,
    },
    /// Activate exact operational genesis from signed Root registration and queried HCS.
    Activate {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        root_policy: PathBuf,
        #[arg(long)]
        root_state: PathBuf,
        #[arg(long)]
        transaction: String,
    },
}
#[derive(Subcommand)]
pub enum OperationCommand {
    Prepare {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "transfer")]
        purpose: String,
        #[arg(long)]
        context: Option<PathBuf>,
        #[arg(long, default_value_t = 600)]
        lifetime: u32,
    },
    Sign {
        #[arg(long)]
        prepared: String,
    },
    /// Discard only an exact unsigned draft; signed/submitted journals remain protected.
    Cancel {
        #[arg(long)]
        prepared: String,
    },
    /// Verify preserved signed bytes against explicitly trusted policy/state.
    Verify {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        purpose: String,
    },
    /// Require exact matching saved signatures/journal before any network send.
    Submit {
        #[arg(long)]
        file: PathBuf,
    },
    /// Deliberately export the saved canonical signed artifact to an absent file.
    Export {
        #[arg(long)]
        file: PathBuf,
    },
    /// Public exact semantic view, no key reveal or raw signatures.
    Inspect,
    /// Resume a previously approved executable transfer/result using saved identities.
    Execute {
        #[arg(long)]
        authorization: String,
    },
}
#[derive(Subcommand)]
pub enum RotateCommand {
    Prepare,
    Status,
    Reconcile,
}
#[derive(Subcommand)]
pub enum ChainCommand {
    Configure {
        #[arg(long, value_enum, default_value = "local")]
        network: NetworkArg,
        #[arg(long)]
        topic: Option<String>,
        /// Separate public-reference catalogue; never a Root trust source.
        #[arg(long)]
        catalogue_topic: Option<String>,
        #[arg(long)]
        operator: Option<String>,
        #[arg(long, default_value = "1")]
        maximum_fee_hbar: String,
        /// Existing configuration requires this deliberate replacement flag.
        #[arg(long)]
        replace: bool,
    },
    Topic {
        #[command(subcommand)]
        command: TopicCommand,
    },
    Catalogue {
        #[command(subcommand)]
        command: TopicCommand,
    },
    /// Publish complete public bytes and announce them in the configured catalogue.
    /// Reviews native fees/renewal and disclosure; preserves original IDs on retry.
    Publish {
        /// Complete public authorization artifact, verified against pinned history.
        #[arg(
            long,
            conflicts_with = "native_transaction",
            required_unless_present = "native_transaction"
        )]
        artifact: Option<PathBuf>,
        /// Exact original native ID already present in the configured public journal.
        #[arg(
            long,
            conflicts_with = "artifact",
            required_unless_present = "artifact"
        )]
        native_transaction: Option<String>,
    },
    Anchor {
        #[arg(long)]
        authorization: String,
    },
    History,
}
#[derive(Subcommand)]
pub enum TopicCommand {
    Create,
}
#[derive(Subcommand)]
pub enum DemoCommand {
    Transfer {
        #[arg(long)]
        to: String,
        #[arg(long)]
        hbar: String,
        /// Explicit native value execution; omitted means signed audit-only.
        #[arg(long)]
        execute: bool,
        #[arg(long, default_value = "ARK-30 transfer")]
        memo: String,
    },
    RunE2e {
        #[arg(long, value_enum, default_value = "local")]
        network: NetworkArg,
        /// Explicit native transfer destination; omitted audit mode rotates only.
        #[arg(long, required_if_eq("execute", "true"))]
        to: Option<String>,
        #[arg(long, default_value = "0.00000001")]
        hbar: String,
        #[arg(long, default_value = "ARK-30 E2E")]
        memo: String,
        /// Explicit native value execution, after ARK anchoring and approval.
        #[arg(long, conflicts_with = "audit_only")]
        execute: bool,
        /// Explicit anchor-only mode. Omitted --execute also defaults to audit-only.
        #[arg(long, conflicts_with = "execute")]
        audit_only: bool,
        /// Bounded reconciliation polling; never generates replacement identities.
        #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u16).range(1..=600))]
        wait_seconds: u16,
        /// Save the standalone public report to an absent file; refuses overwrite.
        #[arg(long)]
        report_file: Option<PathBuf>,
    },
}
#[derive(Subcommand)]
pub enum BenchmarkCommand {
    Quick,
    Full,
}
