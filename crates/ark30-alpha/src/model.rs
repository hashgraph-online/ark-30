use crate::{Error, hex};
use ark30_core::{AlgorithmId, v2};
use ark30_keystore::{KdfParameters, VaultMetadata};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Alpha reference-host configuration. Passwords are supplied separately.
#[derive(Clone, Debug)]
pub struct AlphaConfig {
    /// Stable human identity; distinct from the agent.
    pub human_id: String,
    /// Stable agent identity with independently generated signing keys.
    pub agent_id: String,
    /// Signed application domain.
    pub domain: String,
    /// Exact local network namespace.
    pub network: String,
    /// Initial reference-host units. These are not real funds.
    pub initial_balance: u64,
    /// Bounded Argon2id parameters for this encrypted store.
    pub kdf: KdfParameters,
}
impl Default for AlphaConfig {
    fn default() -> Self {
        Self {
            human_id: "human".into(),
            agent_id: "agent".into(),
            domain: "ark30.alpha".into(),
            network: "local:alpha".into(),
            initial_balance: 1_000_000,
            kdf: KdfParameters::default(),
        }
    }
}
impl AlphaConfig {
    /// Start a new host with independent, key-agnostic ARK-30 IDs for its human and agent.
    pub fn with_fresh_ids() -> Result<Self, Error> {
        Ok(Self {
            human_id: crate::Ark30Id::generate()?.to_string(),
            agent_id: crate::Ark30Id::generate()?.to_string(),
            ..Self::default()
        })
    }

    /// Create public, immutable vault metadata. Persist it separately for reopen.
    /// It contains no credential and is authenticated by the password vault.
    pub fn metadata(&self) -> Result<VaultMetadata, Error> {
        self.validate()?;
        Ok(VaultMetadata {
            wallet_id: ark30_crypto::random_array()?,
            identity: self.human_id.clone(),
            policy_id: ark30_crypto::hash_parts(&[b"ARK-30/ALPHA/LOCAL-HOST/v1"]),
            network: self.network.clone(),
        })
    }
    pub(crate) fn validate(&self) -> Result<(), Error> {
        for value in [&self.human_id, &self.agent_id, &self.domain, &self.network] {
            text(value, 128)?;
        }
        if self.human_id == self.agent_id || !self.network.starts_with("local:") {
            return Err(Error::Invalid);
        }
        self.kdf.validate()?;
        Ok(())
    }
}

/// JSON-facing profile names; these always select complete mandatory suites.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// ML-DSA-65.
    Standard,
    /// ML-DSA-87 AND SLH-DSA level 3.
    Protected,
    /// ML-DSA-87 AND SLH-DSA level 5.
    Root,
}
impl Profile {
    pub(crate) fn core(self) -> v2::Profile {
        match self {
            Self::Standard => v2::Profile::Standard,
            Self::Protected => v2::Profile::Protected,
            Self::Root => v2::Profile::Root,
        }
    }
    pub(crate) fn from_core(value: v2::Profile) -> Self {
        match value {
            v2::Profile::Standard => Self::Standard,
            v2::Profile::Protected => Self::Protected,
            v2::Profile::Root => Self::Root,
        }
    }
}
/// Explicit governed suite choice; every migration pins the complete target set.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Suite {
    /// Profile's working-group SHA2 suite.
    #[default]
    Current,
    /// Explicit profile's SHA2 suite.
    Sha2,
    /// Archived SHAKE suite, requiring a governed migration.
    Shake,
}
impl Suite {
    pub(crate) fn algorithms(self, profile: Profile) -> Vec<AlgorithmId> {
        match (self, profile) {
            (Self::Shake, Profile::Protected) => {
                vec![AlgorithmId::MlDsa87, AlgorithmId::SlhDsaShake192s]
            }
            (Self::Shake, Profile::Root) => {
                vec![AlgorithmId::MlDsa87, AlgorithmId::SlhDsaShake256s]
            }
            _ => profile.core().algorithms().to_vec(),
        }
    }
}
/// Application operating mode controlled by a Root-signed policy transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Normal reference-host authorization.
    Normal,
    /// Require both lattice and hash signature families.
    Guarded,
    /// Freeze operational acceptance.
    Bunker,
    /// Freeze operations during suite migration.
    CriticalMigration,
    /// Freeze operations during authority recovery.
    Recovery,
}
impl Mode {
    pub(crate) fn core(self) -> ark30_core::lifecycle::OperatingMode {
        use ark30_core::lifecycle::OperatingMode as M;
        match self {
            Self::Normal => M::Normal,
            Self::Guarded => M::Guarded,
            Self::Bunker => M::Bunker,
            Self::CriticalMigration => M::CriticalMigration,
            Self::Recovery => M::Recovery,
        }
    }
    pub(crate) fn from_core(mode: ark30_core::lifecycle::OperatingMode) -> Self {
        use ark30_core::lifecycle::OperatingMode as M;
        match mode {
            M::Normal => Self::Normal,
            M::Guarded => Self::Guarded,
            M::Bunker => Self::Bunker,
            M::CriticalMigration => Self::CriticalMigration,
            M::Recovery => Self::Recovery,
        }
    }
}
/// Monotone operational algorithm registry status, governed by Root.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlgorithmStatus {
    /// Allowed for exact pinned suites.
    Allowed,
    /// Still accepted but scheduled for migration.
    Deprecated,
    /// Permanently disabled for operational suites.
    Disabled,
}
impl AlgorithmStatus {
    pub(crate) fn core(self) -> ark30_core::lifecycle::AlgorithmStatus {
        use ark30_core::lifecycle::AlgorithmStatus as S;
        match self {
            Self::Allowed => S::Allowed,
            Self::Deprecated => S::Deprecated,
            Self::Disabled => S::Disabled,
        }
    }
}

/// A typed business or governance action. The canonical action bytes are signed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    /// Move local reference units. Agent actions require a live bounded grant.
    Transfer {
        /// Exact human or agent identity.
        actor: String,
        /// Local reference recipient label.
        recipient: String,
        /// Positive reference units.
        amount: u64,
        /// Exact tool capability.
        tool: String,
        /// Exact resource scope.
        scope: String,
        /// Required grant for agent execution; absent for direct human execution.
        #[serde(default)]
        grant_id: Option<String>,
    },
    /// Accept a bound external request. The caller owns external execution and reconciliation.
    External {
        /// Exact human or agent identity.
        actor: String,
        /// External operation name, outside the reserved alpha namespace.
        operation: String,
        /// Public exact action bytes; never place a secret in this field.
        context: Vec<u8>,
        /// Exact tool capability.
        tool: String,
        /// Exact resource scope.
        scope: String,
        /// Agent grant ID; each external acceptance consumes one budget unit.
        #[serde(default)]
        grant_id: Option<String>,
    },
    /// Give this agent bounded tool/scope authority from the human identity.
    Grant {
        /// Exact agent identity.
        agent: String,
        /// Allowed tool names, matched exactly.
        tools: Vec<String>,
        /// Allowed resource scopes, matched exactly.
        scopes: Vec<String>,
        /// Cumulative reference-unit and external-call ceiling.
        budget: u64,
        /// Absolute Unix expiry in milliseconds.
        expires_at_ms: u64,
    },
    /// Replace constraints and increment a grant revision; spent units persist.
    ReviseGrant {
        /// Existing grant ID.
        grant_id: String,
        /// Replacement exact allowed tools.
        tools: Vec<String>,
        /// Replacement exact allowed scopes.
        scopes: Vec<String>,
        /// Replacement lifetime ceiling, at least the already spent amount.
        budget: u64,
        /// Replacement absolute Unix expiry.
        expires_at_ms: u64,
    },
    /// Pause or resume one grant and increment its revision.
    PauseGrant {
        /// Existing grant ID.
        grant_id: String,
        /// Whether acceptance is paused.
        paused: bool,
    },
    /// Permanently revoke one grant and increment its revision.
    RevokeGrant {
        /// Grant ID to revoke permanently.
        grant_id: String,
    },
    /// Root-signed profile or exact mandatory suite migration.
    Migrate {
        /// Identity governed by its current Root.
        actor: String,
        /// New named operational profile.
        profile: Profile,
        /// New exact mandatory suite; no fallback or signature subset.
        #[serde(default)]
        suite: Suite,
    },
    /// Replace Root authority and the operational checkpoint under current Root.
    RotateRoot {
        /// Identity whose independent Root and operational keys are replaced.
        actor: String,
    },
    /// Enter a governed operating mode.
    SetMode {
        /// Governed identity.
        actor: String,
        /// New Root-pinned operating posture.
        mode: Mode,
    },
    /// Root-signed monotone retirement of an operational algorithm.
    SetAlgorithmStatus {
        /// Governed identity.
        actor: String,
        /// Explicit registered algorithm wire ID.
        algorithm: u16,
        /// New monotone operational registry status.
        status: AlgorithmStatus,
    },
    /// Replace Root and operational authority using the independently precommitted credential.
    Recover {
        /// Identity recovered under its independent precommitted credential.
        actor: String,
    },
}
impl Command {
    pub(crate) fn actor<'a>(&'a self, human: &'a str) -> &'a str {
        match self {
            Self::Transfer { actor, .. }
            | Self::External { actor, .. }
            | Self::Migrate { actor, .. }
            | Self::RotateRoot { actor }
            | Self::SetMode { actor, .. }
            | Self::SetAlgorithmStatus { actor, .. }
            | Self::Recover { actor } => actor,
            _ => human,
        }
    }
    pub(crate) fn governance(&self) -> bool {
        matches!(
            self,
            Self::Migrate { .. }
                | Self::RotateRoot { .. }
                | Self::SetMode { .. }
                | Self::SetAlgorithmStatus { .. }
                | Self::Recover { .. }
        )
    }
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Transfer { .. } => "alpha.transfer",
            Self::External { operation, .. } => operation,
            Self::Grant { .. } => "alpha.grant",
            Self::ReviseGrant { .. } => "alpha.grant.revise",
            Self::PauseGrant { .. } => "alpha.grant.pause",
            Self::RevokeGrant { .. } => "alpha.grant.revoke",
            Self::Migrate { .. } => "alpha.policy.migrate",
            Self::RotateRoot { .. } => "alpha.root.rotate",
            Self::SetMode { .. } => "alpha.mode",
            Self::SetAlgorithmStatus { .. } => "alpha.algorithm.status",
            Self::Recover { .. } => "alpha.recover",
        }
    }
}

/// Durable human-to-agent authority. No wildcard matching is performed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    /// Authorization ID of the creating human action.
    pub id: String,
    /// Pinned grantor identity.
    pub human: String,
    /// Exact grantee identity.
    pub agent: String,
    /// Exact allowed tools.
    pub tools: Vec<String>,
    /// Exact allowed scopes.
    pub scopes: Vec<String>,
    /// Lifetime cumulative spending ceiling.
    pub budget: u64,
    /// Units already accepted under this grant.
    pub spent: u64,
    /// Absolute expiry in Unix milliseconds.
    pub expires_at_ms: u64,
    /// Pause flag.
    pub paused: bool,
    /// Permanent revocation flag.
    pub revoked: bool,
    /// Monotonically increasing constraint revision.
    pub revision: u64,
}

/// Outbox lifecycle persisted before and after explicit approval.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingStatus {
    /// Await exact-ID approval.
    Prepared,
    /// Signatures are durable and execution may be attempted.
    Approved,
}

/// Secret-free exact action for inspection. No signing occurs during prepare.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PreparedAction {
    /// Exact cryptographic action ID required by approve and execute.
    pub id: String,
    /// Identity whose checkpoint is consumed.
    pub actor: String,
    /// Fully specified business action.
    pub command: Command,
    /// Preparation timestamp.
    pub prepared_at_ms: u64,
    /// Last instant before approval/execution expires.
    pub expires_at_ms: u64,
    /// Durable outbox status.
    pub status: PendingStatus,
    /// Policy against which the action was prepared.
    pub policy_id: String,
    /// Pinned grant revision; changes make the pending agent action stale.
    pub grant_revision: Option<u64>,
}
/// Public successful local acceptance receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    /// Accepted exact action ID; retries return this same receipt.
    pub id: String,
    /// Accepting identity.
    pub actor: String,
    /// Verified exact effect.
    pub command: Command,
    /// Host acceptance time.
    pub accepted_at_ms: u64,
    /// Next expected sequence after acceptance.
    pub sequence: u64,
    /// Public policy checkpoint after acceptance.
    pub policy_id: String,
    /// Content digest of the public signed artifact.
    pub artifact_digest: String,
    /// Exact public canonical action context covered by authorization signatures.
    pub operation_context: Vec<u8>,
}
/// Redacted checkpoint and policy status for one identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IdentityStatus {
    /// Stable public identity.
    pub id: String,
    /// Pinned current policy ID.
    pub policy_id: String,
    /// Current policy generation.
    pub policy_version: u64,
    /// Operational profile.
    pub profile: Profile,
    /// Exact mandatory algorithm wire IDs.
    pub algorithms: Vec<u16>,
    /// Complete operational algorithm registry and retirement status.
    pub algorithm_statuses: BTreeMap<u16, AlgorithmStatus>,
    /// Current operational key epoch.
    pub key_epoch: u64,
    /// Next expected sequence.
    pub sequence: u64,
    /// Current independent recovery epoch.
    pub recovery_epoch: u64,
    /// Current authority commitment; never a private key.
    pub commitment: String,
    /// Governed operating mode.
    pub mode: Mode,
}
/// Public redacted state; safe to serve without exporting the encrypted vault.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Status {
    /// Distinct experimental adapter schema.
    pub schema: String,
    /// Explicit experimental status.
    pub experimental: bool,
    /// Exact local network.
    pub network: String,
    /// Human authority.
    pub human: IdentityStatus,
    /// Independently keyed agent authority.
    pub agent: IdentityStatus,
    /// Local reference balance.
    pub balance: u64,
    /// Local accepted recipient totals.
    pub recipients: BTreeMap<String, u64>,
    /// Current bounded authority grants.
    pub grants: Vec<Grant>,
    /// Durable prepared or approved outbox action.
    pub pending: Option<PreparedAction>,
    /// Number of accepted public proof events.
    pub history_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct HostState {
    pub balance: u64,
    pub recipients: BTreeMap<String, u64>,
    pub grants: BTreeMap<String, Grant>,
}
impl HostState {
    pub(crate) fn new(balance: u64) -> Self {
        Self {
            balance,
            recipients: BTreeMap::new(),
            grants: BTreeMap::new(),
        }
    }
    pub(crate) fn apply(
        &mut self,
        command: &Command,
        id: &str,
        human: &str,
        agent: &str,
        now: u64,
        expected_revision: Option<u64>,
    ) -> Result<(), Error> {
        match command {
            Command::External {
                actor,
                operation,
                context,
                tool,
                scope,
                grant_id,
            } => {
                text(operation, 128)?;
                text(tool, 128)?;
                text(scope, 128)?;
                if operation.starts_with("alpha.") || context.len() > 8192 {
                    return Err(Error::Invalid);
                }
                if actor == agent {
                    let grant = self
                        .grants
                        .get_mut(grant_id.as_ref().ok_or(Error::Denied)?)
                        .ok_or(Error::Denied)?;
                    if grant.agent != *actor
                        || grant.human != human
                        || grant.paused
                        || grant.revoked
                        || now >= grant.expires_at_ms
                        || !grant.tools.contains(tool)
                        || !grant.scopes.contains(scope)
                        || expected_revision != Some(grant.revision)
                        || grant.spent.checked_add(1).ok_or(Error::Limit)? > grant.budget
                    {
                        return Err(Error::Denied);
                    }
                    grant.spent += 1;
                } else if actor != human || grant_id.is_some() || expected_revision.is_some() {
                    return Err(Error::Denied);
                }
            }
            Command::Transfer {
                actor,
                recipient,
                amount,
                tool,
                scope,
                grant_id,
            } => {
                text(recipient, 128)?;
                text(tool, 128)?;
                text(scope, 128)?;
                if *amount == 0 || *amount > self.balance {
                    return Err(Error::Denied);
                }
                if actor == agent {
                    let grant = self
                        .grants
                        .get_mut(grant_id.as_ref().ok_or(Error::Denied)?)
                        .ok_or(Error::Denied)?;
                    if grant.agent != *actor
                        || grant.human != human
                        || grant.paused
                        || grant.revoked
                        || now >= grant.expires_at_ms
                        || !grant.tools.contains(tool)
                        || !grant.scopes.contains(scope)
                        || expected_revision != Some(grant.revision)
                        || grant.spent.checked_add(*amount).ok_or(Error::Limit)? > grant.budget
                    {
                        return Err(Error::Denied);
                    }
                    grant.spent += amount;
                } else if actor != human || grant_id.is_some() || expected_revision.is_some() {
                    return Err(Error::Denied);
                }
                self.balance -= amount;
                let total = self.recipients.entry(recipient.clone()).or_default();
                *total = total.checked_add(*amount).ok_or(Error::Limit)?;
            }
            Command::Grant {
                agent: grantee,
                tools,
                scopes,
                budget,
                expires_at_ms,
            } => {
                constraints(tools, scopes, *budget, *expires_at_ms, now)?;
                if grantee != agent || self.grants.len() >= 64 || self.grants.contains_key(id) {
                    return Err(Error::Denied);
                }
                self.grants.insert(
                    id.into(),
                    Grant {
                        id: id.into(),
                        human: human.into(),
                        agent: grantee.clone(),
                        tools: tools.clone(),
                        scopes: scopes.clone(),
                        budget: *budget,
                        spent: 0,
                        expires_at_ms: *expires_at_ms,
                        paused: false,
                        revoked: false,
                        revision: 1,
                    },
                );
            }
            Command::ReviseGrant {
                grant_id,
                tools,
                scopes,
                budget,
                expires_at_ms,
            } => {
                constraints(tools, scopes, *budget, *expires_at_ms, now)?;
                let grant = self.grants.get_mut(grant_id).ok_or(Error::Denied)?;
                if grant.revoked || *budget < grant.spent {
                    return Err(Error::Denied);
                }
                grant.tools = tools.clone();
                grant.scopes = scopes.clone();
                grant.budget = *budget;
                grant.expires_at_ms = *expires_at_ms;
                grant.revision = grant.revision.checked_add(1).ok_or(Error::Limit)?;
            }
            Command::PauseGrant { grant_id, paused } => {
                let grant = self.grants.get_mut(grant_id).ok_or(Error::Denied)?;
                if grant.revoked {
                    return Err(Error::Denied);
                }
                grant.paused = *paused;
                grant.revision = grant.revision.checked_add(1).ok_or(Error::Limit)?;
            }
            Command::RevokeGrant { grant_id } => {
                let grant = self.grants.get_mut(grant_id).ok_or(Error::Denied)?;
                if grant.revoked {
                    return Err(Error::Denied);
                }
                grant.revoked = true;
                grant.revision = grant.revision.checked_add(1).ok_or(Error::Limit)?;
            }
            _ => {}
        }
        Ok(())
    }
    pub(crate) fn digest(&self) -> Result<String, Error> {
        Ok(hex(&ark30_crypto::hash_parts(&[
            b"ARK-30/ALPHA/HOST/v1",
            &serde_json::to_vec(self)?,
        ])))
    }
}
pub(crate) fn text(value: &str, max: usize) -> Result<(), Error> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}
fn constraints(
    tools: &[String],
    scopes: &[String],
    budget: u64,
    expiry: u64,
    now: u64,
) -> Result<(), Error> {
    if tools.is_empty()
        || tools.len() > 16
        || scopes.is_empty()
        || scopes.len() > 16
        || budget == 0
        || expiry <= now
        || expiry - now > 365 * 24 * 60 * 60 * 1000
    {
        return Err(Error::Denied);
    }
    for list in [tools, scopes] {
        let mut seen = std::collections::BTreeSet::new();
        for value in list {
            text(value, 128)?;
            if !seen.insert(value) {
                return Err(Error::Invalid);
            }
        }
    }
    Ok(())
}
