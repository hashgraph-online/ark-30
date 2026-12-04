use crate::{
    Command, Error, ExecutionReceipt, IdentityStatus, Mode, PendingStatus, PreparedAction, Profile,
    Status, b64, hex, unb64,
};
use crate::{archive::digest, model::HostState};
use ark30_core::{
    PublicKeyBundle,
    lifecycle::{GovernedIdentity, PolicyUpdate, SignedPolicy},
    v2,
};
use ark30_crypto::RustCryptoProvider;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const COMMAND_EXTENSION: &str = "org.ark.alpha.command.v1";
pub(crate) const MAX_EVENTS: usize = 256;

/// Public genesis policy and independently pinnable Root bundle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PublicGenesis {
    /// Stable public identity.
    pub identity: String,
    /// Base64 exact public Root bundle.
    pub root: String,
    /// Base64 exact signed genesis policy.
    pub artifact: String,
}
/// One accepted proof event; artifact bytes use base64 to avoid JSON byte arrays.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PublicEvent {
    /// Exact action inspected and approved before acceptance.
    pub prepared: PreparedAction,
    /// Local host acceptance receipt.
    pub receipt: ExecutionReceipt,
    /// Base64 v2 authorization or experimental signed policy object.
    pub artifact: String,
}
/// Exportable public replay transcript. It never includes the encrypted store,
/// private keys, password, recovery credential or helper recovery auth codes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PublicProof {
    /// Explicit experimental wire name.
    pub schema: String,
    /// Exact human identity.
    pub human_id: String,
    /// Exact independently keyed agent identity.
    pub agent_id: String,
    /// Exact local network.
    pub network: String,
    /// Initial local reference units.
    pub initial_balance: u64,
    /// Human and agent signed initial policies.
    pub genesis: Vec<PublicGenesis>,
    /// Accepted events in local atomic commit order.
    pub events: Vec<PublicEvent>,
    /// Expected final local effect digest, checked during replay.
    pub host_digest: String,
}
impl PublicProof {
    /// Root bundle digests for independent identity pinning.
    pub fn root_pins(&self) -> Result<BTreeMap<String, String>, Error> {
        self.genesis
            .iter()
            .map(|g| Ok((g.identity.clone(), digest(&unb64(&g.root)?))))
            .collect()
    }
    /// Pin this full genesis descriptor separately to authenticate the local host
    /// configuration as well as both Root bundles. It excludes later events.
    pub fn genesis_digest(&self) -> Result<String, Error> {
        Ok(digest(&serde_json::to_vec(&(
            &self.schema,
            &self.human_id,
            &self.agent_id,
            &self.network,
            self.initial_balance,
            &self.genesis,
        ))?))
    }
    /// Digest of this exact accepted public transcript and host checkpoint.
    /// Recovery import requires an independently fresh pin of this value.
    pub fn checkpoint_digest(&self) -> Result<String, Error> {
        Ok(digest(&serde_json::to_vec(self)?))
    }
}

/// Replay public signatures, policy transitions, grants and local effects with
/// an isolated verifier that never opens a secret store. This establishes chain
/// consistency; callers must independently authenticate genesis and freshness.
pub fn verify_public_proof(proof: &PublicProof) -> Result<Status, Error> {
    let replay = replay(proof)?;
    replay.status(proof, None)
}
/// Additionally require caller-pinned Root digests. A deployment should also pin
/// [`PublicProof::genesis_digest`] and a fresh acceptance checkpoint externally.
pub fn verify_public_proof_pinned(
    proof: &PublicProof,
    pinned_roots: &BTreeMap<String, String>,
) -> Result<Status, Error> {
    if &proof.root_pins()? != pinned_roots {
        return Err(Error::Denied);
    }
    verify_public_proof(proof)
}

pub(crate) struct Replay {
    pub identities: BTreeMap<String, GovernedIdentity>,
    pub host: HostState,
}
impl Replay {
    pub fn status(
        &self,
        proof: &PublicProof,
        pending: Option<PreparedAction>,
    ) -> Result<Status, Error> {
        Ok(Status {
            schema: "ARK-30/ALPHA-STATUS/1".into(),
            experimental: true,
            network: proof.network.clone(),
            human: identity_status(self.identities.get(&proof.human_id).ok_or(Error::Invalid)?)?,
            agent: identity_status(self.identities.get(&proof.agent_id).ok_or(Error::Invalid)?)?,
            balance: self.host.balance,
            recipients: self.host.recipients.clone(),
            grants: self.host.grants.values().cloned().collect(),
            pending,
            history_count: proof.events.len(),
        })
    }
}
pub(crate) fn replay(proof: &PublicProof) -> Result<Replay, Error> {
    if proof.schema != "ARK-30/ALPHA-PROOF/1"
        || proof.human_id == proof.agent_id
        || proof.genesis.len() != 2
        || proof.events.len() > MAX_EVENTS
        || !proof.network.starts_with("local:")
    {
        return Err(Error::Invalid);
    }
    let verifier = RustCryptoProvider::new();
    let mut identities = BTreeMap::new();
    for genesis in &proof.genesis {
        let root = PublicKeyBundle::decode(&unb64(&genesis.root)?)?;
        let signed = SignedPolicy::decode(&unb64(&genesis.artifact)?)?;
        let identity = GovernedIdentity::bootstrap(&signed, &root, &verifier)?;
        if identity.policy().identity != genesis.identity.as_bytes()
            || identity.policy().network != proof.network
            || identity.policy().purpose != "alpha-host"
            || identities
                .insert(genesis.identity.clone(), identity)
                .is_some()
        {
            return Err(Error::Invalid);
        }
    }
    if !identities.contains_key(&proof.human_id) || !identities.contains_key(&proof.agent_id) {
        return Err(Error::Invalid);
    }
    let mut output = Replay {
        identities,
        host: HostState::new(proof.initial_balance),
    };
    let mut seen = std::collections::BTreeSet::new();
    for event in &proof.events {
        if !seen.insert(&event.receipt.id) {
            return Err(Error::Invalid);
        }
        apply_event(
            &mut output,
            event,
            &proof.human_id,
            &proof.agent_id,
            &verifier,
        )?;
    }
    if output.host.digest() != Ok(proof.host_digest.clone()) {
        return Err(Error::Invalid);
    }
    Ok(output)
}

pub(crate) fn apply_event(
    replay: &mut Replay,
    event: &PublicEvent,
    human: &str,
    agent: &str,
    verifier: &RustCryptoProvider,
) -> Result<(), Error> {
    let prepared = &event.prepared;
    let receipt = &event.receipt;
    let command = &prepared.command;
    if prepared.id != receipt.id
        || prepared.actor != receipt.actor
        || prepared.command != receipt.command
        || prepared.actor != command.actor(human)
        || prepared.status != PendingStatus::Approved
        || receipt.accepted_at_ms < prepared.prepared_at_ms
        || receipt.accepted_at_ms >= prepared.expires_at_ms
        || prepared.expires_at_ms - prepared.prepared_at_ms > 600_000
    {
        return Err(Error::Invalid);
    }
    let artifact = unb64(&event.artifact)?;
    if digest(&artifact) != receipt.artifact_digest {
        return Err(Error::Invalid);
    }
    let identity = replay
        .identities
        .get_mut(&prepared.actor)
        .ok_or(Error::Denied)?;
    if hex(identity.policy_id()) != prepared.policy_id {
        return Err(Error::Invalid);
    }
    if command.governance() {
        let signed = SignedPolicy::decode(&artifact)?;
        let update = PolicyUpdate::decode(&signed.update)?;
        if policy_action_id(&update)? != prepared.id || !receipt.operation_context.is_empty() {
            return Err(Error::Invalid);
        }
        validate_policy_command(identity, &update, command)?;
        if matches!(command, Command::Recover { .. }) {
            identity.apply_recovery(&signed, verifier)?;
            for grant in replay.host.grants.values_mut() {
                if grant.human == prepared.actor || grant.agent == prepared.actor {
                    grant.revoked = true;
                    grant.revision = grant.revision.checked_add(1).ok_or(Error::Limit)?;
                }
            }
        } else {
            identity.apply_policy(&signed, verifier)?;
        }
    } else {
        let signed = v2::Signed::decode(&artifact)?;
        let verified = identity.verify(&signed, receipt.accepted_at_ms, verifier)?;
        let envelope = verified.envelope();
        if hex(verified.id()) != prepared.id
            || envelope.operation != command.name()
            || envelope.issued_at_ms != prepared.prepared_at_ms
            || envelope.expires_at_ms != prepared.expires_at_ms
            || envelope.operation_context != action_context(command, prepared.grant_revision)?
            || receipt.operation_context != envelope.operation_context
            || envelope.extensions.get(COMMAND_EXTENSION)
                != Some(&command_extension(command, prepared.grant_revision)?)
        {
            return Err(Error::Invalid);
        }
        let mut next_host = replay.host.clone();
        next_host.apply(
            command,
            &prepared.id,
            human,
            agent,
            receipt.accepted_at_ms,
            prepared.grant_revision,
        )?;
        identity.apply_authorization(verified)?;
        replay.host = next_host;
    }
    if receipt.sequence != identity.state().sequence
        || receipt.policy_id != hex(identity.policy_id())
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(crate) fn identity_status(identity: &GovernedIdentity) -> Result<IdentityStatus, Error> {
    let policy = identity.policy();
    let state = identity.state();
    Ok(IdentityStatus {
        id: String::from_utf8(policy.identity.clone()).map_err(|_| Error::Invalid)?,
        policy_id: hex(identity.policy_id()),
        policy_version: policy.policy_version,
        profile: Profile::from_core(policy.operational_profile),
        algorithms: policy
            .required_algorithms
            .iter()
            .map(|a| a.wire_id())
            .collect(),
        algorithm_statuses: policy
            .algorithm_status
            .iter()
            .map(|(algorithm, status)| (*algorithm, status))
            .map(|(algorithm, status)| {
                (
                    algorithm.wire_id(),
                    match status {
                        ark30_core::lifecycle::AlgorithmStatus::Allowed => {
                            crate::AlgorithmStatus::Allowed
                        }
                        ark30_core::lifecycle::AlgorithmStatus::Deprecated => {
                            crate::AlgorithmStatus::Deprecated
                        }
                        ark30_core::lifecycle::AlgorithmStatus::Disabled => {
                            crate::AlgorithmStatus::Disabled
                        }
                    },
                )
            })
            .collect(),
        key_epoch: state.key_epoch,
        sequence: state.sequence,
        recovery_epoch: state.recovery_epoch,
        commitment: hex(&state.commitment),
        mode: Mode::from_core(policy.mode),
    })
}
pub(crate) fn policy_action_id(update: &PolicyUpdate) -> Result<String, Error> {
    Ok(hex(&ark30_crypto::hash_parts(&[
        b"ARK-30/ALPHA/PREPARED-POLICY/v1",
        &update.signing_bytes()?,
    ])))
}
pub(crate) fn action_context(command: &Command, revision: Option<u64>) -> Result<Vec<u8>, Error> {
    if let Command::External { context, .. } = command {
        return Ok(context.clone());
    }
    Ok(ark30_codec::encode(&ark30_codec::Value::Map(vec![
        (0, ark30_codec::Value::Bytes(serde_json::to_vec(command)?)),
        (
            1,
            ark30_codec::Value::Array(
                revision
                    .map(ark30_codec::Value::Unsigned)
                    .into_iter()
                    .collect(),
            ),
        ),
    ]))?)
}
pub(crate) fn command_extension(
    command: &Command,
    revision: Option<u64>,
) -> Result<v2::Extension, Error> {
    let bytes = serde_json::to_vec(&(command, revision))?;
    Ok(v2::Extension {
        mandatory: false,
        bytes: ark30_codec::encode(&ark30_codec::Value::Bytes(
            ark30_crypto::hash_parts(&[b"ARK-30/ALPHA/COMMAND/v1", &bytes]).to_vec(),
        ))?,
    })
}
pub(crate) fn validate_policy_command(
    identity: &GovernedIdentity,
    update: &PolicyUpdate,
    command: &Command,
) -> Result<(), Error> {
    let mut expected = identity.policy().clone();
    expected.policy_version = expected.policy_version.checked_add(1).ok_or(Error::Limit)?;
    expected.previous_policy_id = *identity.policy_id();
    match command {
        Command::Migrate { profile, suite, .. } => {
            expected.operational_profile = profile.core();
            expected.required_algorithms = suite.algorithms(*profile);
        }
        Command::RotateRoot { .. } => {
            if update.manifest.root_public_keys == expected.root_public_keys {
                return Err(Error::Invalid);
            }
            expected.root_public_keys = update.manifest.root_public_keys.clone();
        }
        Command::SetMode { mode, .. } => {
            expected.mode = mode.core();
        }
        Command::SetAlgorithmStatus {
            algorithm, status, ..
        } => {
            let id = ark30_core::AlgorithmId::from_wire((*algorithm).into())?;
            let entry = expected
                .algorithm_status
                .iter_mut()
                .find(|(a, _)| *a == id)
                .ok_or(Error::Invalid)?;
            entry.1 = status.core();
        }
        Command::Recover { .. } => {
            expected.root_public_keys = update.manifest.root_public_keys.clone();
            expected.recovery_public_keys = update.manifest.recovery_public_keys.clone();
            expected.mode = ark30_core::lifecycle::OperatingMode::Normal;
            if expected.recovery_public_keys == identity.policy().recovery_public_keys {
                return Err(Error::Invalid);
            }
        }
        _ => return Err(Error::Invalid),
    }
    if expected != update.manifest {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct GenesisRef {
    pub identity: String,
    pub root: String,
    pub artifact_digest: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PendingDisk {
    pub public: PreparedAction,
    pub unsigned: String,
    pub signed_digest: Option<String>,
    pub next_salt: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct DiskState {
    pub schema: String,
    pub human_id: String,
    pub agent_id: String,
    pub domain: String,
    pub network: String,
    pub initial_balance: u64,
    pub genesis: Vec<GenesisRef>,
    pub events: Vec<String>,
    pub host_digest: String,
    pub pending: Option<PendingDisk>,
    pub salts: BTreeMap<String, String>,
}
impl DiskState {
    pub fn proof(&self, archive: &dyn crate::ProofStore) -> Result<PublicProof, Error> {
        let genesis = self
            .genesis
            .iter()
            .map(|g| {
                Ok(PublicGenesis {
                    identity: g.identity.clone(),
                    root: g.root.clone(),
                    artifact: b64(&archive.get(&g.artifact_digest)?),
                })
            })
            .collect::<Result<_, Error>>()?;
        let events = self
            .events
            .iter()
            .map(|id| Ok(serde_json::from_slice(&archive.get(id)?)?))
            .collect::<Result<_, Error>>()?;
        Ok(PublicProof {
            schema: "ARK-30/ALPHA-PROOF/1".into(),
            human_id: self.human_id.clone(),
            agent_id: self.agent_id.clone(),
            network: self.network.clone(),
            initial_balance: self.initial_balance,
            genesis,
            events,
            host_digest: self.host_digest.clone(),
        })
    }
}
