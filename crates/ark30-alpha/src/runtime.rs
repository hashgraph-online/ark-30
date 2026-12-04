use crate::{
    AlphaConfig, Command, Error, ExecutionReceipt, PendingStatus, PreparedAction, ProofStore,
    PublicProof, Status, b64, hex, unb64,
};
use crate::{
    archive::digest,
    keys::KeyInventory,
    model::HostState,
    proof::{self, DiskState, GenesisRef, PendingDisk, PublicEvent, Replay},
};
use ark30_core::{
    AlgorithmId,
    lifecycle::{GovernedIdentity, OperatingMode, PolicyManifest, PolicyUpdate, SignedPolicy},
    v2,
};
use ark30_keystore::{
    KdfParameters, SecretBytes, SecretReader, SecretWriter, SnapshotStore, Vault, VaultMetadata,
};
use std::{collections::BTreeMap, sync::Arc};

const MAGIC: &[u8] = b"ARKA-SNAPSHOT-1";
const CREDENTIAL_MAGIC: &[u8] = b"ARKA-CREDENTIALS-1";

/// Experimental headless SDK with explicit prepare, inspect, approve, execute.
/// Passwords are caller-owned; this object retains only the Vault's zeroizing
/// unlocking key. Drop the runtime to end the authenticated local session.
pub struct AlphaRuntime<S: SnapshotStore> {
    vault: Vault<S>,
    archive: Arc<dyn ProofStore>,
    disk: DiskState,
    replay: Replay,
    keys: KeyInventory,
    poisoned: bool,
}
impl<S: SnapshotStore> AlphaRuntime<S> {
    /// Create distinct human, agent, Root and independent recovery key bundles.
    /// The supplied store must be absent. Public genesis objects are archived
    /// before the encrypted snapshot durably accepts their references.
    pub fn create(
        store: S,
        metadata: VaultMetadata,
        password: &[u8],
        config: AlphaConfig,
        archive: Arc<dyn ProofStore>,
    ) -> Result<Self, Error> {
        config.validate()?;
        metadata.validate()?;
        if metadata.identity != config.human_id || metadata.network != config.network {
            return Err(Error::Invalid);
        }
        let mut keys = KeyInventory::new();
        let mut genesis = Vec::new();
        let mut identities = BTreeMap::new();
        let mut salts = BTreeMap::new();
        for id in [&config.human_id, &config.agent_id] {
            let root = keys.generate(&root_slot(id), v2::Profile::Root.algorithms())?;
            let recovery = keys.generate(&recovery_slot(id), v2::Profile::Root.algorithms())?;
            let operational = keys.generate(&op_slot(id), v2::Profile::Standard.algorithms())?;
            let salt = ark30_crypto::random_array::<32>()?;
            let manifest = PolicyManifest {
                domain: config.domain.clone(),
                network: config.network.clone(),
                purpose: "alpha-host".into(),
                identity: id.as_bytes().to_vec(),
                policy_version: 1,
                previous_policy_id: [0; 64],
                operational_profile: v2::Profile::Standard,
                required_algorithms: v2::Profile::Standard.algorithms().to_vec(),
                algorithm_status: PolicyManifest::all_allowed(),
                mode: OperatingMode::Normal,
                root_public_keys: root.clone(),
                recovery_public_keys: Some(recovery),
                recovery_binding: None,
            };
            let state = v2::State {
                key_epoch: 0,
                sequence: 0,
                recovery_epoch: 0,
                commitment: v2::commitment(&operational, &salt, 0, &manifest.id()?)?,
            };
            let update = PolicyUpdate {
                manifest,
                previous_state: None,
                next_state: state,
            };
            let signed = SignedPolicy {
                update: update.encode()?,
                signatures: keys.sign(&root_slot(id), &update.signing_bytes()?)?,
            };
            let artifact = signed.encode()?;
            let artifact_digest = archive.put(&artifact)?;
            let identity = GovernedIdentity::bootstrap(&signed, &root, &keys.provider)?;
            genesis.push(GenesisRef {
                identity: id.clone(),
                root: b64(&root.encode()?),
                artifact_digest,
            });
            identities.insert(id.clone(), identity);
            salts.insert(id.clone(), b64(&salt));
        }
        let host = HostState::new(config.initial_balance);
        let disk = DiskState {
            schema: "ARK-30/ALPHA-SNAPSHOT/1".into(),
            human_id: config.human_id,
            agent_id: config.agent_id,
            domain: config.domain,
            network: config.network,
            initial_balance: config.initial_balance,
            genesis,
            events: Vec::new(),
            host_digest: host.digest()?,
            pending: None,
            salts,
        };
        let plaintext = encode_snapshot(&disk, &keys)?;
        let vault = Vault::create_password(store, metadata, password, config.kdf, &plaintext)?;
        Ok(Self {
            vault,
            archive,
            disk,
            replay: Replay { identities, host },
            keys,
            poisoned: false,
        })
    }

    /// Authenticate, replay public accepted history, validate secret key openings
    /// and restore the exact durable prepared/approved outbox after a restart.
    pub fn open(
        store: S,
        expected: &VaultMetadata,
        password: &[u8],
        archive: Arc<dyn ProofStore>,
    ) -> Result<Self, Error> {
        let mut vault = Vault::open(store, expected)?;
        let plaintext = vault.unlock_password(password)?;
        let (disk, keys) = decode_snapshot(&plaintext)?;
        validate_disk(&disk, expected)?;
        let public = disk.proof(archive.as_ref())?;
        let replay = proof::replay(&public)?;
        let runtime = Self {
            vault,
            archive,
            disk,
            replay,
            keys,
            poisoned: false,
        };
        runtime.validate_keys()?;
        runtime.validate_pending()?;
        Ok(runtime)
    }

    /// Create an absent replacement vault using an independently authenticated
    /// public checkpoint, with no previous operational or Root private keys.
    /// Only a matching precommitted recovery credential can restore signing.
    /// Expected genesis and fresh checkpoint pins must come from an independent
    /// trust source, not from the supplied transcript or an old backup itself.
    #[allow(clippy::too_many_arguments)]
    pub fn restore_from_checkpoint(
        store: S,
        metadata: VaultMetadata,
        password: &[u8],
        public: &PublicProof,
        expected_genesis_digest: &str,
        expected_checkpoint_digest: &str,
        parameters: KdfParameters,
        archive: Arc<dyn ProofStore>,
    ) -> Result<Self, Error> {
        if public.genesis_digest()? != expected_genesis_digest
            || public.checkpoint_digest()? != expected_checkpoint_digest
        {
            return Err(Error::Denied);
        }
        let replay = proof::replay(public)?;
        if metadata.identity != public.human_id || metadata.network != public.network {
            return Err(Error::Invalid);
        }
        let genesis = public
            .genesis
            .iter()
            .map(|g| {
                Ok(GenesisRef {
                    identity: g.identity.clone(),
                    root: g.root.clone(),
                    artifact_digest: archive.put(&unb64(&g.artifact)?)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let events = public
            .events
            .iter()
            .map(|e| archive.put(&serde_json::to_vec(e)?))
            .collect::<Result<Vec<_>, Error>>()?;
        let domain = replay
            .identities
            .get(&public.human_id)
            .ok_or(Error::Invalid)?
            .policy()
            .domain
            .clone();
        let disk = DiskState {
            schema: "ARK-30/ALPHA-SNAPSHOT/1".into(),
            human_id: public.human_id.clone(),
            agent_id: public.agent_id.clone(),
            domain,
            network: public.network.clone(),
            initial_balance: public.initial_balance,
            genesis,
            events,
            host_digest: public.host_digest.clone(),
            pending: None,
            salts: BTreeMap::new(),
        };
        let keys = KeyInventory::new();
        let plaintext = encode_snapshot(&disk, &keys)?;
        let vault = Vault::create_password(store, metadata, password, parameters, &plaintext)?;
        Ok(Self {
            vault,
            archive,
            disk,
            replay,
            keys,
            poisoned: false,
        })
    }

    /// Immutable public vault bindings needed by the caller on reopen.
    pub fn metadata(&self) -> &VaultMetadata {
        self.vault.metadata()
    }
    /// Redacted public policy, checkpoints, bounded grants and local effects.
    pub fn status(&self) -> Result<Status, Error> {
        self.ready()?;
        self.replay.status(
            &self.disk.proof(self.archive.as_ref())?,
            self.disk.pending.as_ref().map(|p| p.public.clone()),
        )
    }
    /// Accepted public receipts in exact local commit order.
    pub fn history(&self) -> Result<Vec<ExecutionReceipt>, Error> {
        self.ready()?;
        Ok(self
            .disk
            .proof(self.archive.as_ref())?
            .events
            .into_iter()
            .map(|e| e.receipt)
            .collect())
    }
    /// Export a verifier-replayable public transcript without secret-store data.
    pub fn export_proof(&self) -> Result<PublicProof, Error> {
        self.ready()?;
        self.disk.proof(self.archive.as_ref())
    }
    /// Revalidate the local accepted checkpoint and outbox. Local acceptance is
    /// the reference host's evidence; an external transport acknowledgment is not.
    pub fn reconcile(&mut self) -> Result<Status, Error> {
        self.ready()?;
        let public = self.disk.proof(self.archive.as_ref())?;
        self.replay = proof::replay(&public)?;
        self.validate_keys()?;
        self.validate_pending()?;
        self.status()
    }

    /// Export independent credentials into an explicitly secret, non-Debug,
    /// zeroizing object for a real DeRec protect operation. Public APIs never
    /// serialize this object. Each identity has distinct independently sampled keys.
    pub fn recovery_credential(&self) -> Result<SecretBytes, Error> {
        self.ready()?;
        let mut writer = SecretWriter::new();
        writer.fixed(CREDENTIAL_MAGIC)?;
        writer.u64(2)?;
        for id in [&self.disk.human_id, &self.disk.agent_id] {
            let state = self
                .replay
                .identities
                .get(id)
                .ok_or(Error::Invalid)?
                .state();
            let secret =
                self.keys
                    .export_credential(&recovery_slot(id), id, state.recovery_epoch)?;
            secret.with_bytes(|bytes| writer.blob(bytes))?;
        }
        Ok(writer.finish())
    }

    /// Stage an ordinary typed action without signing or executing it.
    pub fn prepare(&mut self, command: Command, now_ms: u64) -> Result<PreparedAction, Error> {
        if matches!(command, Command::Recover { .. }) {
            return Err(Error::Denied);
        }
        self.prepare_inner(command, now_ms, None)
    }
    /// Stage fresh Root and operational authority under a recovered, separately
    /// precommitted credential. This path never signs with old operational/Root keys.
    pub fn prepare_recovery(
        &mut self,
        actor: &str,
        credential: &SecretBytes,
        now_ms: u64,
    ) -> Result<PreparedAction, Error> {
        self.prepare_inner(
            Command::Recover {
                actor: actor.into(),
            },
            now_ms,
            Some(credential),
        )
    }
    /// Inspect the exact durable pending object by its full ID.
    pub fn inspect(&self, exact_id: &str) -> Result<PreparedAction, Error> {
        self.ready()?;
        let pending = self.pending(exact_id)?;
        Ok(pending.public.clone())
    }
    /// Sign and durably approve only the explicitly supplied exact pending ID.
    pub fn approve(&mut self, exact_id: &str) -> Result<PreparedAction, Error> {
        self.ready()?;
        let pending = self.pending(exact_id)?.clone();
        if pending.public.status == PendingStatus::Approved {
            return Ok(pending.public);
        }
        let unsigned = unb64(&pending.unsigned)?;
        let actor = &pending.public.actor;
        let artifact = if pending.public.command.governance() {
            let update = PolicyUpdate::decode(&unsigned)?;
            let slot = if matches!(pending.public.command, Command::Recover { .. }) {
                "pending.authority".into()
            } else {
                root_slot(actor)
            };
            SignedPolicy {
                update: unsigned,
                signatures: self.keys.sign(&slot, &update.signing_bytes()?)?,
            }
            .encode()?
        } else {
            let envelope = v2::Authorization::decode(&unsigned)?;
            let salt = current_salt(&self.disk, actor)?;
            v2::Signed {
                envelope: unsigned,
                public_keys: self.keys.public(&op_slot(actor))?,
                salt,
                signatures: self
                    .keys
                    .sign(&op_slot(actor), &envelope.signing_bytes()?)?,
            }
            .encode()?
        };
        let signed_digest = self.archive.put(&artifact)?;
        let mut candidate = self.disk.clone();
        let changed = candidate.pending.as_mut().ok_or(Error::NoPending)?;
        changed.signed_digest = Some(signed_digest);
        changed.public.status = PendingStatus::Approved;
        let output = changed.public.clone();
        self.commit(candidate)?;
        Ok(output)
    }
    /// Verify, authorize and atomically commit the local effect, grant budget,
    /// consumed checkpoint and receipt. An accepted-ID retry is idempotent.
    pub fn execute(&mut self, exact_id: &str, now_ms: u64) -> Result<ExecutionReceipt, Error> {
        self.execute_with_fault(exact_id, now_ms, &mut |_| false)
    }
    /// Execute with a storage fault hook for adapter durability tests.
    /// Every failed commit invalidates the runtime; reopen resolves uncertainty.
    pub fn execute_with_fault(
        &mut self,
        exact_id: &str,
        now_ms: u64,
        fault: &mut dyn FnMut(ark30_keystore::PersistStep) -> bool,
    ) -> Result<ExecutionReceipt, Error> {
        self.ready()?;
        if let Some(receipt) = self.history()?.into_iter().find(|r| r.id == exact_id) {
            return Ok(receipt);
        }
        let pending = self.pending(exact_id)?.clone();
        if pending.public.status != PendingStatus::Approved {
            return Err(Error::ApprovalRequired);
        }
        if now_ms < pending.public.prepared_at_ms || now_ms >= pending.public.expires_at_ms {
            return Err(Error::Expired);
        }
        let artifact = self.archive.get(
            pending
                .signed_digest
                .as_ref()
                .ok_or(Error::ApprovalRequired)?,
        )?;
        let identity = self
            .replay
            .identities
            .get(&pending.public.actor)
            .ok_or(Error::Denied)?;
        let (sequence, policy_id, context) = if pending.public.command.governance() {
            let signed = SignedPolicy::decode(&artifact)?;
            let update = PolicyUpdate::decode(&signed.update)?;
            (
                update.next_state.sequence,
                hex(&update.manifest.id()?),
                Vec::new(),
            )
        } else {
            let signed = v2::Signed::decode(&artifact)?;
            let envelope = v2::Authorization::decode(&signed.envelope)?;
            (
                identity
                    .state()
                    .sequence
                    .checked_add(1)
                    .ok_or(Error::Limit)?,
                hex(identity.policy_id()),
                envelope.operation_context,
            )
        };
        let receipt = ExecutionReceipt {
            id: exact_id.into(),
            actor: pending.public.actor.clone(),
            command: pending.public.command.clone(),
            accepted_at_ms: now_ms,
            sequence,
            policy_id,
            artifact_digest: digest(&artifact),
            operation_context: context,
        };
        let event = PublicEvent {
            prepared: pending.public.clone(),
            receipt: receipt.clone(),
            artifact: b64(&artifact),
        };
        let mut next_replay = Replay {
            identities: self.replay.identities.clone(),
            host: self.replay.host.clone(),
        };
        proof::apply_event(
            &mut next_replay,
            &event,
            &self.disk.human_id,
            &self.disk.agent_id,
            &self.keys.provider,
        )?;
        let event_digest = self.archive.put(&serde_json::to_vec(&event)?)?;
        let mut candidate = self.disk.clone();
        candidate.events.push(event_digest);
        candidate.host_digest = next_replay.host.digest()?;
        candidate
            .salts
            .insert(pending.public.actor.clone(), pending.next_salt);
        candidate.pending = None;
        // Encode the post-acceptance key inventory without mutating live keys.
        // The private snapshot selects replacements; memory switches only after CAS.
        let plaintext = encode_snapshot_after(&candidate, &self.keys, &pending.public)?;
        if let Err(error) = self.vault.save_with_fault(&plaintext, fault) {
            self.poison();
            return Err(Error::Storage(error));
        }
        self.disk = candidate;
        self.replay = next_replay;
        self.keys
            .rename("pending.op", &op_slot(&pending.public.actor))?;
        if matches!(
            pending.public.command,
            Command::RotateRoot { .. } | Command::Recover { .. }
        ) {
            self.keys
                .rename("pending.root", &root_slot(&pending.public.actor))?;
        }
        if matches!(pending.public.command, Command::Recover { .. }) {
            self.keys
                .rename("pending.recovery", &recovery_slot(&pending.public.actor))?;
            self.keys.remove("pending.authority")?;
        }
        Ok(receipt)
    }
    /// Cancel exactly one pending object; no checkpoint or grant budget is consumed.
    pub fn cancel(&mut self, exact_id: &str) -> Result<(), Error> {
        self.ready()?;
        self.pending(exact_id)?;
        let mut candidate = self.disk.clone();
        candidate.pending = None;
        let plaintext = encode_snapshot_without_pending(&candidate, &self.keys)?;
        if let Err(e) = self.vault.save(&plaintext) {
            self.poison();
            return Err(Error::Storage(e));
        }
        self.disk = candidate;
        self.clear_staged()?;
        Ok(())
    }

    fn prepare_inner(
        &mut self,
        command: Command,
        now_ms: u64,
        credential: Option<&SecretBytes>,
    ) -> Result<PreparedAction, Error> {
        self.ready()?;
        if self.disk.pending.is_some() {
            return Err(Error::Pending);
        }
        if self.disk.events.len() >= proof::MAX_EVENTS {
            return Err(Error::Limit);
        }
        let actor = command.actor(&self.disk.human_id).to_owned();
        let identity = self
            .replay
            .identities
            .get(&actor)
            .ok_or(Error::Denied)?
            .clone();
        let expires_at_ms = now_ms.checked_add(300_000).ok_or(Error::Limit)?;
        let revision = match &command {
            Command::Transfer {
                actor, grant_id, ..
            }
            | Command::External {
                actor, grant_id, ..
            } if actor == &self.disk.agent_id => Some(
                self.replay
                    .host
                    .grants
                    .get(grant_id.as_ref().ok_or(Error::Denied)?)
                    .ok_or(Error::Denied)?
                    .revision,
            ),
            _ => None,
        };
        let next_salt = ark30_crypto::random_array::<32>()?;
        let result = (|| {
            let unsigned;
            let id;
            if command.governance() {
                let mut manifest = identity.policy().clone();
                manifest.policy_version =
                    manifest.policy_version.checked_add(1).ok_or(Error::Limit)?;
                manifest.previous_policy_id = *identity.policy_id();
                match &command {
                    Command::Migrate { profile, suite, .. } => {
                        manifest.operational_profile = profile.core();
                        manifest.required_algorithms = suite.algorithms(*profile);
                    }
                    Command::RotateRoot { .. } => {
                        self.require_slot(&root_slot(&actor))?;
                        manifest.root_public_keys = self
                            .keys
                            .generate("pending.root", v2::Profile::Root.algorithms())?;
                    }
                    Command::SetMode { mode, .. } => {
                        manifest.mode = mode.core();
                    }
                    Command::SetAlgorithmStatus {
                        algorithm, status, ..
                    } => {
                        let id = AlgorithmId::from_wire((*algorithm).into())?;
                        let entry = manifest
                            .algorithm_status
                            .iter_mut()
                            .find(|(a, _)| *a == id)
                            .ok_or(Error::Invalid)?;
                        if status.core() < entry.1 {
                            return Err(Error::Denied);
                        }
                        entry.1 = status.core();
                    }
                    Command::Recover { .. } => {
                        self.import_recovery(
                            &actor,
                            credential.ok_or(Error::Denied)?,
                            identity.state().recovery_epoch,
                        )?;
                        if Some(self.keys.public("pending.authority")?)
                            != identity.policy().recovery_public_keys
                        {
                            return Err(Error::Denied);
                        }
                        manifest.root_public_keys = self
                            .keys
                            .generate("pending.root", v2::Profile::Root.algorithms())?;
                        manifest.recovery_public_keys = Some(
                            self.keys
                                .generate("pending.recovery", v2::Profile::Root.algorithms())?,
                        );
                        manifest.mode = OperatingMode::Normal;
                    }
                    _ => return Err(Error::Invalid),
                }
                if !matches!(command, Command::Recover { .. }) {
                    self.require_slot(&root_slot(&actor))?;
                }
                manifest.validate()?;
                let operational = self
                    .keys
                    .generate("pending.op", &manifest.required_algorithms)?;
                let state = v2::State {
                    key_epoch: identity
                        .state()
                        .key_epoch
                        .checked_add(1)
                        .ok_or(Error::Limit)?,
                    sequence: identity.state().sequence,
                    recovery_epoch: if matches!(command, Command::Recover { .. }) {
                        identity
                            .state()
                            .recovery_epoch
                            .checked_add(1)
                            .ok_or(Error::Limit)?
                    } else {
                        identity.state().recovery_epoch
                    },
                    commitment: v2::commitment(
                        &operational,
                        &next_salt,
                        identity
                            .state()
                            .key_epoch
                            .checked_add(1)
                            .ok_or(Error::Limit)?,
                        &manifest.id()?,
                    )?,
                };
                let update = PolicyUpdate {
                    manifest,
                    previous_state: Some(identity.state().clone()),
                    next_state: state,
                };
                proof::validate_policy_command(&identity, &update, &command)?;
                id = proof::policy_action_id(&update)?;
                unsigned = update.encode()?;
            } else {
                if !identity.policy().mode.permits_authorization() {
                    return Err(Error::Denied);
                }
                self.require_slot(&op_slot(&actor))?;
                let mut preview = self.replay.host.clone();
                preview.apply(
                    &command,
                    "preview",
                    &self.disk.human_id,
                    &self.disk.agent_id,
                    now_ms,
                    revision,
                )?;
                let next = self
                    .keys
                    .generate("pending.op", &identity.policy().required_algorithms)?;
                let context = proof::action_context(&command, revision)?;
                let mut extensions = BTreeMap::new();
                extensions.insert(
                    v2::POLICY_EXTENSION.into(),
                    v2::Extension {
                        mandatory: true,
                        bytes: ark30_codec::encode(&ark30_codec::Value::Unsigned(
                            identity.policy().policy_version,
                        ))?,
                    },
                );
                extensions.insert(
                    proof::COMMAND_EXTENSION.into(),
                    proof::command_extension(&command, revision)?,
                );
                if let Some(binding) = &identity.policy().recovery_binding {
                    extensions.insert(
                        v2::RECOVERY_EXTENSION.into(),
                        v2::Extension {
                            mandatory: true,
                            bytes: binding.encode()?,
                        },
                    );
                }
                let envelope = v2::Authorization {
                    domain: self.disk.domain.clone(),
                    network: self.disk.network.clone(),
                    purpose: "alpha-host".into(),
                    identity: actor.as_bytes().to_vec(),
                    policy_id: *identity.policy_id(),
                    key_epoch: identity.state().key_epoch,
                    sequence: identity.state().sequence,
                    nonce: ark30_crypto::random_array()?,
                    issued_at_ms: now_ms,
                    expires_at_ms,
                    operation: command.name().into(),
                    operation_context: context.clone(),
                    action_binding: v2::ActionBinding::for_action(&context),
                    current_commitment: identity.state().commitment,
                    next_commitment: v2::commitment(
                        &next,
                        &next_salt,
                        identity
                            .state()
                            .key_epoch
                            .checked_add(1)
                            .ok_or(Error::Limit)?,
                        identity.policy_id(),
                    )?,
                    algorithms: identity.policy().required_algorithms.clone(),
                    recovery_epoch: identity.state().recovery_epoch,
                    extensions,
                };
                id = hex(&envelope.id()?);
                unsigned = envelope.encode()?;
            }
            let public = PreparedAction {
                id,
                actor: actor.clone(),
                command: command.clone(),
                prepared_at_ms: now_ms,
                expires_at_ms,
                status: PendingStatus::Prepared,
                policy_id: hex(identity.policy_id()),
                grant_revision: revision,
            };
            let mut candidate = self.disk.clone();
            candidate.pending = Some(PendingDisk {
                public: public.clone(),
                unsigned: b64(&unsigned),
                signed_digest: None,
                next_salt: b64(&next_salt),
            });
            self.commit(candidate)?;
            Ok(public)
        })();
        if result.is_err() && !self.poisoned {
            self.clear_staged()?;
        }
        result
    }
    fn import_recovery(
        &mut self,
        actor: &str,
        credential: &SecretBytes,
        epoch: u64,
    ) -> Result<(), Error> {
        credential.with_bytes(|bytes| {
            let mut reader = SecretReader::new(bytes)?;
            if reader.fixed(CREDENTIAL_MAGIC.len())? != CREDENTIAL_MAGIC || reader.u64()? != 2 {
                return Err(Error::Denied);
            }
            let mut found = false;
            for _ in 0..2 {
                let part = reader.blob(4096)?;
                let mut nested = SecretReader::new(part)?;
                if nested.fixed(b"ARKA-RECOVERY-1".len())? != b"ARKA-RECOVERY-1" {
                    return Err(Error::Invalid);
                }
                let id = nested.blob(128)?;
                if id == actor.as_bytes() {
                    if found {
                        return Err(Error::Invalid);
                    }
                    let mut writer = SecretWriter::new();
                    writer.fixed(part)?;
                    self.keys.import_credential(
                        "pending.authority",
                        &writer.finish(),
                        actor,
                        epoch,
                    )?;
                    found = true;
                }
            }
            reader.finish()?;
            if found { Ok(()) } else { Err(Error::Denied) }
        })
    }
    fn pending(&self, id: &str) -> Result<&PendingDisk, Error> {
        let pending = self.disk.pending.as_ref().ok_or(Error::NoPending)?;
        if pending.public.id != id {
            return Err(Error::ExactIdRequired);
        }
        Ok(pending)
    }
    fn require_slot(&self, slot: &str) -> Result<(), Error> {
        if self.keys.slots.contains_key(slot) {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
    fn ready(&self) -> Result<(), Error> {
        if self.poisoned || !self.vault.is_unlocked() {
            Err(Error::ReopenRequired)
        } else {
            Ok(())
        }
    }
    fn commit(&mut self, candidate: DiskState) -> Result<(), Error> {
        let plaintext = encode_snapshot(&candidate, &self.keys)?;
        if let Err(error) = self.vault.save(&plaintext) {
            self.poison();
            return Err(Error::Storage(error));
        }
        self.disk = candidate;
        Ok(())
    }
    fn poison(&mut self) {
        self.poisoned = true;
        self.vault.lock();
        self.keys = KeyInventory::new();
    }
    fn clear_staged(&mut self) -> Result<(), Error> {
        for slot in [
            "pending.op",
            "pending.root",
            "pending.recovery",
            "pending.authority",
        ] {
            self.keys.remove(slot)?;
        }
        Ok(())
    }
    fn validate_keys(&self) -> Result<(), Error> {
        for (id, identity) in &self.replay.identities {
            if self.keys.slots.contains_key(&op_slot(id)) {
                let public = self.keys.public(&op_slot(id))?;
                let salt = current_salt(&self.disk, id)?;
                if v2::commitment(
                    &public,
                    &salt,
                    identity.state().key_epoch,
                    identity.policy_id(),
                )? != identity.state().commitment
                {
                    return Err(Error::Invalid);
                }
            } else if self.disk.salts.contains_key(id) {
                return Err(Error::Invalid);
            }
            if self.keys.slots.contains_key(&root_slot(id))
                && self.keys.public(&root_slot(id))? != identity.policy().root_public_keys
            {
                return Err(Error::Invalid);
            }
            if self.keys.slots.contains_key(&recovery_slot(id))
                && Some(self.keys.public(&recovery_slot(id))?)
                    != identity.policy().recovery_public_keys
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
    fn validate_pending(&self) -> Result<(), Error> {
        let Some(p) = &self.disk.pending else {
            if self
                .keys
                .slots
                .keys()
                .any(|slot| slot.starts_with("pending."))
            {
                return Err(Error::Invalid);
            }
            return Ok(());
        };
        let identity = self
            .replay
            .identities
            .get(&p.public.actor)
            .ok_or(Error::Invalid)?;
        if p.public.actor != p.public.command.actor(&self.disk.human_id)
            || p.public.policy_id != hex(identity.policy_id())
            || p.public.expires_at_ms <= p.public.prepared_at_ms
            || p.public.expires_at_ms - p.public.prepared_at_ms > 600_000
        {
            return Err(Error::Invalid);
        }
        let unsigned = unb64(&p.unsigned)?;
        let salt: [u8; 32] = unb64(&p.next_salt)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let next_public = self.keys.public("pending.op")?;
        if p.public.command.governance() {
            let update = PolicyUpdate::decode(&unsigned)?;
            proof::validate_policy_command(identity, &update, &p.public.command)?;
            if proof::policy_action_id(&update)? != p.public.id
                || update.previous_state.as_ref() != Some(identity.state())
                || v2::commitment(
                    &next_public,
                    &salt,
                    update.next_state.key_epoch,
                    &update.manifest.id()?,
                )? != update.next_state.commitment
            {
                return Err(Error::Invalid);
            }
        } else {
            let e = v2::Authorization::decode(&unsigned)?;
            if hex(&e.id()?) != p.public.id
                || e.current_commitment != identity.state().commitment
                || e.policy_id != *identity.policy_id()
                || e.operation_context
                    != proof::action_context(&p.public.command, p.public.grant_revision)?
                || e.extensions.get(proof::COMMAND_EXTENSION)
                    != Some(&proof::command_extension(
                        &p.public.command,
                        p.public.grant_revision,
                    )?)
                || v2::commitment(
                    &next_public,
                    &salt,
                    e.key_epoch.checked_add(1).ok_or(Error::Limit)?,
                    identity.policy_id(),
                )? != e.next_commitment
            {
                return Err(Error::Invalid);
            }
        }
        match (p.public.status, &p.signed_digest) {
            (PendingStatus::Prepared, None) => {}
            (PendingStatus::Approved, Some(id)) => {
                let artifact = self.archive.get(id)?;
                if p.public.command.governance() {
                    if SignedPolicy::decode(&artifact)?.update != unsigned {
                        return Err(Error::Invalid);
                    }
                } else if v2::Signed::decode(&artifact)?.envelope != unsigned {
                    return Err(Error::Invalid);
                }
            }
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }
}

fn op_slot(id: &str) -> String {
    format!("op:{id}")
}
fn root_slot(id: &str) -> String {
    format!("root:{id}")
}
fn recovery_slot(id: &str) -> String {
    format!("recovery:{id}")
}
fn current_salt(disk: &DiskState, id: &str) -> Result<[u8; 32], Error> {
    unb64(disk.salts.get(id).ok_or(Error::Invalid)?)?
        .try_into()
        .map_err(|_| Error::Invalid)
}
fn validate_disk(disk: &DiskState, metadata: &VaultMetadata) -> Result<(), Error> {
    if disk.schema != "ARK-30/ALPHA-SNAPSHOT/1"
        || disk.human_id != metadata.identity
        || disk.network != metadata.network
        || disk.events.len() > proof::MAX_EVENTS
        || disk.genesis.len() != 2
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn encode_snapshot(disk: &DiskState, keys: &KeyInventory) -> Result<SecretBytes, Error> {
    let mut writer = SecretWriter::new();
    writer.fixed(MAGIC)?;
    writer.blob(&serde_json::to_vec(disk)?)?;
    keys.write(&mut writer)?;
    Ok(writer.finish())
}
fn decode_snapshot(plaintext: &SecretBytes) -> Result<(DiskState, KeyInventory), Error> {
    plaintext.with_bytes(|bytes| {
        let mut reader = SecretReader::new(bytes)?;
        if reader.fixed(MAGIC.len())? != MAGIC {
            return Err(Error::Invalid);
        }
        let disk = serde_json::from_slice(reader.blob(96 * 1024)?)?;
        let keys = KeyInventory::read(&mut reader)?;
        reader.finish()?;
        Ok((disk, keys))
    })
}
fn encode_snapshot_after(
    disk: &DiskState,
    keys: &KeyInventory,
    prepared: &PreparedAction,
) -> Result<SecretBytes, Error> {
    encode_selected(disk, keys, Some(prepared))
}
fn encode_snapshot_without_pending(
    disk: &DiskState,
    keys: &KeyInventory,
) -> Result<SecretBytes, Error> {
    encode_selected(disk, keys, None)
}
fn encode_selected(
    disk: &DiskState,
    keys: &KeyInventory,
    prepared: Option<&PreparedAction>,
) -> Result<SecretBytes, Error> {
    use ark30_crypto::SoftwareCustody;
    let mut selected = BTreeMap::new();
    for (slot, value) in &keys.slots {
        if !slot.starts_with("pending.") {
            selected.insert(slot.clone(), value);
        }
    }
    if let Some(p) = prepared {
        selected.insert(
            op_slot(&p.actor),
            keys.slots.get("pending.op").ok_or(Error::Invalid)?,
        );
        if matches!(
            p.command,
            Command::RotateRoot { .. } | Command::Recover { .. }
        ) {
            selected.insert(
                root_slot(&p.actor),
                keys.slots.get("pending.root").ok_or(Error::Invalid)?,
            );
        }
        if matches!(p.command, Command::Recover { .. }) {
            selected.insert(
                recovery_slot(&p.actor),
                keys.slots.get("pending.recovery").ok_or(Error::Invalid)?,
            );
        }
    }
    let mut writer = SecretWriter::new();
    writer.fixed(MAGIC)?;
    writer.blob(&serde_json::to_vec(disk)?)?;
    writer.u64(selected.len() as u64)?;
    for (slot, items) in selected {
        writer.blob(slot.as_bytes())?;
        writer.u64(items.len() as u64)?;
        for key in items {
            writer.u64(key.handle.algorithm().wire_id().into())?;
            keys.provider
                .export_key(&key.handle)?
                .with_bytes(|bytes| writer.blob(bytes))?;
        }
    }
    Ok(writer.finish())
}
