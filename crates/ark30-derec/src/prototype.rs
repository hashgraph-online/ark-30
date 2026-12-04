//! Executable working-group vertical slice. Helpers are separate upstream
//! protocol instances; transport delivery, device loss and anchoring are local.
use crate::{
    DEREC_PROFILE, Error, RecoveryCapsule,
    memory::{self, Mailbox, Protocol},
};
use ark30_codec::Value as Cbor;
use ark30_core::{
    PublicKeyBundle, PublicKeyEntry, SignatureBundle, SignatureEntry,
    v2::{self, ActionBinding, Authorization, Extension, RecoveryBinding, State, Trust},
};
use ark30_crypto::{
    AlgorithmId, KeyHandle, RustCryptoProvider, SignatureProvider, SignatureVerifier, hash_parts,
    random_array,
};
use derec_library::{
    protocol::{
        DeRecChannelStore, DeRecEvent, DeRecFlow, DeRecUserSecretStore, PendingActionKind, Secret,
        Target, UserSecret,
    },
    types::ChannelId,
};
use derec_proto::{ContactMode, SenderKind};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const OWNER: u64 = 30;
const OWNER_ROUTE: &str = "https://ark-owner.invalid";
const HELPER_ROUTES: [&str; 3] = [
    "https://helper-one.invalid",
    "https://helper-two.invalid",
    "https://helper-three.invalid",
];
const ACTION: &[u8] = b"\xa2\x00\x6eagent.transfer\x01\x19\x03\xe8";

mod demo;
pub use demo::{Demo, DemoRequest};

/// Public action catalog for a disposable, in-memory protocol session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Trust an in-process OOB contact and complete real secure pairing.
    Pair,
    /// Publish a capsule with upstream DeRec VSS and encrypted transport.
    Protect,
    /// Challenge each helper and verify its share commitment.
    VerifyShares,
    /// Sign, verify and rotate a fresh ARK action; local anchor is simulated.
    Authorize,
    /// Discard owner signing keys and DeRec state, preserving helper storage.
    LoseDevice,
    /// Demonstrate that one helper cannot reconstruct the capsule.
    RecoverOneHelper,
    /// Re-pair and recover with two helpers while the third is unavailable.
    Recover,
    /// Require precommitted credential + two independent governance approvals.
    RotateAfterRecovery,
    /// Publish the new recovery epoch to canonical restored helpers.
    Reprotect,
}
impl Action {
    /// Stable public dashboard action name.
    pub fn parse(value: &str) -> Result<Self, Error> {
        Ok(match value {
            "pair" => Self::Pair,
            "protect" => Self::Protect,
            "verify-shares" => Self::VerifyShares,
            "authorize" => Self::Authorize,
            "lose-device" => Self::LoseDevice,
            "recover-one-helper" => Self::RecoverOneHelper,
            "recover" => Self::Recover,
            "rotate-after-recovery" => Self::RotateAfterRecovery,
            "reprotect" => Self::Reprotect,
            _ => return Err(Error::Phase),
        })
    }
    /// Workflow action identifier, never sensitive.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pair => "pair",
            Self::Protect => "protect",
            Self::VerifyShares => "verify-shares",
            Self::Authorize => "authorize",
            Self::LoseDevice => "lose-device",
            Self::RecoverOneHelper => "recover-one-helper",
            Self::Recover => "recover",
            Self::RotateAfterRecovery => "rotate-after-recovery",
            Self::Reprotect => "reprotect",
        }
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Created,
    Paired,
    Protected,
    Lost,
    Recovered,
    RecoveryRotated,
    Reprotected,
}
impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Paired => "paired",
            Self::Protected => "protected",
            Self::Lost => "device-lost",
            Self::Recovered => "recovered-historical-data",
            Self::RecoveryRotated => "fresh-ark-authority",
            Self::Reprotected => "reprotected",
        }
    }
}
struct Keys {
    handles: Vec<KeyHandle>,
    public: PublicKeyBundle,
    salt: [u8; 32],
}
fn keys(provider: &RustCryptoProvider, profile: v2::Profile) -> Result<Keys, Error> {
    let mut handles = vec![];
    let mut entries = vec![];
    for algorithm in profile.algorithms() {
        let key = provider.generate(*algorithm)?;
        handles.push(key.handle);
        entries.push(PublicKeyEntry {
            algorithm: *algorithm,
            public_key: key.public_key,
        });
    }
    Ok(Keys {
        handles,
        public: PublicKeyBundle { entries },
        salt: random_array()?,
    })
}
fn sign(
    provider: &RustCryptoProvider,
    keys: &Keys,
    message: &[u8],
) -> Result<SignatureBundle, Error> {
    Ok(SignatureBundle {
        entries: keys
            .handles
            .iter()
            .map(|key| {
                Ok(SignatureEntry {
                    algorithm: key.algorithm(),
                    signature: provider.sign(key, message)?,
                })
            })
            .collect::<Result<_, Error>>()?,
    })
}
fn ms() -> Result<u64, Error> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Protocol)?
            .as_millis(),
    )
    .map_err(|_| Error::Protocol)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Public-only trace; no raw protocol events, shares, contacts or capsule bytes.
#[derive(Clone, Serialize)]
pub struct Trace {
    /// Catalog step name.
    pub step: String,
    /// Human-readable explanation of actual observed work.
    pub explanation: String,
    /// Step completion time, Unix milliseconds.
    pub completed_at_ms: u64,
    /// Measured local step latency.
    pub duration_ms: u64,
    /// DeRec messages delivered during this step.
    pub wire_messages: usize,
    /// Aggregate encrypted wire byte count.
    pub wire_bytes: usize,
    /// Actual step outcome label.
    pub outcome: String,
}

/// A private disposable protocol lab. Never a production wallet or network
/// helper service. No public API accepts raw contacts, keys, shares or secrets.
pub struct Prototype {
    profile: v2::Profile,
    phase: Phase,
    owner: Protocol,
    helpers: Vec<Protocol>,
    mailbox: Mailbox,
    provider: RustCryptoProvider,
    current_keys: Option<Keys>,
    governors: RustCryptoProvider,
    governor_handles: Vec<KeyHandle>,
    governor_public: Vec<Vec<u8>>,
    trust: Trust,
    state: State,
    binding: RecoveryBinding,
    policy_bytes: Vec<u8>,
    capsule: Option<RecoveryCapsule>,
    recovered: Option<Secret>,
    credential_commitment: [u8; 64],
    original_channels: Vec<ChannelId>,
    retired_recovery_channels: BTreeSet<ChannelId>,
    version: u32,
    trace: Vec<Trace>,
    assertions: BTreeMap<String, bool>,
    delivered: usize,
    wire_bytes: usize,
    verified_shares: usize,
    sharing_threshold: bool,
    backup_degraded: bool,
    last_artifact: Option<v2::Signed>,
}
impl Prototype {
    /// Generate actual PQ and independent governance keys. Nothing leaves memory.
    pub fn new(profile: v2::Profile) -> Result<Self, Error> {
        // A newly generated account is distinct from a key rotation or recovery
        // on an existing account. Pin this same public identity in the policy,
        // trust and capsule; it remains stable for this prototype's lifetime.
        let identity = format!("ark30:demo:human:{}", hex(&random_array::<16>()?)).into_bytes();
        let mailbox = Arc::new(Mutex::new(VecDeque::new()));
        let owner = memory::protocol(OWNER, OWNER_ROUTE, mailbox.clone())?;
        let helpers = HELPER_ROUTES
            .iter()
            .enumerate()
            .map(|(i, e)| memory::protocol(100 + i as u64, e, mailbox.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        let provider = RustCryptoProvider::new();
        let current_keys = keys(&provider, profile)?;
        let governors = RustCryptoProvider::new();
        let mut governor_handles = vec![];
        let mut governor_public = vec![];
        for _ in 0..2 {
            let key = governors.generate(AlgorithmId::MlDsa87)?;
            governor_handles.push(key.handle);
            governor_public.push(key.public_key);
        }
        let credential = Zeroizing::new(random_array::<32>()?);
        let credential_commitment =
            hash_parts(&[b"HOL-ARK-30/RECOVERY-CREDENTIAL/v1", credential.as_ref()]);
        let policy = ark30_codec::encode(&Cbor::Map(vec![
            (0, Cbor::Unsigned(2)),
            (1, Cbor::Text(v2::PROTOCOL.into())),
            (2, Cbor::Text("working-group.derec".into())),
            (3, Cbor::Bytes(identity.clone())),
            (
                4,
                Cbor::Array(
                    profile
                        .algorithms()
                        .iter()
                        .map(|a| Cbor::Unsigned(a.wire_id().into()))
                        .collect(),
                ),
            ),
            (5, Cbor::Unsigned(1)),
            (6, Cbor::Bytes(credential_commitment.to_vec())),
            (
                7,
                Cbor::Array(governor_public.iter().cloned().map(Cbor::Bytes).collect()),
            ),
            (8, Cbor::Unsigned(2)),
            (9, Cbor::Text("recover-and-install-fresh-keys-only".into())),
        ]))
        .map_err(|_| Error::Authorization)?;
        let policy_id = hash_parts(&[&policy]);
        let mut trust = Trust {
            domain: "working-group.derec".into(),
            network: "simulated:working-group".into(),
            purpose: "agent-action".into(),
            identity,
            policy_id,
            profile,
            policy_version: 1,
            recovery_binding: None,
        };
        let state = State {
            key_epoch: 0,
            sequence: 0,
            recovery_epoch: 0,
            commitment: v2::commitment(&current_keys.public, &current_keys.salt, 0, &policy_id)?,
        };
        let capsule = RecoveryCapsule::credential(
            trust.identity.clone(),
            0,
            policy_id,
            0,
            ms()?,
            credential,
        )?;
        let binding = RecoveryBinding {
            profile: DEREC_PROFILE.into(),
            secret_id: OWNER.to_be_bytes().to_vec(),
            recovery_epoch: 0,
            object_kind: 4,
            capsule_digest: capsule.digest()?,
            threshold_hint: 2,
            helper_count_hint: 3,
        };
        trust.recovery_binding = Some(binding.clone());
        Ok(Self {
            profile,
            phase: Phase::Created,
            owner,
            helpers,
            mailbox,
            provider,
            current_keys: Some(current_keys),
            governors,
            governor_handles,
            governor_public,
            trust,
            state,
            binding,
            policy_bytes: policy,
            capsule: Some(capsule),
            recovered: None,
            credential_commitment,
            original_channels: vec![],
            retired_recovery_channels: BTreeSet::new(),
            version: 0,
            trace: vec![],
            assertions: BTreeMap::new(),
            delivered: 0,
            wire_bytes: 0,
            verified_shares: 0,
            sharing_threshold: false,
            backup_degraded: true,
            last_artifact: None,
        })
    }
    /// Public status and explanatory catalog. All private data remain in Rust.
    pub fn status(&self) -> Value {
        let actions = match self.phase {
            Phase::Created => vec![Action::Pair],
            Phase::Paired => vec![Action::Protect],
            Phase::Protected => vec![
                Action::VerifyShares,
                Action::Authorize,
                Action::LoseDevice,
                Action::Reprotect,
            ],
            Phase::Lost => vec![Action::RecoverOneHelper, Action::Recover],
            Phase::Recovered => vec![Action::RotateAfterRecovery],
            Phase::RecoveryRotated => vec![Action::Reprotect],
            Phase::Reprotected => vec![
                Action::Authorize,
                Action::VerifyShares,
                Action::Reprotect,
                Action::LoseDevice,
            ],
        };
        json!({"schema":"ark30.derec-prototype/v2","protocol":v2::PROTOCOL,"sdk_version":env!("CARGO_PKG_VERSION"),"phase":self.phase.name(),"profile":self.profile.name(),
            "algorithms":self.profile.algorithms().iter().map(|a|a.wire_id()).collect::<Vec<_>>(),"slh_hash_family":if self.profile == v2::Profile::Standard {None} else {Some("SHA2")},"commitment_hash":"SHA3-512","action_binding_hash":"SHA-256",
            "identity":String::from_utf8_lossy(&self.trust.identity),"policy_id":hex(&self.trust.policy_id),"commitment":hex(&self.state.commitment),
            "key_epoch":self.state.key_epoch,"sequence":self.state.sequence,"recovery_epoch":self.state.recovery_epoch,
            "derec":{"profile":DEREC_PROFILE,"helpers":3,"threshold":2,"share_version":self.version,"verified_shares":self.verified_shares,"backup_degraded":self.backup_degraded,"wire_transport":"in-process delivery of upstream encrypted protobuf messages","helper_storage":"isolated memory stores"},
            "available_actions":actions.iter().map(|a|a.name()).collect::<Vec<_>>(),"trace":self.trace,"assertions":self.assertions,
            "historical_restore_authorizes_transactions":false,"independent_governance_quorum":2,"governance_approval_kind":"two generated local governance signers; human identities and delay not modeled",
            "zkbc":{"status":"informational","proof_generation":false,"proof_verification":false,"enforced":false},
            "ledger":{"anchoring":"simulated","offchain_verified":self.assertions.get("real_pq_action_verified").copied().unwrap_or(false),"chain_enforced":false,"native_asset_authority":false},
            "last_action_id":self.last_artifact.as_ref().and_then(|a|Authorization::decode(&a.envelope).ok()).and_then(|a|a.id().ok()).map(|h|hex(&h)),
            "release_ready":false,"private_material_exported":false})
    }
    /// Drive one actual protocol step; callers should use a bounded blocking
    /// worker with a runtime context because upstream cryptography is expensive.
    pub async fn step(&mut self, action: Action) -> Result<Value, Error> {
        if !self.status()["available_actions"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(action.name())))
        {
            return Err(Error::Phase);
        }
        if self.trace.len() >= 64 {
            return Err(Error::Phase);
        }
        let start = Instant::now();
        let delivered = self.delivered;
        let bytes = self.wire_bytes;
        let explanation = match action {
            Action::Pair => {
                self.pair_helpers(3, false).await?;
                self.phase = Phase::Paired;
                "Three separate helpers accepted inline-key OOB contacts and completed upstream secure pairing."
            }
            Action::Protect => {
                self.publish().await?;
                self.phase = Phase::Protected;
                "DeRec split the capsule with threshold two, delivered encrypted shares and confirmed helper storage."
            }
            Action::VerifyShares => {
                self.verified_shares = 0;
                self.owner
                    .start(DeRecFlow::VerifyShares {
                        secret_id: OWNER,
                        version: self.version,
                        target: Target::All,
                    })
                    .await?;
                self.pump(3).await?;
                if self.verified_shares != 3 {
                    return Err(Error::Protocol);
                }
                self.assertions
                    .insert("helper_share_challenges_verified".into(), true);
                "All three helpers answered fresh upstream share challenges; each commitment verified."
            }
            Action::Authorize => {
                self.authorize()?;
                "Real mandatory PQ signatures verified the exact v2 action; a simulated host accepted it and advanced the key checkpoint. Backup status is degraded until re-protection."
            }
            Action::LoseDevice => {
                self.owner = memory::protocol(OWNER, OWNER_ROUTE, self.mailbox.clone())?;
                self.provider = RustCryptoProvider::new();
                self.current_keys = None;
                self.capsule = None;
                self.clear_recovered();
                self.phase = Phase::Lost;
                self.assertions
                    .insert("owner_keys_and_derec_state_lost".into(), true);
                "The owner signing provider, capsule and DeRec stores were discarded. Helpers and separate governance signers retain their own state."
            }
            Action::RecoverOneHelper => {
                self.recover(1).await?;
                if self.recovered.is_some() {
                    return Err(Error::Protocol);
                }
                self.assertions
                    .insert("one_helper_cannot_recover".into(), true);
                "One helper returned a valid share; upstream DeRec did not reconstruct a capsule. Threshold protection remains effective."
            }
            Action::Recover => {
                self.recover(2).await?;
                let recovered = self.recovered.as_ref().ok_or_else(|| {
                    eprintln!("prototype: upstream emitted no recovered capsule");
                    Error::Protocol
                })?;
                let entry = recovered
                    .secrets
                    .iter()
                    .find(|s| s.id == b"ark30.recovery.capsule")
                    .ok_or(Error::InvalidCapsule)?;
                let capsule = RecoveryCapsule::decode(&entry.data)?;
                self.check_capsule(&capsule)?;
                self.capsule = Some(capsule);
                self.retired_recovery_channels = self
                    .owner
                    .channel_store
                    .helpers(OWNER, Default::default())
                    .await
                    .map_err(|_| Error::Protocol)?
                    .into_iter()
                    .map(|c| c.channel_id)
                    .collect();
                self.owner
                    .restore(recovered, self.version)
                    .await
                    .map_err(|error| {
                        eprintln!(
                            "prototype restore error class: {:?}",
                            std::mem::discriminant(&error)
                        );
                        Error::Protocol
                    })?;
                // The adapter no longer needs this plaintext copy once the
                // upstream owner has restored its own stores.
                self.clear_recovered();
                self.pump(3).await?;
                self.phase = Phase::Recovered;
                self.assertions
                    .insert("two_helpers_recover_with_third_offline".into(), true);
                self.assertions.insert(
                    "recovered_data_not_signing_authority".into(),
                    self.current_keys.is_none(),
                );
                self.assertions
                    .insert("upstream_container_restored".into(), true);
                "Two helpers reconstructed the bound capsule with the third offline. DeRec restored canonical channels; historical data still has no ARK transaction authority."
            }
            Action::RotateAfterRecovery => {
                self.recovery_rotate()?;
                "The precommitted credential and both independent governance signatures authorized fresh keys and a new recovery epoch. The old authority remains unusable."
            }
            Action::Reprotect => {
                let c = self.capsule.as_ref().ok_or(Error::Phase)?;
                self.capsule =
                    Some(c.renewed(self.state.recovery_epoch, self.state.key_epoch, ms()?)?);
                self.publish().await?;
                self.phase = Phase::Reprotected;
                self.assertions
                    .insert("fresh_recovery_epoch_reprotected".into(), true);
                "The official DeRec container published its next share version, protecting the current ARK recovery epoch and key checkpoint."
            }
        };
        self.trace.push(Trace {
            step: action.name().into(),
            explanation: explanation.into(),
            completed_at_ms: ms()?,
            duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            wire_messages: self.delivered - delivered,
            wire_bytes: self.wire_bytes - bytes,
            outcome: if action == Action::RecoverOneHelper {
                "threshold-blocked"
            } else {
                "completed"
            }
            .into(),
        });
        Ok(self.status())
    }
    fn check_capsule(&self, c: &RecoveryCapsule) -> Result<(), Error> {
        if c.identity != self.trust.identity
            || c.policy_id != self.trust.policy_id
            || c.recovery_epoch != self.state.recovery_epoch
            || c.digest()? != self.binding.capsule_digest
            || c.credential_commitment() != self.credential_commitment
        {
            return Err(Error::InvalidCapsule);
        }
        Ok(())
    }
    async fn pair_helpers(&mut self, count: usize, recovery: bool) -> Result<(), Error> {
        for (i, route) in HELPER_ROUTES.iter().enumerate().take(count) {
            let contact = self.helpers[i]
                .create_contact(None, ContactMode::InlineKeys, None)
                .await?;
            self.owner
                .start(DeRecFlow::Pairing {
                    kind: SenderKind::Owner,
                    contact,
                    peer_communication_info: Default::default(),
                })
                .await?;
            self.pump(3).await?;
            let owner_channels = self
                .owner
                .channel_store
                .helpers(OWNER, Default::default())
                .await
                .map_err(|_| Error::Protocol)?;
            let channel = owner_channels
                .iter()
                .find(|c| c.transports.iter().any(|e| e.uri == *route))
                .ok_or(Error::Protocol)?
                .channel_id;
            let own_fingerprint = self.owner.get_fingerprint(channel).await?;
            let peer_fingerprint = self.helpers[i].get_fingerprint(channel).await?;
            if own_fingerprint != peer_fingerprint {
                return Err(Error::Protocol);
            }
            self.owner
                .verify_fingerprint(channel, &peer_fingerprint)
                .await?;
            self.helpers[i]
                .verify_fingerprint(channel, &own_fingerprint)
                .await?;
            if recovery {
                let original = *self.original_channels.get(i).ok_or(Error::Protocol)?;
                self.helpers[i]
                    .channel_store
                    .link_channel(100 + i as u64, original, channel)
                    .await
                    .map_err(|_| Error::Protocol)?;
            } else {
                self.original_channels.push(channel);
            }
        }
        self.assertions
            .insert("inline_contact_fingerprints_match".into(), true);
        Ok(())
    }
    async fn recover(&mut self, count: usize) -> Result<(), Error> {
        self.owner = memory::protocol(OWNER, OWNER_ROUTE, self.mailbox.clone())?;
        self.clear_recovered();
        self.pair_helpers(count, true).await?;
        self.owner
            .start(DeRecFlow::Discovery {
                target: Target::All,
            })
            .await?;
        self.pump(count).await?;
        self.owner
            .start(DeRecFlow::RecoverSecret {
                secret_id: OWNER,
                version: self.version,
            })
            .await?;
        self.pump(count).await?;
        Ok(())
    }
    async fn publish(&mut self) -> Result<(), Error> {
        let c = self.capsule.as_ref().ok_or(Error::Phase)?;
        let bytes = c.encode()?;
        let digest = c.digest()?;
        let recovery_epoch = c.recovery_epoch;
        self.sharing_threshold = false;
        // Share challenges attest to one distribution version. Publishing
        // another version cannot inherit the previous version's count.
        self.verified_shares = 0;
        self.owner
            .start(DeRecFlow::ProtectSecret {
                secrets: vec![UserSecret {
                    id: b"ark30.recovery.capsule".to_vec(),
                    name: "ARK-30 recovery credential".into(),
                    data: bytes.to_vec(),
                }],
                description: Some("ARK-30 working-group POC".into()),
            })
            .await?;
        self.pump(3).await?;
        if !self.sharing_threshold {
            self.backup_degraded = true;
            return Err(Error::Protocol);
        }
        let mut snapshot = self
            .owner
            .user_secret_store
            .load_latest(OWNER)
            .await
            .map_err(|_| Error::Protocol)?
            .ok_or(Error::Protocol)?;
        self.version = snapshot.version;
        // load_latest returns an adapter-owned clone of secret-bearing data.
        for secret in &mut snapshot.secrets {
            secret.data.zeroize();
        }
        self.binding.capsule_digest = digest;
        self.binding.recovery_epoch = recovery_epoch;
        self.backup_degraded = false;
        self.trust.recovery_binding = Some(self.binding.clone());
        self.assertions
            .insert("official_derec_threshold_sharing".into(), true);
        Ok(())
    }
    async fn pump(&mut self, available: usize) -> Result<(), Error> {
        for _ in 0..512 {
            let packet = self
                .mailbox
                .lock()
                .map_err(|_| Error::Protocol)?
                .pop_front();
            let Some((route, bytes)) = packet else {
                return Ok(());
            };
            if bytes.len() > memory::MAX_WIRE {
                return Err(Error::Protocol);
            }
            let index = if route == OWNER_ROUTE {
                None
            } else {
                Some(
                    HELPER_ROUTES
                        .iter()
                        .position(|r| *r == route)
                        .ok_or(Error::Protocol)?,
                )
            };
            if index.is_some_and(|i| i >= available) {
                continue;
            }
            self.delivered += 1;
            self.wire_bytes += bytes.len();
            let p = match index {
                Some(i) => &mut self.helpers[i],
                None => &mut self.owner,
            };
            let mut events = match p.process(&bytes).await {
                Ok(events) => events,
                Err(error)
                    if index.is_none()
                        && error
                            .channel_id
                            .is_some_and(|id| self.retired_recovery_channels.contains(&id)) =>
                {
                    self.assertions
                        .insert("retired_recovery_channels_reject_late_replies".into(), true);
                    continue;
                }
                Err(_) => return Err(Error::Protocol),
            };
            let mut processed = 0;
            while let Some(event) = events.pop() {
                processed += 1;
                if processed > 64 {
                    return Err(Error::Protocol);
                }
                match event {
                    DeRecEvent::ActionRequired { action, .. } => {
                        if !matches!(
                            action.kind(),
                            PendingActionKind::Pairing
                                | PendingActionKind::StoreShare
                                | PendingActionKind::VerifyShare
                                | PendingActionKind::Discovery
                                | PendingActionKind::GetShare
                                | PendingActionKind::Unpair
                        ) {
                            return Err(Error::Protocol);
                        }
                        // Only internally generated, bounded, catalog-directed
                        // requests enter this fixture; no outside wire API exists.
                        events.extend(p.accept(action).await?);
                    }
                    DeRecEvent::ShareVerified { .. } => self.verified_shares += 1,
                    DeRecEvent::SharingComplete {
                        threshold_met,
                        version,
                        ..
                    } => {
                        self.sharing_threshold = threshold_met;
                        self.version = version;
                    }
                    DeRecEvent::SecretRecovered { mut secret } => {
                        if self.recovered.is_some() {
                            wipe_recovered(&mut secret);
                            return Err(Error::Protocol);
                        }
                        self.recovered = Some(secret);
                    }
                    DeRecEvent::RecoveryShareCorrupted { .. }
                    | DeRecEvent::ShareRejected { .. }
                    | DeRecEvent::ShareVerifyRejected { .. } => return Err(Error::Protocol),
                    _ => {}
                }
            }
        }
        Err(Error::Protocol)
    }
    fn envelope(&self, next: [u8; 64]) -> Result<Authorization, Error> {
        let now = ms()?;
        let mut extensions = BTreeMap::new();
        extensions.insert(
            v2::POLICY_EXTENSION.into(),
            Extension {
                mandatory: true,
                bytes: ark30_codec::encode(&Cbor::Unsigned(self.trust.policy_version))
                    .map_err(|_| Error::Authorization)?,
            },
        );
        extensions.insert(
            v2::RECOVERY_EXTENSION.into(),
            Extension {
                mandatory: true,
                bytes: self.binding.encode()?,
            },
        );
        Ok(Authorization {
            domain: self.trust.domain.clone(),
            network: self.trust.network.clone(),
            purpose: self.trust.purpose.clone(),
            identity: self.trust.identity.clone(),
            policy_id: self.trust.policy_id,
            key_epoch: self.state.key_epoch,
            sequence: self.state.sequence,
            nonce: random_array()?,
            issued_at_ms: now,
            expires_at_ms: now.checked_add(600_000).ok_or(Error::Authorization)?,
            operation: "agent.transfer".into(),
            operation_context: ACTION.to_vec(),
            action_binding: ActionBinding::for_action(ACTION),
            current_commitment: self.state.commitment,
            next_commitment: next,
            algorithms: self.profile.algorithms().to_vec(),
            recovery_epoch: self.state.recovery_epoch,
            extensions,
        })
    }
    fn authorize(&mut self) -> Result<(), Error> {
        let current = self.current_keys.as_ref().ok_or(Error::Phase)?;
        let next = keys(&self.provider, self.profile)?;
        let epoch = self
            .state
            .key_epoch
            .checked_add(1)
            .ok_or(Error::Authorization)?;
        let e = self.envelope(v2::commitment(
            &next.public,
            &next.salt,
            epoch,
            &self.trust.policy_id,
        )?)?;
        let signed = v2::Signed {
            envelope: e.encode()?,
            public_keys: current.public.clone(),
            salt: current.salt,
            signatures: sign(&self.provider, current, &e.signing_bytes()?)?,
        };
        let verifier = RustCryptoProvider::new();
        let now = ms()?;
        let verified = v2::verify(&signed, &self.trust, &self.state, now, &verifier)?;
        let mut tampered = signed.clone();
        tampered.envelope[10] ^= 1;
        self.assertions.insert(
            "changed_authorization_rejected".into(),
            v2::verify(&tampered, &self.trust, &self.state, now, &verifier).is_err(),
        );
        let mut stripped = signed.clone();
        stripped.signatures.entries.pop();
        self.assertions.insert(
            "mandatory_signature_stripping_rejected".into(),
            v2::verify(&stripped, &self.trust, &self.state, now, &verifier).is_err(),
        );
        let mut wrong = self.trust.clone();
        wrong.network = "simulated:other".into();
        self.assertions.insert(
            "cross_network_rejected".into(),
            v2::verify(&signed, &wrong, &self.state, now, &verifier).is_err(),
        );
        self.assertions.insert(
            "expired_action_rejected".into(),
            v2::verify(
                &signed,
                &self.trust,
                &self.state,
                e.expires_at_ms,
                &verifier,
            )
            .is_err(),
        );
        // Simulated application host accepts the action atomically in memory.
        // No HCS/network acknowledgment is represented as this evidence.
        verified.apply(&mut self.state)?;
        self.assertions.insert(
            "replay_rejected".into(),
            v2::verify(&signed, &self.trust, &self.state, now, &verifier).is_err(),
        );
        for h in &current.handles {
            self.provider.retire(h)?;
        }
        self.current_keys = Some(next);
        self.last_artifact = Some(signed);
        self.backup_degraded = true;
        self.assertions
            .insert("real_pq_action_verified".into(), true);
        self.assertions
            .insert("ark_rotation_survives_backup_degradation".into(), true);
        Ok(())
    }
    fn recovery_rotate(&mut self) -> Result<(), Error> {
        let capsule = self.capsule.as_ref().ok_or(Error::Phase)?;
        self.check_capsule(capsule)?;
        let fresh = keys(&self.provider, self.profile)?;
        let epoch = self
            .state
            .key_epoch
            .checked_add(1)
            .ok_or(Error::RecoveryAuthority)?;
        let recovery = self
            .state
            .recovery_epoch
            .checked_add(1)
            .ok_or(Error::RecoveryAuthority)?;
        let commitment = v2::commitment(&fresh.public, &fresh.salt, epoch, &self.trust.policy_id)?;
        let request = ark30_codec::encode(&Cbor::Map(vec![
            (0, Cbor::Text("HOL-ARK-30/RECOVERY-AUTH/v1".into())),
            (1, Cbor::Bytes(self.trust.identity.clone())),
            (2, Cbor::Bytes(self.trust.policy_id.to_vec())),
            (3, Cbor::Unsigned(self.state.recovery_epoch)),
            (4, Cbor::Unsigned(recovery)),
            (5, Cbor::Unsigned(epoch)),
            (6, Cbor::Bytes(self.state.commitment.to_vec())),
            (7, Cbor::Bytes(commitment.to_vec())),
            (8, Cbor::Bytes(random_array::<32>()?.to_vec())),
            (9, Cbor::Bytes(self.binding.capsule_digest.to_vec())),
        ]))
        .map_err(|_| Error::RecoveryAuthority)?;
        let approvals = self
            .governor_handles
            .iter()
            .map(|h| self.governors.sign(h, &request))
            .collect::<Result<Vec<_>, _>>()?;
        self.assertions.insert(
            "missing_recovery_quorum_rejected".into(),
            self.verify_quorum(&request, &approvals[..1]).is_err(),
        );
        let mut wrong_request = request.clone();
        wrong_request[10] ^= 1;
        self.assertions.insert(
            "recovery_request_mutation_rejected".into(),
            self.verify_quorum(&wrong_request, &approvals).is_err(),
        );
        self.verify_quorum(&request, &approvals)?;
        let renewed = capsule.renewed(recovery, epoch, ms()?)?;
        self.state = State {
            key_epoch: epoch,
            sequence: self
                .state
                .sequence
                .checked_add(1)
                .ok_or(Error::RecoveryAuthority)?,
            recovery_epoch: recovery,
            commitment,
        };
        self.capsule = Some(renewed);
        self.current_keys = Some(fresh);
        self.binding.recovery_epoch = recovery;
        self.binding.capsule_digest = self.capsule.as_ref().ok_or(Error::Phase)?.digest()?;
        self.trust.recovery_binding = Some(self.binding.clone());
        self.phase = Phase::RecoveryRotated;
        self.backup_degraded = true;
        // Validate that the previously accepted artifact cannot acquire new
        // authority after reconstruction and recovery-epoch advancement.
        if let Some(old) = &self.last_artifact {
            self.assertions.insert(
                "historical_authorization_rejected_after_recovery".into(),
                v2::verify(
                    old,
                    &self.trust,
                    &self.state,
                    ms()?,
                    &RustCryptoProvider::new(),
                )
                .is_err(),
            );
        }
        self.assertions
            .insert("fresh_keys_and_recovery_epoch_installed".into(), true);
        Ok(())
    }
    fn verify_quorum(&self, request: &[u8], approvals: &[Vec<u8>]) -> Result<(), Error> {
        if approvals.len() != 2 {
            return Err(Error::RecoveryAuthority);
        }
        for (pk, sig) in self.governor_public.iter().zip(approvals) {
            RustCryptoProvider::new()
                .verify(AlgorithmId::MlDsa87, pk, request, sig)
                .map_err(|_| Error::RecoveryAuthority)?;
        }
        Ok(())
    }
    /// Public interoperability evidence. Recovery plaintext remains excluded.
    pub fn public_evidence(&self) -> Result<Value, Error> {
        let mut report = self.status();
        report["canonical_policy_hex"] = json!(hex(&self.policy_bytes));
        report["recovery_binding_hex"] = json!(hex(&self.binding.encode()?));
        report["last_public_artifact_hex"] = json!(
            self.last_artifact
                .as_ref()
                .map(|a| a.encode().map(|v| hex(&v)))
                .transpose()?
        );
        Ok(report)
    }
    fn clear_recovered(&mut self) {
        if let Some(mut recovered) = self.recovered.take() {
            wipe_recovered(&mut recovered);
        }
    }
}
fn wipe_recovered(recovered: &mut Secret) {
    for secret in &mut recovered.secrets {
        secret.data.zeroize();
    }
    for helper in &mut recovered.helpers {
        helper.shared_key.zeroize();
    }
    if let Some(replicas) = &mut recovered.replicas {
        replicas.shared_key.zeroize();
    }
}
impl Drop for Prototype {
    fn drop(&mut self) {
        self.clear_recovered();
    }
}

/// Run the complete demonstration on disposable keys, returning public evidence.
pub async fn run(profile: v2::Profile) -> Result<Value, Error> {
    let mut p = Prototype::new(profile)?;
    for action in [
        Action::Pair,
        Action::Protect,
        Action::VerifyShares,
        Action::Authorize,
        Action::LoseDevice,
        Action::RecoverOneHelper,
        Action::Recover,
        Action::RotateAfterRecovery,
        Action::Reprotect,
        Action::Authorize,
    ] {
        if let Err(error) = p.step(action).await {
            eprintln!(
                "prototype {} step {}: {}",
                profile.name(),
                action.name(),
                error
            );
            return Err(error);
        }
    }
    if p.assertions.values().any(|v| !*v) {
        eprintln!("prototype failed public assertions: {:?}", p.assertions);
        return Err(Error::Authorization);
    }
    p.public_evidence()
}

#[cfg(test)]
mod recovery_custody_tests {
    use super::*;
    use derec_library::protocol::{HelperInfo, types::Replicas};

    #[test]
    fn recovered_plaintext_disposal_wipes_application_helper_and_replica_keys() {
        let mut recovered = Secret {
            secrets: vec![UserSecret {
                id: b"synthetic".to_vec(),
                name: "Synthetic capsule".into(),
                data: vec![0x5a; 128],
            }],
            helpers: vec![HelperInfo {
                shared_key: vec![0x6b; 32],
                ..Default::default()
            }],
            replicas: Some(Replicas {
                shared_key: vec![0x7c; 32],
                ..Default::default()
            }),
        };
        wipe_recovered(&mut recovered);
        assert!(recovered.secrets.iter().all(|s| s.data.is_empty()));
        assert!(recovered.helpers.iter().all(|h| h.shared_key.is_empty()));
        assert!(recovered.replicas.as_ref().unwrap().shared_key.is_empty());
        assert_eq!(recovered.secrets[0].id, b"synthetic");
    }

    #[tokio::test]
    async fn repeated_recovery_discards_plaintext_and_republished_shares_need_fresh_challenges() {
        let handle = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let mut p = Prototype::new(v2::Profile::Standard).unwrap();
            let identity = p.trust.identity.clone();
            for action in [Action::Pair, Action::Protect, Action::VerifyShares] {
                handle.block_on(p.step(action)).unwrap();
            }
            assert_eq!(p.verified_shares, 3);
            assert_eq!(p.version, 1);
            handle.block_on(p.step(Action::Reprotect)).unwrap();
            assert_eq!(p.version, 2);
            assert_eq!(p.status()["derec"]["verified_shares"], 0);
            handle.block_on(p.step(Action::VerifyShares)).unwrap();
            assert_eq!(p.verified_shares, 3);
            handle.block_on(p.step(Action::Authorize)).unwrap();

            for recovery_epoch in 1..=2 {
                handle.block_on(p.step(Action::LoseDevice)).unwrap();
                assert!(p.recovered.is_none());
                assert!(p.current_keys.is_none());
                handle.block_on(p.step(Action::Recover)).unwrap();
                assert!(
                    p.recovered.is_none(),
                    "restored plaintext container must be discarded"
                );
                assert!(p.capsule.is_some());
                assert!(
                    p.current_keys.is_none(),
                    "recovered data is not signing authority"
                );
                handle
                    .block_on(p.step(Action::RotateAfterRecovery))
                    .unwrap();
                assert_eq!(p.state.recovery_epoch, recovery_epoch);
                assert_eq!(p.trust.identity, identity);
                handle.block_on(p.step(Action::Reprotect)).unwrap();
                assert_eq!(p.version, recovery_epoch as u32 + 2);
                assert_eq!(p.verified_shares, 0);
                handle.block_on(p.step(Action::VerifyShares)).unwrap();
                assert_eq!(p.verified_shares, 3);
            }
        })
        .await
        .unwrap();
    }
}
