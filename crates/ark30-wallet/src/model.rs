use crate::Error;
use ark30_chain::{ArtifactReference, ChainScope, ConsensusTime, SubmissionPlan};
use ark30_core::{
    ArkPolicy, AuthorizationEnvelope, IdentityState, Profile, PublicKeyBundle, PublicKeyEntry,
    SignedAuthorization, commitment_v1,
};
use ark30_crypto::{KeyHandle, RustCryptoProvider, SoftwareCustody};
use ark30_keystore::VaultMetadata;
use zeroize::Zeroizing;

/// Explicit expected bindings supplied by the application, not a snapshot.
#[derive(Clone, Debug)]
pub struct WalletBinding {
    /// Authenticated vault binding.
    pub metadata: VaultMetadata,
    /// Trusted immutable policy (Root registration establishes operational trust).
    pub policy: ArkPolicy,
    /// Explicit configured network/topic used for every confirmation.
    pub chain_scope: ChainScope,
}
impl WalletBinding {
    /// Reject mismatched policy/vault/chain namespaces before generating secrets.
    pub fn validate(&self) -> Result<(), Error> {
        self.metadata.validate()?;
        let policy = self.policy.manifest();
        if self.metadata.policy_id != *self.policy.policy_id()
            || self.metadata.identity != policy.identity_id
            || self.metadata.network != policy.network_id
            || self.chain_scope.network() != policy.network_id
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }
}

/// Initial trust is explicit. Operational initialization never activates itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitialTrust {
    /// Root-only out-of-band bootstrap chosen by the application. No registration
    /// signature is inferred from key generation or policy decoding.
    RootBootstrap,
    /// Standard/Protected wallet remains inactive until anchored Root registration.
    AwaitRootRegistration,
}

/// Semantic unsigned operation request; caller supplies its trusted clock values.
#[derive(Clone, Debug)]
pub struct OperationRequest {
    /// Purpose authorized by immutable policy.
    pub purpose: String,
    /// Exact canonical application operation bytes.
    pub operation: Vec<u8>,
    /// Signed application context bytes.
    pub context: Vec<u8>,
    /// Issuance Unix seconds.
    pub issued_at: i64,
    /// Expiration Unix seconds.
    pub expires_at: i64,
}

/// Public journal status, without current/staged secret material or hidden salt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PendingState {
    /// Next keys and stable envelope already durably persisted, before signing.
    Prepared {
        /// Stable domain-prefixed envelope ID.
        authorization_id: [u8; 64],
        /// Current epoch.
        current_epoch: u64,
        /// Staged epoch.
        next_epoch: u64,
        /// Hidden staged-key commitment.
        next_commitment: [u8; 64],
    },
    /// Full signature artifact durably persisted; retries reuse these exact bytes.
    Signed {
        /// Stable action ID.
        authorization_id: [u8; 64],
        /// Full signed-subobject content address.
        artifact_hash: [u8; 64],
    },
    /// Native identity durably persisted BEFORE send; outcome may be unknown.
    Submitted {
        /// Stable action ID.
        authorization_id: [u8; 64],
        /// Exact stable native submission identity.
        chain_submission_id: String,
    },
}

/// Small recent confirmation record; complete artifacts belong in artifact storage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    /// Stable action ID.
    pub authorization_id: [u8; 64],
    /// Full signed-subobject hash.
    pub signed_hash: [u8; 64],
    /// Complete public artifact hash.
    pub artifact_hash: [u8; 64],
    /// Public artifact locator.
    pub artifact_locator: String,
    /// Actual native consensus transaction identity.
    pub transaction_id: String,
    /// Actual HCS topic sequence.
    pub topic_sequence: u64,
    /// Actual consensus time.
    pub consensus_time: ConsensusTime,
}

/// Safe status fields. Locked state is not inferred from an unauthenticated header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalletStatus {
    /// Whether signing secrets and vault session key have been dropped.
    pub locked: bool,
    /// Whether an authenticated activation record exists; None while locked.
    pub registered: Option<bool>,
    /// Whether authoritative reconciliation is required before new mutation.
    pub reconciliation_required: bool,
    /// Authenticated current state; None while locked.
    pub state: Option<IdentityState>,
    /// Authenticated pending phase; None while locked or empty.
    pub pending: Option<PendingState>,
    /// Whether this current keyset has a durably persisted signature reveal;
    /// None while locked, because unauthenticated headers cannot establish it.
    pub current_key_exposed: Option<bool>,
    /// Accepted Root registration reference for an operational wallet.
    pub registration: Option<Checkpoint>,
    /// Recent accepted confirmations (maximum sixteen).
    pub checkpoints: Vec<Checkpoint>,
    /// Authenticated native journal; None while locked or no native execution.
    pub execution: Option<crate::ExecutionStatus>,
    /// Recent independently validated native outcomes/result anchors, <=16.
    pub execution_history: Vec<crate::ExecutionSummary>,
}

/// Exactly-once successful rotation result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinalizeOutcome {
    /// State committed and all old provider handles retired.
    Finalized,
    /// Same accepted transition was already applied; no write or new rotation.
    AlreadyFinalized,
}

/// Reconciliation result; absence is not rollback permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconcileOutcome {
    /// Latest authoritative checkpoint exactly matches this wallet.
    Ready,
    /// Submitted action not observed yet; retain all keys/journal and block signing.
    Pending,
    /// Observed accepted action finalized and latest checkpoint matches.
    Finalized,
}

/// Historical submitted context for independent reconciliation queries. This
/// contains no live retry permission; a send requires fresh submission_context.
pub struct ReconciliationContext {
    /// Exact local authenticated state, while the readiness gate is closed.
    pub state: IdentityState,
    /// Pure historically verified action and exact pre-send journal identities.
    pub submitted: Option<(
        ark30_core::VerifiedAuthorization,
        ArtifactReference,
        SubmissionPlan,
    )>,
}

/// Factory supplies fresh isolated providers on each unlock; no raw secrets cross it.
pub trait ProviderFactory: Send + Sync {
    /// Create an empty provider that wipes all owned software secrets on drop.
    fn create(&self) -> Box<dyn SoftwareCustody>;
}
/// Default real software provider factory; no production fake provider.
#[derive(Default)]
pub struct RustCryptoFactory;
impl ProviderFactory for RustCryptoFactory {
    fn create(&self) -> Box<dyn SoftwareCustody> {
        Box::new(RustCryptoProvider::new())
    }
}

pub(crate) struct KeySet {
    pub bundle: PublicKeyBundle,
    pub handles: Vec<KeyHandle>,
    pub salt: Zeroizing<[u8; 32]>,
}
impl KeySet {
    pub fn generate(provider: &dyn SoftwareCustody, profile: Profile) -> Result<Self, Error> {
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
        Ok(Self {
            bundle: PublicKeyBundle { entries },
            handles,
            salt: Zeroizing::new(ark30_crypto::random_array()?),
        })
    }
    pub fn commitment(&self, epoch: u64, policy: &ArkPolicy) -> Result<[u8; 64], Error> {
        Ok(commitment_v1(
            &self.bundle,
            &self.salt,
            epoch,
            policy.policy_id(),
        )?)
    }
}
pub(crate) enum Pending {
    Prepared {
        id: [u8; 64],
        envelope: Vec<u8>,
    },
    Signed {
        id: [u8; 64],
        signed: Vec<u8>,
    },
    Submitted {
        id: [u8; 64],
        signed: Vec<u8>,
        plan: SubmissionPlan,
        artifact: Box<ArtifactReference>,
    },
}
impl Pending {
    pub fn id(&self) -> &[u8; 64] {
        match self {
            Self::Prepared { id, .. } | Self::Signed { id, .. } | Self::Submitted { id, .. } => id,
        }
    }
    pub fn envelope(&self) -> Result<AuthorizationEnvelope, Error> {
        match self {
            Self::Prepared { envelope, .. } => Ok(AuthorizationEnvelope::decode(envelope)?),
            Self::Signed { signed, .. } | Self::Submitted { signed, .. } => {
                Ok(AuthorizationEnvelope::decode(
                    &SignedAuthorization::decode(signed)?.envelope_bytes,
                )?)
            }
        }
    }
    pub fn signed(&self) -> Result<SignedAuthorization, Error> {
        match self {
            Self::Prepared { .. } => Err(Error::NotSigned),
            Self::Signed { signed, .. } | Self::Submitted { signed, .. } => {
                Ok(SignedAuthorization::decode(signed)?)
            }
        }
    }
    pub fn status(&self) -> Result<PendingState, Error> {
        Ok(match self {
            Self::Prepared { id, .. } => {
                let env = self.envelope()?;
                PendingState::Prepared {
                    authorization_id: *id,
                    current_epoch: env.key_epoch,
                    next_epoch: env.key_epoch.checked_add(1).ok_or(Error::Limit)?,
                    next_commitment: env.next_key_commitment,
                }
            }
            Self::Signed { id, .. } => PendingState::Signed {
                authorization_id: *id,
                artifact_hash: self.signed()?.artifact_hash()?,
            },
            Self::Submitted { id, plan, .. } => PendingState::Submitted {
                authorization_id: *id,
                chain_submission_id: plan.transaction_id().into(),
            },
        })
    }
}
pub(crate) struct Record {
    pub state: IdentityState,
    pub active: bool,
    pub registration: Option<Checkpoint>,
    pub current: KeySet,
    pub staged: Option<KeySet>,
    pub pending: Option<Pending>,
    pub checkpoints: Vec<Checkpoint>,
    pub execution: Option<crate::execution::Journal>,
    pub execution_history: Vec<crate::ExecutionSummary>,
}
pub(crate) struct Session {
    pub provider: Box<dyn SoftwareCustody>,
    pub record: Record,
    pub ready: bool,
}
