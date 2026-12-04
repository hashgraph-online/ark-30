use crate::{
    ApprovalDecision, ApprovalMode, ApprovalTicket, AutomationPolicy, BlockingPool, Error,
    PreparedInspection, WorkerLimits, approval::permitted,
};
use ark30_chain::{
    ArtifactReference, ArtifactStore, ChainAdapter, ChainFuture, ExecutionMode, NumericAccountId,
    SubmissionPlan, Tinybars, ValidatedAnchor, ValidatedExecution, ValidatedExecutionResult,
    authorize_transfer, confirm_checkpoint, query_anchor, query_execution, query_execution_result,
    validate_queried_anchor, validate_queried_execution, validate_queried_execution_result,
};
use ark30_core::{SignedAuthorization, VerifiedAuthorization};
use ark30_keystore::{KdfParameters, SnapshotStore, WrappingKey};
use ark30_wallet::{
    ExecutionPhase, OperationRequest, PendingState, Wallet, WalletBinding, WalletStatus,
};
use std::{
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex as AsyncMutex, broadcast};
use zeroize::Zeroizing;

/// Trusted application clock; never inferred from an authorization or RPC body.
pub trait Clock: Send + Sync {
    /// Unix seconds or a redacted unavailable/range failure.
    fn now(&self) -> Result<i64, Error>;
}
/// Wall clock for ordinary applications; deterministic clocks can be injected.
#[derive(Default)]
pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> Result<i64, Error> {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Clock)?
                .as_secs(),
        )
        .map_err(|_| Error::Clock)
    }
}
/// Owned bounded password input wiped when consumed/dropped. Deliberately lacks
/// Debug/Clone/serialization; callers must avoid logging their input buffers.
pub struct SecretPassword(Zeroizing<Vec<u8>>);
impl SecretPassword {
    /// Take an already zeroizing 1..=1024-byte input without copying it.
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > 1024 {
            return Err(Error::InvalidConfiguration);
        }
        Ok(Self(bytes))
    }
}
/// Trusted service settings independent of imported artifacts/HTTP requests.
#[derive(Clone, Copy, Debug)]
pub struct ClientConfig {
    /// Finite crypto/storage workers and admitted queue.
    pub workers: WorkerLimits,
    /// Bounded broadcast event buffer, 1..=256; lag is reported by the receiver.
    pub event_capacity: usize,
    /// Finite per-network-call timeout, 1..=120 seconds.
    pub network_timeout: Duration,
    /// Explicit critical unattended signing permissions.
    pub automation: AutomationPolicy,
    /// Separately configured native payer/operator; None disables native sending.
    pub native_operator: Option<NumericAccountId>,
    /// Explicit runtime permission for a mainnet-scoped service. Also requires
    /// the mainnet compile feature; default false covers anchoring and transfers.
    pub allow_mainnet: bool,
    /// Independent service fee ceiling, additionally bounded by the signed intent.
    pub maximum_native_fee: Tinybars,
}
impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            workers: WorkerLimits::default(),
            event_capacity: 64,
            network_timeout: Duration::from_secs(20),
            automation: AutomationPolicy::default(),
            native_operator: None,
            allow_mainnet: false,
            maximum_native_fee: Tinybars::new(100_000_000).expect("nonzero bounded constant"),
        }
    }
}
/// Bounded semantic request. The service supplies trusted issuance/expiry times.
#[derive(Clone, Debug)]
pub struct OperationDraft {
    /// Policy-authorized purpose, at most 128 bytes.
    pub purpose: String,
    /// Exact canonical application bytes, at most MAX_OPERATION.
    pub operation: Vec<u8>,
    /// Exact signed context, at most MAX_OPERATION (empty for native transfer v1).
    pub context: Vec<u8>,
    /// Requested positive lifetime, limited by the trusted immutable policy.
    pub lifetime_secs: u32,
}
/// Redacted workflow event kind. Events follow durable writes/query validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    /// Lock/unlock/readiness changed.
    WalletChanged,
    /// Next keys and envelope persisted before signing.
    Prepared,
    /// Exact signature artifact durably saved.
    Signed,
    /// Exact unsigned draft and staged keys durably removed; authority unchanged.
    PreparedCancelled,
    /// Stable authorization HCS identity persisted before sending.
    SubmissionRecorded,
    /// Queried canonical authorization finalized and old keys retired.
    RotationFinalized,
    /// Stable native identity persisted before sending.
    NativePlanStored,
    /// Exact queried native body/fee/outcome saved.
    NativeObserved,
    /// Stable result HCS identity persisted before sending.
    ResultPlanStored,
    /// Queried linked result saved and execution journal cleared.
    ResultFinalized,
    /// Workflow failed; error payload is a redacted structured code.
    Failed,
    /// Submission/query uncertainty retains the exact journal.
    Uncertain,
}
/// Bounded public event; no raw signatures, public key reveal or secrets.
#[derive(Clone, Debug)]
pub struct ClientEvent {
    /// Monotonic local service sequence; never treated as consensus ordering.
    pub sequence: u64,
    /// Durable phase or redacted failure classification.
    pub kind: EventKind,
    /// Stable public action identity when known.
    pub authorization_id: Option<[u8; 64]>,
    /// Redacted failure code, without formatted input or panic payloads.
    pub error: Option<Error>,
}
/// Workflow progress. Pending always retains keys/plans and is never absence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkflowOutcome {
    /// Independent latest checkpoint agrees with local authenticated state.
    Ready,
    /// An already persisted submission is not independently observed yet.
    Pending,
    /// Canonical ARK rotation completed, separate from native execution.
    Rotated,
    /// Native outcome and exact linked result HCS record were independently found.
    ExecutionRecorded,
}
struct Inner<S: SnapshotStore> {
    wallet: Mutex<Wallet<S>>,
    binding: WalletBinding,
    adapter: Arc<dyn ChainAdapter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    config: ClientConfig,
    pool: BlockingPool,
    mutation: Arc<AsyncMutex<()>>,
    events: broadcast::Sender<ClientEvent>,
    sequence: AtomicU64,
    closed: AtomicBool,
}
/// Shared bounded asynchronous service. Every wallet/cryptography/storage call
/// executes on its blocking pool. Mutating workflows acquire one immediate
/// admission slot and run in an owned task: dropping an HTTP/CLI waiter does not
/// cancel a started persistence/send workflow. Queries never manufacture absence.
pub struct ArkClient<S: SnapshotStore + 'static> {
    inner: Arc<Inner<S>>,
}
impl<S: SnapshotStore + 'static> Clone for ArkClient<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}
impl<S: SnapshotStore + 'static> ArkClient<S> {
    /// Adopt an explicitly opened wallet and trusted adapter/storage/clock.
    /// Wallet creation/unlock belongs on a bounded worker before calling this.
    pub fn new(
        wallet: Wallet<S>,
        adapter: Arc<dyn ChainAdapter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
        config: ClientConfig,
    ) -> Result<Self, Error> {
        if wallet.binding().chain_scope != *adapter.scope()
            || (adapter.scope().network() == "hedera:mainnet"
                && (!cfg!(feature = "mainnet") || !config.allow_mainnet))
            || !(1..=256).contains(&config.event_capacity)
            || !(Duration::from_secs(1)..=Duration::from_secs(120))
                .contains(&config.network_timeout)
        {
            return Err(Error::InvalidConfiguration);
        }
        let pool = BlockingPool::new(config.workers)?;
        let binding = wallet.binding().clone();
        let (events, _) = broadcast::channel(config.event_capacity);
        Ok(Self {
            inner: Arc::new(Inner {
                wallet: Mutex::new(wallet),
                binding,
                adapter,
                artifacts,
                clock,
                config,
                pool,
                mutation: Arc::new(AsyncMutex::new(())),
                events,
                sequence: AtomicU64::new(0),
                closed: AtomicBool::new(false),
            }),
        })
    }
    /// Trusted immutable wallet/application binding.
    pub fn binding(&self) -> &WalletBinding {
        &self.inner.binding
    }
    /// Copy public immutable worker/network/automation limits. This contains no
    /// custody material or operator signing key and cannot change the service.
    pub fn configuration(&self) -> ClientConfig {
        self.inner.config
    }
    /// Subscribe to bounded public events. Receivers must handle Lagged explicitly
    /// by refreshing status; event loss never changes the wallet journal.
    pub fn subscribe(&self) -> broadcast::Receiver<ClientEvent> {
        self.inner.events.subscribe()
    }
    fn event(&self, kind: EventKind, authorization_id: Option<[u8; 64]>, error: Option<Error>) {
        if let Ok(prior) =
            self.inner
                .sequence
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        {
            let _ = self.inner.events.send(ClientEvent {
                sequence: prior + 1,
                kind,
                authorization_id,
                error,
            });
        }
    }
    fn open(&self) -> Result<(), Error> {
        if self.inner.closed.load(Ordering::Acquire) {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    async fn wallet<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Wallet<S>) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let inner = self.inner.clone();
        self.inner
            .pool
            .run(move || {
                let mut wallet = match inner.wallet.lock() {
                    Ok(wallet) => wallet,
                    Err(poisoned) => {
                        poisoned.into_inner().lock();
                        return Err(Error::WorkerFailed);
                    }
                };
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&mut wallet))) {
                    Ok(result) => result,
                    Err(_) => {
                        wallet.lock();
                        Err(Error::WorkerFailed)
                    }
                }
            })
            .await
    }
    async fn owned<T: Send + 'static>(
        &self,
        work: impl FnOnce(Self) -> std::pin::Pin<Box<dyn Future<Output = Result<T, Error>> + Send>>
        + Send
        + 'static,
    ) -> Result<T, Error> {
        self.open()?;
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::RuntimeRequired)?;
        let guard = self
            .inner
            .mutation
            .clone()
            .try_lock_owned()
            .map_err(|_| Error::Busy)?;
        self.open()?;
        let service = self.clone();
        runtime
            .spawn(async move {
                let _guard = guard;
                let result = work(service.clone()).await;
                if let Err(error) = result {
                    service.event(
                        if matches!(
                            error,
                            Error::Chain(
                                ark30_chain::Error::SubmissionUncertain
                                    | ark30_chain::Error::Unavailable
                            )
                        ) {
                            EventKind::Uncertain
                        } else {
                            EventKind::Failed
                        },
                        None,
                        Some(error),
                    );
                }
                result
            })
            .await
            .map_err(|_| Error::WorkerFailed)?
    }
    async fn rpc<T>(&self, future: ChainFuture<'_, T>, send: bool) -> Result<T, Error> {
        tokio::time::timeout(self.inner.config.network_timeout, future)
            .await
            .map_err(|_| {
                Error::Chain(if send {
                    ark30_chain::Error::SubmissionUncertain
                } else {
                    ark30_chain::Error::Unavailable
                })
            })?
            .map_err(Error::from)
    }
    /// Read authenticated safe status on a worker, independently of RPC waits.
    pub async fn status(&self) -> Result<WalletStatus, Error> {
        self.open()?;
        self.wallet(|wallet| Ok(wallet.status()?)).await
    }
    /// Drop all provider/session secrets on a worker; does not discard journals.
    pub async fn lock(&self) -> Result<(), Error> {
        self.owned(|service| {
            Box::pin(async move {
                service
                    .wallet(|wallet| {
                        wallet.lock();
                        Ok(())
                    })
                    .await?;
                service.event(EventKind::WalletChanged, None, None);
                Ok(())
            })
        })
        .await
    }
    /// Authenticate password on a worker; readiness stays closed until reconcile.
    pub async fn unlock_password(&self, password: SecretPassword) -> Result<(), Error> {
        self.owned(move |service| {
            Box::pin(async move {
                service
                    .wallet(move |wallet| Ok(wallet.unlock_password(&password.0)?))
                    .await?;
                service.event(EventKind::WalletChanged, None, None);
                Ok(())
            })
        })
        .await
    }
    /// Authenticate an explicitly supplied wrapping key without consulting OS stores.
    pub async fn unlock_wrapped(&self, key: WrappingKey) -> Result<(), Error> {
        self.owned(move |service| {
            Box::pin(async move {
                service
                    .wallet(move |wallet| Ok(wallet.unlock_wrapped(key)?))
                    .await?;
                service.event(EventKind::WalletChanged, None, None);
                Ok(())
            })
        })
        .await
    }
    /// Stage independent next keys and persist exact bounded intent before signing.
    pub async fn prepare(&self, draft: OperationDraft) -> Result<PendingState, Error> {
        self.open()?;
        let policy = self.binding().policy.manifest();
        if draft.purpose.is_empty()
            || draft.purpose.len() > 128
            || draft.purpose.chars().any(char::is_control)
            || draft.operation.len() > ark30_core::MAX_OPERATION
            || draft.context.len() > ark30_core::MAX_OPERATION
            || draft.lifetime_secs == 0
            || u64::from(draft.lifetime_secs) > policy.max_lifetime_secs
        {
            return Err(Error::InvalidConfiguration);
        }
        if draft.purpose == "transfer" {
            let intent = ark30_chain::TransferIntent::decode(&draft.operation)?;
            if !draft.context.is_empty()
                || intent.network() != self.binding().chain_scope.network()
                || (intent.mode() == ExecutionMode::Execute
                    && (Some(intent.source()) != self.inner.config.native_operator
                        || intent.maximum_fee().value()
                            > self.inner.config.maximum_native_fee.value()))
            {
                return Err(Error::Chain(ark30_chain::Error::OperationRejected));
            }
        }
        self.owned(move |service| {
            Box::pin(async move {
                let now = service.inner.clock.now()?;
                let expires_at = now
                    .checked_add(i64::from(draft.lifetime_secs))
                    .ok_or(Error::Clock)?;
                let result = service
                    .wallet(move |wallet| {
                        // Validate known semantics before generating staged keys.
                        ark30_codec::decode(&draft.operation).map_err(ark30_wallet::Error::from)?;
                        crate::approval::validate_rotation(
                            &draft.purpose,
                            &draft.operation,
                            &draft.context,
                        )?;
                        if draft.purpose == "register-policy" {
                            let registration =
                                ark30_core::PolicyRegistration::decode(&draft.operation)
                                    .map_err(ark30_wallet::Error::from)?;
                            let manifest = registration.policy.manifest();
                            let root = wallet.binding().policy.manifest();
                            let state = wallet
                                .status()?
                                .state
                                .ok_or(Error::Wallet(ark30_wallet::Error::Locked))?;
                            if root.profile != ark30_core::Profile::Root
                                || !draft.context.is_empty()
                                || manifest.identity_id != root.identity_id
                                || manifest.domain != root.domain
                                || manifest.network_id != root.network_id
                                || manifest.root_authority != state.current_commitment
                            {
                                return Err(Error::Chain(ark30_chain::Error::OperationRejected));
                            }
                        }
                        Ok(wallet.prepare(OperationRequest {
                            purpose: draft.purpose,
                            operation: draft.operation,
                            context: draft.context,
                            issued_at: now,
                            expires_at,
                        })?)
                    })
                    .await?;
                let action = match result {
                    PendingState::Prepared {
                        authorization_id, ..
                    } => Some(authorization_id),
                    _ => None,
                };
                service.event(EventKind::Prepared, action, None);
                Ok(result)
            })
        })
        .await
    }
    /// Inspect exact prepared semantics without signing or exposing key material.
    pub async fn inspect(&self) -> Result<PreparedInspection, Error> {
        self.open()?;
        self.wallet(|wallet| PreparedInspection::new(wallet.binding(), wallet.pending_envelope()?))
            .await
    }
    /// Cancel only the exact ready unsigned draft, including one denied or expired.
    /// The owned worker commits draft removal before retiring its staged keys.
    /// Signed actions, uncertain submissions and native journals remain intact.
    pub async fn cancel_prepared(&self, authorization_id: [u8; 64]) -> Result<(), Error> {
        let action = authorization_id;
        self.owned(move |service| {
            Box::pin(async move {
                service
                    .wallet(move |wallet| Ok(wallet.cancel_prepared(&action)?))
                    .await?;
                service.event(EventKind::PreparedCancelled, Some(action), None);
                Ok(())
            })
        })
        .await
    }
    /// Inspect the original historically verified native-journal semantics for
    /// explicit retry approval. This does not prove current ledger acceptance,
    /// authorize replacement identities, or mint a new signing ticket.
    pub async fn inspect_execution(&self) -> Result<PreparedInspection, Error> {
        self.open()?;
        self.wallet(|wallet| {
            let context = wallet.execution_context()?;
            PreparedInspection::new(wallet.binding(), context.authorization.envelope().clone())
        })
        .await
    }
    /// Fresh pure verification of the signed pending action under this wallet's
    /// trusted current policy/state and live clock, off the executor. This does
    /// not query anchoring or permit bypassing the readiness/restore gate.
    pub async fn verify_pending(&self) -> Result<VerifiedAuthorization, Error> {
        self.open()?;
        let now = self.inner.clock.now()?;
        self.wallet(move |wallet| Ok(wallet.verify_pending(now)?))
            .await
    }
    /// Deliberate readonly export of an already persisted signed object. This
    /// never signs Prepared or bypasses a restore gate for a new operation.
    pub async fn export_signed(&self) -> Result<SignedAuthorization, Error> {
        self.open()?;
        self.wallet(|wallet| Ok(wallet.signed_authorization()?))
            .await
    }
    /// Activate an operational wallet only from exact dual-Root registration
    /// and queried canonical proof, then independently confirm latest readiness.
    pub async fn activate_registered(
        &self,
        registration: ark30_core::RegisteredPolicy,
        anchor: ValidatedAnchor,
    ) -> Result<(), Error> {
        self.owned(move |service| {
            Box::pin(async move {
                service
                    .wallet(move |wallet| Ok(wallet.activate_registered(&registration, &anchor)?))
                    .await?;
                service.latest().await?;
                service.event(EventKind::WalletChanged, None, None);
                Ok(())
            })
        })
        .await
    }
    /// Reencrypt complete custody/state/journals into an absent password target
    /// on a worker. No overwrite or implicit restore/latest-state permission.
    pub async fn backup_to_password<T: SnapshotStore + 'static>(
        &self,
        target: T,
        password: SecretPassword,
        parameters: KdfParameters,
    ) -> Result<(), Error> {
        self.owned(move |service| {
            Box::pin(async move {
                service
                    .wallet(move |wallet| {
                        Ok(wallet.backup_to_password(target, &password.0, parameters)?)
                    })
                    .await
            })
        })
        .await
    }
    /// Recheck current action and mint an opaque one-use ticket after an explicit
    /// semantic decision. Critical unattended flags come only from service config.
    pub async fn approve(
        &self,
        view: PreparedInspection,
        mode: ApprovalMode,
        decision: ApprovalDecision,
    ) -> Result<ApprovalTicket, Error> {
        if decision != ApprovalDecision::Approve
            || !permitted(self.inner.config.automation, &view, mode)
        {
            return Err(Error::ApprovalDenied);
        }
        let current = self.inspect().await?;
        if current != view || self.inner.clock.now()? > view.envelope.expires_at {
            return Err(Error::StaleApproval);
        }
        Ok(ApprovalTicket {
            inspection: view,
            mode,
        })
    }
    /// Sign only the exact current ticketed bytes with all trusted-profile
    /// algorithms, on a worker after Prepared persistence. Retry reuses SavedSigned.
    pub async fn sign(&self, ticket: ApprovalTicket) -> Result<SignedAuthorization, Error> {
        self.owned(move |service| {
            Box::pin(async move {
                let now = service.inner.clock.now()?;
                let automation = service.inner.config.automation;
                let action = ticket.inspection.action_id;
                let signed = service
                    .wallet(move |wallet| {
                        let current =
                            PreparedInspection::new(wallet.binding(), wallet.pending_envelope()?)?;
                        if current != ticket.inspection || now > current.envelope.expires_at {
                            return Err(Error::StaleApproval);
                        }
                        if !permitted(automation, &current, ticket.mode) {
                            return Err(Error::ApprovalDenied);
                        }
                        Ok(wallet.sign_prepared(now)?)
                    })
                    .await?;
                service.event(EventKind::Signed, Some(action), None);
                Ok(signed)
            })
        })
        .await
    }
    async fn anchor(
        &self,
        authorization: &VerifiedAuthorization,
        artifact: &ArtifactReference,
        plan: &SubmissionPlan,
    ) -> Result<Option<ValidatedAnchor>, Error> {
        let Some(queried) = self
            .rpc(
                Box::pin(query_anchor(
                    self.inner.adapter.as_ref(),
                    authorization,
                    artifact,
                    plan,
                )),
                false,
            )
            .await?
        else {
            return Ok(None);
        };
        self.inner
            .pool
            .run(move || Ok(Some(validate_queried_anchor(queried)?)))
            .await
    }
    async fn execution(
        &self,
        authorization: &VerifiedAuthorization,
        anchor: &ValidatedAnchor,
        plan: &SubmissionPlan,
    ) -> Result<Option<ValidatedExecution>, Error> {
        let Some(queried) = self
            .rpc(
                Box::pin(query_execution(
                    self.inner.adapter.as_ref(),
                    authorization,
                    anchor,
                    plan,
                )),
                false,
            )
            .await?
        else {
            return Ok(None);
        };
        self.inner
            .pool
            .run(move || Ok(Some(validate_queried_execution(queried)?)))
            .await
    }
    async fn execution_result(
        &self,
        execution: &ValidatedExecution,
        plan: &SubmissionPlan,
    ) -> Result<Option<ValidatedExecutionResult>, Error> {
        let Some(queried) = self
            .rpc(
                Box::pin(query_execution_result(
                    self.inner.adapter.as_ref(),
                    execution,
                    plan,
                )),
                false,
            )
            .await?
        else {
            return Ok(None);
        };
        self.inner
            .pool
            .run(move || Ok(Some(validate_queried_execution_result(queried)?)))
            .await
    }
    async fn latest(&self) -> Result<(), Error> {
        let context = self
            .wallet(|wallet| Ok(wallet.begin_reconciliation()?))
            .await?;
        let checkpoint = self
            .rpc(
                Box::pin(confirm_checkpoint(
                    self.inner.adapter.as_ref(),
                    &context.state,
                )),
                false,
            )
            .await?;
        self.wallet(move |wallet| Ok(wallet.accept_checkpoint(&checkpoint)?))
            .await?;
        self.event(EventKind::WalletChanged, None, None);
        Ok(())
    }
    async fn reconcile_inner(&self) -> Result<WorkflowOutcome, Error> {
        let context = self
            .wallet(|wallet| Ok(wallet.begin_reconciliation()?))
            .await?;
        let mut outcome = WorkflowOutcome::Ready;
        if let Some((verified, artifact, plan)) = context.submitted {
            let Some(anchor) = self.anchor(&verified, &artifact, &plan).await? else {
                return Ok(WorkflowOutcome::Pending);
            };
            let action = *verified.authorization_id();
            self.wallet(move |wallet| Ok(wallet.finalize_rotation(&anchor)?))
                .await?;
            self.event(EventKind::RotationFinalized, Some(action), None);
            outcome = WorkflowOutcome::Rotated;
        }
        self.latest().await?;
        if self.status().await?.execution.is_some() {
            let result = self.native_inner(false).await?;
            if result != WorkflowOutcome::Ready {
                outcome = result;
            }
        }
        Ok(outcome)
    }
    /// Read/query-only recovery: never sends a transfer or result HCS transaction.
    /// Unknown submissions stay pending; expired actions can still reconcile.
    pub async fn reconcile(&self) -> Result<WorkflowOutcome, Error> {
        self.owned(|service| Box::pin(async move { service.reconcile_inner().await }))
            .await
    }
    /// Publish verified public artifact and persist the HCS plan before any send.
    /// Always query the exact plan before retrying; response text is not proof.
    pub async fn submit(&self) -> Result<WorkflowOutcome, Error> {
        self.owned(|service| {
            Box::pin(async move {
                let status = service.status().await?;
                if !matches!(status.pending, Some(PendingState::Submitted { .. })) {
                    let now = service.inner.clock.now()?;
                    let (verified, artifact) = service
                        .wallet(move |wallet| {
                            Ok((
                                wallet.verify_pending(now)?,
                                wallet.authorization_artifact(now)?,
                            ))
                        })
                        .await?;
                    let store = service.inner.artifacts.clone();
                    let (verified, reference) = service
                        .inner
                        .pool
                        .run(move || {
                            let reference = store.publish(&verified, &artifact)?;
                            Ok((verified, reference))
                        })
                        .await?;
                    let plan = service
                        .rpc(
                            service.inner.adapter.prepare_anchor(&verified, &reference),
                            false,
                        )
                        .await?;
                    let action = *verified.authorization_id();
                    service
                        .wallet(move |wallet| Ok(wallet.record_submission(plan, reference)?))
                        .await?;
                    service.event(EventKind::SubmissionRecorded, Some(action), None);
                }
                let context = service
                    .wallet(|wallet| Ok(wallet.begin_reconciliation()?))
                    .await?;
                let (verified, artifact, plan) = context
                    .submitted
                    .ok_or(Error::Wallet(ark30_wallet::Error::NoPendingAction))?;
                let mut found = service.anchor(&verified, &artifact, &plan).await?;
                if found.is_none() {
                    let now = service.inner.clock.now()?;
                    let (fresh, saved_artifact, saved_plan) = service
                        .wallet(move |wallet| Ok(wallet.submission_context(now)?))
                        .await?;
                    let sent = service
                        .rpc(
                            service.inner.adapter.anchor_authorization(
                                &fresh,
                                &saved_artifact,
                                &saved_plan,
                            ),
                            true,
                        )
                        .await;
                    found = service.anchor(&verified, &artifact, &plan).await?;
                    if found.is_none() {
                        sent?;
                        return Ok(WorkflowOutcome::Pending);
                    }
                }
                let anchor = found.ok_or(Error::Chain(ark30_chain::Error::Unavailable))?;
                let action = *verified.authorization_id();
                service
                    .wallet(move |wallet| Ok(wallet.finalize_rotation(&anchor)?))
                    .await?;
                service.event(EventKind::RotationFinalized, Some(action), None);
                service.latest().await?;
                Ok(WorkflowOutcome::Rotated)
            })
        })
        .await
    }
    async fn native_inner(&self, send: bool) -> Result<WorkflowOutcome, Error> {
        let context = self
            .wallet(|wallet| Ok(wallet.execution_context()?))
            .await?;
        let action = *context.authorization.authorization_id();
        let Some(anchor) = self
            .anchor(
                &context.authorization,
                &context.artifact,
                &context.authorization_plan,
            )
            .await?
        else {
            return Ok(WorkflowOutcome::Pending);
        };
        let plan = match context.native_plan {
            Some(plan) => plan,
            None if !send => return Ok(WorkflowOutcome::Ready),
            None => {
                let operator = self
                    .inner
                    .config
                    .native_operator
                    .ok_or(Error::Chain(ark30_chain::Error::OperationRejected))?;
                authorize_transfer(
                    &context.authorization,
                    &anchor,
                    self.binding().chain_scope.network(),
                    operator,
                    self.inner.config.maximum_native_fee,
                    self.inner.clock.now()?,
                )?;
                let plan = self
                    .rpc(
                        self.inner
                            .adapter
                            .prepare_execution(&context.authorization, &anchor),
                        false,
                    )
                    .await?;
                let saved = plan.clone();
                let saved_anchor = anchor.clone();
                self.wallet(move |wallet| Ok(wallet.record_execution_plan(&saved_anchor, saved)?))
                    .await?;
                self.event(EventKind::NativePlanStored, Some(action), None);
                plan
            }
        };
        let mut observed = self
            .execution(&context.authorization, &anchor, &plan)
            .await?;
        if observed.is_none()
            && send
            && matches!(
                context.phase,
                ExecutionPhase::AwaitingPlan | ExecutionPhase::Submitted
            )
        {
            let operator = self
                .inner
                .config
                .native_operator
                .ok_or(Error::Chain(ark30_chain::Error::OperationRejected))?;
            authorize_transfer(
                &context.authorization,
                &anchor,
                self.binding().chain_scope.network(),
                operator,
                self.inner.config.maximum_native_fee,
                self.inner.clock.now()?,
            )?;
            let sent = self
                .rpc(
                    self.inner
                        .adapter
                        .execute_operation(&context.authorization, &anchor, &plan),
                    true,
                )
                .await;
            observed = self
                .execution(&context.authorization, &anchor, &plan)
                .await?;
            if observed.is_none() {
                sent?;
            }
        }
        let Some(execution) = observed else {
            return Ok(WorkflowOutcome::Pending);
        };
        let saved_execution = execution.clone();
        self.wallet(move |wallet| Ok(wallet.record_execution_observation(&saved_execution)?))
            .await?;
        self.event(EventKind::NativeObserved, Some(action), None);
        let result_plan = match context.result_plan {
            Some(plan) => plan,
            None if !send => return Ok(WorkflowOutcome::Pending),
            None => {
                let plan = self
                    .rpc(
                        self.inner.adapter.prepare_execution_result(&execution),
                        false,
                    )
                    .await?;
                let saved = plan.clone();
                let saved_execution = execution.clone();
                self.wallet(move |wallet| {
                    Ok(wallet.record_execution_result_plan(&saved_execution, saved)?)
                })
                .await?;
                self.event(EventKind::ResultPlanStored, Some(action), None);
                plan
            }
        };
        let mut result = self.execution_result(&execution, &result_plan).await?;
        if result.is_none() && send {
            let sent = self
                .rpc(
                    self.inner
                        .adapter
                        .anchor_execution_result(&execution, &result_plan),
                    true,
                )
                .await;
            result = self.execution_result(&execution, &result_plan).await?;
            if result.is_none() {
                sent?;
            }
        }
        let Some(result) = result else {
            return Ok(WorkflowOutcome::Pending);
        };
        self.wallet(move |wallet| Ok(wallet.finalize_execution(&result)?))
            .await?;
        self.event(EventKind::ResultFinalized, Some(action), None);
        Ok(WorkflowOutcome::ExecutionRecorded)
    }
    /// Explicitly resume the exact signed Execute-mode native intent after
    /// canonical rotation and latest reconciliation. Native fees/operator remain
    /// independent configured gates. Audit-only journals cannot enter this path.
    pub async fn execute_pending(&self) -> Result<WorkflowOutcome, Error> {
        self.owned(|service| {
            Box::pin(async move {
                match service.reconcile_inner().await? {
                    WorkflowOutcome::ExecutionRecorded => {
                        return Ok(WorkflowOutcome::ExecutionRecorded);
                    }
                    WorkflowOutcome::Pending if service.status().await?.execution.is_none() => {
                        return Ok(WorkflowOutcome::Pending);
                    }
                    _ => (),
                }
                service.native_inner(true).await
            })
        })
        .await
    }
    /// Stop new admission, wait for the current owned mutation, then lock secrets
    /// on a worker. Already started blocking tasks finish; no send is "cancelled".
    pub async fn shutdown(&self) -> Result<(), Error> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::RuntimeRequired)?;
        self.inner.closed.store(true, Ordering::Release);
        let service = self.clone();
        runtime
            .spawn(async move {
                let _guard = service.inner.mutation.lock().await;
                let inner = service.inner.clone();
                let result = service
                    .inner
                    .pool
                    .run_drain(move || {
                        match inner.wallet.lock() {
                            Ok(mut wallet) => wallet.lock(),
                            Err(poisoned) => poisoned.into_inner().lock(),
                        }
                        Ok(())
                    })
                    .await;
                service.inner.pool.close();
                result
            })
            .await
            .map_err(|_| Error::WorkerFailed)?
    }
}
