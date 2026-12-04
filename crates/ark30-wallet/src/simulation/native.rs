//! Simulated native execution/result transport; NEVER actual value/consensus evidence.
use super::*;
use ark30_chain::{
    ExecutionMode, ExecutionObservation, ExecutionResultObservation, ExecutionStatus,
    NumericAccountId, Tinybars, TransferIntent, ValidatedExecution, authorize_transfer,
};
use std::sync::atomic::{AtomicUsize, Ordering};
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Fault {
    None,
    NotObserved,
    ResultNotObserved,
    Unavailable,
    Scope,
    Transaction,
    Operation,
    Fee,
    Expired,
    BeforeAnchor,
    Nanos,
    Status,
    ResultBytes,
    ResultSequence,
    ResultTransaction,
}
pub struct NativeChain {
    pub inner: SimulatedChain,
    pub executed: AtomicUsize,
    pub execution_calls: AtomicUsize,
    pub result_anchors: AtomicUsize,
    fault: Mutex<Fault>,
    executions: Mutex<BTreeMap<[u8; 64], ExecutionObservation>>,
    results: Mutex<BTreeMap<[u8; 64], ExecutionResultObservation>>,
    lose_execution: Mutex<bool>,
    lose_result: Mutex<bool>,
    fail_native: Mutex<bool>,
}
pub fn binding() -> WalletBinding {
    let mut binding = super::binding(ark30_core::Profile::Root);
    let mut manifest = binding.policy.manifest().clone();
    manifest.network_id = "hedera:local".into();
    manifest.allowed_purposes.push("transfer".into());
    binding.policy = ark30_core::ArkPolicy::new(manifest).unwrap();
    binding.metadata.network = "hedera:local".into();
    binding.metadata.policy_id = *binding.policy.policy_id();
    binding.chain_scope = ChainScope::new("hedera:local", "simulated-native-topic").unwrap();
    binding
}
pub fn request(mode: ExecutionMode) -> OperationRequest {
    let intent = TransferIntent::new(
        "hedera:local",
        "0.0.2".parse().unwrap(),
        "0.0.1234".parse().unwrap(),
        Tinybars::parse_hbar("1").unwrap(),
        Tinybars::parse_hbar("1").unwrap(),
        "ARK simulated fixture",
        mode,
    )
    .unwrap();
    OperationRequest {
        purpose: "transfer".into(),
        operation: intent.encode().unwrap(),
        context: vec![],
        issued_at: NOW,
        expires_at: NOW + 600,
    }
}
pub fn root() -> (
    Wallet<MemoryStore>,
    MemoryStore,
    Arc<MemoryWrappingKeys>,
    NativeChain,
) {
    let binding = binding();
    let store = MemoryStore::new();
    let wrapping = Arc::new(MemoryWrappingKeys::new());
    let wallet = Wallet::create_wrapped(
        store.clone(),
        binding.clone(),
        wrapping.create(&binding.metadata.wallet_id).unwrap(),
        InitialTrust::RootBootstrap,
        Arc::new(RustCryptoFactory),
    )
    .unwrap();
    let chain = NativeChain::new(binding.chain_scope, wallet.status().unwrap().state.unwrap());
    (wallet, store, wrapping, chain)
}
fn id(prefix: &str, authorization: &[u8; 64]) -> String {
    format!(
        "simulated:{prefix}:{}",
        authorization
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}
impl NativeChain {
    pub fn new(scope: ChainScope, state: IdentityState) -> Self {
        Self {
            inner: SimulatedChain::new(scope, state),
            executed: AtomicUsize::new(0),
            execution_calls: AtomicUsize::new(0),
            result_anchors: AtomicUsize::new(0),
            fault: Mutex::new(Fault::None),
            executions: Mutex::new(BTreeMap::new()),
            results: Mutex::new(BTreeMap::new()),
            lose_execution: Mutex::new(false),
            lose_result: Mutex::new(false),
            fail_native: Mutex::new(false),
        }
    }
    pub fn fault(&self, fault: Fault) {
        *self.fault.lock().unwrap() = fault;
    }
    pub fn lose_execution_response(&self) {
        *self.lose_execution.lock().unwrap() = true;
    }
    pub fn lose_result_response(&self) {
        *self.lose_result.lock().unwrap() = true;
    }
    pub fn fail_native(&self) {
        *self.fail_native.lock().unwrap() = true;
    }
}
impl ChainAdapter for NativeChain {
    fn scope(&self) -> &ChainScope {
        self.inner.scope()
    }
    fn prepare_anchor<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ArtifactReference,
    ) -> ChainFuture<'a, SubmissionPlan> {
        self.inner.prepare_anchor(a, r)
    }
    fn anchor_authorization<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ArtifactReference,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, SubmissionOutcome> {
        self.inner.anchor_authorization(a, r, p)
    }
    fn lookup_anchor<'a>(
        &'a self,
        a: &'a [u8; 64],
        p: &'a SubmissionPlan,
        r: &'a ArtifactReference,
    ) -> ChainFuture<'a, Option<AnchorObservation>> {
        self.inner.lookup_anchor(a, p, r)
    }
    fn lookup_state<'a>(
        &'a self,
        i: &'a str,
        p: &'a [u8; 64],
    ) -> ChainFuture<'a, Option<StateObservation>> {
        self.inner.lookup_state(i, p)
    }
    fn prepare_execution<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        anchor: &'a ValidatedAnchor,
    ) -> ChainFuture<'a, SubmissionPlan> {
        Box::pin(async move {
            authorize_transfer(
                a,
                anchor,
                self.scope().network(),
                NumericAccountId::new(0, 0, 2)?,
                Tinybars::parse_hbar("1")?,
                NOW,
            )?;
            SubmissionPlan::new(self.scope().clone(), &id("native", a.authorization_id()))
        })
    }
    fn execute_operation<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        anchor: &'a ValidatedAnchor,
        plan: &'a SubmissionPlan,
    ) -> ChainFuture<'a, ExecutionOutcome> {
        Box::pin(async move {
            self.execution_calls.fetch_add(1, Ordering::SeqCst);
            let gate = authorize_transfer(
                a,
                anchor,
                self.scope().network(),
                NumericAccountId::new(0, 0, 2)?,
                Tinybars::parse_hbar("1")?,
                NOW,
            )?;
            if plan.scope() != self.scope()
                || plan.transaction_id() != id("native", a.authorization_id())
            {
                return Err(Error::BindingMismatch);
            }
            let mut executions = self.executions.lock().unwrap();
            if !executions.contains_key(a.authorization_id()) {
                let status = if *self.fail_native.lock().unwrap() {
                    ExecutionStatus::Failed("INSUFFICIENT_ACCOUNT_BALANCE".into())
                } else {
                    ExecutionStatus::Succeeded
                };
                executions.insert(
                    *a.authorization_id(),
                    ExecutionObservation {
                        scope: self.scope().clone(),
                        transaction_id: plan.transaction_id().into(),
                        consensus_time: ConsensusTime {
                            seconds: anchor.consensus_time().seconds,
                            nanos: anchor.consensus_time().nanos + 1,
                        },
                        operation_bytes: gate.intent().encode()?,
                        status,
                        fee_tinybars: 1000,
                    },
                );
                self.executed.fetch_add(1, Ordering::SeqCst);
            }
            if std::mem::take(&mut *self.lose_execution.lock().unwrap()) {
                return Err(Error::SubmissionUncertain);
            }
            let observed = &executions[a.authorization_id()];
            Ok(if observed.status == ExecutionStatus::Succeeded {
                ExecutionOutcome::Succeeded {
                    transaction_id: plan.transaction_id().into(),
                    fee_tinybars: observed.fee_tinybars,
                }
            } else {
                ExecutionOutcome::Failed
            })
        })
    }
    fn lookup_execution<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        anchor: &'a ValidatedAnchor,
        _: &'a SubmissionPlan,
    ) -> ChainFuture<'a, Option<ExecutionObservation>> {
        Box::pin(async move {
            let fault = *self.fault.lock().unwrap();
            if fault == Fault::Unavailable {
                return Err(Error::Unavailable);
            }
            if fault == Fault::NotObserved {
                return Ok(None);
            }
            let Some(mut observed) = self
                .executions
                .lock()
                .unwrap()
                .get(a.authorization_id())
                .cloned()
            else {
                return Ok(None);
            };
            match fault {
                Fault::Scope => observed.scope = ChainScope::new("hedera:testnet", "other")?,
                Fault::Transaction => observed.transaction_id = "simulated:other".into(),
                Fault::Operation => observed.operation_bytes[0] ^= 1,
                Fault::Fee => observed.fee_tinybars = 100_000_001,
                Fault::Expired => observed.consensus_time.seconds = NOW + 601,
                Fault::BeforeAnchor => observed.consensus_time = anchor.consensus_time(),
                Fault::Nanos => observed.consensus_time.nanos = 1_000_000_000,
                Fault::Status => observed.status = ExecutionStatus::Failed("SUCCESS".into()),
                _ => {}
            }
            Ok(Some(observed))
        })
    }
    fn prepare_execution_result<'a>(
        &'a self,
        e: &'a ValidatedExecution,
    ) -> ChainFuture<'a, SubmissionPlan> {
        Box::pin(async move {
            if e.scope() != self.scope() {
                return Err(Error::BindingMismatch);
            }
            SubmissionPlan::new(
                self.scope().clone(),
                &id("result", e.receipt().authorization_id()),
            )
        })
    }
    fn anchor_execution_result<'a>(
        &'a self,
        e: &'a ValidatedExecution,
        plan: &'a SubmissionPlan,
    ) -> ChainFuture<'a, SubmissionOutcome> {
        Box::pin(async move {
            if e.scope() != self.scope()
                || plan.scope() != self.scope()
                || plan.transaction_id() != id("result", e.receipt().authorization_id())
            {
                return Err(Error::BindingMismatch);
            }
            let mut results = self.results.lock().unwrap();
            if !results.contains_key(e.receipt().authorization_id()) {
                let mut ledger = self.inner.ledger.lock().unwrap();
                ledger.topic_sequence += 1;
                results.insert(
                    *e.receipt().authorization_id(),
                    ExecutionResultObservation {
                        scope: self.scope().clone(),
                        transaction_id: plan.transaction_id().into(),
                        topic_sequence: ledger.topic_sequence,
                        consensus_time: ConsensusTime {
                            seconds: e.receipt().consensus_time().seconds,
                            nanos: e.receipt().consensus_time().nanos + 1,
                        },
                        receipt_bytes: e.receipt().encode()?,
                    },
                );
                self.result_anchors.fetch_add(1, Ordering::SeqCst);
            }
            if std::mem::take(&mut *self.lose_result.lock().unwrap()) {
                return Err(Error::SubmissionUncertain);
            }
            Ok(SubmissionOutcome::Acknowledged)
        })
    }
    fn lookup_execution_result<'a>(
        &'a self,
        e: &'a ValidatedExecution,
        _: &'a SubmissionPlan,
    ) -> ChainFuture<'a, Option<ExecutionResultObservation>> {
        Box::pin(async move {
            let fault = *self.fault.lock().unwrap();
            if fault == Fault::Unavailable {
                return Err(Error::Unavailable);
            }
            if matches!(fault, Fault::NotObserved | Fault::ResultNotObserved) {
                return Ok(None);
            }
            let Some(mut observed) = self
                .results
                .lock()
                .unwrap()
                .get(e.receipt().authorization_id())
                .cloned()
            else {
                return Ok(None);
            };
            match fault {
                Fault::ResultBytes => observed.receipt_bytes[0] ^= 1,
                Fault::ResultSequence => {
                    observed.topic_sequence = e.receipt().authorization_topic_sequence()
                }
                Fault::ResultTransaction => {
                    observed.transaction_id = "simulated:wrong-result".into()
                }
                _ => {}
            }
            Ok(Some(observed))
        })
    }
}
