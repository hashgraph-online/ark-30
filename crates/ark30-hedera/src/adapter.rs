use crate::{
    CanonicalObserver, Error, MirrorClient, MirrorResponse, MirrorTransaction, NativeTransactions,
    link_topic_transaction, parse_topic_message, parse_transactions, select_transaction,
};
use ark30_chain::{
    self as chain, AnchorObservation, ArtifactReference, ChainAdapter, ChainFuture,
    ExecutionObservation, ExecutionOutcome, ExecutionResultObservation, ExecutionStatus,
    StateObservation, SubmissionOutcome, SubmissionPlan, ValidatedAnchor, ValidatedExecution,
};
use ark30_client::{BlockingPool, Clock};
use ark30_core::VerifiedAuthorization;
use std::sync::Arc;

/// Verified-only official SDK mutation boundary and independent mirror observer.
/// Native operator authority is separate from ARK wallet signing capability.
/// No credential discovery or real chain provisioning occurs in construction.
pub struct HederaAdapter {
    native: Arc<NativeTransactions>,
    observer: Arc<CanonicalObserver>,
    mirror: MirrorClient,
    clock: Arc<dyn Clock>,
    workers: BlockingPool,
    native_bytes: Option<Arc<dyn crate::NativeByteStore>>,
}
impl HederaAdapter {
    /// Bind exact sender/observer network/topic/origin and caller-owned bounded
    /// workers/clock. Mainnet gates were validated before adopting configuration.
    pub fn new(
        native: NativeTransactions,
        observer: CanonicalObserver,
        clock: Arc<dyn Clock>,
        workers: BlockingPool,
    ) -> Result<Self, Error> {
        Self::new_shared(native, Arc::new(observer), clock, workers)
    }
    /// Share one bounded full-history observer with read-only application views.
    pub fn new_shared(
        native: NativeTransactions,
        observer: Arc<CanonicalObserver>,
        clock: Arc<dyn Clock>,
        workers: BlockingPool,
    ) -> Result<Self, Error> {
        if native.config().scope() != observer.scope()
            || native.config().mirror_origin() != observer.config().mirror_origin()
            || native.config().operator != observer.config().operator
            || native.config().node != observer.config().node
            || native.config().maximum_fee != observer.config().maximum_fee
            || native.config().consensus_endpoint != observer.config().consensus_endpoint
        {
            return Err(Error::BindingMismatch);
        }
        let mirror = MirrorClient::new(native.config().clone())?;
        Ok(Self {
            native: Arc::new(native),
            observer,
            mirror,
            clock,
            workers,
            native_bytes: None,
        })
    }
    /// Select exact signed-byte persistence. A native send rejects if this
    /// capability is absent. The configured backend must guarantee durability;
    /// saved public bytes never replace the wallet's write-ahead plan.
    pub fn with_native_store(mut self, store: Arc<dyn crate::NativeByteStore>) -> Self {
        self.native_bytes = Some(store);
        self
    }
    async fn send(&self, prepared: crate::PreparedTransaction) -> Result<SubmissionOutcome, Error> {
        let store = self.native_bytes.clone().ok_or(Error::Configuration)?;
        let prepared = self
            .work(move || {
                store.put(&prepared)?;
                Ok(prepared)
            })
            .await?;
        self.native.submit(&prepared, self.now()?).await
    }
    fn now(&self) -> Result<i64, Error> {
        self.clock.now().map_err(|_| Error::Unavailable)
    }
    async fn work<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        self.workers
            .run(move || Ok(work()))
            .await
            .map_err(|_| Error::Unavailable)?
    }
    async fn record(&self, plan: &SubmissionPlan) -> Result<Option<MirrorTransaction>, Error> {
        if plan.scope() != self.scope() {
            return Err(Error::BindingMismatch);
        }
        let response = self.mirror.transaction(plan.transaction_id()).await?;
        match response {
            MirrorResponse::NotObserved => Ok(None),
            MirrorResponse::Found(bytes) => {
                let id = plan.transaction_id().to_owned();
                self.work(move || select_transaction(&parse_transactions(&bytes)?, &id))
                    .await
            }
        }
    }
}
impl ChainAdapter for HederaAdapter {
    fn scope(&self) -> &chain::ChainScope {
        self.native.config().scope()
    }
    fn prepare_anchor<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ArtifactReference,
    ) -> ChainFuture<'a, SubmissionPlan> {
        Box::pin(async move {
            let a = a.clone();
            let r = r.clone();
            let native = self.native.clone();
            let now = self.now().map_err(chain_error)?;
            self.work(move || {
                if r.signed_hash() != a.artifact_hash() {
                    return Err(Error::BindingMismatch);
                }
                native.prepare_anchor(&a, now)
            })
            .await
            .map_err(chain_error)
        })
    }
    fn anchor_authorization<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ArtifactReference,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, SubmissionOutcome> {
        Box::pin(async move {
            if self
                .lookup_anchor(a.authorization_id(), p, r)
                .await?
                .is_some()
            {
                return Ok(SubmissionOutcome::Acknowledged);
            }
            // A prior native record with this ID but no accepted canonical action
            // must be reconciled; never send a different body under a collision.
            if self.record(p).await.map_err(chain_error)?.is_some() {
                return Err(chain::Error::SubmissionUncertain);
            }
            let a = a.clone();
            let r = r.clone();
            let p = p.clone();
            let native = self.native.clone();
            let now = self.now().map_err(chain_error)?;
            let prepared = self
                .work(move || native.build_anchor(&a, &r, &p, now))
                .await
                .map_err(chain_error)?;
            self.send(prepared).await.map_err(chain_error)
        })
    }
    fn lookup_anchor<'a>(
        &'a self,
        id: &'a [u8; 64],
        p: &'a SubmissionPlan,
        r: &'a ArtifactReference,
    ) -> ChainFuture<'a, Option<AnchorObservation>> {
        Box::pin(async move {
            if p.scope() != self.scope() {
                return Err(chain::Error::BindingMismatch);
            }
            let replay = self.observer.replay().await.map_err(chain_error)?;
            let Some(observation) = replay.anchor(id).cloned() else {
                return Ok(None);
            };
            let p = p.clone();
            let r = r.clone();
            self.work(move || {
                if observation.transaction_id != p.transaction_id()
                    || ark30_crypto::hash_parts(&[&observation.artifact_bytes]) != *r.hash()
                {
                    return Err(Error::BindingMismatch);
                }
                Ok(Some(observation))
            })
            .await
            .map_err(chain_error)
        })
    }
    fn lookup_state<'a>(
        &'a self,
        i: &'a str,
        p: &'a [u8; 64],
    ) -> ChainFuture<'a, Option<StateObservation>> {
        Box::pin(async move {
            let replay = self.observer.replay().await.map_err(chain_error)?;
            Ok(replay.state(i, p).cloned().map(|state| StateObservation {
                scope: self.scope().clone(),
                state,
            }))
        })
    }
    fn prepare_execution<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        anchor: &'a ValidatedAnchor,
    ) -> ChainFuture<'a, SubmissionPlan> {
        Box::pin(async move {
            let a = a.clone();
            let anchor = anchor.clone();
            let native = self.native.clone();
            let now = self.now().map_err(chain_error)?;
            self.work(move || native.prepare_transfer(&a, &anchor, now))
                .await
                .map_err(chain_error)
        })
    }
    fn execute_operation<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        anchor: &'a ValidatedAnchor,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, ExecutionOutcome> {
        Box::pin(async move {
            if let Some(observed) = self.lookup_execution(a, anchor, p).await? {
                return Ok(match observed.status {
                    ExecutionStatus::Succeeded => ExecutionOutcome::Succeeded {
                        transaction_id: observed.transaction_id,
                        fee_tinybars: observed.fee_tinybars,
                    },
                    ExecutionStatus::Failed(_) => ExecutionOutcome::Failed,
                });
            }
            let a = a.clone();
            let anchor = anchor.clone();
            let p = p.clone();
            let native = self.native.clone();
            let now = self.now().map_err(chain_error)?;
            let prepared = self
                .work(move || native.build_transfer(&a, &anchor, &p, now))
                .await
                .map_err(chain_error)?;
            // A precheck acknowledgment is not a confirmed native result.
            self.send(prepared).await.map_err(chain_error)?;
            Ok(ExecutionOutcome::Uncertain)
        })
    }
    fn lookup_execution<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        anchor: &'a ValidatedAnchor,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, Option<ExecutionObservation>> {
        Box::pin(async move {
            let Some(record) = self.record(p).await.map_err(chain_error)? else {
                return Ok(None);
            };
            let a = a.clone();
            let anchor = anchor.clone();
            let p = p.clone();
            let native = self.native.clone();
            let stored = self.native_bytes.clone();
            self.work(move || {
                // Historical body reconstruction cannot authorize a current send.
                if crate::transactions::transfer_plan(
                    native.config(),
                    &a,
                    &anchor,
                    anchor.consensus_time().seconds,
                )? != p
                {
                    return Err(Error::BindingMismatch);
                }
                let observed = if let Some(store) = stored {
                    let saved = store.get(&p)?.ok_or(Error::Unavailable)?;
                    crate::observe_saved_transfer(native.config(), &saved, &record)?
                } else {
                    let prepared =
                        native.build_transfer(&a, &anchor, &p, anchor.consensus_time().seconds)?;
                    native.observe_transfer(&prepared, &record)?
                };
                let time = observed.consensus_time;
                let accepted = anchor.consensus_time();
                if observed.operation_bytes != a.envelope().operation {
                    return Err(Error::BindingMismatch);
                }
                if (time.seconds, time.nanos) <= (accepted.seconds, accepted.nanos) {
                    return Err(Error::Chain(chain::Error::InvalidConsensusTime));
                }
                Ok(Some(observed))
            })
            .await
            .map_err(chain_error)
        })
    }
    fn prepare_execution_result<'a>(
        &'a self,
        e: &'a ValidatedExecution,
    ) -> ChainFuture<'a, SubmissionPlan> {
        Box::pin(async move {
            let e = e.clone();
            let native = self.native.clone();
            let now = self.now().map_err(chain_error)?;
            self.work(move || native.prepare_result(&e, now))
                .await
                .map_err(chain_error)
        })
    }
    fn anchor_execution_result<'a>(
        &'a self,
        e: &'a ValidatedExecution,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, SubmissionOutcome> {
        Box::pin(async move {
            if self.lookup_execution_result(e, p).await?.is_some() {
                return Ok(SubmissionOutcome::Acknowledged);
            }
            if self.record(p).await.map_err(chain_error)?.is_some() {
                return Err(chain::Error::SubmissionUncertain);
            }
            let e = e.clone();
            let p = p.clone();
            let native = self.native.clone();
            let now = self.now().map_err(chain_error)?;
            let prepared = self
                .work(move || native.build_result(&e, &p, now))
                .await
                .map_err(chain_error)?;
            self.send(prepared).await.map_err(chain_error)
        })
    }
    fn lookup_execution_result<'a>(
        &'a self,
        e: &'a ValidatedExecution,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, Option<ExecutionResultObservation>> {
        Box::pin(async move {
            if e.scope() != self.scope() {
                return Err(chain::Error::BindingMismatch);
            }
            let Some(record) = self.record(p).await.map_err(chain_error)? else {
                return Ok(None);
            };
            if record.kind != "CONSENSUSSUBMITMESSAGE"
                || record.status != ExecutionStatus::Succeeded
                || record.entity != Some(self.native.config().topic)
                || record.payer != self.native.config().operator
            {
                return Err(chain::Error::BindingMismatch);
            }
            let bytes = match self
                .mirror
                .message_at(&record.timestamp)
                .await
                .map_err(chain_error)?
            {
                MirrorResponse::Found(bytes) => bytes,
                MirrorResponse::NotObserved => return Err(chain::Error::Unavailable),
            };
            let config = self.native.config().clone();
            let scope = self.scope().clone();
            let e = e.clone();
            self.work(move || {
                let message = parse_topic_message(&bytes, &config)?;
                let record = link_topic_transaction(&message, &[record], &config)?;
                if message.payload != e.receipt().encode()?
                    || message.sequence <= e.receipt().authorization_topic_sequence()
                    || (message.time.seconds, message.time.nanos)
                        <= (
                            e.receipt().consensus_time().seconds,
                            e.receipt().consensus_time().nanos,
                        )
                {
                    return Err(Error::BindingMismatch);
                }
                Ok(Some(ExecutionResultObservation {
                    scope,
                    transaction_id: record.transaction_id,
                    topic_sequence: message.sequence,
                    consensus_time: message.time,
                    receipt_bytes: message.payload,
                }))
            })
            .await
            .map_err(chain_error)
        })
    }
}
pub(crate) fn chain_error(error: Error) -> chain::Error {
    match error {
        Error::Chain(error) => error,
        Error::Limit => chain::Error::Limit,
        Error::InvalidObservation => chain::Error::InvalidFormat,
        Error::Unavailable => chain::Error::Unavailable,
        Error::SubmissionUncertain
        | Error::SubmissionPrecheck(_)
        | Error::SubmissionTransport(_) => chain::Error::SubmissionUncertain,
        Error::BindingMismatch => chain::Error::BindingMismatch,
        Error::Configuration | Error::Sdk => chain::Error::OperationRejected,
    }
}
