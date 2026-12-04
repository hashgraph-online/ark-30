use crate::{
    Error, HederaConfig, MirrorClient, MirrorResponse, link_topic_transaction, parse_topic_page,
    parse_transactions,
};
use ark30_chain::{ArtifactStore, CanonicalReplay, ReplayLimits, TopicMessage};
use ark30_client::BlockingPool;
use ark30_core::{ArkPolicy, IdentityState};
use ark30_crypto::SignatureVerifier;
use std::sync::Arc;

/// Public trusted inputs for full replay; artifacts cannot choose Root genesis,
/// network, topic, verifier or resource limits.
pub struct ObserverInput {
    /// Explicit independently selected endpoint/topic scope.
    pub config: HederaConfig,
    /// Externally pinned immutable Root policy.
    pub root_policy: ArkPolicy,
    /// Externally pinned Root epoch/sequence/recovery-zero commitment.
    pub genesis: IdentityState,
    /// Independently available content-addressed public artifacts.
    pub artifacts: Arc<dyn ArtifactStore>,
    /// Swappable pure verifier; never wallet signer/secret handles.
    pub verifier: Arc<dyn SignatureVerifier>,
    /// Caller-owned bounded CPU/storage admission pool.
    pub workers: BlockingPool,
    /// Limits on canonical retained policies/actions/artifact bytes.
    pub replay_limits: ReplayLimits,
    /// Optional original signed native bytes for read-only execution recovery.
    /// Missing local bytes never prove native nonexecution.
    pub native_bytes: Option<Arc<dyn crate::NativeByteStore>>,
}
// Read-only ChainAdapter capability: no native key and no mutation path.
impl ark30_chain::ChainAdapter for CanonicalObserver {
    fn scope(&self) -> &ark30_chain::ChainScope {
        CanonicalObserver::scope(self)
    }
    fn prepare_anchor<'a>(
        &'a self,
        _: &'a ark30_core::VerifiedAuthorization,
        _: &'a ark30_chain::ArtifactReference,
    ) -> ark30_chain::ChainFuture<'a, ark30_chain::SubmissionPlan> {
        Box::pin(async { Err(ark30_chain::Error::OperationRejected) })
    }
    fn anchor_authorization<'a>(
        &'a self,
        _: &'a ark30_core::VerifiedAuthorization,
        _: &'a ark30_chain::ArtifactReference,
        _: &'a ark30_chain::SubmissionPlan,
    ) -> ark30_chain::ChainFuture<'a, ark30_chain::SubmissionOutcome> {
        Box::pin(async { Err(ark30_chain::Error::OperationRejected) })
    }
    fn lookup_anchor<'a>(
        &'a self,
        id: &'a [u8; 64],
        plan: &'a ark30_chain::SubmissionPlan,
        artifact: &'a ark30_chain::ArtifactReference,
    ) -> ark30_chain::ChainFuture<'a, Option<ark30_chain::AnchorObservation>> {
        Box::pin(async move {
            if plan.scope() != self.scope() {
                return Err(ark30_chain::Error::BindingMismatch);
            }
            let replay = self.replay().await.map_err(crate::adapter::chain_error)?;
            let observed = replay.anchor(id).cloned();
            let plan = plan.clone();
            let artifact = artifact.clone();
            self.input
                .workers
                .run(move || {
                    if let Some(observation) = &observed {
                        if observation.transaction_id != plan.transaction_id()
                            || ark30_crypto::hash_parts(&[&observation.artifact_bytes])
                                != *artifact.hash()
                        {
                            return Ok(Err(ark30_chain::Error::BindingMismatch));
                        }
                    }
                    Ok(Ok(observed))
                })
                .await
                .map_err(|_| ark30_chain::Error::Unavailable)?
        })
    }
    fn lookup_state<'a>(
        &'a self,
        identity: &'a str,
        policy: &'a [u8; 64],
    ) -> ark30_chain::ChainFuture<'a, Option<ark30_chain::StateObservation>> {
        Box::pin(async move {
            let replay = self.replay().await.map_err(crate::adapter::chain_error)?;
            Ok(replay
                .state(identity, policy)
                .cloned()
                .map(|state| ark30_chain::StateObservation {
                    scope: self.scope().clone(),
                    state,
                }))
        })
    }
    fn execute_operation<'a>(
        &'a self,
        _: &'a ark30_core::VerifiedAuthorization,
        _: &'a ark30_chain::ValidatedAnchor,
        _: &'a ark30_chain::SubmissionPlan,
    ) -> ark30_chain::ChainFuture<'a, ark30_chain::ExecutionOutcome> {
        Box::pin(async { Err(ark30_chain::Error::OperationRejected) })
    }
    fn lookup_execution<'a>(
        &'a self,
        authorization: &'a ark30_core::VerifiedAuthorization,
        anchor: &'a ark30_chain::ValidatedAnchor,
        plan: &'a ark30_chain::SubmissionPlan,
    ) -> ark30_chain::ChainFuture<'a, Option<ark30_chain::ExecutionObservation>> {
        Box::pin(async move {
            if plan.scope() != self.scope() || anchor.scope() != self.scope() {
                return Err(ark30_chain::Error::BindingMismatch);
            }
            let store = self
                .input
                .native_bytes
                .clone()
                .ok_or(ark30_chain::Error::Unavailable)?;
            let bytes = match self
                .mirror
                .transaction(plan.transaction_id())
                .await
                .map_err(crate::adapter::chain_error)?
            {
                MirrorResponse::NotObserved => return Ok(None),
                MirrorResponse::Found(bytes) => bytes,
            };
            if let Some(files) = &self.public_files {
                files
                    .cache_native(plan)
                    .await
                    .map_err(crate::adapter::chain_error)?;
            }
            let plan = plan.clone();
            let config = self.input.config.clone();
            let accepted = anchor.consensus_time();
            let authorization = authorization.clone();
            let anchor = anchor.clone();
            self.input
                .workers
                .run(move || {
                    let outcome: Result<_, Error> = (|| {
                        if crate::transactions::transfer_plan(
                            &config,
                            &authorization,
                            &anchor,
                            accepted.seconds,
                        )? != plan
                        {
                            return Err(Error::BindingMismatch);
                        }
                        let Some(record) = crate::select_transaction(
                            &parse_transactions(&bytes)?,
                            plan.transaction_id(),
                        )?
                        else {
                            return Ok(None);
                        };
                        let saved = store.get(&plan)?.ok_or(Error::Unavailable)?;
                        let observed = crate::observe_saved_transfer(&config, &saved, &record)?;
                        if observed.operation_bytes != authorization.envelope().operation {
                            return Err(Error::BindingMismatch);
                        }
                        if (
                            observed.consensus_time.seconds,
                            observed.consensus_time.nanos,
                        ) <= (accepted.seconds, accepted.nanos)
                        {
                            return Err(Error::Chain(ark30_chain::Error::InvalidConsensusTime));
                        }
                        Ok(Some(observed))
                    })();
                    Ok(outcome)
                })
                .await
                .map_err(|_| ark30_chain::Error::Unavailable)?
                .map_err(crate::adapter::chain_error)
        })
    }
    fn lookup_execution_result<'a>(
        &'a self,
        execution: &'a ark30_chain::ValidatedExecution,
        plan: &'a ark30_chain::SubmissionPlan,
    ) -> ark30_chain::ChainFuture<'a, Option<ark30_chain::ExecutionResultObservation>> {
        Box::pin(async move {
            if plan.scope() != self.scope() || execution.scope() != self.scope() {
                return Err(ark30_chain::Error::BindingMismatch);
            }
            let bytes = match self
                .mirror
                .transaction(plan.transaction_id())
                .await
                .map_err(crate::adapter::chain_error)?
            {
                MirrorResponse::NotObserved => return Ok(None),
                MirrorResponse::Found(bytes) => bytes,
            };
            let id = plan.transaction_id().to_owned();
            let record = self
                .input
                .workers
                .run(move || {
                    Ok(parse_transactions(&bytes)
                        .and_then(|records| crate::select_transaction(&records, &id)))
                })
                .await
                .map_err(|_| ark30_chain::Error::Unavailable)?
                .map_err(crate::adapter::chain_error)?;
            let Some(record) = record else {
                return Ok(None);
            };
            if record.kind != "CONSENSUSSUBMITMESSAGE"
                || record.status != ark30_chain::ExecutionStatus::Succeeded
                || record.entity != Some(self.input.config.topic)
                || record.payer != self.input.config.operator
            {
                return Err(ark30_chain::Error::BindingMismatch);
            }
            let bytes = match self
                .mirror
                .message_at(&record.timestamp)
                .await
                .map_err(crate::adapter::chain_error)?
            {
                MirrorResponse::NotObserved => return Err(ark30_chain::Error::Unavailable),
                MirrorResponse::Found(bytes) => bytes,
            };
            let config = self.input.config.clone();
            let execution = execution.clone();
            self.input
                .workers
                .run(move || {
                    let outcome: Result<_, Error> = (|| {
                        let message = crate::parse_topic_message(&bytes, &config)?;
                        let record = link_topic_transaction(&message, &[record], &config)?;
                        if message.payload != execution.receipt().encode()?
                            || message.sequence
                                <= execution.receipt().authorization_topic_sequence()
                            || (message.time.seconds, message.time.nanos)
                                <= (
                                    execution.receipt().consensus_time().seconds,
                                    execution.receipt().consensus_time().nanos,
                                )
                        {
                            return Err(Error::BindingMismatch);
                        }
                        Ok(Some(ark30_chain::ExecutionResultObservation {
                            scope: config.scope().clone(),
                            transaction_id: record.transaction_id,
                            topic_sequence: message.sequence,
                            consensus_time: message.time,
                            receipt_bytes: message.payload,
                        }))
                    })();
                    Ok(outcome)
                })
                .await
                .map_err(|_| ark30_chain::Error::Unavailable)?
                .map_err(crate::adapter::chain_error)
        })
    }
}
/// Independently configured full-history observer. Every query replays from
/// pinned Root genesis, requires contiguous messages and retrieves original HCS
/// IDs at exact timestamps. No cached state or mirror 404 invents readiness.
/// The selected mirror remains an explicit observation trust boundary; this is
/// not a portable native consensus-signature proof.
pub struct CanonicalObserver {
    input: ObserverInput,
    mirror: MirrorClient,
    admission: Arc<tokio::sync::Semaphore>,
    public_files: Option<Arc<crate::PublicFileResolver>>,
}
impl CanonicalObserver {
    /// Validate immutable bootstrap bindings without requesting network data.
    pub fn new(input: ObserverInput) -> Result<Self, Error> {
        CanonicalReplay::new(
            input.config.scope().clone(),
            input.root_policy.clone(),
            input.genesis.clone(),
            input.verifier.clone(),
            input.replay_limits,
        )?;
        let mirror = MirrorClient::new(input.config.clone())?;
        Ok(Self {
            input,
            mirror,
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
            public_files: None,
        })
    }
    /// Explicitly select public discovery and its untrusted caches. All Root
    /// pins and verifier settings remain those supplied to this observer.
    /// Incoming records cannot select another scope or mirror origin.
    pub fn with_public_files(
        mut self,
        files: Arc<crate::PublicFileResolver>,
    ) -> Result<Self, Error> {
        if files.config().scope() != self.scope()
            || files.config().mirror_origin() != self.config().mirror_origin()
            || files.config().timeout() != self.config().timeout()
        {
            return Err(Error::Configuration);
        }
        self.input.artifacts = files.artifact_cache();
        if let Some(native) = files.native_cache() {
            self.input.native_bytes = Some(native);
        }
        self.public_files = Some(files);
        Ok(self)
    }
    /// Immutable configured network/topic scope.
    pub fn scope(&self) -> &ark30_chain::ChainScope {
        self.input.config.scope()
    }
    /// Immutable endpoint/trust scope used for every history request.
    pub fn config(&self) -> &HederaConfig {
        &self.input.config
    }
    /// Full bounded asynchronous fetch with all JSON/hash/storage/PQ work off
    /// executor threads. Limits: 64 pages, 4096 messages, 16 MiB HTTP JSON total.
    /// Gaps, unsupported chunks, missing/corrupt artifacts, unavailable native ID
    /// links and exhausted bounds return errors; callers must not use partial
    /// state as an authoritative latest checkpoint.
    pub async fn replay(&self) -> Result<CanonicalReplay, Error> {
        let _admission = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        tokio::runtime::Handle::try_current().map_err(|_| Error::Unavailable)?;
        tokio::time::timeout(self.config().timeout(), self.replay_inner())
            .await
            .map_err(|_| Error::Unavailable)?
    }
    async fn replay_inner(&self) -> Result<CanonicalReplay, Error> {
        let mut replay = CanonicalReplay::new(
            self.scope().clone(),
            self.input.root_policy.clone(),
            self.input.genesis.clone(),
            self.input.verifier.clone(),
            self.input.replay_limits,
        )?;
        let mut next = None;
        let mut total_bytes = 0usize;
        let mut total_messages = 0usize;
        for _ in 0..64 {
            let response = self.mirror.topic_page(next.as_deref()).await?;
            let bytes = observed(response)?;
            budget(&mut total_bytes, bytes.len())?;
            let config = self.input.config.clone();
            let page = self
                .input
                .workers
                .run(move || Ok(parse_topic_page(&bytes, &config)))
                .await
                .map_err(|_| Error::Unavailable)??;
            if page.messages.is_empty() && page.next.is_some() {
                return Err(Error::InvalidObservation);
            }
            for message in page.messages {
                total_messages += 1;
                if total_messages > 4096
                    || message.chunked
                    || message.payload.len() > ark30_chain::MAX_RECEIPT
                {
                    return Err(Error::Limit);
                }
                let bytes = observed(self.mirror.transactions_at(&message.timestamp).await?)?;
                budget(&mut total_bytes, bytes.len())?;
                let config = self.input.config.clone();
                let observed = self
                    .input
                    .workers
                    .run(move || {
                        let result: Result<_, Error> = (|| {
                            let records = parse_transactions(&bytes)?;
                            let transaction = link_topic_transaction(&message, &records, &config)?;
                            Ok(TopicMessage {
                                scope: config.scope().clone(),
                                topic_sequence: message.sequence,
                                consensus_time: message.time,
                                transaction_id: transaction.transaction_id,
                                message: message.payload,
                            })
                        })();
                        Ok(result)
                    })
                    .await
                    .map_err(|_| Error::Unavailable)??;
                if let Some(files) = &self.public_files {
                    let payload = observed.message.clone();
                    let receipt = self
                        .input
                        .workers
                        .run(move || Ok(ark30_chain::ArkReceiptV1::decode(&payload).ok()))
                        .await
                        .map_err(|_| Error::Unavailable)?;
                    if let Some(receipt) = receipt.filter(|r| {
                        r.native_transaction_ref.is_none()
                            && replay.states().any(|state| state.policy_id == r.policy_id)
                    }) {
                        files.cache_receipt(&receipt).await?;
                    }
                }
                let artifacts = self.input.artifacts.clone();
                replay = self
                    .input
                    .workers
                    .run(move || {
                        let outcome: Result<CanonicalReplay, Error> = (|| {
                            replay.observe(&observed, artifacts.as_ref())?;
                            Ok(replay)
                        })();
                        Ok(outcome)
                    })
                    .await
                    .map_err(|_| Error::Unavailable)??;
            }
            next = page.next;
            if next.is_none() {
                return Ok(replay);
            }
        }
        Err(Error::Limit)
    }
}
fn observed(response: MirrorResponse) -> Result<Vec<u8>, Error> {
    match response {
        MirrorResponse::Found(bytes) => Ok(bytes),
        MirrorResponse::NotObserved => Err(Error::Unavailable),
    }
}
fn budget(total: &mut usize, count: usize) -> Result<(), Error> {
    *total = total.checked_add(count).ok_or(Error::Limit)?;
    if *total > 16 * 1024 * 1024 {
        return Err(Error::Limit);
    }
    Ok(())
}
