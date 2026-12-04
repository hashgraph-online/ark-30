use crate::{
    Checkpoint, Error, FinalizeOutcome, InitialTrust, OperationRequest, PendingState,
    ProviderFactory, ReconcileOutcome, WalletBinding, WalletStatus,
    model::{KeySet, Pending, Record, Session},
    snapshot,
};
use ark30_chain::{
    ArtifactReference, AuthorizationArtifact, ChainAdapter, SubmissionPlan, ValidatedAnchor,
    ValidatedCheckpoint, confirm_anchor, confirm_checkpoint,
};
use ark30_core::{
    AuthorizationEnvelope, IdentityState, Profile, RegisteredPolicy, SignatureBundle,
    SignatureEntry, SignedAuthorization, VerificationContext, VerifiedAuthorization,
    verify_authorization,
};
use ark30_keystore::{KdfParameters, PersistStep, SnapshotStore, Vault, WrappingKey};
use std::sync::Arc;

/// Owns encrypted custody, immutable bindings and an isolated unlocked provider.
/// Mutable access serializes operations; persistent stores also lock other writers.
pub struct Wallet<S: SnapshotStore> {
    vault: Vault<S>,
    binding: WalletBinding,
    factory: Arc<dyn ProviderFactory>,
    session: Option<Session>,
}
impl<S: SnapshotStore> Wallet<S> {
    fn initial(
        binding: &WalletBinding,
        trust: InitialTrust,
        factory: &dyn ProviderFactory,
    ) -> Result<Session, Error> {
        binding.validate()?;
        let root = binding.policy.manifest().profile == Profile::Root;
        if root != (trust == InitialTrust::RootBootstrap) {
            return Err(Error::BindingMismatch);
        }
        let provider = factory.create();
        let current = KeySet::generate(provider.as_ref(), binding.policy.manifest().profile)?;
        let state = IdentityState {
            identity_id: binding.metadata.identity.clone(),
            policy_id: binding.metadata.policy_id,
            current_epoch: 0,
            next_sequence: 0,
            recovery_epoch: 0,
            current_commitment: current.commitment(0, &binding.policy)?,
        };
        Ok(Session {
            provider,
            record: Record {
                state,
                active: root,
                registration: None,
                current,
                staged: None,
                pending: None,
                checkpoints: vec![],
                execution: None,
                execution_history: vec![],
            },
            ready: root,
        })
    }
    /// Initialize a portable password wallet. Operational profiles start inactive.
    pub fn create_password(
        store: S,
        binding: WalletBinding,
        password: &[u8],
        parameters: KdfParameters,
        trust: InitialTrust,
        factory: Arc<dyn ProviderFactory>,
    ) -> Result<Self, Error> {
        let session = Self::initial(&binding, trust, factory.as_ref())?;
        let plaintext = snapshot::encode(&session.record, &binding, session.provider.as_ref())?;
        let vault = Vault::create_password(
            store,
            binding.metadata.clone(),
            password,
            parameters,
            &plaintext,
        )?;
        Ok(Self {
            vault,
            binding,
            factory,
            session: Some(session),
        })
    }
    /// Initialize with an explicitly supplied native/memory wrapping key.
    pub fn create_wrapped(
        store: S,
        binding: WalletBinding,
        wrapping_key: WrappingKey,
        trust: InitialTrust,
        factory: Arc<dyn ProviderFactory>,
    ) -> Result<Self, Error> {
        let session = Self::initial(&binding, trust, factory.as_ref())?;
        let plaintext = snapshot::encode(&session.record, &binding, session.provider.as_ref())?;
        let vault =
            Vault::create_wrapped(store, binding.metadata.clone(), wrapping_key, &plaintext)?;
        Ok(Self {
            vault,
            binding,
            factory,
            session: Some(session),
        })
    }
    /// Open locked. Every later unlock requires authoritative reconciliation,
    /// including backups that authenticate successfully but may be stale.
    pub fn open(
        store: S,
        binding: WalletBinding,
        factory: Arc<dyn ProviderFactory>,
    ) -> Result<Self, Error> {
        binding.validate()?;
        let vault = Vault::open(store, &binding.metadata)?;
        Ok(Self {
            vault,
            binding,
            factory,
            session: None,
        })
    }
    /// Immutable caller-selected bindings; no secret or snapshot contents.
    pub fn binding(&self) -> &WalletBinding {
        &self.binding
    }
    /// Review a recovery proposal against the exact authenticated local checkpoint.
    /// This read-only hook cannot clear reconciliation, mutate custody/journal or
    /// authorize rotation. Governance and recovery application are deferred.
    pub fn review_recovery(
        &self,
        request: &ark30_core::RecoveryRequest,
        hook: &dyn ark30_core::RecoveryHook,
    ) -> Result<ark30_core::RecoveryReview, Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        if !request.matches(&self.binding.policy, &session.record.state) {
            return Err(Error::BindingMismatch);
        }
        Ok(hook.review(request)?)
    }
    /// Drop signing secrets and clear the retained vault session key.
    pub fn lock(&mut self) {
        self.session = None;
        self.vault.lock();
    }
    /// Authenticate, import/validate all keysets/journal, and retain a guarded session.
    pub fn unlock_password(&mut self, password: &[u8]) -> Result<(), Error> {
        self.lock();
        let result = self
            .vault
            .unlock_password(password)
            .map_err(Error::from)
            .and_then(|plaintext| self.adopt(&plaintext));
        if result.is_err() {
            self.lock();
        }
        result
    }
    /// Authenticate/import with the exact native/memory wrapping key.
    pub fn unlock_wrapped(&mut self, wrapping_key: WrappingKey) -> Result<(), Error> {
        self.lock();
        let result = self
            .vault
            .unlock_wrapped(wrapping_key)
            .map_err(Error::from)
            .and_then(|plaintext| self.adopt(&plaintext));
        if result.is_err() {
            self.lock();
        }
        result
    }
    fn adopt(&mut self, plaintext: &ark30_keystore::SecretBytes) -> Result<(), Error> {
        let provider = self.factory.create();
        let record = snapshot::decode(plaintext, &self.binding, provider.as_ref())?;
        self.session = Some(Session {
            provider,
            record,
            ready: false,
        });
        Ok(())
    }
    /// Public authenticated status, excluding hidden public keys/salts/handles.
    pub fn status(&self) -> Result<WalletStatus, Error> {
        if let Some(session) = &self.session {
            Ok(WalletStatus {
                locked: false,
                registered: Some(session.record.active),
                reconciliation_required: !session.ready,
                state: Some(session.record.state.clone()),
                pending: session
                    .record
                    .pending
                    .as_ref()
                    .map(Pending::status)
                    .transpose()?,
                current_key_exposed: Some(
                    session
                        .record
                        .pending
                        .as_ref()
                        .is_some_and(|p| !matches!(p, Pending::Prepared { .. })),
                ),
                registration: session.record.registration.clone(),
                checkpoints: session.record.checkpoints.clone(),
                execution: session
                    .record
                    .execution
                    .as_ref()
                    .map(crate::execution::Journal::status),
                execution_history: session.record.execution_history.clone(),
            })
        } else {
            Ok(WalletStatus {
                locked: true,
                registered: None,
                reconciliation_required: true,
                state: None,
                pending: None,
                current_key_exposed: None,
                registration: None,
                checkpoints: vec![],
                execution: None,
                execution_history: vec![],
            })
        }
    }
    fn ready_session(&self) -> Result<&Session, Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        if !session.record.active {
            return Err(Error::NotRegistered);
        }
        if !session.ready {
            return Err(Error::ReconciliationRequired);
        }
        Ok(session)
    }
    fn mutate<T>(
        &mut self,
        fault: &mut dyn FnMut(PersistStep) -> bool,
        operation: impl FnOnce(&mut Session) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut session = self.session.take().ok_or(Error::Locked)?;
        let result = (|| {
            let output = operation(&mut session)?;
            snapshot::validate(&session.record, &self.binding, session.provider.as_ref())?;
            let plaintext =
                snapshot::encode(&session.record, &self.binding, session.provider.as_ref())?;
            self.vault.save_with_fault(&plaintext, fault)?;
            Ok(output)
        })();
        if result.is_ok() {
            self.session = Some(session);
        } else {
            self.vault.lock();
        }
        // Failure drops the provider/new secrets; only the durable snapshot is authoritative.
        result
    }
    /// Persist staged next keys and a stable Prepared action before any signing.
    pub fn prepare(&mut self, request: OperationRequest) -> Result<PendingState, Error> {
        self.prepare_with_fault(request, &mut |_| false)
    }
    /// Prepare with explicit durability-boundary failure injection.
    pub fn prepare_with_fault(
        &mut self,
        request: OperationRequest,
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<PendingState, Error> {
        let session = self.ready_session()?;
        if session.record.execution.is_some() {
            return Err(Error::ExecutionPending);
        }
        if session.record.pending.is_some() {
            return Err(Error::PendingAction);
        }
        let manifest = self.binding.policy.manifest();
        let state = &session.record.state;
        if !manifest.allowed_purposes.contains(&request.purpose) {
            return Err(Error::BindingMismatch);
        }
        if state.current_epoch == u64::MAX || state.next_sequence == u64::MAX {
            return Err(Error::Limit);
        }
        if request.issued_at >= request.expires_at
            || i128::from(request.expires_at) - i128::from(request.issued_at)
                > i128::from(manifest.max_lifetime_secs)
        {
            return Err(Error::BindingMismatch);
        }
        if request.operation.len() > ark30_core::MAX_OPERATION
            || request.context.len() > ark30_core::MAX_OPERATION
        {
            return Err(Error::Limit);
        }
        let binding = self.binding.clone();
        self.mutate(fault, |session| {
            let staged =
                KeySet::generate(session.provider.as_ref(), binding.policy.manifest().profile)?;
            let state = &session.record.state;
            let manifest = binding.policy.manifest();
            let envelope = AuthorizationEnvelope {
                protocol_version: ark30_core::PROTOCOL_VERSION,
                domain: manifest.domain.clone(),
                network_id: manifest.network_id.clone(),
                purpose: request.purpose,
                identity_id: state.identity_id.clone(),
                policy_id: state.policy_id,
                key_epoch: state.current_epoch,
                sequence_number: state.next_sequence,
                nonce: ark30_crypto::random_array()?,
                issued_at: request.issued_at,
                expires_at: request.expires_at,
                operation: request.operation,
                operation_context: request.context,
                current_key_commitment: state.current_commitment,
                next_key_commitment: staged.commitment(state.current_epoch + 1, &binding.policy)?,
                mandatory_algorithms: manifest.profile.algorithms().to_vec(),
                recovery_epoch: state.recovery_epoch,
            };
            let pending = Pending::Prepared {
                id: envelope.authorization_id()?,
                envelope: envelope.encode()?,
            };
            let status = pending.status()?;
            session.record.staged = Some(staged);
            session.record.pending = Some(pending);
            Ok(status)
        })
    }
    /// Inspect the durable signed intent before approval; no key material revealed.
    pub fn pending_envelope(&self) -> Result<AuthorizationEnvelope, Error> {
        self.session
            .as_ref()
            .ok_or(Error::Locked)?
            .record
            .pending
            .as_ref()
            .ok_or(Error::NoPendingAction)?
            .envelope()
    }
    /// Abandon only the exact unsigned Prepared draft while the wallet is ready.
    /// No signed/publicly revealed action or uncertain submission can be cancelled.
    /// Current authority and counters stay unchanged; staged keys retire only after
    /// the pending/staged removal is durably committed together.
    pub fn cancel_prepared(&mut self, authorization_id: &[u8; 64]) -> Result<(), Error> {
        self.cancel_prepared_with_fault(authorization_id, &mut |_| false)
    }
    /// Unsigned cancellation with explicit durability-boundary failure injection.
    pub fn cancel_prepared_with_fault(
        &mut self,
        authorization_id: &[u8; 64],
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), Error> {
        let session = self.ready_session()?;
        if session.record.execution.is_some() {
            return Err(Error::ExecutionPending);
        }
        let pending = session
            .record
            .pending
            .as_ref()
            .ok_or(Error::NoPendingAction)?;
        if pending.id() != authorization_id {
            return Err(Error::BindingMismatch);
        }
        if !matches!(pending, Pending::Prepared { .. }) {
            return Err(Error::CancellationForbidden);
        }
        let staged = self.mutate(fault, |session| {
            let staged = session.record.staged.take().ok_or(Error::InvalidSnapshot)?;
            session.record.pending = None;
            Ok(staged)
        })?;
        for handle in &staged.handles {
            if self
                .session
                .as_ref()
                .ok_or(Error::Locked)?
                .provider
                .retire(handle)
                .is_err()
            {
                self.lock();
                return Err(Error::RetirementAfterCommit);
            }
        }
        Ok(())
    }
    /// Sign a durable Prepared record and persist exact signature bytes before returning.
    /// Repeated calls return the same persisted artifact; randomized signatures never rerun.
    pub fn sign_prepared(&mut self, now: i64) -> Result<SignedAuthorization, Error> {
        self.sign_prepared_with_fault(now, &mut |_| false)
    }
    /// Sign with explicit durability-boundary failure injection.
    pub fn sign_prepared_with_fault(
        &mut self,
        now: i64,
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<SignedAuthorization, Error> {
        let session = self.ready_session()?;
        let pending = session
            .record
            .pending
            .as_ref()
            .ok_or(Error::NoPendingAction)?;
        if !matches!(pending, Pending::Prepared { .. }) {
            self.verify_pending(now)?;
            return pending.signed();
        }
        let env = pending.envelope()?;
        if now > env.expires_at {
            return Err(ark30_core::VerificationError::Expired.into());
        }
        if i128::from(env.issued_at) > i128::from(now) + 120 {
            return Err(ark30_core::VerificationError::NotYetValid.into());
        }
        let binding = self.binding.clone();
        self.mutate(fault, |session| {
            let pending = session
                .record
                .pending
                .as_ref()
                .ok_or(Error::NoPendingAction)?;
            let env = pending.envelope()?;
            let id = *pending.id();
            let message = env.signing_message()?;
            let mut entries = vec![];
            for handle in &session.record.current.handles {
                entries.push(SignatureEntry {
                    algorithm: handle.algorithm(),
                    signature: session.provider.sign(handle, &message)?,
                });
            }
            let signed = SignedAuthorization {
                envelope_bytes: env.encode()?,
                public_keys: session.record.current.bundle.clone(),
                commitment_salt: *session.record.current.salt,
                signatures: SignatureBundle { entries },
            };
            verify_authorization(
                session.provider.as_ref(),
                &binding.policy,
                &session.record.state,
                &signed,
                VerificationContext::new(now, &env.purpose),
            )?;
            session.record.pending = Some(Pending::Signed {
                id,
                signed: signed.encode()?,
            });
            Ok(signed)
        })
    }
    /// Retrieve a persisted artifact even if it has expired, for inspection/reconciliation.
    pub fn signed_authorization(&self) -> Result<SignedAuthorization, Error> {
        self.session
            .as_ref()
            .ok_or(Error::Locked)?
            .record
            .pending
            .as_ref()
            .ok_or(Error::NoPendingAction)?
            .signed()
    }
    /// Fresh verification for submission; clock and expected purpose are trusted inputs.
    pub fn verify_pending(&self, now: i64) -> Result<VerifiedAuthorization, Error> {
        let session = self.ready_session()?;
        let pending = session
            .record
            .pending
            .as_ref()
            .ok_or(Error::NoPendingAction)?;
        let env = pending.envelope()?;
        Ok(verify_authorization(
            session.provider.as_ref(),
            &self.binding.policy,
            &session.record.state,
            &pending.signed()?,
            VerificationContext::new(now, &env.purpose),
        )?)
    }
    /// Persist the stable native identity and complete artifact reference BEFORE send.
    pub fn record_submission(
        &mut self,
        plan: SubmissionPlan,
        artifact: ArtifactReference,
    ) -> Result<(), Error> {
        self.record_submission_with_fault(plan, artifact, &mut |_| false)
    }
    /// Obtain a fresh retry context ONLY for the already persisted native identity.
    /// This never prepares another action or replaces its plan; adapters must look
    /// up before retrying and enforce native transaction-ID idempotency.
    pub fn submission_context(
        &self,
        now: i64,
    ) -> Result<(VerifiedAuthorization, ArtifactReference, SubmissionPlan), Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        if !session.record.active {
            return Err(Error::NotRegistered);
        }
        let Some(Pending::Submitted { plan, artifact, .. }) = &session.record.pending else {
            return Err(Error::NoPendingAction);
        };
        let pending = session
            .record
            .pending
            .as_ref()
            .ok_or(Error::NoPendingAction)?;
        let env = pending.envelope()?;
        let verified = verify_authorization(
            session.provider.as_ref(),
            &self.binding.policy,
            &session.record.state,
            &pending.signed()?,
            VerificationContext::new(now, &env.purpose),
        )?;
        Ok((verified, artifact.as_ref().clone(), plan.clone()))
    }
    /// Record a submission intent with durability failure injection.
    pub fn record_submission_with_fault(
        &mut self,
        plan: SubmissionPlan,
        artifact: ArtifactReference,
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), Error> {
        let session = self.ready_session()?;
        let pending = session
            .record
            .pending
            .as_ref()
            .ok_or(Error::NoPendingAction)?;
        if plan.scope() != &self.binding.chain_scope
            || artifact.signed_hash() != &pending.signed()?.artifact_hash()?
        {
            return Err(Error::BindingMismatch);
        }
        if let Pending::Submitted {
            plan: existing,
            artifact: existing_artifact,
            ..
        } = pending
        {
            return if existing == &plan && existing_artifact.as_ref() == &artifact {
                Ok(())
            } else {
                Err(Error::BindingMismatch)
            };
        }
        self.mutate(fault, |session| {
            let pending = session
                .record
                .pending
                .as_ref()
                .ok_or(Error::NoPendingAction)?;
            session.record.pending = Some(Pending::Submitted {
                id: *pending.id(),
                signed: pending.signed()?.encode()?,
                plan,
                artifact: Box::new(artifact),
            });
            Ok(())
        })
    }
    /// Activate an operational genesis only after exact Root registration confirmation.
    pub fn activate_registered(
        &mut self,
        registered: &RegisteredPolicy,
        anchor: &ValidatedAnchor,
    ) -> Result<(), Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        if registered.policy() != &self.binding.policy
            || registered.initial_state() != &session.record.state
            || anchor.scope() != &self.binding.chain_scope
            || anchor.authorization().authorization_id()
                != registered.root_authorization().authorization_id()
            || anchor.authorization().artifact_hash()
                != registered.root_authorization().artifact_hash()
        {
            return Err(Error::BindingMismatch);
        }
        if session.record.active {
            return if session.record.registration.as_ref() == Some(&checkpoint(anchor)) {
                Ok(())
            } else {
                Err(Error::BindingMismatch)
            };
        }
        self.mutate(&mut |_| false, |session| {
            session.record.registration = Some(checkpoint(anchor));
            session.record.active = true;
            // Historical registration proves genesis, not that a restored copy
            // still matches the latest operational checkpoint.
            session.ready = false;
            Ok(())
        })
    }
    /// Apply exactly one independently confirmed transition; persist promotion and
    /// journal clearing together, then retire every old operational provider handle.
    pub fn finalize_rotation(
        &mut self,
        anchor: &ValidatedAnchor,
    ) -> Result<FinalizeOutcome, Error> {
        self.finalize_rotation_with_fault(anchor, &mut |_| false)
    }
    /// Finalize with failure injection around the single atomic snapshot replacement.
    pub fn finalize_rotation_with_fault(
        &mut self,
        anchor: &ValidatedAnchor,
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<FinalizeOutcome, Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let expected = checkpoint(anchor);
        if anchor.scope() != &self.binding.chain_scope {
            return Err(Error::BindingMismatch);
        }
        if let Some(existing) = session
            .record
            .checkpoints
            .iter()
            .find(|c| c.authorization_id == expected.authorization_id)
        {
            return if existing == &expected {
                Ok(FinalizeOutcome::AlreadyFinalized)
            } else {
                Err(Error::BindingMismatch)
            };
        }
        let pending = session
            .record
            .pending
            .as_ref()
            .ok_or(Error::NoPendingAction)?;
        let Pending::Submitted { plan, artifact, .. } = pending else {
            return Err(Error::NotSigned);
        };
        if pending.id() != anchor.authorization().authorization_id()
            || pending.signed()?.artifact_hash()? != *anchor.authorization().artifact_hash()
            || plan.transaction_id() != anchor.transaction_id()
            || artifact.as_ref() != anchor.artifact()
            || session
                .record
                .checkpoints
                .last()
                .or(session.record.registration.as_ref())
                .is_some_and(|c| c.topic_sequence >= anchor.topic_sequence())
        {
            return Err(Error::BindingMismatch);
        }
        let next_state = anchor.authorization().next_state(&session.record.state)?;
        let execution = crate::execution::Journal::from_anchor(
            session.record.state.clone(),
            pending.signed()?.encode()?,
            expected.clone(),
        )?;
        if session.record.execution.is_some() {
            return Err(Error::ExecutionPending);
        }
        let old = self.mutate(fault, |session| {
            let staged = session.record.staged.take().ok_or(Error::InvalidSnapshot)?;
            let old = std::mem::replace(&mut session.record.current, staged);
            session.record.state = next_state;
            session.record.pending = None;
            session.record.execution = execution;
            session.record.checkpoints.push(expected);
            if session.record.checkpoints.len() > snapshot::MAX_CHECKPOINTS {
                session.record.checkpoints.remove(0);
            }
            // Confirmation proves inclusion of this transition, not that a
            // restored copy has reached the latest chain checkpoint.
            session.ready = false;
            Ok(old)
        })?;
        for handle in &old.handles {
            if self
                .session
                .as_ref()
                .ok_or(Error::Locked)?
                .provider
                .retire(handle)
                .is_err()
            {
                self.lock();
                return Err(Error::RetirementAfterCommit);
            }
        }
        Ok(FinalizeOutcome::Finalized)
    }
    /// Clear the restored/reopened signing gate only with an exact observed checkpoint.
    pub fn accept_checkpoint(&mut self, checkpoint: &ValidatedCheckpoint) -> Result<(), Error> {
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        if !session.record.active {
            return Err(Error::NotRegistered);
        }
        if checkpoint.scope() != &self.binding.chain_scope
            || checkpoint.state() != &session.record.state
        {
            return Err(Error::BindingMismatch);
        }
        session.ready = true;
        Ok(())
    }
    /// Historically verified lookup context from the authenticated native journal.
    /// It is available while the latest-state gate is closed, but does not mint an
    /// anchor/execution proof or permit a replacement native transaction identity.
    pub fn execution_context(&self) -> Result<crate::ExecutionContext, Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        session
            .record
            .execution
            .as_ref()
            .ok_or(Error::NoExecution)?
            .context(&self.binding, session.provider.as_ref())
    }
    /// Persist exact native identity before sending. Selected adapter must derive
    /// the same identity from canonical anchor even for a restored pre-plan copy.
    pub fn record_execution_plan(
        &mut self,
        anchor: &ValidatedAnchor,
        plan: SubmissionPlan,
    ) -> Result<(), Error> {
        self.record_execution_plan_with_fault(anchor, plan, &mut |_| false)
    }
    /// Native plan persistence with explicit durability failure injection.
    pub fn record_execution_plan_with_fault(
        &mut self,
        anchor: &ValidatedAnchor,
        plan: SubmissionPlan,
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let journal = session
            .record
            .execution
            .as_ref()
            .ok_or(Error::NoExecution)?;
        if !journal.matches_anchor(anchor, &self.binding)
            || plan.scope() != &self.binding.chain_scope
            || plan.transaction_id() == anchor.transaction_id()
        {
            return Err(Error::BindingMismatch);
        }
        if let Some(existing) = &journal.native_plan {
            return if existing == &plan {
                Ok(())
            } else {
                Err(Error::BindingMismatch)
            };
        }
        self.ready_session()?;
        if journal.phase != crate::ExecutionPhase::AwaitingPlan {
            return Err(Error::BindingMismatch);
        }
        self.mutate(fault, |session| {
            let journal = session
                .record
                .execution
                .as_mut()
                .ok_or(Error::NoExecution)?;
            journal.native_plan = Some(plan);
            journal.phase = crate::ExecutionPhase::Submitted;
            Ok(())
        })
    }
    /// Persist only an independently queried private native outcome token.
    /// A failed outcome remains authoritative bookkeeping, never a key rollback.
    pub fn record_execution_observation(
        &mut self,
        execution: &ark30_chain::ValidatedExecution,
    ) -> Result<(), Error> {
        self.record_execution_observation_with_fault(execution, &mut |_| false)
    }
    /// Observed native outcome persistence with explicit durability failures.
    pub fn record_execution_observation_with_fault(
        &mut self,
        execution: &ark30_chain::ValidatedExecution,
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let journal = session
            .record
            .execution
            .as_ref()
            .ok_or(Error::NoExecution)?;
        let receipt = execution.receipt();
        if execution.scope() != &self.binding.chain_scope
            || receipt.authorization_id() != &journal.checkpoint.authorization_id
            || receipt.artifact_hash() != &journal.checkpoint.artifact_hash
            || receipt.authorization_transaction() != journal.checkpoint.transaction_id
            || receipt.authorization_topic_sequence() != journal.checkpoint.topic_sequence
            || Some(receipt.native_transaction())
                != journal
                    .native_plan
                    .as_ref()
                    .map(|plan| plan.transaction_id())
        {
            return Err(Error::BindingMismatch);
        }
        if let Some(existing) = &journal.receipt {
            return if existing == receipt {
                Ok(())
            } else {
                Err(Error::BindingMismatch)
            };
        }
        if journal.phase != crate::ExecutionPhase::Submitted {
            return Err(Error::BindingMismatch);
        }
        self.mutate(fault, |session| {
            let journal = session
                .record
                .execution
                .as_mut()
                .ok_or(Error::NoExecution)?;
            journal.receipt = Some(receipt.clone());
            journal.phase = crate::ExecutionPhase::Observed;
            Ok(())
        })
    }
    /// Persist linked-result HCS identity before its submission. No signature/key
    /// rotation is performed; only the exact independently validated outcome is used.
    pub fn record_execution_result_plan(
        &mut self,
        execution: &ark30_chain::ValidatedExecution,
        plan: SubmissionPlan,
    ) -> Result<(), Error> {
        self.record_execution_result_plan_with_fault(execution, plan, &mut |_| false)
    }
    /// Result HCS plan persistence with explicit durability failure injection.
    pub fn record_execution_result_plan_with_fault(
        &mut self,
        execution: &ark30_chain::ValidatedExecution,
        plan: SubmissionPlan,
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        let journal = session
            .record
            .execution
            .as_ref()
            .ok_or(Error::NoExecution)?;
        if execution.scope() != &self.binding.chain_scope
            || journal.receipt.as_ref() != Some(execution.receipt())
            || plan.scope() != &self.binding.chain_scope
            || plan.transaction_id() == journal.checkpoint.transaction_id
            || Some(plan.transaction_id())
                == journal
                    .native_plan
                    .as_ref()
                    .map(|plan| plan.transaction_id())
        {
            return Err(Error::BindingMismatch);
        }
        if let Some(existing) = &journal.result_plan {
            return if existing == &plan {
                Ok(())
            } else {
                Err(Error::BindingMismatch)
            };
        }
        if journal.phase != crate::ExecutionPhase::Observed {
            return Err(Error::BindingMismatch);
        }
        self.mutate(fault, |session| {
            let journal = session
                .record
                .execution
                .as_mut()
                .ok_or(Error::NoExecution)?;
            journal.result_plan = Some(plan);
            journal.phase = crate::ExecutionPhase::ResultSubmitted;
            Ok(())
        })
    }
    /// Record exact independently queried result inclusion and clear the native
    /// journal in one durable snapshot. Never increments epoch/sequence again.
    pub fn finalize_execution(
        &mut self,
        result: &ark30_chain::ValidatedExecutionResult,
    ) -> Result<crate::ExecutionFinalizeOutcome, Error> {
        self.finalize_execution_with_fault(result, &mut |_| false)
    }
    /// Native result completion with explicit durability failure injection.
    pub fn finalize_execution_with_fault(
        &mut self,
        result: &ark30_chain::ValidatedExecutionResult,
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<crate::ExecutionFinalizeOutcome, Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        if result.execution().scope() != &self.binding.chain_scope {
            return Err(Error::BindingMismatch);
        }
        let summary = crate::ExecutionSummary {
            receipt: result.execution().receipt().clone(),
            result_transaction_id: result.transaction_id().into(),
            result_topic_sequence: result.topic_sequence(),
            result_consensus_time: result.consensus_time(),
        };
        if let Some(existing) = session
            .record
            .execution_history
            .iter()
            .find(|old| old.receipt.authorization_id() == summary.receipt.authorization_id())
        {
            return if existing == &summary {
                Ok(crate::ExecutionFinalizeOutcome::AlreadyRecorded)
            } else {
                Err(Error::BindingMismatch)
            };
        }
        let journal = session
            .record
            .execution
            .as_ref()
            .ok_or(Error::NoExecution)?;
        if journal.phase != crate::ExecutionPhase::ResultSubmitted
            || journal.receipt.as_ref() != Some(&summary.receipt)
            || Some(result.transaction_id())
                != journal
                    .result_plan
                    .as_ref()
                    .map(|plan| plan.transaction_id())
        {
            return Err(Error::BindingMismatch);
        }
        self.mutate(fault, |session| {
            session.record.execution = None;
            session.record.execution_history.push(summary);
            if session.record.execution_history.len() > snapshot::MAX_CHECKPOINTS {
                session.record.execution_history.remove(0);
            }
            Ok(())
        })?;
        Ok(crate::ExecutionFinalizeOutcome::Recorded)
    }
    /// Independently reconcile a reopened wallet. Expired signed artifacts remain
    /// verifiable historically for lookup; they are never reauthorized for mutation.
    /// Absence/error retains Submitted and staged/current keys without rollback.
    pub fn begin_reconciliation(&mut self) -> Result<crate::ReconciliationContext, Error> {
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        session.ready = false;
        if !session.record.active {
            return Err(Error::NotRegistered);
        }
        let submitted =
            if let Some(Pending::Submitted { plan, artifact, .. }) = &session.record.pending {
                let pending = session
                    .record
                    .pending
                    .as_ref()
                    .ok_or(Error::NoPendingAction)?;
                let env = pending.envelope()?;
                let verified = verify_authorization(
                    session.provider.as_ref(),
                    &self.binding.policy,
                    &session.record.state,
                    &pending.signed()?,
                    VerificationContext::new(env.issued_at, &env.purpose),
                )?;
                Some((verified, artifact.as_ref().clone(), plan.clone()))
            } else {
                None
            };
        Ok(crate::ReconciliationContext {
            state: session.record.state.clone(),
            submitted,
        })
    }
    /// Reconcile on a synchronous owner. Async applications must instead offload
    /// begin_reconciliation/finalize_rotation/accept_checkpoint to bounded workers.
    pub async fn reconcile(
        &mut self,
        adapter: &dyn ChainAdapter,
    ) -> Result<ReconcileOutcome, Error> {
        if adapter.scope() != &self.binding.chain_scope {
            return Err(Error::BindingMismatch);
        }
        let submitted = self.begin_reconciliation()?.submitted;
        let mut finalized = false;
        if let Some((verified, artifact, plan)) = submitted {
            let Some(anchor) = confirm_anchor(adapter, &verified, &artifact, &plan).await? else {
                return Ok(ReconcileOutcome::Pending);
            };
            self.finalize_rotation(&anchor)?;
            finalized = true;
        }
        let expected = self
            .session
            .as_ref()
            .ok_or(Error::Locked)?
            .record
            .state
            .clone();
        // Keep this gate closed if lookup fails after a confirmed finalize.
        self.session.as_mut().ok_or(Error::Locked)?.ready = false;
        let checkpoint = confirm_checkpoint(adapter, &expected).await?;
        self.accept_checkpoint(&checkpoint)?;
        Ok(if finalized {
            ReconcileOutcome::Finalized
        } else {
            ReconcileOutcome::Ready
        })
    }
    /// Authenticate and reencrypt the complete state/keysets/pending journal into
    /// an absent password backup. Reopening it always starts behind the restore gate.
    pub fn backup_to_password<T: SnapshotStore>(
        &mut self,
        target: T,
        password: &[u8],
        parameters: KdfParameters,
    ) -> Result<(), Error> {
        self.session.as_ref().ok_or(Error::Locked)?;
        let result = self
            .vault
            .backup_to_password(target, password, parameters)
            .map(drop)
            .map_err(Error::from);
        if !self.vault.is_unlocked() {
            self.lock();
        }
        result
    }
    /// Build the complete public artifact for persistence/retrieval before submission.
    pub fn authorization_artifact(&self, now: i64) -> Result<AuthorizationArtifact, Error> {
        let verified = self.verify_pending(now)?;
        Ok(AuthorizationArtifact::new(
            self.binding.policy.clone(),
            self.signed_authorization()?,
            &verified,
        )?)
    }
}
fn checkpoint(anchor: &ValidatedAnchor) -> Checkpoint {
    Checkpoint {
        authorization_id: *anchor.authorization().authorization_id(),
        signed_hash: *anchor.authorization().artifact_hash(),
        artifact_hash: *anchor.artifact().hash(),
        artifact_locator: anchor.artifact().locator().into(),
        transaction_id: anchor.transaction_id().into(),
        topic_sequence: anchor.topic_sequence(),
        consensus_time: anchor.consensus_time(),
    }
}
