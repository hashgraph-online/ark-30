//! Real crypto with explicitly simulated chain observations, never network E2E.
mod support;
use ark30_chain::{ChainAdapter, confirm_anchor};
use ark30_core::{PolicyRegistration, Profile, verify_policy_registration};
use ark30_keystore::{KdfParameters, MemoryStore, MemoryWrappingKeys, WrappingKeyStore};
use ark30_wallet::{
    Error, FinalizeOutcome, InitialTrust, PendingState, ReconcileOutcome, RustCryptoFactory, Wallet,
};
use std::sync::Arc;
use support::{LookupFault, NOW, block_on, request, root};

#[test]
fn root_lifecycle_signed_retry_and_exactly_once_rotation() {
    let (mut wallet, store, keys, chain) = root();
    let binding = wallet.binding().clone();
    let initial = wallet.status().unwrap().state.unwrap();
    assert!(matches!(
        wallet.prepare(request()).unwrap(),
        PendingState::Prepared {
            current_epoch: 0,
            next_epoch: 1,
            ..
        }
    ));
    assert_eq!(wallet.status().unwrap().current_key_exposed, Some(false));
    assert_eq!(wallet.status().unwrap().state.as_ref(), Some(&initial));
    assert_eq!(wallet.prepare(request()), Err(Error::PendingAction));
    let signed = wallet.sign_prepared(NOW).unwrap();
    let stable = signed.encode().unwrap();
    assert_eq!(wallet.sign_prepared(NOW).unwrap().encode().unwrap(), stable);
    assert_eq!(wallet.status().unwrap().current_key_exposed, Some(true));
    let (verified, artifact, plan) = chain.install(&mut wallet);
    block_on(chain.anchor_authorization(&verified, &artifact, &plan)).unwrap();
    // A transport acknowledgement alone left the wallet at the original epoch.
    assert_eq!(wallet.status().unwrap().state.as_ref(), Some(&initial));
    let anchor = block_on(confirm_anchor(&chain, &verified, &artifact, &plan))
        .unwrap()
        .unwrap();
    assert_eq!(
        wallet.finalize_rotation(&anchor),
        Ok(FinalizeOutcome::Finalized)
    );
    assert_eq!(
        wallet.finalize_rotation(&anchor),
        Ok(FinalizeOutcome::AlreadyFinalized)
    );
    assert_eq!(
        wallet.prepare(request()),
        Err(Error::ReconciliationRequired)
    );
    assert_eq!(
        block_on(wallet.reconcile(&chain)),
        Ok(ReconcileOutcome::Ready)
    );
    let status = wallet.status().unwrap();
    let current = status.state.unwrap();
    assert_eq!(current.current_epoch, 1);
    assert_eq!(current.next_sequence, 1);
    assert_eq!(
        current.current_commitment,
        verified.envelope().next_key_commitment
    );
    assert!(status.pending.is_none());
    assert_eq!(status.current_key_exposed, Some(false));
    assert_eq!(status.checkpoints.len(), 1);
    wallet.lock();
    assert_eq!(wallet.status().unwrap().current_key_exposed, None);
    drop(wallet);
    let mut reopened = Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
    reopened
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    assert_eq!(
        reopened.finalize_rotation(&anchor),
        Ok(FinalizeOutcome::AlreadyFinalized)
    );
    assert_eq!(
        reopened.prepare(request()),
        Err(Error::ReconciliationRequired)
    );
    assert_eq!(
        block_on(reopened.reconcile(&chain)),
        Ok(ReconcileOutcome::Ready)
    );
    reopened.prepare(request()).unwrap();
    reopened.sign_prepared(NOW).unwrap();
}

#[test]
fn both_operational_profiles_require_exact_anchored_root_registration() {
    for profile in [Profile::Standard, Profile::Protected] {
        let (mut root_wallet, _, _, chain) = root();
        let root_state = root_wallet.status().unwrap().state.unwrap();
        let mut binding = support::binding(profile);
        let mut manifest = binding.policy.manifest().clone();
        manifest.root_authority = root_state.current_commitment;
        binding.policy = ark30_core::ArkPolicy::new(manifest).unwrap();
        binding.metadata.policy_id = *binding.policy.policy_id();
        let keys = MemoryWrappingKeys::new();
        let mut operational = Wallet::create_wrapped(
            MemoryStore::new(),
            binding.clone(),
            keys.create(&binding.metadata.wallet_id).unwrap(),
            InitialTrust::AwaitRootRegistration,
            Arc::new(RustCryptoFactory),
        )
        .unwrap();
        assert_eq!(operational.prepare(request()), Err(Error::NotRegistered));
        let initial = operational.status().unwrap().state.unwrap();
        let registration = PolicyRegistration {
            policy: binding.policy.clone(),
            initial_commitment: initial.current_commitment,
        };
        let mut registration_request = request();
        registration_request.purpose = "register-policy".into();
        registration_request.operation = registration.encode().unwrap();
        root_wallet.prepare(registration_request).unwrap();
        let signed = root_wallet.sign_prepared(NOW).unwrap();
        let registered = verify_policy_registration(
            &ark30_crypto::RustCryptoProvider::new(),
            &root_wallet.binding().policy,
            &root_state,
            &signed,
            NOW,
        )
        .unwrap();
        let (verified, artifact, plan) = chain.install(&mut root_wallet);
        assert!(!operational.status().unwrap().registered.unwrap());
        block_on(chain.anchor_authorization(&verified, &artifact, &plan)).unwrap();
        let anchor = block_on(confirm_anchor(&chain, &verified, &artifact, &plan))
            .unwrap()
            .unwrap();
        let mut wrong_genesis = Wallet::create_wrapped(
            MemoryStore::new(),
            binding.clone(),
            ark30_keystore::WrappingKey::generate().unwrap(),
            InitialTrust::AwaitRootRegistration,
            Arc::new(RustCryptoFactory),
        )
        .unwrap();
        assert_eq!(
            wrong_genesis.activate_registered(&registered, &anchor),
            Err(Error::BindingMismatch)
        );
        operational
            .activate_registered(&registered, &anchor)
            .unwrap();
        operational
            .activate_registered(&registered, &anchor)
            .unwrap();
        assert!(operational.status().unwrap().registration.is_some());
        assert_eq!(
            operational.prepare(request()),
            Err(Error::ReconciliationRequired)
        );
        block_on(operational.reconcile(&chain)).unwrap();
        operational.prepare(request()).unwrap();
        let signed = operational.sign_prepared(NOW).unwrap();
        assert_eq!(signed.signatures.entries.len(), profile.algorithms().len());
        let (verified, artifact, plan) = chain.install(&mut operational);
        block_on(chain.anchor_authorization(&verified, &artifact, &plan)).unwrap();
        let anchor = block_on(confirm_anchor(&chain, &verified, &artifact, &plan))
            .unwrap()
            .unwrap();
        operational.finalize_rotation(&anchor).unwrap();
        block_on(operational.reconcile(&chain)).unwrap();
        assert_eq!(
            operational.status().unwrap().state.unwrap().current_epoch,
            1
        );
    }
}

#[test]
fn accepted_submission_with_lost_response_reconciles_without_resigning_or_duplicate() {
    let (mut wallet, store, keys, chain) = root();
    let binding = wallet.binding().clone();
    wallet.prepare(request()).unwrap();
    let signed = wallet.sign_prepared(NOW).unwrap().encode().unwrap();
    let (verified, artifact, plan) = chain.install(&mut wallet);
    chain.lose_next_response();
    assert_eq!(
        block_on(chain.anchor_authorization(&verified, &artifact, &plan)),
        Err(ark30_chain::Error::SubmissionUncertain)
    );
    assert_eq!(chain.accepted_count(), 1);
    assert_eq!(wallet.status().unwrap().state.unwrap().current_epoch, 0);
    drop(wallet);
    let mut reopened = Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
    reopened
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    assert_eq!(
        reopened.signed_authorization().unwrap().encode().unwrap(),
        signed
    );
    chain.fault(LookupFault::NotObserved);
    assert_eq!(
        block_on(reopened.reconcile(&chain)),
        Ok(ReconcileOutcome::Pending)
    );
    assert_eq!(
        reopened.prepare(request()),
        Err(Error::ReconciliationRequired)
    );
    assert!(matches!(
        reopened.status().unwrap().pending,
        Some(PendingState::Submitted { .. })
    ));
    let (retry, retry_artifact, retry_plan) = reopened.submission_context(NOW).unwrap();
    assert_eq!(retry_plan, plan);
    // Same native identity returns the already accepted transition, no second execution.
    block_on(chain.anchor_authorization(&retry, &retry_artifact, &retry_plan)).unwrap();
    assert_eq!(chain.accepted_count(), 1);
    assert!(reopened.submission_context(NOW + 601).is_err());
    chain.fault(LookupFault::None);
    assert_eq!(
        block_on(reopened.reconcile(&chain)),
        Ok(ReconcileOutcome::Finalized)
    );
    assert_eq!(reopened.status().unwrap().state.unwrap().current_epoch, 1);
    assert_eq!(chain.accepted_count(), 1);
}

#[test]
fn observation_mismatches_never_promote_and_latest_state_failure_keeps_gate_closed() {
    let (mut wallet, _, _, chain) = root();
    wallet.prepare(request()).unwrap();
    wallet.sign_prepared(NOW).unwrap();
    let (verified, artifact, plan) = chain.install(&mut wallet);
    block_on(chain.anchor_authorization(&verified, &artifact, &plan)).unwrap();
    for fault in [
        LookupFault::Unavailable,
        LookupFault::Scope,
        LookupFault::Transaction,
        LookupFault::TopicSequence,
        LookupFault::ExpiredTime,
        LookupFault::FutureTime,
        LookupFault::Nanos,
        LookupFault::Receipt,
        LookupFault::Artifact,
        LookupFault::PriorState,
        LookupFault::NextState,
    ] {
        chain.fault(fault);
        assert!(
            block_on(wallet.reconcile(&chain)).is_err(),
            "accepted observation fault {fault:?}"
        );
        assert_eq!(wallet.status().unwrap().state.unwrap().current_epoch, 0);
        assert!(matches!(
            wallet.status().unwrap().pending,
            Some(PendingState::Submitted { .. })
        ));
    }
    chain.fault(LookupFault::StateScope);
    assert!(block_on(wallet.reconcile(&chain)).is_err());
    // Accepted anchor promoted once, but a bad latest-state response still blocks signing.
    assert_eq!(wallet.status().unwrap().state.unwrap().current_epoch, 1);
    assert!(wallet.status().unwrap().reconciliation_required);
    assert_eq!(
        wallet.prepare(request()),
        Err(Error::ReconciliationRequired)
    );
    chain.fault(LookupFault::None);
    block_on(wallet.reconcile(&chain)).unwrap();
}

#[test]
fn portable_backup_preserves_submitted_journal_and_stale_restore_cannot_sign() {
    let (mut wallet, _, _, chain) = root();
    let binding = wallet.binding().clone();
    let parameters = KdfParameters {
        memory_kib: 32 * 1024,
        iterations: 2,
        lanes: 1,
    };
    let stale_backup = MemoryStore::new();
    wallet
        .backup_to_password(stale_backup.clone(), b"public backup test", parameters)
        .unwrap();
    wallet.prepare(request()).unwrap();
    wallet.sign_prepared(NOW).unwrap();
    let (verified, artifact, plan) = chain.install(&mut wallet);
    let pending_backup = MemoryStore::new();
    wallet
        .backup_to_password(
            pending_backup.clone(),
            b"public pending backup test",
            parameters,
        )
        .unwrap();
    block_on(chain.anchor_authorization(&verified, &artifact, &plan)).unwrap();
    block_on(wallet.reconcile(&chain)).unwrap();
    let mut stale =
        Wallet::open(stale_backup, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
    stale.unlock_password(b"public backup test").unwrap();
    assert!(matches!(
        block_on(stale.reconcile(&chain)),
        Err(Error::Chain(ark30_chain::Error::StaleCheckpoint))
    ));
    assert_eq!(stale.prepare(request()), Err(Error::ReconciliationRequired));
    let mut recovered = Wallet::open(pending_backup, binding, Arc::new(RustCryptoFactory)).unwrap();
    recovered
        .unlock_password(b"public pending backup test")
        .unwrap();
    assert_eq!(
        block_on(recovered.reconcile(&chain)),
        Ok(ReconcileOutcome::Finalized)
    );
    assert_eq!(recovered.status().unwrap().state.unwrap().current_epoch, 1);
    assert!(recovered.status().unwrap().pending.is_none());
}

#[test]
fn stale_vault_read_failure_drops_signing_provider_instead_of_leaving_half_locked() {
    let (mut wallet, store, keys, _) = root();
    let binding = wallet.binding().clone();
    let mut other = ark30_keystore::Vault::open(store, &binding.metadata).unwrap();
    let plaintext = other
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    other.save(&plaintext).unwrap();
    assert_eq!(
        wallet.backup_to_password(
            MemoryStore::new(),
            b"public fixture",
            KdfParameters {
                memory_kib: 32 * 1024,
                iterations: 2,
                lanes: 1
            }
        ),
        Err(Error::Storage(ark30_keystore::Error::Conflict))
    );
    assert!(wallet.status().unwrap().locked);
    assert_eq!(wallet.prepare(request()), Err(Error::Locked));
}
