//! Deterministic in-process simulated consensus; never a real network receipt.
#![allow(dead_code)]
pub mod native;
use super::{InitialTrust, OperationRequest, RustCryptoFactory, Wallet, WalletBinding};
use ark30_chain::{
    AnchorObservation, ArkReceiptV1, ArtifactReference, AuthorizationArtifact, ChainAdapter,
    ChainFuture, ChainScope, ConsensusTime, Error, ExecutionOutcome, StateObservation,
    SubmissionOutcome, SubmissionPlan, ValidatedAnchor,
};
use ark30_core::{
    IdentityState, VerificationContext, VerifiedAuthorization, verify_authorization,
    verify_policy_registration,
};
use ark30_crypto::RustCryptoProvider;
use ark30_keystore::{MemoryStore, MemoryWrappingKeys, WrappingKeyStore};
use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
};

pub const NOW: i64 = 10_000;
pub fn block_on<T>(future: impl Future<Output = T>) -> T {
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::park(),
        }
    }
}
pub fn request() -> OperationRequest {
    OperationRequest {
        purpose: "audit".into(),
        operation: vec![0xa1, 1, 7],
        context: vec![],
        issued_at: NOW,
        expires_at: NOW + 600,
    }
}
pub fn binding(profile: ark30_core::Profile) -> WalletBinding {
    let policy = ark30_core::ArkPolicy::new(ark30_core::PolicyManifest {
        profile,
        domain: "ark.test".into(),
        network_id: "local".into(),
        identity_id: "ark:simulated-wallet".into(),
        allowed_purposes: vec!["audit".into(), "register-policy".into()],
        root_authority: if profile == ark30_core::Profile::Root {
            [0; 64]
        } else {
            [9; 64]
        },
        max_lifetime_secs: 600,
    })
    .unwrap();
    WalletBinding {
        metadata: ark30_keystore::VaultMetadata {
            wallet_id: ark30_crypto::random_array().unwrap(),
            identity: policy.manifest().identity_id.clone(),
            policy_id: *policy.policy_id(),
            network: "local".into(),
        },
        policy,
        chain_scope: ChainScope::new("local", "simulated-topic").unwrap(),
    }
}
pub fn root() -> (
    Wallet<MemoryStore>,
    MemoryStore,
    Arc<MemoryWrappingKeys>,
    SimulatedChain,
) {
    let binding = binding(ark30_core::Profile::Root);
    let keys = Arc::new(MemoryWrappingKeys::new());
    let store = MemoryStore::new();
    let wallet = Wallet::create_wrapped(
        store.clone(),
        binding.clone(),
        keys.create(&binding.metadata.wallet_id).unwrap(),
        InitialTrust::RootBootstrap,
        Arc::new(RustCryptoFactory),
    )
    .unwrap();
    let chain = SimulatedChain::new(binding.chain_scope, wallet.status().unwrap().state.unwrap());
    (wallet, store, keys, chain)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LookupFault {
    None,
    Unavailable,
    NotObserved,
    Scope,
    Transaction,
    TopicSequence,
    ExpiredTime,
    FutureTime,
    Nanos,
    Receipt,
    Artifact,
    PriorState,
    NextState,
    StateScope,
    StaleState,
}
struct Ledger {
    states: BTreeMap<[u8; 64], IdentityState>,
    artifacts: BTreeMap<[u8; 64], Vec<u8>>,
    anchors: BTreeMap<[u8; 64], AnchorObservation>,
    topic_sequence: u64,
    lookup_fault: LookupFault,
    lose_response: bool,
    accepted_count: usize,
}
pub struct SimulatedChain {
    scope: ChainScope,
    ledger: Mutex<Ledger>,
}
impl SimulatedChain {
    pub fn new(scope: ChainScope, state: IdentityState) -> Self {
        Self {
            scope,
            ledger: Mutex::new(Ledger {
                states: BTreeMap::from([(state.policy_id, state)]),
                artifacts: BTreeMap::new(),
                anchors: BTreeMap::new(),
                topic_sequence: 0,
                lookup_fault: LookupFault::None,
                lose_response: false,
                accepted_count: 0,
            }),
        }
    }
    pub fn put(&self, reference: &ArtifactReference, bytes: Vec<u8>) {
        assert_eq!(&ark30_crypto::hash_parts(&[&bytes]), reference.hash());
        self.ledger
            .lock()
            .unwrap()
            .artifacts
            .insert(*reference.hash(), bytes);
    }
    pub fn fault(&self, fault: LookupFault) {
        self.ledger.lock().unwrap().lookup_fault = fault;
    }
    pub fn lose_next_response(&self) {
        self.ledger.lock().unwrap().lose_response = true;
    }
    pub fn accepted_count(&self) -> usize {
        self.ledger.lock().unwrap().accepted_count
    }
    pub fn set_latest(&self, state: IdentityState) {
        self.ledger
            .lock()
            .unwrap()
            .states
            .insert(state.policy_id, state);
    }
    pub fn install(
        &self,
        wallet: &mut Wallet<MemoryStore>,
    ) -> (VerifiedAuthorization, ArtifactReference, SubmissionPlan) {
        let verified = wallet.verify_pending(NOW).unwrap();
        let artifact = wallet.authorization_artifact(NOW).unwrap();
        let reference = artifact
            .reference(&verified, "simulated:artifact-store")
            .unwrap();
        self.put(&reference, artifact.encode().unwrap());
        let plan = block_on(self.prepare_anchor(&verified, &reference)).unwrap();
        wallet
            .record_submission(plan.clone(), reference.clone())
            .unwrap();
        (verified, reference, plan)
    }
}
impl ChainAdapter for SimulatedChain {
    fn scope(&self) -> &ChainScope {
        &self.scope
    }
    fn prepare_anchor<'a>(
        &'a self,
        authorization: &'a VerifiedAuthorization,
        artifact: &'a ArtifactReference,
    ) -> ChainFuture<'a, SubmissionPlan> {
        Box::pin(async move {
            if self.scope.network() != authorization.envelope().network_id
                || artifact.signed_hash() != authorization.artifact_hash()
            {
                return Err(Error::BindingMismatch);
            }
            let id: String = authorization
                .authorization_id()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            SubmissionPlan::new(self.scope.clone(), &format!("simulated:{id}"))
        })
    }
    fn anchor_authorization<'a>(
        &'a self,
        authorization: &'a VerifiedAuthorization,
        reference: &'a ArtifactReference,
        plan: &'a SubmissionPlan,
    ) -> ChainFuture<'a, SubmissionOutcome> {
        Box::pin(async move {
            if plan.scope() != &self.scope {
                return Err(Error::BindingMismatch);
            }
            let mut ledger = self.ledger.lock().unwrap();
            if let Some(existing) = ledger.anchors.get(authorization.authorization_id()) {
                if existing.transaction_id != plan.transaction_id() {
                    return Err(Error::BindingMismatch);
                }
                reference.verify_bytes(authorization, &existing.artifact_bytes)?;
                return Ok(SubmissionOutcome::Acknowledged);
            }
            let bytes = ledger
                .artifacts
                .get(reference.hash())
                .ok_or(Error::Unavailable)?
                .clone();
            reference.verify_bytes(authorization, &bytes)?;
            let artifact = AuthorizationArtifact::decode(&bytes)?;
            let prior = ledger
                .states
                .get(&authorization.envelope().policy_id)
                .ok_or(Error::Unavailable)?
                .clone();
            let checked = verify_authorization(
                &RustCryptoProvider::new(),
                artifact.policy(),
                &prior,
                artifact.signed(),
                VerificationContext::new(NOW, &authorization.envelope().purpose),
            )
            .map_err(|_| Error::BindingMismatch)?;
            if checked.authorization_id() != authorization.authorization_id() {
                return Err(Error::BindingMismatch);
            }
            let next = checked
                .next_state(&prior)
                .map_err(|_| Error::BindingMismatch)?;
            let registration = if checked.envelope().purpose == "register-policy" {
                Some(
                    verify_policy_registration(
                        &RustCryptoProvider::new(),
                        artifact.policy(),
                        &prior,
                        artifact.signed(),
                        NOW,
                    )
                    .map_err(|_| Error::BindingMismatch)?,
                )
            } else {
                None
            };
            ledger.topic_sequence += 1;
            let sequence = ledger.topic_sequence;
            ledger.states.insert(next.policy_id, next.clone());
            if let Some(registration) = registration {
                ledger.states.insert(
                    *registration.policy().policy_id(),
                    registration.initial_state().clone(),
                );
            }
            ledger.anchors.insert(
                *checked.authorization_id(),
                AnchorObservation {
                    scope: self.scope.clone(),
                    transaction_id: plan.transaction_id().into(),
                    topic_sequence: sequence,
                    consensus_time: ConsensusTime {
                        seconds: NOW,
                        nanos: sequence as u32 * 10,
                    },
                    receipt_bytes: ArkReceiptV1::from_verified(&checked)?.encode()?,
                    artifact_bytes: bytes,
                    prior_state: prior,
                    next_state: next,
                },
            );
            ledger.accepted_count += 1;
            if ledger.lose_response {
                ledger.lose_response = false;
                return Err(Error::SubmissionUncertain);
            }
            Ok(SubmissionOutcome::Acknowledged)
        })
    }
    fn lookup_anchor<'a>(
        &'a self,
        id: &'a [u8; 64],
        _: &'a SubmissionPlan,
        _: &'a ArtifactReference,
    ) -> ChainFuture<'a, Option<AnchorObservation>> {
        Box::pin(async move {
            let ledger = self.ledger.lock().unwrap();
            if ledger.lookup_fault == LookupFault::Unavailable {
                return Err(Error::Unavailable);
            }
            if ledger.lookup_fault == LookupFault::NotObserved {
                return Ok(None);
            }
            let Some(mut observed) = ledger.anchors.get(id).cloned() else {
                return Ok(None);
            };
            match ledger.lookup_fault {
                LookupFault::Scope => observed.scope = ChainScope::new("testnet", "other-topic")?,
                LookupFault::Transaction => observed.transaction_id = "simulated:wrong-id".into(),
                LookupFault::TopicSequence => observed.topic_sequence = 0,
                LookupFault::ExpiredTime => observed.consensus_time.seconds = NOW + 601,
                LookupFault::FutureTime => observed.consensus_time.seconds = NOW - 121,
                LookupFault::Nanos => observed.consensus_time.nanos = 1_000_000_000,
                LookupFault::Receipt => {
                    let mut receipt = ArkReceiptV1::decode(&observed.receipt_bytes)?;
                    receipt.next_commitment[0] ^= 1;
                    observed.receipt_bytes = receipt.encode()?;
                }
                LookupFault::Artifact => observed.artifact_bytes[0] ^= 1,
                LookupFault::PriorState => observed.prior_state.next_sequence += 1,
                LookupFault::NextState => observed.next_state.current_commitment[0] ^= 1,
                _ => (),
            }
            Ok(Some(observed))
        })
    }
    fn lookup_state<'a>(
        &'a self,
        identity: &'a str,
        policy: &'a [u8; 64],
    ) -> ChainFuture<'a, Option<StateObservation>> {
        Box::pin(async move {
            let ledger = self.ledger.lock().unwrap();
            if ledger.lookup_fault == LookupFault::Unavailable {
                return Err(Error::Unavailable);
            }
            let Some(mut state) = ledger.states.get(policy).cloned() else {
                return Ok(None);
            };
            if state.identity_id != identity {
                return Err(Error::BindingMismatch);
            }
            if ledger.lookup_fault == LookupFault::StaleState {
                state.current_epoch += 1;
            }
            let scope = if ledger.lookup_fault == LookupFault::StateScope {
                ChainScope::new("testnet", "other")?
            } else {
                self.scope.clone()
            };
            Ok(Some(StateObservation { scope, state }))
        })
    }
    fn execute_operation<'a>(
        &'a self,
        _: &'a VerifiedAuthorization,
        _: &'a ValidatedAnchor,
        _: &'a SubmissionPlan,
    ) -> ChainFuture<'a, ExecutionOutcome> {
        Box::pin(async { Err(Error::OperationRejected) }) // This test fixture never pretends to move native funds.
    }
}
