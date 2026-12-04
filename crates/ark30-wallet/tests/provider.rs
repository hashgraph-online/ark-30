//! Delegating real-provider instrumentation proves write ordering and retirement.
mod support;
use ark30_chain::{ChainAdapter, confirm_anchor};
use ark30_crypto::{
    AlgorithmId, Error as CryptoError, GeneratedKey, KeyHandle, RustCryptoProvider,
    SecretKeyMaterial, SignatureProvider, SignatureVerifier, SoftwareCustody,
};
use ark30_keystore::{MemoryStore, MemoryWrappingKeys, WrappingKeyStore};
use ark30_wallet::{Error, InitialTrust, PendingState, ProviderFactory, RustCryptoFactory, Wallet};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use support::{NOW, block_on, request};

#[derive(Default)]
struct Counts {
    signs: AtomicUsize,
    retired: AtomicUsize,
    dropped: AtomicUsize,
    fail_retire: AtomicBool,
}
struct Probe {
    inner: RustCryptoProvider,
    counts: Arc<Counts>,
    before_sign: Arc<dyn Fn() + Send + Sync>,
    before_retire: Arc<dyn Fn() + Send + Sync>,
}
impl Drop for Probe {
    fn drop(&mut self) {
        self.counts.dropped.fetch_add(1, Ordering::SeqCst);
    }
}
impl SignatureVerifier for Probe {
    fn verify(
        &self,
        algorithm: AlgorithmId,
        public: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.inner.verify(algorithm, public, message, signature)
    }
}
impl SignatureProvider for Probe {
    fn generate(&self, algorithm: AlgorithmId) -> Result<GeneratedKey, CryptoError> {
        self.inner.generate(algorithm)
    }
    fn sign(&self, handle: &KeyHandle, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        (self.before_sign)();
        self.counts.signs.fetch_add(1, Ordering::SeqCst);
        self.inner.sign(handle, message)
    }
    fn retire(&self, handle: &KeyHandle) -> Result<(), CryptoError> {
        (self.before_retire)();
        if self.counts.fail_retire.swap(false, Ordering::SeqCst) {
            return Err(CryptoError::ProviderUnavailable);
        }
        self.inner.retire(handle)?;
        self.counts.retired.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
impl SoftwareCustody for Probe {
    fn export_key(&self, handle: &KeyHandle) -> Result<SecretKeyMaterial, CryptoError> {
        self.inner.export_key(handle)
    }
    fn import_key(&self, material: SecretKeyMaterial) -> Result<GeneratedKey, CryptoError> {
        self.inner.import_key(material)
    }
}
struct ProbeFactory {
    counts: Arc<Counts>,
    before_sign: Arc<dyn Fn() + Send + Sync>,
    before_retire: Arc<dyn Fn() + Send + Sync>,
}
impl ProviderFactory for ProbeFactory {
    fn create(&self) -> Box<dyn SoftwareCustody> {
        Box::new(Probe {
            inner: RustCryptoProvider::new(),
            counts: self.counts.clone(),
            before_sign: self.before_sign.clone(),
            before_retire: self.before_retire.clone(),
        })
    }
}

#[test]
fn persisted_prepared_is_observable_before_every_real_signature_and_old_handles_retire() {
    let binding = support::binding(ark30_core::Profile::Root);
    let keys = Arc::new(MemoryWrappingKeys::new());
    let store = MemoryStore::new();
    let counts = Arc::new(Counts::default());
    let view = store.clone();
    let expected = binding.clone();
    let wrapping = keys.clone();
    let check = Arc::new(move || {
        let mut reader =
            Wallet::open(view.clone(), expected.clone(), Arc::new(RustCryptoFactory)).unwrap();
        reader
            .unlock_wrapped(wrapping.load(&expected.metadata.wallet_id).unwrap())
            .unwrap();
        assert!(
            matches!(
                reader.status().unwrap().pending,
                Some(PendingState::Prepared { .. })
            ),
            "signing started without a durable Prepared keyset"
        );
    });
    let factory = Arc::new(ProbeFactory {
        counts: counts.clone(),
        before_sign: check,
        before_retire: Arc::new(|| ()),
    });
    let mut wallet = Wallet::create_wrapped(
        store,
        binding.clone(),
        keys.create(&binding.metadata.wallet_id).unwrap(),
        InitialTrust::RootBootstrap,
        factory,
    )
    .unwrap();
    let chain =
        support::SimulatedChain::new(binding.chain_scope, wallet.status().unwrap().state.unwrap());
    wallet.prepare(request()).unwrap();
    assert_eq!(counts.signs.load(Ordering::SeqCst), 0);
    wallet.sign_prepared(NOW).unwrap();
    wallet.sign_prepared(NOW).unwrap();
    assert_eq!(
        counts.signs.load(Ordering::SeqCst),
        2,
        "randomized Root signing ran twice"
    );
    let (verified, artifact, plan) = chain.install(&mut wallet);
    block_on(chain.anchor_authorization(&verified, &artifact, &plan)).unwrap();
    let anchor = block_on(confirm_anchor(&chain, &verified, &artifact, &plan))
        .unwrap()
        .unwrap();
    wallet.finalize_rotation(&anchor).unwrap();
    assert_eq!(counts.retired.load(Ordering::SeqCst), 2);
    wallet.lock();
    assert_eq!(counts.dropped.load(Ordering::SeqCst), 1);
}

#[test]
fn retirement_failure_never_rolls_back_a_durably_committed_transition() {
    let binding = support::binding(ark30_core::Profile::Root);
    let keys = MemoryWrappingKeys::new();
    let store = MemoryStore::new();
    let counts = Arc::new(Counts::default());
    let factory = Arc::new(ProbeFactory {
        counts: counts.clone(),
        before_sign: Arc::new(|| ()),
        before_retire: Arc::new(|| ()),
    });
    let mut wallet = Wallet::create_wrapped(
        store.clone(),
        binding.clone(),
        keys.create(&binding.metadata.wallet_id).unwrap(),
        InitialTrust::RootBootstrap,
        factory,
    )
    .unwrap();
    let chain = support::SimulatedChain::new(
        binding.chain_scope.clone(),
        wallet.status().unwrap().state.unwrap(),
    );
    wallet.prepare(request()).unwrap();
    let old = wallet.sign_prepared(NOW).unwrap();
    let (verified, artifact, plan) = chain.install(&mut wallet);
    block_on(chain.anchor_authorization(&verified, &artifact, &plan)).unwrap();
    let anchor = block_on(confirm_anchor(&chain, &verified, &artifact, &plan))
        .unwrap()
        .unwrap();
    counts.fail_retire.store(true, Ordering::SeqCst);
    assert_eq!(
        wallet.finalize_rotation(&anchor),
        Err(Error::RetirementAfterCommit)
    );
    assert!(wallet.status().unwrap().locked);
    assert_eq!(counts.dropped.load(Ordering::SeqCst), 1);
    drop(wallet);
    let mut recovered = Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
    recovered
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    assert_eq!(recovered.status().unwrap().state.unwrap().current_epoch, 1);
    assert!(recovered.status().unwrap().pending.is_none());
    block_on(recovered.reconcile(&chain)).unwrap();
    recovered.prepare(request()).unwrap();
    let next = recovered.sign_prepared(NOW).unwrap();
    assert!(old.public_keys != next.public_keys);
}

#[test]
fn cancellation_retires_only_staged_keys_after_commit_and_keeps_current_keys_usable() {
    let binding = support::binding(ark30_core::Profile::Root);
    let keys = Arc::new(MemoryWrappingKeys::new());
    let store = MemoryStore::new();
    let counts = Arc::new(Counts::default());
    let view = store.clone();
    let expected = binding.clone();
    let wrapping = keys.clone();
    let factory = Arc::new(ProbeFactory {
        counts: counts.clone(),
        before_sign: Arc::new(|| ()),
        before_retire: Arc::new(move || {
            let mut reader =
                Wallet::open(view.clone(), expected.clone(), Arc::new(RustCryptoFactory)).unwrap();
            reader
                .unlock_wrapped(wrapping.load(&expected.metadata.wallet_id).unwrap())
                .unwrap();
            let status = reader.status().unwrap();
            assert!(
                status.pending.is_none(),
                "retirement started before durable cancellation"
            );
            assert_eq!(status.state.unwrap().current_epoch, 0);
        }),
    });
    let mut wallet = Wallet::create_wrapped(
        store,
        binding.clone(),
        keys.create(&binding.metadata.wallet_id).unwrap(),
        InitialTrust::RootBootstrap,
        factory,
    )
    .unwrap();
    let initial = wallet.status().unwrap().state;
    wallet.prepare(request()).unwrap();
    let id = wallet
        .pending_envelope()
        .unwrap()
        .authorization_id()
        .unwrap();
    wallet.cancel_prepared(&id).unwrap();
    assert_eq!(counts.signs.load(Ordering::SeqCst), 0);
    assert_eq!(counts.retired.load(Ordering::SeqCst), 2);
    assert_eq!(wallet.status().unwrap().state, initial);
    wallet.prepare(request()).unwrap();
    wallet.sign_prepared(NOW).unwrap();
    assert_eq!(
        counts.signs.load(Ordering::SeqCst),
        2,
        "current Root keys were retired with the staged draft"
    );
}

#[test]
fn cancelled_draft_stays_cancelled_if_staged_key_retirement_fails() {
    let binding = support::binding(ark30_core::Profile::Root);
    let keys = MemoryWrappingKeys::new();
    let store = MemoryStore::new();
    let counts = Arc::new(Counts::default());
    let factory = Arc::new(ProbeFactory {
        counts: counts.clone(),
        before_sign: Arc::new(|| ()),
        before_retire: Arc::new(|| ()),
    });
    let mut wallet = Wallet::create_wrapped(
        store.clone(),
        binding.clone(),
        keys.create(&binding.metadata.wallet_id).unwrap(),
        InitialTrust::RootBootstrap,
        factory,
    )
    .unwrap();
    let initial = wallet.status().unwrap().state.unwrap();
    let chain = support::SimulatedChain::new(binding.chain_scope.clone(), initial.clone());
    wallet.prepare(request()).unwrap();
    let id = wallet
        .pending_envelope()
        .unwrap()
        .authorization_id()
        .unwrap();
    counts.fail_retire.store(true, Ordering::SeqCst);
    assert_eq!(
        wallet.cancel_prepared(&id),
        Err(Error::RetirementAfterCommit)
    );
    assert!(wallet.status().unwrap().locked);
    assert_eq!(counts.dropped.load(Ordering::SeqCst), 1);
    drop(wallet);
    let mut recovered = Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
    recovered
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    assert!(recovered.status().unwrap().pending.is_none());
    assert_eq!(recovered.status().unwrap().state.as_ref(), Some(&initial));
    block_on(recovered.reconcile(&chain)).unwrap();
    recovered.prepare(request()).unwrap();
    recovered.sign_prepared(NOW).unwrap();
}
