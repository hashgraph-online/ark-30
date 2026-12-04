//! Recovery review is read-only and cannot clear an authoritative restore gate.
mod support;
use ark30_core::{RecoveryDisposition, RecoveryHook, RecoveryRequest, RecoveryReview};
use ark30_keystore::{MemoryStore, MemoryWrappingKeys, WrappingKeyStore};
use ark30_wallet::{InitialTrust, RustCryptoFactory, Wallet};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
struct ExternalReview {
    calls: AtomicUsize,
}
impl RecoveryHook for ExternalReview {
    fn review(&self, _: &RecoveryRequest) -> Result<RecoveryReview, ark30_core::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(RecoveryReview {
            disposition: RecoveryDisposition::ExternalReviewRecorded,
            review_digest: Some([5; 64]),
        })
    }
}
#[test]
fn external_recovery_review_never_clears_restore_gate_or_changes_state_or_journal() {
    let binding = support::binding(ark30_core::Profile::Root);
    let store = MemoryStore::new();
    let wrapping = MemoryWrappingKeys::new();
    let key = wrapping.create(&binding.metadata.wallet_id).unwrap();
    let mut wallet = Wallet::create_wrapped(
        store.clone(),
        binding.clone(),
        key,
        InitialTrust::RootBootstrap,
        Arc::new(RustCryptoFactory),
    )
    .unwrap();
    wallet.prepare(support::request()).unwrap();
    let before = wallet.status().unwrap();
    let request = RecoveryRequest::new(
        &binding.policy,
        before.state.clone().unwrap(),
        [4; 64],
        [8; 64],
    )
    .unwrap();
    let hook = ExternalReview {
        calls: AtomicUsize::new(0),
    };
    let review = wallet.review_recovery(&request, &hook).unwrap();
    assert_eq!(
        review.disposition,
        RecoveryDisposition::ExternalReviewRecorded
    );
    assert_eq!(wallet.status().unwrap(), before);
    wallet.lock();
    assert!(matches!(
        wallet.review_recovery(&request, &hook),
        Err(ark30_wallet::Error::Locked)
    ));
    wallet
        .unlock_wrapped(wrapping.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    assert!(wallet.status().unwrap().reconciliation_required);
    let restored = wallet.status().unwrap();
    wallet.review_recovery(&request, &hook).unwrap();
    assert_eq!(wallet.status().unwrap(), restored);
    assert!(matches!(
        wallet.sign_prepared(support::NOW),
        Err(ark30_wallet::Error::ReconciliationRequired)
    ));
    let mut wrong = restored.state.unwrap();
    wrong.recovery_epoch += 1;
    let wrong_request = RecoveryRequest::new(&binding.policy, wrong, [4; 64], [8; 64]).unwrap();
    assert!(matches!(
        wallet.review_recovery(&wrong_request, &hook),
        Err(ark30_wallet::Error::BindingMismatch)
    ));
    assert_eq!(hook.calls.load(Ordering::SeqCst), 2);
}
