//! Only unsigned exact drafts may be removed, without rolling back authority.
mod support;
use ark30_core::VerificationError;
use ark30_keystore::WrappingKeyStore;
use ark30_wallet::{Error, PendingState, RustCryptoFactory, Wallet};
use std::sync::Arc;
use support::{NOW, block_on, request, root};

#[test]
fn expired_unsigned_draft_can_be_cancelled_without_changing_authority() {
    let (mut wallet, store, keys, chain) = root();
    let binding = wallet.binding().clone();
    let initial = wallet.status().unwrap();
    wallet.prepare(request()).unwrap();
    let id = wallet
        .pending_envelope()
        .unwrap()
        .authorization_id()
        .unwrap();
    let prepared = wallet.status().unwrap();
    let mut wrong = id;
    wrong[0] ^= 1;
    assert_eq!(wallet.cancel_prepared(&wrong), Err(Error::BindingMismatch));
    assert_eq!(wallet.status().unwrap(), prepared);
    assert!(matches!(
        wallet.sign_prepared(NOW + 601),
        Err(Error::Verification(VerificationError::Expired))
    ));
    wallet.cancel_prepared(&id).unwrap();
    assert_eq!(wallet.status().unwrap(), initial);
    assert_eq!(wallet.cancel_prepared(&id), Err(Error::NoPendingAction));
    wallet.lock();
    assert_eq!(wallet.cancel_prepared(&id), Err(Error::Locked));
    drop(wallet);
    let mut reopened = Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
    reopened
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    assert!(reopened.status().unwrap().pending.is_none());
    assert_eq!(reopened.status().unwrap().state, initial.state);
    assert_eq!(
        reopened.cancel_prepared(&id),
        Err(Error::ReconciliationRequired)
    );
    block_on(reopened.reconcile(&chain)).unwrap();
    reopened.prepare(request()).unwrap();
    let replacement = reopened
        .pending_envelope()
        .unwrap()
        .authorization_id()
        .unwrap();
    assert_ne!(replacement, id);
    reopened.sign_prepared(NOW).unwrap();
    assert_eq!(reopened.status().unwrap().state, initial.state);
}

#[test]
fn signed_and_uncertain_submissions_cannot_be_cancelled() {
    let (mut wallet, store, keys, chain) = root();
    let binding = wallet.binding().clone();
    wallet.prepare(request()).unwrap();
    let id = wallet
        .pending_envelope()
        .unwrap()
        .authorization_id()
        .unwrap();
    let signed = wallet.sign_prepared(NOW).unwrap().encode().unwrap();
    let before = wallet.status().unwrap();
    assert_eq!(
        wallet.cancel_prepared(&id),
        Err(Error::CancellationForbidden)
    );
    assert_eq!(wallet.status().unwrap(), before);
    assert_eq!(
        wallet.signed_authorization().unwrap().encode().unwrap(),
        signed
    );
    chain.install(&mut wallet);
    let submitted = wallet.status().unwrap();
    assert!(matches!(
        submitted.pending,
        Some(PendingState::Submitted { .. })
    ));
    assert_eq!(
        wallet.cancel_prepared(&id),
        Err(Error::CancellationForbidden)
    );
    assert_eq!(wallet.status().unwrap(), submitted);
    wallet.lock();
    drop(wallet);
    let mut reopened = Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
    reopened
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    assert_eq!(
        reopened.cancel_prepared(&id),
        Err(Error::ReconciliationRequired)
    );
    assert_eq!(reopened.status().unwrap().pending, submitted.pending);
    assert_eq!(
        reopened.signed_authorization().unwrap().encode().unwrap(),
        signed
    );
}
