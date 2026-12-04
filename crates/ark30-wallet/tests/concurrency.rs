//! Competing real wallet mutations sharing one authenticated snapshot.
mod support;
use ark30_chain::{ChainAdapter, confirm_anchor};
use ark30_keystore::WrappingKeyStore;
use ark30_wallet::{Error, FinalizeOutcome, RustCryptoFactory, Wallet};
use std::sync::{Arc, Barrier};
use support::{NOW, block_on, request, root};

#[test]
fn competing_preparations_commit_one_staged_keyset_and_lock_the_loser() {
    let (first, store, keys, chain) = root();
    let binding = first.binding().clone();
    let mut second = Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
    second
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    block_on(second.reconcile(&chain)).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let other = barrier.clone();
    let ((left, first), (right, second)) = std::thread::scope(|scope| {
        let left = scope.spawn(move || {
            let mut wallet = first;
            barrier.wait();
            let result = wallet.prepare(request());
            (result, wallet)
        });
        let right = scope.spawn(move || {
            let mut wallet = second;
            other.wait();
            let result = wallet.prepare(request());
            (result, wallet)
        });
        (left.join().unwrap(), right.join().unwrap())
    });
    assert_eq!(usize::from(left.is_ok()) + usize::from(right.is_ok()), 1);
    assert!(
        matches!(left, Err(Error::Storage(ark30_keystore::Error::Conflict)))
            || matches!(right, Err(Error::Storage(ark30_keystore::Error::Conflict)))
    );
    assert_ne!(
        first.status().unwrap().locked,
        second.status().unwrap().locked
    );
}

#[test]
fn concurrent_finalization_promotes_once_and_restart_recognizes_the_same_anchor() {
    let (mut first, store, keys, chain) = root();
    let binding = first.binding().clone();
    first.prepare(request()).unwrap();
    first.sign_prepared(NOW).unwrap();
    let (verified, artifact, plan) = chain.install(&mut first);
    let mut second = Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
    second
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    block_on(chain.anchor_authorization(&verified, &artifact, &plan)).unwrap();
    let anchor = block_on(confirm_anchor(&chain, &verified, &artifact, &plan))
        .unwrap()
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let other = barrier.clone();
    let copied = anchor.clone();
    let second_anchor = anchor.clone();
    let ((left, mut first), (right, mut second)) = std::thread::scope(|scope| {
        let left = scope.spawn(move || {
            barrier.wait();
            let result = first.finalize_rotation(&copied);
            (result, first)
        });
        let right = scope.spawn(move || {
            other.wait();
            let result = second.finalize_rotation(&second_anchor);
            (result, second)
        });
        (left.join().unwrap(), right.join().unwrap())
    });
    assert_eq!(
        usize::from(left == Ok(FinalizeOutcome::Finalized))
            + usize::from(right == Ok(FinalizeOutcome::Finalized)),
        1
    );
    assert!(
        left == Err(Error::Storage(ark30_keystore::Error::Conflict))
            || right == Err(Error::Storage(ark30_keystore::Error::Conflict))
    );
    for wallet in [&mut first, &mut second] {
        wallet
            .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
            .unwrap();
        assert_eq!(
            wallet.finalize_rotation(&anchor),
            Ok(FinalizeOutcome::AlreadyFinalized)
        );
        assert_eq!(wallet.status().unwrap().state.unwrap().current_epoch, 1);
        block_on(wallet.reconcile(&chain)).unwrap();
    }
    assert_eq!(chain.accepted_count(), 1);
}
