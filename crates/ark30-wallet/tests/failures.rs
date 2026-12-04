//! Every journal/rotation write boundary, including real Unix encrypted files.
mod support;
use ark30_chain::{ChainAdapter, confirm_anchor};
use ark30_keystore::{MemoryStore, PersistStep, SnapshotStore, WrappingKeyStore};
use ark30_wallet::{Error, PendingState, ReconcileOutcome, RustCryptoFactory, Wallet};
use std::sync::Arc;
use support::{NOW, SimulatedChain, block_on, request, root};

#[derive(Clone, Copy, Debug)]
enum Phase {
    Prepared,
    Cancel,
    Signed,
    Submitted,
    Finalize,
}
const PHASES: [Phase; 5] = [
    Phase::Prepared,
    Phase::Cancel,
    Phase::Signed,
    Phase::Submitted,
    Phase::Finalize,
];
const STEPS: [PersistStep; 5] = [
    PersistStep::BeforeWrite,
    PersistStep::AfterWrite,
    PersistStep::AfterFileSync,
    PersistStep::AfterReplace,
    PersistStep::AfterDirectorySync,
];
fn exercise<S: SnapshotStore>(
    mut wallet: Wallet<S>,
    keys: &ark30_keystore::MemoryWrappingKeys,
    chain: &SimulatedChain,
    phase: Phase,
    step: PersistStep,
    reopen: impl FnOnce() -> Wallet<S>,
) {
    let binding = wallet.binding().clone();
    wallet
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    block_on(wallet.reconcile(chain)).unwrap();
    let mut fault = |at| at == step;
    let result = match phase {
        Phase::Prepared => wallet.prepare_with_fault(request(), &mut fault).map(|_| ()),
        Phase::Cancel => {
            wallet.prepare(request()).unwrap();
            let id = wallet
                .pending_envelope()
                .unwrap()
                .authorization_id()
                .unwrap();
            wallet.cancel_prepared_with_fault(&id, &mut fault)
        }
        Phase::Signed => {
            wallet.prepare(request()).unwrap();
            wallet.sign_prepared_with_fault(NOW, &mut fault).map(|_| ())
        }
        Phase::Submitted | Phase::Finalize => {
            wallet.prepare(request()).unwrap();
            wallet.sign_prepared(NOW).unwrap();
            let verified = wallet.verify_pending(NOW).unwrap();
            let artifact = wallet.authorization_artifact(NOW).unwrap();
            let reference = artifact
                .reference(&verified, "simulated:durability-artifact")
                .unwrap();
            chain.put(&reference, artifact.encode().unwrap());
            let plan = block_on(chain.prepare_anchor(&verified, &reference)).unwrap();
            if matches!(phase, Phase::Submitted) {
                wallet.record_submission_with_fault(plan, reference, &mut fault)
            } else {
                wallet
                    .record_submission(plan.clone(), reference.clone())
                    .unwrap();
                block_on(chain.anchor_authorization(&verified, &reference, &plan)).unwrap();
                let anchor = block_on(confirm_anchor(chain, &verified, &reference, &plan))
                    .unwrap()
                    .unwrap();
                wallet
                    .finalize_rotation_with_fault(&anchor, &mut fault)
                    .map(|_| ())
            }
        }
    };
    let committed = matches!(
        step,
        PersistStep::AfterReplace | PersistStep::AfterDirectorySync
    );
    assert_eq!(
        result,
        Err(Error::Storage(if committed {
            ark30_keystore::Error::CommitUncertain
        } else {
            ark30_keystore::Error::Storage
        })),
        "{phase:?}/{step:?}"
    );
    assert!(wallet.status().unwrap().locked);
    drop(wallet);
    let mut recovered = reopen();
    recovered
        .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
        .unwrap();
    let status = recovered.status().unwrap();
    assert!(status.reconciliation_required);
    assert_eq!(
        status.state.unwrap().current_epoch,
        u64::from(committed && matches!(phase, Phase::Finalize))
    );
    match (phase, committed, status.pending) {
        (Phase::Prepared, false, None)
        | (Phase::Cancel, true, None)
        | (Phase::Finalize, true, None) => (),
        (Phase::Prepared, true, Some(PendingState::Prepared { .. }))
        | (Phase::Cancel, false, Some(PendingState::Prepared { .. }))
        | (Phase::Signed, false, Some(PendingState::Prepared { .. })) => (),
        (Phase::Signed, true, Some(PendingState::Signed { .. }))
        | (Phase::Submitted, false, Some(PendingState::Signed { .. })) => (),
        (Phase::Submitted, true, Some(PendingState::Submitted { .. }))
        | (Phase::Finalize, false, Some(PendingState::Submitted { .. })) => (),
        _ => panic!("incomplete or wrong snapshot after {phase:?}/{step:?}"),
    }
    if matches!(phase, Phase::Finalize) {
        let outcome = block_on(recovered.reconcile(chain)).unwrap();
        assert!(matches!(
            outcome,
            ReconcileOutcome::Ready | ReconcileOutcome::Finalized
        ));
        assert_eq!(recovered.status().unwrap().state.unwrap().current_epoch, 1);
        assert!(recovered.status().unwrap().pending.is_none());
        recovered.prepare(request()).unwrap();
        recovered.sign_prepared(NOW).unwrap();
    }
    if matches!(phase, Phase::Cancel) {
        if !committed {
            let id = recovered
                .pending_envelope()
                .unwrap()
                .authorization_id()
                .unwrap();
            assert_eq!(
                recovered.cancel_prepared(&id),
                Err(Error::ReconciliationRequired)
            );
            assert!(matches!(
                recovered.status().unwrap().pending,
                Some(PendingState::Prepared { .. })
            ));
        }
        block_on(recovered.reconcile(chain)).unwrap();
        if !committed {
            let id = recovered
                .pending_envelope()
                .unwrap()
                .authorization_id()
                .unwrap();
            recovered.cancel_prepared(&id).unwrap();
        }
        recovered.prepare(request()).unwrap();
        recovered.sign_prepared(NOW).unwrap();
        assert_eq!(recovered.status().unwrap().state.unwrap().current_epoch, 0);
    }
}

#[test]
fn memory_journal_and_rotation_recover_at_every_durability_boundary() {
    let (template, source, keys, _) = root();
    let binding = template.binding().clone();
    let initial = template.status().unwrap().state.unwrap();
    let encrypted = source.read().unwrap().unwrap();
    drop(template);
    for phase in PHASES {
        for step in STEPS {
            // Each isolated simulation starts from the same encrypted test genesis.
            let mut store = MemoryStore::new();
            store.commit(None, &encrypted, &mut |_| false).unwrap();
            let wallet =
                Wallet::open(store.clone(), binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
            let chain = SimulatedChain::new(binding.chain_scope.clone(), initial.clone());
            exercise(wallet, &keys, &chain, phase, step, || {
                Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap()
            });
        }
    }
}

#[cfg(unix)]
#[test]
fn unix_file_journal_and_rotation_recover_at_every_durability_boundary() {
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
    struct OwnedDirectory(PathBuf);
    impl OwnedDirectory {
        fn new() -> Self {
            let suffix: String = ark30_crypto::random_array::<16>()
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let path = std::env::temp_dir().join(format!("ark30-wallet-owned-test-{suffix}"));
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for OwnedDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove this test's owned directory");
        }
    }
    let (template, source, keys, _) = root();
    let binding = template.binding().clone();
    let initial = template.status().unwrap().state.unwrap();
    let encrypted = source.read().unwrap().unwrap();
    drop(template);
    for phase in PHASES {
        for step in STEPS {
            let directory = OwnedDirectory::new();
            let path = directory.0.join("wallet.vault");
            let mut store = ark30_keystore::FileStore::open(&path).unwrap();
            store.commit(None, &encrypted, &mut |_| false).unwrap();
            let wallet = Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
            let chain = SimulatedChain::new(binding.chain_scope.clone(), initial.clone());
            exercise(wallet, &keys, &chain, phase, step, || {
                Wallet::open(
                    ark30_keystore::FileStore::open(&path).unwrap(),
                    binding.clone(),
                    Arc::new(RustCryptoFactory),
                )
                .unwrap()
            });
        }
    }
}
