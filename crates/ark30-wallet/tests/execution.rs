//! Real Root custody with explicitly simulated native/consensus outcomes.
mod support;
use ark30_chain::*;
use ark30_keystore::{MemoryStore, MemoryWrappingKeys, PersistStep, WrappingKeyStore};
use ark30_wallet::{ExecutionFinalizeOutcome, ExecutionPhase, RustCryptoFactory, Wallet};
use std::sync::{Arc, atomic::Ordering};
use support::{
    NOW, block_on,
    native::{self, Fault},
};
fn anchored(
    mode: ExecutionMode,
) -> (
    Wallet<MemoryStore>,
    MemoryStore,
    Arc<MemoryWrappingKeys>,
    native::NativeChain,
    ValidatedAnchor,
) {
    let (mut wallet, store, keys, chain) = native::root();
    wallet.prepare(native::request(mode)).unwrap();
    wallet.sign_prepared(NOW).unwrap();
    let (verified, reference, plan) = chain.inner.install(&mut wallet);
    block_on(chain.anchor_authorization(&verified, &reference, &plan)).unwrap();
    let anchor = block_on(confirm_anchor(&chain, &verified, &reference, &plan))
        .unwrap()
        .unwrap();
    wallet.finalize_rotation(&anchor).unwrap();
    block_on(wallet.reconcile(&chain)).unwrap();
    (wallet, store, keys, chain, anchor)
}
fn complete_native(
    wallet: &mut Wallet<MemoryStore>,
    chain: &native::NativeChain,
    anchor: &ValidatedAnchor,
) -> (ValidatedExecution, SubmissionPlan) {
    let context = wallet.execution_context().unwrap();
    let plan = block_on(chain.prepare_execution(&context.authorization, anchor)).unwrap();
    wallet.record_execution_plan(anchor, plan.clone()).unwrap();
    block_on(chain.execute_operation(&context.authorization, anchor, &plan)).unwrap();
    let observed = block_on(confirm_execution(
        chain,
        &context.authorization,
        anchor,
        &plan,
    ))
    .unwrap()
    .unwrap();
    wallet.record_execution_observation(&observed).unwrap();
    let result_plan = block_on(chain.prepare_execution_result(&observed)).unwrap();
    wallet
        .record_execution_result_plan(&observed, result_plan.clone())
        .unwrap();
    block_on(chain.anchor_execution_result(&observed, &result_plan)).unwrap();
    (observed, result_plan)
}
#[test]
fn native_failure_never_rolls_back_rotation_and_linked_result_records_once() {
    let (mut wallet, store, keys, chain, anchor) = anchored(ExecutionMode::Execute);
    let epoch_one = wallet.status().unwrap().state.unwrap();
    assert_eq!(epoch_one.current_epoch, 1);
    assert!(matches!(
        wallet.prepare(support::request()),
        Err(ark30_wallet::Error::ExecutionPending)
    ));
    chain.fail_native();
    let (execution, result_plan) = complete_native(&mut wallet, &chain, &anchor);
    assert!(
        matches!(execution.receipt().status(), ark30_chain::ExecutionStatus::Failed(code) if code == "INSUFFICIENT_ACCOUNT_BALANCE")
    );
    let result = block_on(confirm_execution_result(&chain, &execution, &result_plan))
        .unwrap()
        .unwrap();
    assert_eq!(
        wallet.finalize_execution(&result).unwrap(),
        ExecutionFinalizeOutcome::Recorded
    );
    assert_eq!(
        wallet.finalize_execution(&result).unwrap(),
        ExecutionFinalizeOutcome::AlreadyRecorded
    );
    assert_eq!(wallet.status().unwrap().state.as_ref(), Some(&epoch_one));
    assert!(wallet.status().unwrap().execution.is_none());
    assert_eq!(wallet.status().unwrap().execution_history.len(), 1);
    wallet.lock();
    wallet
        .unlock_wrapped(keys.load(&wallet.binding().metadata.wallet_id).unwrap())
        .unwrap();
    assert!(wallet.status().unwrap().reconciliation_required);
    assert_eq!(
        wallet.finalize_execution(&result).unwrap(),
        ExecutionFinalizeOutcome::AlreadyRecorded
    );
    block_on(wallet.reconcile(&chain)).unwrap();
    wallet.prepare(support::request()).unwrap();
    assert_eq!(chain.executed.load(Ordering::SeqCst), 1);
    assert_eq!(chain.result_anchors.load(Ordering::SeqCst), 1);
    let restored =
        Wallet::open(store, wallet.binding().clone(), Arc::new(RustCryptoFactory)).unwrap();
    assert!(restored.status().unwrap().locked);
}
#[test]
fn signed_audit_only_cannot_create_execution_journal_or_pass_native_gate() {
    let (wallet, _, _, chain, anchor) = anchored(ExecutionMode::AuditOnly);
    assert!(wallet.status().unwrap().execution.is_none());
    assert!(matches!(
        wallet.execution_context(),
        Err(ark30_wallet::Error::NoExecution)
    ));
    assert!(block_on(chain.prepare_execution(anchor.authorization(), &anchor)).is_err());
    assert!(
        authorize_transfer(
            anchor.authorization(),
            &anchor,
            "hedera:local",
            "0.0.2".parse().unwrap(),
            Tinybars::parse_hbar("1").unwrap(),
            NOW
        )
        .is_err()
    );
    assert_eq!(chain.executed.load(Ordering::SeqCst), 0);
    assert_eq!(chain.result_anchors.load(Ordering::SeqCst), 0);
}
#[test]
fn response_loss_restart_and_restored_preplan_copy_keep_one_native_identity() {
    let (mut wallet, store, keys, chain, anchor) = anchored(ExecutionMode::Execute);
    let backup = MemoryStore::new();
    wallet
        .backup_to_password(
            backup.clone(),
            b"public test backup password",
            ark30_keystore::KdfParameters {
                memory_kib: 32 * 1024,
                iterations: 2,
                lanes: 1,
            },
        )
        .unwrap();
    let context = wallet.execution_context().unwrap();
    let plan = block_on(chain.prepare_execution(&context.authorization, &anchor)).unwrap();
    wallet.record_execution_plan(&anchor, plan.clone()).unwrap();
    chain.lose_execution_response();
    assert!(matches!(
        block_on(chain.execute_operation(&context.authorization, &anchor, &plan)),
        Err(Error::SubmissionUncertain)
    ));
    wallet.lock();
    wallet
        .unlock_wrapped(keys.load(&wallet.binding().metadata.wallet_id).unwrap())
        .unwrap();
    let resumed = wallet.execution_context().unwrap();
    assert_eq!(resumed.native_plan, Some(plan.clone()));
    chain.fault(Fault::NotObserved);
    assert!(
        block_on(confirm_execution(
            &chain,
            &resumed.authorization,
            &anchor,
            &plan
        ))
        .unwrap()
        .is_none()
    );
    assert_eq!(
        wallet.status().unwrap().execution.unwrap().phase,
        ExecutionPhase::Submitted
    );
    chain.fault(Fault::None);
    let execution = block_on(confirm_execution(
        &chain,
        &resumed.authorization,
        &anchor,
        &plan,
    ))
    .unwrap()
    .unwrap();
    wallet.record_execution_observation(&execution).unwrap();
    let mut restored = Wallet::open(
        backup,
        wallet.binding().clone(),
        Arc::new(RustCryptoFactory),
    )
    .unwrap();
    restored
        .unlock_password(b"public test backup password")
        .unwrap();
    block_on(restored.reconcile(&chain)).unwrap();
    let copy = restored.execution_context().unwrap();
    let identical = block_on(chain.prepare_execution(&copy.authorization, &anchor)).unwrap();
    assert_eq!(identical, plan);
    restored
        .record_execution_plan(&anchor, identical.clone())
        .unwrap();
    block_on(chain.execute_operation(&copy.authorization, &anchor, &identical)).unwrap();
    assert_eq!(chain.executed.load(Ordering::SeqCst), 1);
    let result_plan = block_on(chain.prepare_execution_result(&execution)).unwrap();
    wallet
        .record_execution_result_plan(&execution, result_plan.clone())
        .unwrap();
    chain.lose_result_response();
    assert!(matches!(
        block_on(chain.anchor_execution_result(&execution, &result_plan)),
        Err(Error::SubmissionUncertain)
    ));
    wallet.lock();
    wallet
        .unlock_wrapped(keys.load(&wallet.binding().metadata.wallet_id).unwrap())
        .unwrap();
    assert_eq!(
        wallet.execution_context().unwrap().result_plan,
        Some(result_plan.clone())
    );
    let result = block_on(confirm_execution_result(&chain, &execution, &result_plan))
        .unwrap()
        .unwrap();
    wallet.finalize_execution(&result).unwrap();
    assert_eq!(chain.result_anchors.load(Ordering::SeqCst), 1);
    let mut reopen =
        Wallet::open(store, wallet.binding().clone(), Arc::new(RustCryptoFactory)).unwrap();
    reopen
        .unlock_wrapped(keys.load(&wallet.binding().metadata.wallet_id).unwrap())
        .unwrap();
    assert_eq!(
        reopen.finalize_execution(&result).unwrap(),
        ExecutionFinalizeOutcome::AlreadyRecorded
    );
    assert_eq!(reopen.status().unwrap().state.unwrap().current_epoch, 1);
}
#[test]
fn wrong_native_body_fee_scope_clock_and_result_links_never_clear_journal() {
    let (mut wallet, _, _, chain, anchor) = anchored(ExecutionMode::Execute);
    let context = wallet.execution_context().unwrap();
    let plan = block_on(chain.prepare_execution(&context.authorization, &anchor)).unwrap();
    wallet.record_execution_plan(&anchor, plan.clone()).unwrap();
    block_on(chain.execute_operation(&context.authorization, &anchor, &plan)).unwrap();
    for fault in [
        Fault::Unavailable,
        Fault::Scope,
        Fault::Transaction,
        Fault::Operation,
        Fault::Fee,
        Fault::Expired,
        Fault::BeforeAnchor,
        Fault::Nanos,
        Fault::Status,
    ] {
        chain.fault(fault);
        assert!(
            block_on(confirm_execution(
                &chain,
                &context.authorization,
                &anchor,
                &plan
            ))
            .is_err()
        );
        assert_eq!(
            wallet.status().unwrap().execution.unwrap().phase,
            ExecutionPhase::Submitted
        );
    }
    chain.fault(Fault::None);
    let execution = block_on(confirm_execution(
        &chain,
        &context.authorization,
        &anchor,
        &plan,
    ))
    .unwrap()
    .unwrap();
    wallet.record_execution_observation(&execution).unwrap();
    let result_plan = block_on(chain.prepare_execution_result(&execution)).unwrap();
    wallet
        .record_execution_result_plan(&execution, result_plan.clone())
        .unwrap();
    block_on(chain.anchor_execution_result(&execution, &result_plan)).unwrap();
    for fault in [
        Fault::Unavailable,
        Fault::ResultBytes,
        Fault::ResultSequence,
        Fault::ResultTransaction,
    ] {
        chain.fault(fault);
        assert!(block_on(confirm_execution_result(&chain, &execution, &result_plan)).is_err());
        assert_eq!(
            wallet.status().unwrap().execution.unwrap().phase,
            ExecutionPhase::ResultSubmitted
        );
    }
    chain.fault(Fault::None);
    let result = block_on(confirm_execution_result(&chain, &execution, &result_plan))
        .unwrap()
        .unwrap();
    wallet.finalize_execution(&result).unwrap();
}
#[test]
fn all_twenty_native_journal_failure_boundaries_reload_old_or_new_without_rotation() {
    for phase in 0..4 {
        for step in [
            PersistStep::BeforeWrite,
            PersistStep::AfterWrite,
            PersistStep::AfterFileSync,
            PersistStep::AfterReplace,
            PersistStep::AfterDirectorySync,
        ] {
            let (mut wallet, _, keys, chain, anchor) = anchored(ExecutionMode::Execute);
            let context = wallet.execution_context().unwrap();
            let plan = block_on(chain.prepare_execution(&context.authorization, &anchor)).unwrap();
            if phase > 0 {
                wallet.record_execution_plan(&anchor, plan.clone()).unwrap();
            }
            // Generate actual simulated observations only after a saved plan exists.
            let execution = if phase > 0 {
                block_on(chain.execute_operation(&context.authorization, &anchor, &plan)).unwrap();
                Some(
                    block_on(confirm_execution(
                        &chain,
                        &context.authorization,
                        &anchor,
                        &plan,
                    ))
                    .unwrap()
                    .unwrap(),
                )
            } else {
                None
            };
            if phase > 1 {
                wallet
                    .record_execution_observation(execution.as_ref().unwrap())
                    .unwrap();
            }
            let result_plan = execution
                .as_ref()
                .map(|execution| block_on(chain.prepare_execution_result(execution)).unwrap());
            if phase > 2 {
                wallet
                    .record_execution_result_plan(
                        execution.as_ref().unwrap(),
                        result_plan.clone().unwrap(),
                    )
                    .unwrap();
                block_on(chain.anchor_execution_result(
                    execution.as_ref().unwrap(),
                    result_plan.as_ref().unwrap(),
                ))
                .unwrap();
            }
            let result = if phase > 2 {
                Some(
                    block_on(confirm_execution_result(
                        &chain,
                        execution.as_ref().unwrap(),
                        result_plan.as_ref().unwrap(),
                    ))
                    .unwrap()
                    .unwrap(),
                )
            } else {
                None
            };
            let error = match phase {
                0 => wallet
                    .record_execution_plan_with_fault(&anchor, plan.clone(), &mut |observed| {
                        observed == step
                    })
                    .map(|_| ()),
                1 => wallet
                    .record_execution_observation_with_fault(
                        execution.as_ref().unwrap(),
                        &mut |observed| observed == step,
                    )
                    .map(|_| ()),
                2 => wallet
                    .record_execution_result_plan_with_fault(
                        execution.as_ref().unwrap(),
                        result_plan.clone().unwrap(),
                        &mut |observed| observed == step,
                    )
                    .map(|_| ()),
                _ => wallet
                    .finalize_execution_with_fault(result.as_ref().unwrap(), &mut |observed| {
                        observed == step
                    })
                    .map(|_| ()),
            }
            .unwrap_err();
            assert!(matches!(error, ark30_wallet::Error::Storage(_)));
            assert!(wallet.status().unwrap().locked);
            wallet
                .unlock_wrapped(keys.load(&wallet.binding().metadata.wallet_id).unwrap())
                .unwrap();
            assert_eq!(wallet.status().unwrap().state.unwrap().current_epoch, 1);
            if phase == 3 {
                wallet.finalize_execution(result.as_ref().unwrap()).unwrap();
                assert!(wallet.status().unwrap().execution.is_none());
            } else {
                block_on(wallet.reconcile(&chain)).unwrap();
                match phase {
                    0 => wallet.record_execution_plan(&anchor, plan).unwrap(),
                    1 => wallet
                        .record_execution_observation(execution.as_ref().unwrap())
                        .unwrap(),
                    _ => wallet
                        .record_execution_result_plan(
                            execution.as_ref().unwrap(),
                            result_plan.unwrap(),
                        )
                        .unwrap(),
                }
            }
        }
    }
}
#[test]
fn tinybars_and_numeric_accounts_never_round_or_accept_aliases() {
    for (text, integer, display) in [
        ("1", 100_000_000, "1.00000000"),
        ("0.00000001", 1, "0.00000001"),
        ("1.12345678", 112_345_678, "1.12345678"),
        (
            "92233720368.54775807",
            i64::MAX as u64,
            "92233720368.54775807",
        ),
    ] {
        let value = Tinybars::parse_hbar(text).unwrap();
        assert_eq!(value.value(), integer);
        assert_eq!(value.hbar_decimal(), display);
    }
    for text in [
        "0",
        "-1",
        "+1",
        "1e3",
        "NaN",
        " 1",
        "1 ",
        "01",
        ".1",
        "1.",
        "1.123456789",
        "92233720368.54775808",
        "1.0.0",
    ] {
        assert!(Tinybars::parse_hbar(text).is_err(), "{text}");
    }
    for text in [
        "0.0.0",
        "0.0.01",
        "0.00.1",
        "+0.0.1",
        "0.0.1-abcde",
        "0.0.alias",
        "0.0.9223372036854775808",
        "0.0.1.2",
    ] {
        assert!(text.parse::<NumericAccountId>().is_err(), "{text}");
    }
    assert_eq!(
        "1.2.3".parse::<NumericAccountId>().unwrap().to_string(),
        "1.2.3"
    );
}
