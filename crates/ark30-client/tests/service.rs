//! Service integration uses real PQ keys and explicitly simulated consensus.
use ark30_wallet::simulation as support;
#[path = "helpers/gate.rs"]
mod support_gate;
use ark30_chain::{
    ArkReceiptV1, ArtifactReference, ArtifactStore, AuthorizationArtifact, ExecutionMode,
};
use ark30_client::*;
use ark30_core::{SignedAuthorization, VerifiedAuthorization};
use ark30_keystore::MemoryStore;
use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};
use support::{NOW, native};
use tokio::runtime::Builder;

struct FixedClock(AtomicI64);
impl Clock for FixedClock {
    fn now(&self) -> Result<i64, Error> {
        Ok(self.0.load(Ordering::Relaxed))
    }
}
struct TestArtifacts(Arc<native::NativeChain>);
impl ArtifactStore for TestArtifacts {
    fn publish(
        &self,
        verified: &VerifiedAuthorization,
        artifact: &AuthorizationArtifact,
    ) -> Result<ArtifactReference, ark30_chain::Error> {
        let reference = artifact.reference(verified, "simulated:client-public-artifacts")?;
        let bytes = artifact.encode()?;
        reference.verify_bytes(verified, &bytes)?;
        self.0.inner.put(&reference, bytes);
        Ok(reference)
    }
    fn fetch(
        &self,
        _: &VerifiedAuthorization,
        _: &ArtifactReference,
    ) -> Result<Vec<u8>, ark30_chain::Error> {
        Err(ark30_chain::Error::Unavailable)
    }
    fn resolve_receipt(
        &self,
        _: &ArkReceiptV1,
    ) -> Result<AuthorizationArtifact, ark30_chain::Error> {
        Err(ark30_chain::Error::Unavailable)
    }
}
fn runtime() -> tokio::runtime::Runtime {
    Builder::new_current_thread().enable_time().build().unwrap()
}
fn service(
    config: ClientConfig,
) -> (
    ArkClient<MemoryStore>,
    Arc<native::NativeChain>,
    Arc<FixedClock>,
) {
    let (wallet, _, _, chain) = native::root();
    let chain = Arc::new(chain);
    let clock = Arc::new(FixedClock(AtomicI64::new(NOW)));
    let client = ArkClient::new(
        wallet,
        chain.clone(),
        Arc::new(TestArtifacts(chain.clone())),
        clock.clone(),
        config,
    )
    .unwrap();
    (client, chain, clock)
}
fn draft(mode: ExecutionMode) -> OperationDraft {
    let request = native::request(mode);
    OperationDraft {
        purpose: request.purpose,
        operation: request.operation,
        context: request.context,
        lifetime_secs: 600,
    }
}
async fn signed(client: &ArkClient<MemoryStore>, mode: ExecutionMode) -> SignedAuthorization {
    client.prepare(draft(mode)).await.unwrap();
    let view = client.inspect().await.unwrap();
    assert_eq!(view.transfer().unwrap().mode(), mode);
    let ticket = client
        .approve(view, ApprovalMode::Interactive, ApprovalDecision::Approve)
        .await
        .unwrap();
    client.sign(ticket).await.unwrap()
}
#[test]
fn root_automation_denial_and_exact_ticket_binding_prevent_unapproved_signing() {
    runtime().block_on(async {
        let (client, _, clock) = service(ClientConfig::default());
        client
            .prepare(draft(ExecutionMode::AuditOnly))
            .await
            .unwrap();
        let view = client.inspect().await.unwrap();
        assert!(matches!(
            client
                .approve(
                    view.clone(),
                    ApprovalMode::NonInteractive,
                    ApprovalDecision::Approve
                )
                .await,
            Err(Error::ApprovalDenied)
        ));
        assert!(matches!(
            client
                .approve(
                    view.clone(),
                    ApprovalMode::Interactive,
                    ApprovalDecision::Deny
                )
                .await,
            Err(Error::ApprovalDenied)
        ));
        assert_eq!(
            client.status().await.unwrap().current_key_exposed,
            Some(false)
        );
        let ticket = client
            .approve(
                view.clone(),
                ApprovalMode::Interactive,
                ApprovalDecision::Approve,
            )
            .await
            .unwrap();
        // Even another service with the same policy/scope has independent nonce
        // and commitments. Passing a legitimate ticket cannot authorize it.
        let (other, _, _) = service(ClientConfig::default());
        other
            .prepare(draft(ExecutionMode::AuditOnly))
            .await
            .unwrap();
        assert!(matches!(
            other.sign(ticket).await,
            Err(Error::StaleApproval)
        ));
        assert_eq!(
            other.status().await.unwrap().current_key_exposed,
            Some(false)
        );
        let ticket = client
            .approve(view, ApprovalMode::Interactive, ApprovalDecision::Approve)
            .await
            .unwrap();
        clock.0.store(NOW + 601, Ordering::Relaxed);
        assert!(matches!(
            client.sign(ticket).await,
            Err(Error::StaleApproval)
        ));
        assert_eq!(
            client.status().await.unwrap().current_key_exposed,
            Some(false)
        );
    });
}
#[test]
fn exact_unsigned_cancellation_recovers_from_denial_and_expiry_and_rejects_old_tickets() {
    runtime().block_on(async {
        let (client, chain, clock) = service(ClientConfig::default());
        let initial = client.status().await.unwrap();
        let mut events = client.subscribe();
        client
            .prepare(draft(ExecutionMode::AuditOnly))
            .await
            .unwrap();
        let view = client.inspect().await.unwrap();
        let id = *view.authorization_id();
        let old_ticket = client
            .approve(
                view.clone(),
                ApprovalMode::Interactive,
                ApprovalDecision::Approve,
            )
            .await
            .unwrap();
        assert!(matches!(
            client
                .approve(view, ApprovalMode::Interactive, ApprovalDecision::Deny)
                .await,
            Err(Error::ApprovalDenied)
        ));
        let prepared = client.status().await.unwrap();
        let mut wrong = id;
        wrong[0] ^= 1;
        assert_eq!(
            client.cancel_prepared(wrong).await,
            Err(Error::Wallet(ark30_wallet::Error::BindingMismatch))
        );
        assert_eq!(client.status().await.unwrap(), prepared);
        client.cancel_prepared(id).await.unwrap();
        assert_eq!(client.status().await.unwrap(), initial);
        let mut cancelled = false;
        while let Ok(event) = events.try_recv() {
            if event.kind == EventKind::PreparedCancelled {
                assert_eq!(event.authorization_id, Some(id));
                assert!(event.error.is_none());
                cancelled = true;
            }
        }
        assert!(cancelled);
        client
            .prepare(draft(ExecutionMode::AuditOnly))
            .await
            .unwrap();
        let replacement_id = *client.inspect().await.unwrap().authorization_id();
        assert_ne!(replacement_id, id);
        assert!(matches!(
            client.sign(old_ticket).await,
            Err(Error::StaleApproval)
        ));
        assert_eq!(
            client.status().await.unwrap().current_key_exposed,
            Some(false)
        );
        clock.0.store(NOW + 601, Ordering::Relaxed);
        assert!(matches!(
            client
                .approve(
                    client.inspect().await.unwrap(),
                    ApprovalMode::Interactive,
                    ApprovalDecision::Approve
                )
                .await,
            Err(Error::StaleApproval)
        ));
        client.cancel_prepared(replacement_id).await.unwrap();
        assert_eq!(client.status().await.unwrap(), initial);
        assert_eq!(chain.inner.accepted_count(), 0);
        assert_eq!(chain.executed.load(Ordering::Relaxed), 0);
        clock.0.store(NOW, Ordering::Relaxed);
        signed(&client, ExecutionMode::AuditOnly).await;
        assert_eq!(client.submit().await.unwrap(), WorkflowOutcome::Rotated);
        assert_eq!(chain.inner.accepted_count(), 1);
    });
}

#[test]
fn unsigned_cancellation_cannot_remove_signed_actions_or_native_execution() {
    runtime().block_on(async {
        let (client, chain, _) = service(ClientConfig {
            native_operator: Some("0.0.2".parse().unwrap()),
            ..ClientConfig::default()
        });
        signed(&client, ExecutionMode::Execute).await;
        let id = *client.inspect().await.unwrap().authorization_id();
        let signed_status = client.status().await.unwrap();
        assert_eq!(
            client.cancel_prepared(id).await,
            Err(Error::Wallet(ark30_wallet::Error::CancellationForbidden))
        );
        assert_eq!(client.status().await.unwrap(), signed_status);
        client.submit().await.unwrap();
        let native_status = client.status().await.unwrap();
        assert!(native_status.execution.is_some());
        assert_eq!(
            client.cancel_prepared(id).await,
            Err(Error::Wallet(ark30_wallet::Error::ExecutionPending))
        );
        assert_eq!(client.status().await.unwrap(), native_status);
        assert_eq!(chain.executed.load(Ordering::Relaxed), 0);
        assert_eq!(
            client.execute_pending().await.unwrap(),
            WorkflowOutcome::ExecutionRecorded
        );
        assert_eq!(chain.executed.load(Ordering::Relaxed), 1);
    });
}
#[test]
fn audit_only_rotates_with_lost_response_and_read_only_reconcile_never_sends_native() {
    runtime().block_on(async {
        let (client, chain, _) = service(ClientConfig::default());
        let signed = signed(&client, ExecutionMode::AuditOnly).await;
        // A retry approval reuses the exact persisted Root signature bytes.
        let ticket = client
            .approve(
                client.inspect().await.unwrap(),
                ApprovalMode::Interactive,
                ApprovalDecision::Approve,
            )
            .await
            .unwrap();
        assert_eq!(
            client.sign(ticket).await.unwrap().encode().unwrap(),
            signed.encode().unwrap()
        );
        chain.inner.lose_next_response();
        assert_eq!(client.submit().await.unwrap(), WorkflowOutcome::Rotated);
        assert_eq!(client.reconcile().await.unwrap(), WorkflowOutcome::Ready);
        assert_eq!(
            client.status().await.unwrap().state.unwrap().current_epoch,
            1
        );
        assert_eq!(chain.inner.accepted_count(), 1);
        assert_eq!(chain.executed.load(Ordering::Relaxed), 0);
        assert_eq!(chain.result_anchors.load(Ordering::Relaxed), 0);
        assert!(matches!(
            client.execute_pending().await,
            Err(Error::Wallet(ark30_wallet::Error::NoExecution))
        ));
    });
}
#[test]
fn execute_failure_lost_responses_and_event_lag_preserve_one_rotation_and_one_native_result() {
    runtime().block_on(async {
        let config = ClientConfig {
            native_operator: Some("0.0.2".parse().unwrap()),
            event_capacity: 2,
            ..ClientConfig::default()
        };
        let (client, chain, _) = service(config);
        let mut events = client.subscribe();
        signed(&client, ExecutionMode::Execute).await;
        client.submit().await.unwrap();
        assert_eq!(client.reconcile().await.unwrap(), WorkflowOutcome::Ready);
        assert_eq!(chain.executed.load(Ordering::Relaxed), 0);
        chain.fail_native();
        chain.lose_execution_response();
        chain.lose_result_response();
        assert_eq!(
            client.execute_pending().await.unwrap(),
            WorkflowOutcome::ExecutionRecorded
        );
        let status = client.status().await.unwrap();
        assert_eq!(status.state.unwrap().current_epoch, 1);
        assert!(status.execution.is_none());
        assert_eq!(status.execution_history.len(), 1);
        assert!(matches!(
            status.execution_history[0].receipt.status(),
            ark30_chain::ExecutionStatus::Failed(_)
        ));
        assert_eq!(chain.executed.load(Ordering::Relaxed), 1);
        assert_eq!(chain.result_anchors.load(Ordering::Relaxed), 1);
        assert!(matches!(
            events.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_))
        ));
        let event = events.try_recv().unwrap();
        assert!(event.sequence > 1);
        assert!(event.error.is_none());
        client.shutdown().await.unwrap();
        assert_eq!(client.status().await.unwrap_err(), Error::Closed);
    });
}

#[test]
fn pending_native_retry_keeps_identity_and_observed_results_never_resend_value() {
    runtime().block_on(async {
        let config = ClientConfig {
            native_operator: Some("0.0.2".parse().unwrap()),
            ..ClientConfig::default()
        };
        let (client, chain, _) = service(config);
        signed(&client, ExecutionMode::Execute).await;
        client.submit().await.unwrap();
        chain.fault(native::Fault::NotObserved);
        assert_eq!(
            client.execute_pending().await.unwrap(),
            WorkflowOutcome::Pending
        );
        let original = client.status().await.unwrap().execution.unwrap();
        assert_eq!(
            client.execute_pending().await.unwrap(),
            WorkflowOutcome::Pending
        );
        assert_eq!(
            client
                .status()
                .await
                .unwrap()
                .execution
                .unwrap()
                .native_transaction_id,
            original.native_transaction_id
        );
        assert_eq!(chain.execution_calls.load(Ordering::Relaxed), 2);
        assert_eq!(chain.executed.load(Ordering::Relaxed), 1);
        chain.fault(native::Fault::ResultNotObserved);
        assert_eq!(
            client.execute_pending().await.unwrap(),
            WorkflowOutcome::Pending
        );
        let observed = client.status().await.unwrap().execution.unwrap();
        assert_eq!(
            observed.phase,
            ark30_wallet::ExecutionPhase::ResultSubmitted
        );
        chain.fault(native::Fault::NotObserved);
        assert_eq!(
            client.execute_pending().await.unwrap(),
            WorkflowOutcome::Pending
        );
        assert_eq!(chain.execution_calls.load(Ordering::Relaxed), 2);
        assert_eq!(client.status().await.unwrap().execution.unwrap(), observed);
        chain.fault(native::Fault::None);
        assert_eq!(
            client.reconcile().await.unwrap(),
            WorkflowOutcome::ExecutionRecorded
        );
        assert_eq!(chain.execution_calls.load(Ordering::Relaxed), 2);
        assert_eq!(chain.result_anchors.load(Ordering::Relaxed), 1);
    });
}
fn gated_service(
    timeout: std::time::Duration,
) -> (ArkClient<MemoryStore>, Arc<support_gate::GatedChain>) {
    let (wallet, _, _, chain) = native::root();
    let chain = Arc::new(chain);
    let gate = Arc::new(support_gate::GatedChain::new(chain.clone()));
    let client = ArkClient::new(
        wallet,
        gate.clone(),
        Arc::new(TestArtifacts(chain)),
        Arc::new(FixedClock(AtomicI64::new(NOW))),
        ClientConfig {
            network_timeout: timeout,
            ..ClientConfig::default()
        },
    )
    .unwrap();
    (client, gate)
}
#[test]
fn disconnected_waiter_does_not_cancel_owned_send_status_stays_responsive_and_mutations_are_busy() {
    runtime().block_on(async {
        let (client, gate) = gated_service(std::time::Duration::from_secs(10));
        signed(&client, ExecutionMode::AuditOnly).await;
        let task_client = client.clone();
        let waiter = tokio::spawn(async move { task_client.submit().await });
        tokio::time::timeout(std::time::Duration::from_secs(2), gate.entered.notified())
            .await
            .unwrap();
        assert!(matches!(
            client.status().await.unwrap().pending,
            Some(ark30_wallet::PendingState::Submitted { .. })
        ));
        assert!(matches!(
            client.prepare(draft(ExecutionMode::AuditOnly)).await,
            Err(Error::Busy)
        ));
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        gate.release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if client.status().await.unwrap().state.unwrap().current_epoch == 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(gate.inner.inner.accepted_count(), 1);
        client.shutdown().await.unwrap();
    });
}
#[test]
fn rpc_timeout_retains_submitted_plan_and_read_only_reconcile_never_replaces_or_resends_it() {
    runtime().block_on(async {
        let (client, gate) = gated_service(std::time::Duration::from_secs(1));
        signed(&client, ExecutionMode::AuditOnly).await;
        assert_eq!(
            client.submit().await.unwrap_err(),
            Error::Chain(ark30_chain::Error::SubmissionUncertain)
        );
        let before = client.status().await.unwrap();
        assert!(matches!(
            before.pending,
            Some(ark30_wallet::PendingState::Submitted { .. })
        ));
        assert_eq!(before.state.unwrap().current_epoch, 0);
        assert_eq!(client.reconcile().await.unwrap(), WorkflowOutcome::Pending);
        assert_eq!(client.status().await.unwrap().pending, before.pending);
        assert_eq!(gate.inner.inner.accepted_count(), 0);
        // The next explicit retry uses the saved ID, after independent lookup.
        assert_eq!(client.submit().await.unwrap(), WorkflowOutcome::Rotated);
        assert_eq!(gate.inner.inner.accepted_count(), 1);
    });
}

#[test]
fn critical_registration_requires_separate_root_and_policy_automation_permissions() {
    runtime().block_on(async {
        for (root, policy_changes, accepted) in [
            (false, true, false),
            (true, false, false),
            (true, true, true),
        ] {
            let (client, _, _) = service(ClientConfig {
                automation: AutomationPolicy {
                    root,
                    policy_changes,
                    ..AutomationPolicy::default()
                },
                ..ClientConfig::default()
            });
            let current = client.status().await.unwrap().state.unwrap();
            let mut manifest = client.binding().policy.manifest().clone();
            manifest.profile = ark30_core::Profile::Standard;
            manifest.root_authority = current.current_commitment;
            let registration = ark30_core::PolicyRegistration {
                policy: ark30_core::ArkPolicy::new(manifest).unwrap(),
                initial_commitment: [8; 64],
            };
            client
                .prepare(OperationDraft {
                    purpose: "register-policy".into(),
                    operation: registration.encode().unwrap(),
                    context: vec![],
                    lifetime_secs: 600,
                })
                .await
                .unwrap();
            let view = client.inspect().await.unwrap();
            assert_eq!(view.registration().unwrap(), &registration);
            let approval = client
                .approve(
                    view,
                    ApprovalMode::NonInteractive,
                    ApprovalDecision::Approve,
                )
                .await;
            if accepted {
                assert!(approval.is_ok());
            } else {
                assert!(matches!(approval, Err(Error::ApprovalDenied)));
            }
            assert_eq!(
                client.status().await.unwrap().current_key_exposed,
                Some(false)
            );
        }
        let (client, _, _) = service(ClientConfig::default());
        assert!(matches!(
            client
                .prepare(OperationDraft {
                    purpose: "register-policy".into(),
                    operation: vec![0xa0],
                    context: vec![],
                    lifetime_secs: 600
                })
                .await,
            Err(Error::Wallet(ark30_wallet::Error::Protocol(_)))
        ));
        assert!(client.status().await.unwrap().pending.is_none());
    });
}

#[test]
fn mainnet_service_requires_both_compile_feature_and_explicit_runtime_permission() {
    use ark30_keystore::{MemoryWrappingKeys, WrappingKeyStore};
    for allow_mainnet in [false, true] {
        let mut binding = native::binding();
        let mut manifest = binding.policy.manifest().clone();
        manifest.network_id = "hedera:mainnet".into();
        binding.policy = ark30_core::ArkPolicy::new(manifest).unwrap();
        binding.metadata.network = "hedera:mainnet".into();
        binding.metadata.policy_id = *binding.policy.policy_id();
        binding.chain_scope =
            ark30_chain::ChainScope::new("hedera:mainnet", "simulated-mainnet-gate-only").unwrap();
        let wrapping = MemoryWrappingKeys::new();
        let wallet = ark30_wallet::Wallet::create_wrapped(
            MemoryStore::new(),
            binding.clone(),
            wrapping.create(&binding.metadata.wallet_id).unwrap(),
            ark30_wallet::InitialTrust::RootBootstrap,
            Arc::new(ark30_wallet::RustCryptoFactory),
        )
        .unwrap();
        let chain = Arc::new(native::NativeChain::new(
            binding.chain_scope,
            wallet.status().unwrap().state.unwrap(),
        ));
        let result = ArkClient::new(
            wallet,
            chain.clone(),
            Arc::new(TestArtifacts(chain)),
            Arc::new(FixedClock(AtomicI64::new(NOW))),
            ClientConfig {
                allow_mainnet,
                ..ClientConfig::default()
            },
        );
        assert_eq!(result.is_ok(), allow_mainnet && cfg!(feature = "mainnet"));
        // Constructor-only simulated fixture: no mainnet RPC/signing/send occurs.
    }
}

#[test]
fn both_operational_profiles_activate_from_exact_root_proof_and_allow_ordinary_automation() {
    use ark30_chain::{ChainAdapter, SubmissionPlan, confirm_anchor};
    use ark30_keystore::{MemoryWrappingKeys, WrappingKeyStore};
    runtime().block_on(async {
        for profile in [
            ark30_core::Profile::Standard,
            ark30_core::Profile::Protected,
        ] {
            let (root, chain, _) = service(ClientConfig::default());
            let root_state = root.status().await.unwrap().state.unwrap();
            let mut binding = native::binding();
            let mut manifest = binding.policy.manifest().clone();
            manifest.profile = profile;
            manifest.root_authority = root_state.current_commitment;
            binding.policy = ark30_core::ArkPolicy::new(manifest).unwrap();
            binding.metadata.policy_id = *binding.policy.policy_id();
            let wrapping = MemoryWrappingKeys::new();
            let wallet = ark30_wallet::Wallet::create_wrapped(
                MemoryStore::new(),
                binding.clone(),
                wrapping.create(&binding.metadata.wallet_id).unwrap(),
                ark30_wallet::InitialTrust::AwaitRootRegistration,
                Arc::new(ark30_wallet::RustCryptoFactory),
            )
            .unwrap();
            let genesis = wallet.status().unwrap().state.unwrap().current_commitment;
            let operation = ark30_core::PolicyRegistration {
                policy: binding.policy,
                initial_commitment: genesis,
            };
            root.prepare(OperationDraft {
                purpose: "register-policy".into(),
                operation: operation.encode().unwrap(),
                context: vec![],
                lifetime_secs: 600,
            })
            .await
            .unwrap();
            let approval = root
                .approve(
                    root.inspect().await.unwrap(),
                    ApprovalMode::Interactive,
                    ApprovalDecision::Approve,
                )
                .await
                .unwrap();
            let signed = root.sign(approval).await.unwrap();
            let verified = root.verify_pending().await.unwrap();
            let registration = ark30_core::verify_policy_registration(
                &ark30_crypto::RustCryptoProvider::new(),
                &root.binding().policy,
                &root_state,
                &signed,
                NOW,
            )
            .unwrap();
            root.submit().await.unwrap();
            let checkpoint = root.status().await.unwrap().checkpoints.pop().unwrap();
            let reference =
                AuthorizationArtifact::new(root.binding().policy.clone(), signed, &verified)
                    .unwrap()
                    .reference(&verified, &checkpoint.artifact_locator)
                    .unwrap();
            let plan =
                SubmissionPlan::new(chain.scope().clone(), &checkpoint.transaction_id).unwrap();
            let anchor = confirm_anchor(chain.as_ref(), &verified, &reference, &plan)
                .await
                .unwrap()
                .unwrap();
            let client = ArkClient::new(
                wallet,
                chain.clone(),
                Arc::new(TestArtifacts(chain.clone())),
                Arc::new(FixedClock(AtomicI64::new(NOW))),
                ClientConfig::default(),
            )
            .unwrap();
            assert!(matches!(
                client.prepare(draft(ExecutionMode::AuditOnly)).await,
                Err(Error::Wallet(ark30_wallet::Error::NotRegistered))
            ));
            client
                .activate_registered(registration, anchor)
                .await
                .unwrap();
            assert!(!client.status().await.unwrap().reconciliation_required);
            client
                .prepare(draft(ExecutionMode::AuditOnly))
                .await
                .unwrap();
            let approval = client
                .approve(
                    client.inspect().await.unwrap(),
                    ApprovalMode::NonInteractive,
                    ApprovalDecision::Approve,
                )
                .await
                .unwrap();
            client.sign(approval).await.unwrap();
            client.verify_pending().await.unwrap();
            assert_eq!(client.submit().await.unwrap(), WorkflowOutcome::Rotated);
            assert_eq!(
                client.status().await.unwrap().state.unwrap().current_epoch,
                1
            );
            assert_eq!(chain.inner.accepted_count(), 2);
            assert_eq!(chain.executed.load(Ordering::Relaxed), 0);
        }
    });
}
