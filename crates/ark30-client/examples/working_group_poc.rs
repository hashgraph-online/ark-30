//! Offline working-group demonstration with real PQ cryptography and explicitly
//! simulated consensus/native observations. No sockets, files or OS keychain.
#![forbid(unsafe_code)]
use ark30_wallet::simulation as support;

use ark30_chain::{
    ArkReceiptV1, ArtifactReference, ArtifactStore, AuthorizationArtifact, ChainAdapter,
    ExecutionMode, confirm_anchor,
};
use ark30_client::{
    ApprovalDecision, ApprovalMode, ArkClient, ClientConfig, Clock, OperationDraft, WorkflowOutcome,
};
use ark30_core::{
    ArkPolicy, AuthorizationEnvelope, IdentityState, PolicyRegistration, Profile,
    VerificationContext, VerifiedAuthorization, verify_authorization, verify_policy_registration,
};
use ark30_crypto::RustCryptoProvider;
use ark30_keystore::{MemoryStore, MemoryWrappingKeys, WrappingKeyStore};
use ark30_wallet::{InitialTrust, RustCryptoFactory, Wallet};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::Ordering},
};
use support::{LookupFault, NOW, block_on, native};

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Result<i64, ark30_client::Error> {
        Ok(NOW)
    }
}

/// Public data only, bounded to the seven artifacts created by this demonstration.
struct PublicArtifacts {
    chain: Arc<native::NativeChain>,
    bytes: Mutex<BTreeMap<[u8; 64], Vec<u8>>>,
}
impl ArtifactStore for PublicArtifacts {
    fn publish(
        &self,
        v: &VerifiedAuthorization,
        a: &AuthorizationArtifact,
    ) -> Result<ArtifactReference, ark30_chain::Error> {
        let reference = a.reference(v, "simulated:working-group-public-artifact")?;
        let bytes = a.encode()?;
        reference.verify_bytes(v, &bytes)?;
        let mut all = self
            .bytes
            .lock()
            .map_err(|_| ark30_chain::Error::Unavailable)?;
        if all.len() >= 8 && !all.contains_key(reference.hash()) {
            return Err(ark30_chain::Error::Limit);
        }
        self.chain.inner.put(&reference, bytes.clone());
        all.insert(*reference.hash(), bytes);
        Ok(reference)
    }
    fn fetch(
        &self,
        v: &VerifiedAuthorization,
        reference: &ArtifactReference,
    ) -> Result<Vec<u8>, ark30_chain::Error> {
        let bytes = self
            .bytes
            .lock()
            .map_err(|_| ark30_chain::Error::Unavailable)?
            .get(reference.hash())
            .cloned()
            .ok_or(ark30_chain::Error::Unavailable)?;
        reference.verify_bytes(v, &bytes)?;
        Ok(bytes)
    }
    fn resolve_receipt(
        &self,
        receipt: &ArkReceiptV1,
    ) -> Result<AuthorizationArtifact, ark30_chain::Error> {
        for bytes in self
            .bytes
            .lock()
            .map_err(|_| ark30_chain::Error::Unavailable)?
            .values()
        {
            let artifact = AuthorizationArtifact::decode(bytes)?;
            if artifact.receipt() == receipt {
                return Ok(artifact);
            }
        }
        Err(ark30_chain::Error::Unavailable)
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn state(s: &IdentityState) -> Value {
    json!({"identity_id":s.identity_id,"policy_id":hex(&s.policy_id),
        "current_epoch":s.current_epoch,"next_sequence":s.next_sequence,
        "current_commitment":hex(&s.current_commitment),"recovery_epoch":s.recovery_epoch})
}
fn envelope(e: &AuthorizationEnvelope) -> Value {
    json!({"protocol_version":e.protocol_version,"domain":e.domain,"network_id":e.network_id,
        "purpose":e.purpose,"identity_id":e.identity_id,"policy_id":hex(&e.policy_id),
        "key_epoch":e.key_epoch,"sequence_number":e.sequence_number,"nonce":hex(&e.nonce),
        "issued_at":e.issued_at,"expires_at":e.expires_at,"operation":hex(&e.operation),
        "operation_context":hex(&e.operation_context),
        "current_key_commitment":hex(&e.current_key_commitment),
        "next_key_commitment":hex(&e.next_key_commitment),
        "mandatory_algorithms":e.mandatory_algorithms.iter().map(|a|a.wire_id()).collect::<Vec<_>>(),
        "recovery_epoch":e.recovery_epoch})
}
fn public_action(a: &AuthorizationArtifact, prior: &IdentityState, now: i64) -> Value {
    let bytes = a.encode().unwrap();
    json!({"trusted_policy_cbor":hex(&a.policy().encode().unwrap()),"trusted_prior_state":state(prior),
        "trusted_now":now,"expected_purpose":AuthorizationEnvelope::decode(&a.signed().envelope_bytes).unwrap().purpose,
        "artifact_cbor":hex(&bytes),"artifact_sha3_512":hex(&ark30_crypto::hash_parts(&[&bytes])),
        "authorization_id":hex(&a.signed().authorization_id().unwrap()),
        "receipt_cbor":hex(&a.receipt().encode().unwrap()),"receipt_bytes":a.receipt().encode().unwrap().len(),
        "envelope":envelope(&AuthorizationEnvelope::decode(&a.signed().envelope_bytes).unwrap())})
}
fn draft(mode: ExecutionMode) -> OperationDraft {
    let r = native::request(mode);
    OperationDraft {
        purpose: r.purpose,
        operation: r.operation,
        context: r.context,
        lifetime_secs: 600,
    }
}
fn client(
    wallet: Wallet<MemoryStore>,
    chain: Arc<native::NativeChain>,
    artifacts: Arc<PublicArtifacts>,
    native_enabled: bool,
) -> ArkClient<MemoryStore> {
    ArkClient::new(
        wallet,
        chain,
        artifacts,
        Arc::new(FixedClock),
        ClientConfig {
            native_operator: if native_enabled {
                Some("0.0.2".parse().unwrap())
            } else {
                None
            },
            ..Default::default()
        },
    )
    .unwrap()
}

async fn agent_action(
    client: &ArkClient<MemoryStore>,
    mode: ExecutionMode,
) -> AuthorizationArtifact {
    let prior = client.status().await.unwrap().state.unwrap();
    client.prepare(draft(mode)).await.unwrap();
    let view = client.inspect().await.unwrap();
    assert_eq!(view.transfer().unwrap().mode(), mode);
    // Standard/Protected audit and transfer automation uses the default policy.
    // No interactive decision or critical Root permission is asserted here.
    let ticket = client
        .approve(
            view,
            ApprovalMode::NonInteractive,
            ApprovalDecision::Approve,
        )
        .await
        .unwrap();
    let signed = client.sign(ticket).await.unwrap();
    let verified = client.verify_pending().await.unwrap();
    let artifact =
        AuthorizationArtifact::new(client.binding().policy.clone(), signed.clone(), &verified)
            .unwrap();
    assert_eq!(client.status().await.unwrap().state.as_ref(), Some(&prior));
    let checked_artifact = artifact.clone();
    let checked_prior = prior.clone();
    tokio::task::spawn_blocking(move || {
        let prior = checked_prior;
        let context = VerificationContext::new(NOW, "transfer");
        verify_authorization(
            &RustCryptoProvider::new(),
            checked_artifact.policy(),
            &prior,
            &signed,
            context,
        )
        .unwrap();
        let mut tampered = signed.clone();
        let mut changed = AuthorizationEnvelope::decode(&tampered.envelope_bytes).unwrap();
        changed.operation[0] ^= 1;
        tampered.envelope_bytes = changed.encode().unwrap();
        assert!(
            verify_authorization(
                &RustCryptoProvider::new(),
                checked_artifact.policy(),
                &prior,
                &tampered,
                context
            )
            .is_err()
        );
        assert!(
            verify_authorization(
                &RustCryptoProvider::new(),
                checked_artifact.policy(),
                &prior,
                &signed,
                VerificationContext::new(NOW + 601, "transfer")
            )
            .is_err()
        );
    })
    .await
    .unwrap();
    assert_eq!(client.status().await.unwrap().state.as_ref(), Some(&prior));
    artifact
}

fn register_fixture(
    mut root: Wallet<MemoryStore>,
    profile: Profile,
    chain: Arc<native::NativeChain>,
    artifacts: Arc<PublicArtifacts>,
) -> (
    Wallet<MemoryStore>,
    Wallet<MemoryStore>,
    MemoryStore,
    MemoryWrappingKeys,
    ark30_wallet::WalletBinding,
    Value,
) {
    let prior_root = root.status().unwrap().state.unwrap();
    let mut binding = root.binding().clone();
    let mut manifest = binding.policy.manifest().clone();
    manifest.profile = profile;
    manifest.root_authority = prior_root.current_commitment;
    manifest.allowed_purposes = vec!["audit".into(), "transfer".into()];
    binding.policy = ArkPolicy::new(manifest).unwrap();
    binding.metadata.policy_id = *binding.policy.policy_id();
    binding.metadata.wallet_id = ark30_crypto::random_array().unwrap();
    let store = MemoryStore::new();
    let keys = MemoryWrappingKeys::new();
    let mut wallet = Wallet::create_wrapped(
        store.clone(),
        binding.clone(),
        keys.create(&binding.metadata.wallet_id).unwrap(),
        InitialTrust::AwaitRootRegistration,
        Arc::new(RustCryptoFactory),
    )
    .unwrap();
    assert_eq!(
        wallet.prepare(native::request(ExecutionMode::AuditOnly)),
        Err(ark30_wallet::Error::NotRegistered)
    );
    let registration = PolicyRegistration {
        policy: binding.policy.clone(),
        initial_commitment: wallet.status().unwrap().state.unwrap().current_commitment,
    };
    let mut request = support::request();
    request.purpose = "register-policy".into();
    request.operation = registration.encode().unwrap();
    root.prepare(request).unwrap();
    let signed = root.sign_prepared(NOW).unwrap();
    let registered = verify_policy_registration(
        &RustCryptoProvider::new(),
        &root.binding().policy,
        &prior_root,
        &signed,
        NOW,
    )
    .unwrap();
    let verified = root.verify_pending(NOW).unwrap();
    let artifact = root.authorization_artifact(NOW).unwrap();
    let reference = artifacts.publish(&verified, &artifact).unwrap();
    let plan = block_on(chain.prepare_anchor(&verified, &reference)).unwrap();
    root.record_submission(plan.clone(), reference.clone())
        .unwrap();
    block_on(chain.anchor_authorization(&verified, &reference, &plan)).unwrap();
    assert_eq!(root.status().unwrap().state.as_ref(), Some(&prior_root));
    let anchor = block_on(confirm_anchor(chain.as_ref(), &verified, &reference, &plan))
        .unwrap()
        .unwrap();
    wallet.activate_registered(&registered, &anchor).unwrap();
    root.finalize_rotation(&anchor).unwrap();
    block_on(root.reconcile(chain.as_ref())).unwrap();
    block_on(wallet.reconcile(chain.as_ref())).unwrap();
    let report = public_action(&artifact, &prior_root, NOW);
    (root, wallet, store, keys, binding, report)
}

async fn demonstrate() -> Value {
    // Root is a disposable low-level registration fixture. A production Root
    // approval must be obtained by its trusted application; this isn't a human.
    let (mut root, _, _, chain) = tokio::task::spawn_blocking(native::root).await.unwrap();
    let chain = Arc::new(chain);
    let artifacts = Arc::new(PublicArtifacts {
        chain: chain.clone(),
        bytes: Mutex::new(BTreeMap::new()),
    });
    let bootstrap = state(&root.status().unwrap().state.unwrap());
    let root_policy = hex(&root.binding().policy.encode().unwrap());
    let mut registrations = Vec::new();
    let mut profiles = Vec::new();
    for profile in [Profile::Standard, Profile::Protected] {
        let fixture_chain = chain.clone();
        let fixture_artifacts = artifacts.clone();
        let (returned_root, wallet, store, keys, binding, registration) =
            tokio::task::spawn_blocking(move || {
                register_fixture(root, profile, fixture_chain, fixture_artifacts)
            })
            .await
            .unwrap();
        root = returned_root;
        registrations.push(registration);

        let service = client(wallet, chain.clone(), artifacts.clone(), true);
        let initial = service.status().await.unwrap().state.unwrap();
        let native_before = chain.executed.load(Ordering::Relaxed);
        let audit = agent_action(&service, ExecutionMode::AuditOnly).await;
        assert_eq!(service.submit().await.unwrap(), WorkflowOutcome::Rotated);
        assert_eq!(service.reconcile().await.unwrap(), WorkflowOutcome::Ready);
        assert_eq!(chain.executed.load(Ordering::Relaxed), native_before);
        assert!(service.execute_pending().await.is_err());
        let after_audit = service.status().await.unwrap().state.unwrap();
        assert_eq!(after_audit.current_epoch, initial.current_epoch + 1);
        assert!(
            verify_authorization(
                &RustCryptoProvider::new(),
                audit.policy(),
                &after_audit,
                audit.signed(),
                VerificationContext::new(NOW, "transfer")
            )
            .is_err()
        );

        let execute = agent_action(&service, ExecutionMode::Execute).await;
        let accepted_before = chain.inner.accepted_count();
        chain.inner.fault(LookupFault::NotObserved);
        assert_eq!(service.submit().await.unwrap(), WorkflowOutcome::Pending);
        assert_eq!(chain.inner.accepted_count(), accepted_before + 1);
        assert_eq!(
            service.status().await.unwrap().state.as_ref(),
            Some(&after_audit)
        );
        let pending = service.status().await.unwrap().pending.unwrap();
        service.shutdown().await.unwrap();
        drop(service);
        let mut restored =
            Wallet::open(store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
        restored
            .unlock_wrapped(keys.load(&binding.metadata.wallet_id).unwrap())
            .unwrap();
        assert_eq!(restored.status().unwrap().pending.as_ref(), Some(&pending));
        assert!(restored.status().unwrap().reconciliation_required);
        let restored_service = client(restored, chain.clone(), artifacts.clone(), false);
        chain.inner.fault(LookupFault::None);
        assert_eq!(
            restored_service.reconcile().await.unwrap(),
            WorkflowOutcome::Rotated
        );
        assert_eq!(chain.inner.accepted_count(), accepted_before + 1);
        let rotated = restored_service.status().await.unwrap().state.unwrap();
        assert_eq!(rotated.current_epoch, after_audit.current_epoch + 1);
        assert_eq!(chain.executed.load(Ordering::Relaxed), native_before);
        assert!(restored_service.execute_pending().await.is_err());
        assert_eq!(chain.executed.load(Ordering::Relaxed), native_before);
        // Reopen the task-generated memory vault with explicit simulated native
        // authority. No actual account, keychain or network is consulted.
        let backup_store = MemoryStore::new();
        // Retain the existing shared ciphertext through the deliberately scoped
        // memory-only backup rather than exposing software signing keys.
        restored_service
            .backup_to_password(
                backup_store.clone(),
                ark30_client::SecretPassword::new(zeroize::Zeroizing::new(
                    b"public-working-group-fixture".to_vec(),
                ))
                .unwrap(),
                ark30_keystore::KdfParameters {
                    memory_kib: 32 * 1024,
                    iterations: 2,
                    lanes: 1,
                },
            )
            .await
            .unwrap();
        restored_service.shutdown().await.unwrap();
        drop(restored_service);
        let mut final_wallet =
            Wallet::open(backup_store, binding.clone(), Arc::new(RustCryptoFactory)).unwrap();
        final_wallet
            .unlock_password(b"public-working-group-fixture")
            .unwrap();
        let final_service = client(final_wallet, chain.clone(), artifacts.clone(), true);
        final_service.reconcile().await.unwrap();
        if profile == Profile::Protected {
            chain.fail_native();
        }
        chain.lose_execution_response();
        chain.lose_result_response();
        assert_eq!(
            final_service.execute_pending().await.unwrap(),
            WorkflowOutcome::ExecutionRecorded
        );
        let completed = final_service.status().await.unwrap();
        assert_eq!(completed.state.as_ref(), Some(&rotated));
        assert!(completed.execution.is_none());
        assert_eq!(completed.execution_history.len(), 1);
        assert_eq!(chain.executed.load(Ordering::Relaxed), native_before + 1);
        let count = chain.executed.load(Ordering::Relaxed);
        final_service.reconcile().await.unwrap();
        assert_eq!(chain.executed.load(Ordering::Relaxed), count);
        let outcome = &completed.execution_history[0].receipt;
        profiles.push(json!({"profile":format!("{profile:?}"),
            "audit":public_action(&audit,&initial,NOW),"execute":public_action(&execute,&after_audit,NOW),
            "final_state":state(&rotated),"native_evidence_kind":"simulated",
            "native_status":format!("{:?}",outcome.status()),"native_receipt_cbor":hex(&outcome.encode().unwrap()),
            "native_calls_for_profile":1,"linked_results_for_profile":1,
            "checks":{"inactive_until_root_registration":true,"signed_operation_tamper_rejected":true,
                "expired_signature_rejected":true,"pure_verification_does_not_mutate":true,"replay_rejected":true,
                "audit_never_sends_native":true,"restore_keeps_original_pending_id":true,
                "query_only_restore_rotates_once":true,"native_operator_required":true,
                "password_backup_requires_reconciliation":true,"native_lost_responses_do_not_resend":true,
                "native_result_does_not_change_ark_state":true,"linked_native_result_recorded":true}}));
        final_service.shutdown().await.unwrap();
    }
    // Demonstrate the client Root automation gate without granting it a signing
    // ticket. Root signatures above are explicitly low-level fixture operations.
    let root_client = client(root, chain.clone(), artifacts, false);
    assert!(matches!(
        root_client.prepare(draft(ExecutionMode::Execute)).await,
        Err(ark30_client::Error::Chain(
            ark30_chain::Error::OperationRejected
        ))
    ));
    root_client
        .prepare(draft(ExecutionMode::AuditOnly))
        .await
        .unwrap();
    let inspection = root_client.inspect().await.unwrap();
    assert!(matches!(
        root_client
            .approve(
                inspection,
                ApprovalMode::NonInteractive,
                ApprovalDecision::Approve
            )
            .await,
        Err(ark30_client::Error::ApprovalDenied)
    ));
    assert_eq!(
        root_client.status().await.unwrap().current_key_exposed,
        Some(false)
    );
    root_client.shutdown().await.unwrap();
    assert_eq!(chain.executed.load(Ordering::Relaxed), 2);
    assert_eq!(chain.result_anchors.load(Ordering::Relaxed), 2);
    json!({"schema_version":1,"demo":"ARK-30 working-group proof of concept",
        "evidence_kind":"real-pq-with-simulated-consensus-and-native-outcomes",
        "real_pq_signatures":true,"native_network_access":false,"user_credentials_accessed":false,
        "mainnet":false,"production_release_ready":false,"external_audit_completed":false,
        "root_approval_kind":"disposable low-level fixture; no human approval claimed",
        "agent_approval_kind":"Standard/Protected default NonInteractive policy",
        "trusted_root_bootstrap":{"policy_cbor":root_policy,"state":bootstrap},
        "root_automation_denied":true,"execute_preparation_requires_native_operator":true,
        "registrations":registrations,"profiles":profiles,
        "simulated_native_calls":2,"simulated_linked_results":2})
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.iter().any(|a| a != "--json") || args.len() > 1 {
        return Err("usage: working_group_poc [--json]".into());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_time()
        .build()?;
    let report = runtime.block_on(demonstrate());
    if args.is_empty() {
        println!("ARK-30 working-group POC: all assertions passed.");
        println!(
            "Real Root/Standard/Protected PQ signatures; simulated consensus and native outcomes."
        );
        println!(
            "Root registration; agent approvals; tamper/expiry/replay rejection; restore; linked native results."
        );
        println!(
            "Standard native outcome: SUCCESS. Protected native outcome: simulated failure; ARK rotation retained."
        );
        println!(
            "No sockets, user credentials or OS keychain. Use --json for public protocol artifacts."
        );
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}
