//! Focused alpha durability, grant authority and real governed recovery checks.
use ark30_alpha::*;
use ark30_core::AlgorithmId;
use ark30_keystore::PersistStep;
use std::sync::Arc;

fn config() -> AlphaConfig {
    AlphaConfig {
        kdf: KdfParameters {
            memory_kib: 32 * 1024,
            iterations: 2,
            lanes: 1,
        },
        ..AlphaConfig::default()
    }
}
fn transfer(actor: &str, amount: u64, grant: Option<&str>) -> Command {
    Command::Transfer {
        actor: actor.into(),
        recipient: "lab".into(),
        amount,
        tool: "wallet.transfer".into(),
        scope: "lab".into(),
        grant_id: grant.map(str::to_owned),
    }
}
fn accept<S: ark30_keystore::SnapshotStore>(
    runtime: &mut AlphaRuntime<S>,
    command: Command,
    now: u64,
) -> ExecutionReceipt {
    let prepared = runtime.prepare(command, now).unwrap();
    assert_eq!(runtime.inspect(&prepared.id).unwrap(), prepared);
    runtime.approve(&prepared.id).unwrap();
    runtime.execute(&prepared.id, now + 1).unwrap()
}

#[test]
fn file_restart_exact_approval_and_uncertain_acceptance_reconcile() {
    let directory = std::env::temp_dir().join(format!(
        "ark30-alpha-{}",
        u128::from_be_bytes(ark30_crypto::random_array().unwrap())
    ));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&directory).unwrap();
    let path = directory.join("wallet.ark");
    let archive: Arc<dyn ProofStore> =
        Arc::new(FileProofStore::open(directory.join("proofs")).unwrap());
    let config = AlphaConfig {
        kdf: config().kdf,
        ..AlphaConfig::with_fresh_ids().unwrap()
    };
    assert_ne!(
        config.human_id.parse::<Ark30Id>().unwrap(),
        config.agent_id.parse::<Ark30Id>().unwrap()
    );
    let metadata = config.metadata().unwrap();
    let password = b"alpha-test-password";
    let mut runtime = AlphaRuntime::create(
        FileStore::open(&path).unwrap(),
        metadata.clone(),
        password,
        config,
        archive.clone(),
    )
    .unwrap();
    let pins = runtime.export_proof().unwrap().root_pins().unwrap();
    let pending = runtime
        .prepare(transfer(&metadata.identity, 25, None), 1000)
        .unwrap();
    assert_eq!(runtime.approve("different-id"), Err(Error::ExactIdRequired));
    assert_eq!(
        runtime.execute(&pending.id, 1001),
        Err(Error::ApprovalRequired)
    );
    drop(runtime);
    let mut runtime = AlphaRuntime::open(
        FileStore::open(&path).unwrap(),
        &metadata,
        password,
        archive.clone(),
    )
    .unwrap();
    assert_eq!(runtime.status().unwrap().pending.unwrap().id, pending.id);
    runtime.approve(&pending.id).unwrap();
    drop(runtime);
    let mut runtime = AlphaRuntime::open(
        FileStore::open(&path).unwrap(),
        &metadata,
        password,
        archive.clone(),
    )
    .unwrap();
    assert!(matches!(
        runtime.execute_with_fault(&pending.id, 1002, &mut |step| step
            == PersistStep::AfterReplace),
        Err(Error::Storage(ark30_keystore::Error::CommitUncertain))
    ));
    assert_eq!(runtime.status(), Err(Error::ReopenRequired));
    drop(runtime);
    let mut runtime = AlphaRuntime::open(
        FileStore::open(&path).unwrap(),
        &metadata,
        password,
        archive,
    )
    .unwrap();
    let status = runtime.reconcile().unwrap();
    assert_eq!(status.human.id, metadata.identity);
    assert_eq!(status.balance, 1_000_000 - 25);
    assert!(status.pending.is_none());
    assert_eq!(status.human.sequence, 1);
    let receipt = runtime.execute(&pending.id, 2000).unwrap();
    assert_eq!(receipt.id, pending.id);
    assert_eq!(runtime.history().unwrap().len(), 1);
    let public = runtime.export_proof().unwrap();
    let replayed = verify_public_proof_pinned(&public, &pins).unwrap();
    assert_eq!(replayed, status);
    let encoded = serde_json::to_string(&public).unwrap();
    assert!(!encoded.contains("ARKA-RECOVERY"));
    assert!(!encoded.contains("pending.authority"));
    drop(runtime);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn bounded_agent_grants_revision_pause_revocation_and_external_binding() {
    let config = config();
    let metadata = config.metadata().unwrap();
    let archive: Arc<dyn ProofStore> = Arc::new(MemoryProofStore::new());
    let mut runtime = AlphaRuntime::create(
        MemoryStore::new(),
        metadata,
        b"alpha-test-password",
        config,
        archive,
    )
    .unwrap();
    assert!(matches!(
        runtime.prepare(transfer("agent", 1, None), 1000),
        Err(Error::Denied)
    ));
    let grant = accept(
        &mut runtime,
        Command::Grant {
            agent: "agent".into(),
            tools: vec!["wallet.transfer".into(), "matter.release".into()],
            scopes: vec!["lab".into()],
            budget: 10,
            expires_at_ms: 100_000,
        },
        1000,
    );
    accept(&mut runtime, transfer("agent", 6, Some(&grant.id)), 2000);
    assert!(matches!(
        runtime.prepare(transfer("agent", 5, Some(&grant.id)), 3000),
        Err(Error::Denied)
    ));
    accept(
        &mut runtime,
        Command::PauseGrant {
            grant_id: grant.id.clone(),
            paused: true,
        },
        3000,
    );
    assert!(matches!(
        runtime.prepare(transfer("agent", 1, Some(&grant.id)), 4000),
        Err(Error::Denied)
    ));
    accept(
        &mut runtime,
        Command::PauseGrant {
            grant_id: grant.id.clone(),
            paused: false,
        },
        4000,
    );
    accept(
        &mut runtime,
        Command::ReviseGrant {
            grant_id: grant.id.clone(),
            tools: vec!["matter.release".into()],
            scopes: vec!["lab".into()],
            budget: 10,
            expires_at_ms: 100_000,
        },
        5000,
    );
    assert!(matches!(
        runtime.prepare(transfer("agent", 1, Some(&grant.id)), 6000),
        Err(Error::Denied)
    ));
    let context = vec![0xa1, 0x00, 0x01];
    let external = accept(
        &mut runtime,
        Command::External {
            actor: "agent".into(),
            operation: "matter.secret.release".into(),
            context: context.clone(),
            tool: "matter.release".into(),
            scope: "lab".into(),
            grant_id: Some(grant.id.clone()),
        },
        6000,
    );
    assert_eq!(external.operation_context, context);
    accept(
        &mut runtime,
        Command::RevokeGrant {
            grant_id: grant.id.clone(),
        },
        7000,
    );
    let status = runtime.status().unwrap();
    assert!(status.grants[0].revoked);
    assert_eq!(status.grants[0].spent, 7);
    assert_eq!(status.grants[0].revision, 5);
    assert!(matches!(
        runtime.prepare(
            Command::External {
                actor: "agent".into(),
                operation: "matter.secret.release".into(),
                context,
                tool: "matter.release".into(),
                scope: "lab".into(),
                grant_id: Some(grant.id)
            },
            8000
        ),
        Err(Error::Denied)
    ));
    assert_eq!(
        verify_public_proof(&runtime.export_proof().unwrap()).unwrap(),
        status
    );
}

#[test]
fn real_governed_suite_root_rotation_and_fresh_authority_recovery() {
    let config = config();
    let metadata = config.metadata().unwrap();
    let archive: Arc<dyn ProofStore> = Arc::new(MemoryProofStore::new());
    let mut runtime = AlphaRuntime::create(
        MemoryStore::new(),
        metadata,
        b"alpha-test-password",
        config.clone(),
        archive,
    )
    .unwrap();
    let credential = runtime.recovery_credential().unwrap();
    let genesis = runtime.export_proof().unwrap().genesis_digest().unwrap();
    let pins = runtime.export_proof().unwrap().root_pins().unwrap();
    accept(
        &mut runtime,
        Command::Migrate {
            actor: "human".into(),
            profile: Profile::Protected,
            suite: Suite::Shake,
        },
        1000,
    );
    accept(&mut runtime, transfer("human", 2, None), 2000);
    accept(
        &mut runtime,
        Command::Migrate {
            actor: "human".into(),
            profile: Profile::Protected,
            suite: Suite::Sha2,
        },
        3000,
    );
    accept(
        &mut runtime,
        Command::SetAlgorithmStatus {
            actor: "human".into(),
            algorithm: AlgorithmId::SlhDsaShake192s.wire_id(),
            status: AlgorithmStatus::Disabled,
        },
        4000,
    );
    accept(
        &mut runtime,
        Command::RotateRoot {
            actor: "human".into(),
        },
        5000,
    );
    let before = runtime.status().unwrap();
    let public = runtime.export_proof().unwrap();
    drop(runtime);
    assert!(matches!(
        AlphaRuntime::restore_from_checkpoint(
            MemoryStore::new(),
            config.metadata().unwrap(),
            b"replacement-password",
            &public,
            &genesis,
            "not-the-current-checkpoint",
            config.kdf,
            Arc::new(MemoryProofStore::new())
        ),
        Err(Error::Denied)
    ));
    let archive: Arc<dyn ProofStore> = Arc::new(MemoryProofStore::new());
    let mut restored = AlphaRuntime::restore_from_checkpoint(
        MemoryStore::new(),
        config.metadata().unwrap(),
        b"replacement-password",
        &public,
        &genesis,
        &public.checkpoint_digest().unwrap(),
        config.kdf,
        archive,
    )
    .unwrap();
    assert!(matches!(
        restored.prepare(transfer("human", 1, None), 6000),
        Err(Error::Denied)
    ));
    let pending = restored
        .prepare_recovery("human", &credential, 6000)
        .unwrap();
    restored.approve(&pending.id).unwrap();
    restored.execute(&pending.id, 6001).unwrap();
    let recovered = restored.status().unwrap();
    assert_eq!(recovered.human.recovery_epoch, 1);
    assert_eq!(recovered.human.sequence, before.human.sequence);
    assert_ne!(recovered.human.commitment, before.human.commitment);
    assert_ne!(recovered.human.policy_id, before.human.policy_id);
    assert!(matches!(
        restored.prepare_recovery("human", &credential, 7000),
        Err(Error::Denied)
    ));
    accept(&mut restored, transfer("human", 3, None), 8000);
    let proof = restored.export_proof().unwrap();
    assert_eq!(
        verify_public_proof_pinned(&proof, &pins).unwrap(),
        restored.status().unwrap()
    );
    let mut tampered = proof.clone();
    tampered.events[1].receipt.command = transfer("human", 999, None);
    assert!(verify_public_proof_pinned(&tampered, &pins).is_err());
}
