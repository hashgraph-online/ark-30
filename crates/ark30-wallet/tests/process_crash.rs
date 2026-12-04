//! Real child-process SIGKILL at each wallet durability boundary; not power-loss evidence.
#![cfg(unix)]
mod support;
use ark30_chain::{ChainAdapter, confirm_anchor};
use ark30_keystore::{FileStore, KdfParameters, MemoryStore, PersistStep, SnapshotStore};
use ark30_wallet::{InitialTrust, PendingState, RustCryptoFactory, Wallet};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use support::{NOW, SimulatedChain, block_on, request};

const PASSWORD: &[u8] = b"public process-kill fixture password";
const STEPS: [PersistStep; 5] = [
    PersistStep::BeforeWrite,
    PersistStep::AfterWrite,
    PersistStep::AfterFileSync,
    PersistStep::AfterReplace,
    PersistStep::AfterDirectorySync,
];
struct OwnedDirectory(PathBuf);
impl OwnedDirectory {
    fn new() -> Self {
        let suffix: String = ark30_crypto::random_array::<16>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let path = std::env::temp_dir().join(format!("ark30-wallet-kill-owned-{suffix}"));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&path).unwrap();
        Self(path)
    }
}
impl Drop for OwnedDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove this test's own directory");
    }
}
fn write_private_new(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn actual_process_kill_recovers_complete_wallet_snapshots_at_twenty_boundaries() {
    let binding = support::binding(ark30_core::Profile::Root);
    let source = MemoryStore::new();
    let template = Wallet::create_password(
        source.clone(),
        binding.clone(),
        PASSWORD,
        KdfParameters {
            memory_kib: 32 * 1024,
            iterations: 2,
            lanes: 1,
        },
        InitialTrust::RootBootstrap,
        Arc::new(RustCryptoFactory),
    )
    .unwrap();
    let encrypted = source.read().unwrap().unwrap();
    drop(template);
    for phase in 0..4 {
        for (step_index, step) in STEPS.into_iter().enumerate() {
            let directory = OwnedDirectory::new();
            let path = directory.0.join("wallet.vault");
            let mut store = FileStore::open(&path).unwrap();
            store.commit(None, &encrypted, &mut |_| false).unwrap();
            drop(store);
            write_private_new(
                &directory.0.join("public-wallet-id"),
                &binding.metadata.wallet_id,
            );
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "process_kill_child", "--ignored", "--nocapture"])
                .env("ARK30_TEST_KILL_DIR", &directory.0)
                .env("ARK30_TEST_KILL_PHASE", phase.to_string())
                .env("ARK30_TEST_KILL_STEP", step_index.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let started = Instant::now();
            let marker = directory.0.join("kill-boundary-reached");
            while !marker.exists() {
                if let Some(status) = child.try_wait().unwrap() {
                    let output = child.wait_with_output().unwrap();
                    panic!(
                        "child ended before boundary: {status}; {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                if started.elapsed() > Duration::from_secs(20) {
                    child.kill().unwrap();
                    let output = child.wait_with_output().unwrap();
                    panic!(
                        "child boundary timeout: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            // SIGKILL prevents Rust destructors and handled-failure temporary cleanup.
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(!output.status.success());
            let mut recovered = Wallet::open(
                FileStore::open(&path).unwrap(),
                binding.clone(),
                Arc::new(RustCryptoFactory),
            )
            .unwrap();
            recovered.unlock_password(PASSWORD).unwrap();
            let status = recovered.status().unwrap();
            assert!(status.reconciliation_required);
            let replaced = matches!(
                step,
                PersistStep::AfterReplace | PersistStep::AfterDirectorySync
            );
            assert_eq!(
                status.state.unwrap().current_epoch,
                u64::from(phase == 3 && replaced),
                "phase {phase}/{step:?}"
            );
            let expected_phase = match (phase, replaced) {
                (0, false) | (3, true) => 0,
                (0, true) | (1, false) => 1,
                (1, true) | (2, false) => 2,
                (2, true) | (3, false) => 3,
                _ => unreachable!(),
            };
            let observed_phase = match status.pending {
                None => 0,
                Some(PendingState::Prepared { .. }) => 1,
                Some(PendingState::Signed { .. }) => 2,
                Some(PendingState::Submitted { .. }) => 3,
            };
            assert_eq!(observed_phase, expected_phase, "phase {phase}/{step:?}");
            if matches!(step, PersistStep::AfterWrite | PersistStep::AfterFileSync) {
                assert!(
                    fs::read_dir(&directory.0).unwrap().any(|entry| entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .ends_with(".tmp")),
                    "SIGKILL unexpectedly ran temporary cleanup"
                );
            }
        }
    }
}

#[test]
#[ignore = "parent test explicitly invokes this private child-process driver twenty times"]
fn process_kill_child() {
    let directory = PathBuf::from(
        std::env::var_os("ARK30_TEST_KILL_DIR").expect("parent's owned test directory"),
    );
    assert!(
        directory
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("ark30-wallet-kill-owned-")
    );
    let phase: usize = std::env::var("ARK30_TEST_KILL_PHASE")
        .unwrap()
        .parse()
        .unwrap();
    let step_index: usize = std::env::var("ARK30_TEST_KILL_STEP")
        .unwrap()
        .parse()
        .unwrap();
    let wanted = STEPS[step_index];
    let mut binding = support::binding(ark30_core::Profile::Root);
    binding.metadata.wallet_id = fs::read(directory.join("public-wallet-id"))
        .unwrap()
        .try_into()
        .unwrap();
    let mut wallet = Wallet::open(
        FileStore::open(directory.join("wallet.vault")).unwrap(),
        binding.clone(),
        Arc::new(RustCryptoFactory),
    )
    .unwrap();
    wallet.unlock_password(PASSWORD).unwrap();
    let chain = SimulatedChain::new(binding.chain_scope, wallet.status().unwrap().state.unwrap());
    block_on(wallet.reconcile(&chain)).unwrap();
    let mut fault = |step| {
        if step == wanted {
            write_private_new(
                &directory.join("kill-boundary-reached"),
                b"public test marker",
            );
            loop {
                std::thread::park();
            }
        }
        false
    };
    if phase == 0 {
        wallet.prepare_with_fault(request(), &mut fault).unwrap();
    } else {
        wallet.prepare(request()).unwrap();
        if phase == 1 {
            wallet.sign_prepared_with_fault(NOW, &mut fault).unwrap();
        } else {
            wallet.sign_prepared(NOW).unwrap();
            let verified = wallet.verify_pending(NOW).unwrap();
            let artifact = wallet.authorization_artifact(NOW).unwrap();
            let reference = artifact
                .reference(&verified, "simulated:process-kill-artifact")
                .unwrap();
            chain.put(&reference, artifact.encode().unwrap());
            let plan = block_on(chain.prepare_anchor(&verified, &reference)).unwrap();
            if phase == 2 {
                wallet
                    .record_submission_with_fault(plan, reference, &mut fault)
                    .unwrap();
            } else {
                wallet
                    .record_submission(plan.clone(), reference.clone())
                    .unwrap();
                block_on(chain.anchor_authorization(&verified, &reference, &plan)).unwrap();
                let anchor = block_on(confirm_anchor(&chain, &verified, &reference, &plan))
                    .unwrap()
                    .unwrap();
                wallet
                    .finalize_rotation_with_fault(&anchor, &mut fault)
                    .unwrap();
            }
        }
    }
    panic!("parent-selected persistence boundary was not reached");
}
