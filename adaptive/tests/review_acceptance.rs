#![cfg(feature = "invoice")]
//! Independent acceptance review fixtures. Every store and key is disposable.
//! The recovery model separates visible data from data durable after power loss.
use ark30_adaptive::host::{
    Error, UnixSeconds, checked,
    invoice::{Host, Invoice, OPERATION, Outcome},
    issuer::DurableIssuer,
    sdk::{Anchor, Checkpoint, Config, Issuer, Profile, Proof, Rule, UPGRADE},
};
use ark30_keystore::{Error as StorageError, FileStore, MemoryStore, PersistStep, SnapshotStore};
use std::sync::{Arc, Mutex};

const NOW: UnixSeconds = UnixSeconds(2_000_000_000);
const PASSWORD: &[u8] = b"disposable review fixture";
type Book = Host<MemoryStore, MemoryStore>;
type SimulatedBook = Host<Boundary, MemoryStore>;

#[derive(Default)]
struct SimulatedFiles {
    visible: Option<Vec<u8>>,
    durable: Option<Vec<u8>>,
    fail_after_replace: bool,
}

#[derive(Default, Clone)]
struct Boundary(Arc<Mutex<SimulatedFiles>>);

impl Boundary {
    fn interrupt(&self) {
        self.0.lock().unwrap().fail_after_replace = true;
    }

    fn power_loss(&self) {
        let mut files = self.0.lock().unwrap();
        files.visible = files.durable.clone();
    }
}

impl SnapshotStore for Boundary {
    fn read(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.0.lock().unwrap().visible.clone())
    }

    fn commit(
        &mut self,
        expected: Option<[u8; 64]>,
        bytes: &[u8],
        _: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), StorageError> {
        let mut files = self.0.lock().unwrap();
        if files.visible.as_deref().map(FileStore::record_fingerprint) != expected {
            return Err(StorageError::Conflict);
        }
        files.visible = Some(bytes.to_vec());
        // Model a replacement whose parent directory has not been synced.
        if std::mem::take(&mut files.fail_after_replace) {
            return Err(StorageError::CommitUncertain);
        }
        files.durable = files.visible.clone();
        Ok(())
    }
}

fn enroll(governed: bool) -> (Anchor, Issuer) {
    let mut cfg: Config = serde_json::from_str(
        r#"{
        "protocol":"ARK-30/ADAPTIVE/1","domain":"audit.example","network":"local","identity":"review",
        "version":1,"max_age_seconds":60,"operations":[{"operation":"invoice.approve","profile":"standard"}]
    }"#,
    )
    .unwrap();
    if governed {
        cfg.operations.push(Rule {
            operation: UPGRADE.into(),
            profile: Profile::Root,
            step_up: vec![],
        });
    }
    Issuer::enroll(cfg, vec![]).unwrap()
}

fn terms(id: &str) -> Invoice {
    Invoice {
        tenant: "scope".into(),
        invoice: id.into(),
        revision: 1,
        beneficiary: "supplier".into(),
        currency: "USD".into(),
        amount_minor: 100,
        effect: id.into(),
        profile: Profile::Standard,
    }
}

fn sign(cp: &Checkpoint, id: &str, issuer: &mut Issuer) -> Proof {
    cp.prepare(
        OPERATION,
        &terms(id).action(id).unwrap(),
        None,
        NOW.0,
        Some(issuer),
    )
    .unwrap()
    .0
}

#[test]
fn cli_snapshot_and_issuer_journal_cannot_be_cross_opened() -> anyhow::Result<()> {
    use ark30_keystore::{KdfParameters, Vault, VaultMetadata};
    let (anchor, keys) = enroll(false);
    let metadata = VaultMetadata {
        wallet_id: anchor.enrollment,
        identity: anchor.config.identity.clone(),
        policy_id: anchor.fingerprint()?,
        network: anchor.config.network.clone(),
    };
    let cli = MemoryStore::new();
    Vault::create_password(
        cli.clone(),
        metadata.clone(),
        PASSWORD,
        KdfParameters::default(),
        &keys.snapshot()?,
    )?;
    let before = cli.read()?;
    assert!(DurableIssuer::open(cli.clone(), &anchor, false, PASSWORD).is_err());
    assert_eq!(cli.read()?, before);
    let journal = MemoryStore::new();
    DurableIssuer::create(journal.clone(), &anchor, &keys, false, PASSWORD)?;
    let before = journal.read()?;
    assert!(Vault::open(journal.clone(), &metadata).is_err());
    assert_eq!(journal.read()?, before);
    Ok(())
}

#[test]
fn issuer_reconciled_proof_and_next_keys_survive_a_later_crash() {
    let (anchor, issuer) = enroll(false);
    let store = Boundary::default();
    let mut signer =
        DurableIssuer::create(store.clone(), &anchor, &issuer, false, PASSWORD).unwrap();
    let cp = Checkpoint::install(anchor.clone(), &anchor.fingerprint().unwrap()).unwrap();
    let proof = signer
        .prepare(&cp, "a", OPERATION, b"a", Profile::Standard, NOW)
        .unwrap();
    let cp = cp.verify(&proof, OPERATION, b"a", NOW.0).unwrap();

    // The second issuance promotes the previously staged key and creates its successor.
    store.interrupt();
    assert!(matches!(
        signer.prepare(&cp, "b", OPERATION, b"b", Profile::Standard, NOW),
        Err(Error::CommitUncertain)
    ));
    drop(signer);
    let reopen = || DurableIssuer::open(store.clone(), &anchor, false, PASSWORD);
    let mut signer = reopen().unwrap();
    let released = signer.lookup(&anchor, "b").unwrap().unwrap();
    let cp = cp.verify(&released, OPERATION, b"b", NOW.0).unwrap();
    drop(signer);

    store.power_loss();
    let mut signer = reopen().unwrap();
    let recovered = signer.lookup(&anchor, "b").unwrap();
    let next = signer.prepare(&cp, "c", OPERATION, b"c", Profile::Standard, NOW);
    assert!(recovered.is_some(), "released proof was lost");
    cp.verify(&next.unwrap(), OPERATION, b"c", NOW.0).unwrap();
    assert_eq!(
        serde_json::to_vec(&released).unwrap(),
        serde_json::to_vec(&recovered.unwrap()).unwrap()
    );
}

#[test]
fn interrupted_reseal_never_releases_an_unconfirmed_issuer() {
    let (anchor, issuer) = enroll(false);
    let store = Boundary::default();
    let mut signer =
        DurableIssuer::create(store.clone(), &anchor, &issuer, false, PASSWORD).unwrap();
    let cp = Checkpoint::install(anchor.clone(), &anchor.fingerprint().unwrap()).unwrap();
    store.interrupt();
    assert!(matches!(
        signer.prepare(&cp, "a", OPERATION, b"a", Profile::Standard, NOW),
        Err(Error::CommitUncertain)
    ));
    drop(signer);
    store.interrupt();
    assert!(matches!(
        DurableIssuer::open(store.clone(), &anchor, false, PASSWORD),
        Err(Error::CommitUncertain)
    ));
    store.power_loss();
    let mut signer = DurableIssuer::open(store, &anchor, false, PASSWORD).unwrap();
    assert!(signer.lookup(&anchor, "a").unwrap().is_none());
}

#[test]
fn empty_split_inventory_is_rejected() {
    let (anchor, mut issuer) = enroll(true);
    let mut empty = issuer.separate_root().unwrap();
    let _offline = empty.separate_root().unwrap();
    let store = MemoryStore::new();
    assert!(matches!(
        DurableIssuer::create(store.clone(), &anchor, &empty, false, PASSWORD),
        Err(Error::Rejected)
    ));
    assert_eq!(store.read().unwrap(), None);
}

#[test]
fn suspension_wins_at_decision_then_persists_across_restore() {
    let (anchor, mut issuer) = enroll(false);
    let pin = anchor.fingerprint().unwrap();
    let (witness, view) = (MemoryStore::new(), MemoryStore::new());
    let mut host = Book::install(witness.clone(), view.clone(), "scope", anchor, pin).unwrap();
    for id in ["a", "b"] {
        host.register(terms(id)).unwrap();
    }
    let first = sign(&host.checkpoint().unwrap(), "a", &mut issuer);
    let Outcome::Accepted(receipt) = host.accept("a", "a", &first, || NOW).unwrap() else {
        panic!("first decision was not recorded")
    };
    let pending = sign(&host.checkpoint().unwrap(), "b", &mut issuer);
    let mut operator = Book::open(witness.clone(), view, "scope", pin).unwrap();
    let mut calls = 0;
    let result = host.accept("b", "b", &pending, || {
        calls += 1;
        if calls == 2 {
            operator.suspend().unwrap();
        }
        NOW
    });
    assert_eq!(result, Err(Error::StaleCheckpoint));
    let position = Book::inspect(&witness, "scope", pin).unwrap();
    let mut host = Book::restore(witness, MemoryStore::new(), "scope", pin, &position).unwrap();
    assert_eq!(host.checkpoint().unwrap().sequence(), 1);
    assert_eq!(
        host.accept("b", "b", &pending, || NOW),
        Err(Error::Suspended)
    );
    assert_eq!(
        host.accept("a", "a", &first, || panic!()),
        Ok(Outcome::AlreadyAccepted(receipt))
    );
    assert_eq!(host.lookup("b").unwrap(), None);
}

#[test]
fn decision_time_and_receipts_survive_an_upgrade_and_restore() {
    let (anchor, mut issuer) = enroll(true);
    let mut cfg = anchor.config.clone();
    cfg.version += 1;
    let (successor, mut successor_issuer) = Issuer::enroll(cfg, vec![]).unwrap();
    let pin = anchor.fingerprint().unwrap();
    let next_pin = successor.fingerprint().unwrap();
    let witness = MemoryStore::new();
    let mut host =
        Book::install(witness.clone(), MemoryStore::new(), "scope", anchor, pin).unwrap();
    for id in ["a", "b"] {
        host.register(terms(id)).unwrap();
    }
    let first = sign(&host.checkpoint().unwrap(), "a", &mut issuer);
    let Outcome::Accepted(receipt) = host
        .accept("a", "a", &first, || UnixSeconds(NOW.0 + 20))
        .unwrap()
    else {
        panic!("missing first decision")
    };
    let upgrade = host
        .checkpoint()
        .unwrap()
        .prepare(UPGRADE, &next_pin, None, NOW.0, Some(&mut issuer))
        .unwrap()
        .0;
    assert_eq!(
        host.upgrade(&upgrade, successor.clone(), next_pin, || UnixSeconds(
            NOW.0 + 19
        )),
        Err(Error::Rejected)
    );
    host.upgrade(&upgrade, successor, next_pin, || UnixSeconds(NOW.0 + 30))
        .unwrap();
    drop(host);
    let position = Book::inspect(&witness, "scope", pin).unwrap();
    let mut host =
        Book::restore(witness.clone(), MemoryStore::new(), "scope", pin, &position).unwrap();
    assert_eq!(host.checkpoint().unwrap().sequence(), 2);
    assert_eq!(
        host.checkpoint()
            .unwrap()
            .head(Profile::Standard)
            .unwrap()
            .epoch,
        0
    );
    let pending = sign(&host.checkpoint().unwrap(), "b", &mut successor_issuer);
    // Both decisions fall within the proof interval. Only the latter preserves time order.
    assert_eq!(
        host.accept("b", "b", &pending, || UnixSeconds(NOW.0 + 29)),
        Err(Error::Rejected)
    );
    assert_eq!(Book::inspect(&witness, "scope", pin).unwrap(), position);
    assert!(matches!(
        host.accept("b", "b", &pending, || UnixSeconds(NOW.0 + 30)),
        Ok(Outcome::Accepted(_))
    ));
    assert_eq!(host.checkpoint().unwrap().sequence(), 3);
    assert_eq!(
        host.checkpoint()
            .unwrap()
            .head(Profile::Standard)
            .unwrap()
            .epoch,
        1
    );
    assert_eq!(
        host.accept("a", "a", &first, || panic!()),
        Ok(Outcome::AlreadyAccepted(receipt))
    );
}

#[test]
fn recovered_witness_remains_current_after_second_crash() {
    let (anchor, mut issuer) = enroll(false);
    let pin = anchor.fingerprint().unwrap();
    let (witness, view) = (Boundary::default(), MemoryStore::new());
    let mut host =
        SimulatedBook::install(witness.clone(), view.clone(), "scope", anchor, pin).unwrap();
    host.register(terms("a")).unwrap();
    let proof = sign(&host.checkpoint().unwrap(), "a", &mut issuer);
    witness.interrupt();
    assert_eq!(
        host.accept("a", "a", &proof, || NOW),
        Err(Error::CommitUncertain)
    );
    drop(host);
    let position = SimulatedBook::inspect(&witness, "scope", pin).unwrap();
    let host =
        SimulatedBook::restore(witness.clone(), view.clone(), "scope", pin, &position).unwrap();
    let receipt = host.lookup("a").unwrap().unwrap();
    drop(host);
    witness.power_loss();
    let current = SimulatedBook::inspect(&witness, "scope", pin).unwrap();
    assert_eq!(position, current, "visible approval vanished from witness");
    let mut host = SimulatedBook::open(witness, view, "scope", pin).unwrap();
    assert_eq!(
        host.accept("a", "a", &proof, || panic!()),
        Ok(Outcome::AlreadyAccepted(receipt))
    );
}

#[test]
fn two_epoch_old_issuer_is_stopped() {
    let (anchor, mut issuer) = enroll(false);
    let mut cp = Checkpoint::install(anchor.clone(), &anchor.fingerprint().unwrap()).unwrap();
    let store = MemoryStore::new();
    let mut signer =
        DurableIssuer::create(store.clone(), &anchor, &issuer, false, PASSWORD).unwrap();
    let before = store.read().unwrap();
    for _ in 0..2 {
        let proof = cp
            .prepare(OPERATION, b"x", None, NOW.0, Some(&mut issuer))
            .unwrap()
            .0;
        cp = cp.verify(&proof, OPERATION, b"x", NOW.0).unwrap();
    }
    assert!(matches!(
        signer.prepare(&cp, "z", OPERATION, b"z", Profile::Standard, NOW),
        Err(Error::RecoveryRequired)
    ));
    assert_eq!(before, store.read().unwrap());
}

#[test]
fn fixed_pq_only_checkpoint_cannot_advance_without_any_head_change() {
    let (anchor, _) = enroll(false);
    let cp = Checkpoint::install(anchor.clone(), &anchor.fingerprint().unwrap()).unwrap();
    let mut synthetic = serde_json::to_value(&cp).unwrap();
    synthetic["sequence"] = 1u64.into();
    let cp: Checkpoint = serde_json::from_value(synthetic).unwrap();
    assert!(checked::validate(&cp).is_err());
}

#[test]
fn recovered_book_requires_history_and_the_independent_genesis() {
    let (anchor, mut issuer) = enroll(false);
    let pin = anchor.fingerprint().unwrap();
    let witness = MemoryStore::new();
    let mut host =
        Book::install(witness.clone(), MemoryStore::new(), "scope", anchor, pin).unwrap();
    host.register(terms("a")).unwrap();
    let synthetic = || -> serde_json::Value {
        serde_json::from_slice(&witness.read().unwrap().unwrap()).unwrap()
    };
    let refuses = |doc: serde_json::Value| {
        let mut store = MemoryStore::new();
        store
            .commit(None, &serde_json::to_vec(&doc).unwrap(), &mut |_| false)
            .unwrap();
        matches!(
            Book::inspect(&store, "scope", pin),
            Err(Error::RecoveryRequired)
        )
    };
    let mut unrelated = synthetic();
    let (other, _) = enroll(false);
    let other_pin = other.fingerprint().unwrap();
    unrelated["checkpoint"] =
        serde_json::to_value(Checkpoint::install(other, &other_pin).unwrap()).unwrap();
    let proof = sign(&host.checkpoint().unwrap(), "a", &mut issuer);
    host.accept("a", "a", &proof, || NOW).unwrap();
    let mut lost = synthetic();
    lost["entries"][0]["approval"] = serde_json::Value::Null;
    let mut wrong = synthetic();
    wrong["entries"][0]["approval"]["policy"] = 99u64.into();
    let mut wrong_digest = synthetic();
    wrong_digest["entries"][0]["approval"]["checkpoint"] = "00".repeat(64).into();
    let rejected = [unrelated, lost, wrong, wrong_digest].map(refuses);
    assert_eq!(
        rejected, [true; 4],
        "unrelated checkpoint, missing decision, wrong policy, wrong successor"
    );
}

#[test]
fn approved_upgrade_cannot_drop_a_signer_on_an_outstanding_exact_step_up() {
    let mut cfg: Config = serde_json::from_str(
        r#"{
        "protocol":"ARK-30/ADAPTIVE/1","domain":"audit.example","network":"local","identity":"review",
        "version":1,"max_age_seconds":60,"classical_algorithm":"ed25519",
        "account_requirements":[{"profile":"hybrid-standard","require":["ed25519","ecdsa-secp256k1"]}],
        "operation_accounts":{"audit":"ecdsa-secp256k1"},
        "operations":[{"operation":"invoice.approve","profile":"classical","step_up":["hybrid-standard"]},
                      {"operation":"audit","profile":"classical"},
                      {"operation":"policy.upgrade","profile":"root"}]
    }"#,
    )
    .unwrap();
    // Fixed public test points. Only the independently generated Root signs this transition.
    let ed =
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    let ec =
        hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
    let (anchor, mut issuer) =
        Issuer::enroll_accounts(cfg.clone(), ed.clone(), ec.clone()).unwrap();
    let pin = anchor.fingerprint().unwrap();
    let mut host =
        Book::install(MemoryStore::new(), MemoryStore::new(), "scope", anchor, pin).unwrap();
    let invoice = Invoice {
        profile: Profile::HybridStandard,
        ..terms("a")
    };
    host.register(invoice.clone()).unwrap();
    let before = host.checkpoint().unwrap();
    assert_eq!(
        before
            .anchor()
            .config
            .accounts_for(OPERATION, invoice.profile)
            .len(),
        2
    );
    cfg.version += 1;
    cfg.account_requirements.clear();
    let (new, _) = Issuer::enroll_accounts(cfg, ed, ec).unwrap();
    let next_pin = new.fingerprint().unwrap();
    let proof = before
        .prepare(UPGRADE, &next_pin, None, NOW.0, Some(&mut issuer))
        .unwrap()
        .0;
    // The SDK permits this change to an optional route. The host has a live invoice
    // requiring both wallets and must keep its stronger transaction-specific floor.
    before
        .upgrade(&proof, new.clone(), &next_pin, NOW.0)
        .unwrap();
    let review = host.preflight_upgrade(&new, next_pin).unwrap();
    assert_eq!(review.blockers.len(), 1);
    assert_eq!(review.blockers[0].invoice, invoice);
    assert_eq!(review.blockers[0].required.len(), 2);
    assert_eq!(review.blockers[0].proposed.as_ref().unwrap().len(), 1);
    assert_eq!(
        host.upgrade(&proof, new, next_pin, || NOW),
        Err(Error::UpgradeBlocked)
    );
    assert_eq!(host.position().unwrap(), review.position);
    assert_eq!(
        host.checkpoint().unwrap().anchor().fingerprint().unwrap(),
        pin
    );
}
