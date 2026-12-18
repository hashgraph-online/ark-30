#![cfg(feature = "invoice")]
//! Production acceptance drill using the published verifier and real signatures.
use ark30_adaptive::host::{
    Error, UnixSeconds, checked,
    invoice::{Host, Invoice, OPERATION, Outcome},
    issuer::DurableIssuer,
    sdk::{Anchor, Checkpoint, Classical, Config, Issuer, Profile, Proof, UPGRADE},
    signing::{Lifecycle, SigningPlan, deployment, policy_changes},
};
use ark30_keystore::{MemoryStore, PersistStep, SnapshotStore};
mod support;
use std::sync::{Arc, Barrier};
use support::Wallet;

const NOW: UnixSeconds = UnixSeconds(1800000000);
type Book = Host<MemoryStore, MemoryStore>;
fn terms() -> Invoice {
    Invoice {
        tenant: "north".into(),
        invoice: "1042".into(),
        revision: 1,
        beneficiary: "v7".into(),
        currency: "EUR".into(),
        amount_minor: 7500,
        effect: "approve".into(),
        profile: Profile::Standard,
    }
}
fn enrollment() -> (Anchor, Issuer) {
    let cfg: Config = serde_json::from_str(
        r#"{
        "protocol":"ARK-30/ADAPTIVE/1","domain":"billing.example","network":"local",
        "identity":"ap","version":1,"max_age_seconds":60,
        "operations":[{"operation":"invoice.approve","profile":"standard","step_up":["protected"]}]
    }"#,
    )
    .unwrap();
    Issuer::enroll(cfg, vec![]).unwrap()
}
fn setup() -> (Book, Issuer, MemoryStore, MemoryStore) {
    let (a, i) = enrollment();
    let pin = a.fingerprint().unwrap();
    let (w, v) = (MemoryStore::new(), MemoryStore::new());
    let mut h = Host::install(w.clone(), v.clone(), "north", a, pin).unwrap();
    h.register(terms()).unwrap();
    (h, i, w, v)
}
fn prepare(cp: &Checkpoint, issuer: &mut Issuer, request: &str) -> Proof {
    cp.prepare(
        OPERATION,
        &terms().action(request).unwrap(),
        None,
        NOW.0,
        Some(issuer),
    )
    .unwrap()
    .0
}

#[test]
fn revised_terms_invalidate_pending_proofs_and_evidence_requires_a_trusted_receipt() {
    use ark30_adaptive::host::invoice::Evidence;
    let (mut h, mut issuer, _, _) = setup();
    let cp = h.checkpoint().unwrap();
    let old = prepare(&cp, &mut issuer, "old");
    let revised = Invoice {
        revision: 2,
        amount_minor: 8000,
        ..terms()
    };
    h.revise(1, revised.clone()).unwrap();
    assert_eq!(
        h.accept("approve", "old", &old, || NOW),
        Err(Error::Rejected)
    );
    let p = cp
        .prepare(
            OPERATION,
            &revised.action("new").unwrap(),
            None,
            NOW.0,
            Some(&mut issuer),
        )
        .unwrap()
        .0;
    h.accept("approve", "new", &p, || NOW).unwrap();
    let mut receipt = h.lookup("new").unwrap().unwrap();
    let evidence = Evidence::export(revised.clone(), cp, p, receipt.clone()).unwrap();
    assert_eq!(
        Evidence::verify_bytes(&evidence, &receipt).unwrap(),
        revised
    );
    let mut doc: serde_json::Value = serde_json::from_slice(&evidence).unwrap();
    doc["invoice"]["amount_minor"] = 8001.into();
    assert!(Evidence::verify_bytes(&serde_json::to_vec(&doc).unwrap(), &receipt).is_err());
    receipt.predecessor[0] ^= 1;
    assert!(Evidence::verify_bytes(&evidence, &receipt).is_err());
}

#[test]
fn bounded_proofs_reject_wrong_sizes_and_cross_version_input() {
    let (h, mut issuer, _, _) = setup();
    let state = h.checkpoint().unwrap();
    let bytes = vec![1; ark30_adaptive::MAX_PAYLOAD];
    let (mut proof, _) = state
        .prepare(OPERATION, &bytes, None, NOW.0, Some(&mut issuer))
        .unwrap();
    let encode = |p: &Proof| serde_json::to_vec(p).unwrap();
    checked::proof(&encode(&proof)).unwrap();
    proof.payload.push(1);
    assert!(checked::proof(&encode(&proof)).is_err());
    proof.payload.pop();
    proof.pq.as_mut().unwrap().signatures.pop();
    assert!(checked::proof(&encode(&proof)).is_err());
    let mut proof = prepare(&state, &mut issuer, "r");
    proof.protocol = "ARK-30/2".into();
    assert!(checked::proof(&encode(&proof)).is_err());
    assert_eq!(h.checkpoint().unwrap().sequence(), 0);
}

#[test]
fn split_offline_root_and_online_custody_use_disjoint_journals() {
    let key = Wallet::generate_ed25519();
    let cfg: Config = serde_json::from_str(include_str!("../config/example.json")).unwrap();
    let (anchor, mut issuer) = Issuer::enroll(cfg.clone(), key.public()).unwrap();
    let cp = Checkpoint::install(anchor.clone(), &anchor.fingerprint().unwrap()).unwrap();
    assert!(matches!(
        DurableIssuer::create(MemoryStore::new(), &anchor, &issuer, false, b"online"),
        Err(Error::Rejected)
    ));
    let mut empty = issuer.separate_root().unwrap();
    let root = empty.separate_root().unwrap();
    assert!(matches!(
        DurableIssuer::create(MemoryStore::new(), &anchor, &empty, false, b"online"),
        Err(Error::Rejected)
    ));
    let mut online =
        DurableIssuer::create(MemoryStore::new(), &anchor, &issuer, false, b"online").unwrap();
    let offline = MemoryStore::new();
    let mut signer =
        DurableIssuer::create(offline.clone(), &anchor, &root, true, b"offline").unwrap();
    let successor = Issuer::enroll(
        Config {
            version: cfg.version + 1,
            ..cfg
        },
        key.public(),
    )
    .unwrap()
    .0;
    let pin = successor.fingerprint().unwrap();
    assert!(matches!(
        online.prepare(&cp, "r", UPGRADE, &pin, Profile::Root, NOW),
        Err(Error::Rejected)
    ));
    assert!(matches!(
        signer.prepare(&cp, "r", OPERATION, b"x", Profile::HybridStandard, NOW),
        Err(Error::Rejected)
    ));
    let proof = signer
        .prepare(&cp, "r", UPGRADE, &pin, Profile::Root, NOW)
        .unwrap();
    drop(signer);
    let mut signer = DurableIssuer::open(offline, &anchor, true, b"offline").unwrap();
    let retry = signer.lookup(&anchor, "r").unwrap().unwrap();
    assert_eq!(retry.nonce, proof.nonce);
    cp.upgrade(&retry, successor, &pin, NOW.0).unwrap();
}

#[test]
fn canonical_fields_and_transaction_floor() {
    let (mut h, mut i, _, _) = setup();
    let cp = h.checkpoint().unwrap();
    let payload = terms().action("r").unwrap();
    assert_eq!(
        hex::encode(&payload),
        "484f4c2d41524b2d33302f494e564f4943452f763100056e6f727468043130343200000000000000010276374555520000000000001d4c07617070726f76650172"
    );
    let proof = prepare(&cp, &mut i, "r");
    for invoice in [
        Invoice {
            amount_minor: 7501,
            ..terms()
        },
        Invoice {
            revision: 2,
            ..terms()
        },
        Invoice {
            tenant: "south".into(),
            ..terms()
        },
        Invoice {
            beneficiary: "v8".into(),
            ..terms()
        },
        Invoice {
            currency: "USD".into(),
            ..terms()
        },
        Invoice {
            invoice: "1043".into(),
            ..terms()
        },
        Invoice {
            effect: "other".into(),
            ..terms()
        },
    ] {
        assert!(
            cp.verify(&proof, OPERATION, &invoice.action("r").unwrap(), NOW.0)
                .is_err()
        );
    }
    for _ in 0..2 {
        cp.verify(&proof, OPERATION, &payload, NOW.0).unwrap();
    }
    assert_eq!(h.checkpoint().unwrap().sequence(), 0);
    let stronger = Invoice {
        profile: Profile::Protected,
        invoice: "1043".into(),
        effect: "strong".into(),
        ..terms()
    };
    h.register(stronger.clone()).unwrap();
    let payload = stronger.action("r2").unwrap();
    let (weak, _) = cp
        .prepare(OPERATION, &payload, None, NOW.0, Some(&mut i))
        .unwrap();
    cp.verify(&weak, OPERATION, &payload, NOW.0).unwrap();
    assert_eq!(
        h.accept("strong", "r2", &weak, || NOW),
        Err(Error::Rejected)
    );
    assert!(h.lookup("r2").unwrap().is_none());
    assert_eq!(h.register(terms()), Err(Error::Conflict));
    assert!(
        Invoice {
            currency: "eur".into(),
            ..terms()
        }
        .action("r")
        .is_err()
    );
    assert!(terms().action(&"x".repeat(65)).is_err());
}

#[test]
fn expired_queue_retries_and_suspension() {
    let (mut h, mut i, _, _) = setup();
    let cp = h.checkpoint().unwrap();
    let proof = prepare(&cp, &mut i, "r");
    let mut times = [NOW, UnixSeconds(proof.expires_at)].into_iter();
    assert_eq!(
        h.accept("approve", "r", &proof, || times.next().unwrap()),
        Err(Error::Expired)
    );
    let mut times = [UnixSeconds(NOW.0 + 1), NOW].into_iter();
    assert_eq!(
        h.accept("approve", "r", &proof, || times.next().unwrap()),
        Err(Error::Rejected)
    );
    let Outcome::Accepted(receipt) = h
        .accept("approve", "r", &proof, || UnixSeconds(proof.expires_at - 1))
        .unwrap()
    else {
        panic!()
    };
    let next = h.checkpoint().unwrap();
    assert_eq!(next.sequence(), 1);
    assert_eq!(next.head(Profile::Standard).unwrap().epoch, 1);
    assert_eq!(
        next.head(Profile::Protected).unwrap(),
        cp.head(Profile::Protected).unwrap()
    );
    let repeat = prepare(&next, &mut i, "new");
    assert_eq!(
        h.accept("approve", "new", &repeat, || NOW),
        Err(Error::Conflict)
    );
    assert_eq!(
        h.accept("approve", "r", &repeat, || NOW),
        Err(Error::Conflict)
    );
    h.suspend().unwrap();
    assert_eq!(
        h.accept("approve", "new", &repeat, || NOW),
        Err(Error::Suspended)
    );
    assert_eq!(
        h.accept("approve", "r", &proof, || panic!()),
        Ok(Outcome::AlreadyAccepted(receipt))
    );
}

#[test]
fn same_generation_races_reconcile_to_one_effect() {
    for competitor in ["r", "other"] {
        let (h, mut i, w, v) = setup();
        let cp = h.checkpoint().unwrap();
        let pin = cp.anchor().fingerprint().unwrap();
        let proof = prepare(&cp, &mut i, "r");
        let other = if competitor == "r" {
            proof.clone()
        } else {
            prepare(&cp, &mut i, "other")
        };
        let guard = Arc::new(Barrier::new(2));
        let threads = [("r", proof), (competitor, other)].map(|(id, p)| {
            let mut host = Book::open(w.clone(), v.clone(), "north", pin).unwrap();
            let guard = guard.clone();
            std::thread::spawn(move || {
                let mut first = true;
                host.accept("approve", id, &p, || {
                    if first {
                        guard.wait();
                        first = false;
                    }
                    NOW
                })
            })
        });
        let results = threads.map(|t| t.join().unwrap());
        assert_eq!(
            results
                .iter()
                .filter(|x| matches!(x, Ok(Outcome::Accepted(_))))
                .count(),
            1
        );
        assert!(results.contains(&Err(Error::StaleCheckpoint)));
        assert_eq!(h.checkpoint().unwrap().sequence(), 1);
        assert_ne!(
            h.lookup("r").unwrap().is_some(),
            h.lookup("other").unwrap().is_some()
        );
    }
}

#[test]
fn stale_backup_and_malformed_heads_stop_writes() {
    let (mut h, mut i, w, v) = setup();
    let cp = h.checkpoint().unwrap();
    let pin = cp.anchor().fingerprint().unwrap();
    assert!(matches!(
        Book::install(w.clone(), v.clone(), "north", cp.anchor().clone(), pin),
        Err(Error::Conflict)
    ));
    let old = Book::inspect(&w, "north", pin).unwrap();
    let mut backup = MemoryStore::new();
    backup
        .commit(None, &v.read().unwrap().unwrap(), &mut |_| false)
        .unwrap();
    let proof = prepare(&cp, &mut i, "r");
    h.accept("approve", "r", &proof, || NOW).unwrap();
    assert!(matches!(
        Book::open(w.clone(), backup.clone(), "north", pin),
        Err(Error::RecoveryRequired)
    ));
    assert!(matches!(
        Book::restore(w.clone(), backup.clone(), "north", pin, &old),
        Err(Error::RecoveryRequired)
    ));
    let latest = Book::inspect(&w, "north", pin).unwrap();
    let restored = Book::restore(w, backup, "north", pin, &latest).unwrap();
    assert_eq!(restored.lookup("r").unwrap(), h.lookup("r").unwrap());
    assert_eq!(restored.checkpoint().unwrap().sequence(), 1);
    for idx in 0..5 {
        let mut doc = serde_json::to_value(&cp).unwrap();
        match idx {
            0 => doc["heads"][0]["epoch"] = 1.into(),
            1 => doc["heads"][0]["commitment"] = "00".repeat(64).into(),
            2 => doc["heads"].as_array_mut().unwrap().reverse(),
            3 => doc["sequence"] = 1.into(),
            _ => doc["heads"] = serde_json::json!([]),
        }
        assert!(checked::validate(&serde_json::from_value(doc).unwrap()).is_err());
    }
}

#[derive(Clone)]
struct Failing(MemoryStore, Arc<std::sync::Mutex<Option<PersistStep>>>);
impl SnapshotStore for Failing {
    fn read(&self) -> Result<Option<Vec<u8>>, ark30_keystore::Error> {
        self.0.read()
    }
    fn commit(
        &mut self,
        prior: Option<[u8; 64]>,
        data: &[u8],
        _: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), ark30_keystore::Error> {
        let at = self.1.lock().unwrap().take();
        self.0.commit(prior, data, &mut |step| Some(step) == at)
    }
}

#[test]
fn encrypted_issuer_reconciles_a_lost_commit_and_promotes_on_restart() {
    let (a, i) = enrollment();
    let cp = Checkpoint::install(a.clone(), &a.fingerprint().unwrap()).unwrap();
    let s = Failing(MemoryStore::new(), Arc::default());
    let pw = b"test-only-passphrase";
    let payload = terms().action("r").unwrap();
    let mut signer = DurableIssuer::create(s.clone(), &a, &i, false, pw).unwrap();
    *s.1.lock().unwrap() = Some(PersistStep::AfterFileSync);
    assert!(matches!(
        signer.prepare(&cp, "r", OPERATION, &payload, Profile::Standard, NOW),
        Err(Error::Storage)
    ));
    let mut signer = DurableIssuer::open(s.clone(), &a, false, pw).unwrap();
    assert!(signer.lookup(&a, "r").unwrap().is_none());
    *s.1.lock().unwrap() = Some(PersistStep::AfterReplace);
    assert!(matches!(
        signer.prepare(&cp, "r", OPERATION, &payload, Profile::Standard, NOW),
        Err(Error::CommitUncertain)
    ));
    let mut signer = DurableIssuer::open(s.clone(), &a, false, pw).unwrap();
    let saved = signer.lookup(&a, "r").unwrap().unwrap();
    let retry = signer
        .prepare(&cp, "r", OPERATION, &payload, Profile::Standard, NOW)
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&saved).unwrap(),
        serde_json::to_vec(&retry).unwrap()
    );
    assert!(matches!(
        signer.prepare(&cp, "other", OPERATION, &payload, Profile::Standard, NOW),
        Err(Error::Busy)
    ));
    let cp = cp.verify(&retry, OPERATION, &payload, NOW.0).unwrap();
    let p2 = signer
        .prepare(
            &cp,
            "r2",
            OPERATION,
            &terms().action("r2").unwrap(),
            Profile::Standard,
            NOW,
        )
        .unwrap();
    drop(signer);
    let mut reopened = DurableIssuer::open(s, &a, false, pw).unwrap();
    assert_eq!(reopened.lookup(&a, "r2").unwrap().unwrap().nonce, p2.nonce);
    cp.verify(&p2, OPERATION, &terms().action("r2").unwrap(), NOW.0)
        .unwrap();
}

// A process can observe a rename that would disappear on the next power loss.
#[derive(Clone, Default)]
struct PowerStore(Arc<std::sync::Mutex<PowerState>>);

#[derive(Default)]
struct PowerState {
    visible: Option<Vec<u8>>,
    durable: Option<Vec<u8>>,
    interrupt: bool,
}

impl PowerStore {
    fn interrupt(&self) {
        self.0.lock().unwrap().interrupt = true;
    }
    fn power_loss(&self) {
        let mut s = self.0.lock().unwrap();
        s.visible = s.durable.clone();
    }
}
impl SnapshotStore for PowerStore {
    fn read(&self) -> Result<Option<Vec<u8>>, ark30_keystore::Error> {
        Ok(self.0.lock().unwrap().visible.clone())
    }
    fn commit(
        &mut self,
        prior: Option<[u8; 64]>,
        data: &[u8],
        _: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), ark30_keystore::Error> {
        let mut s = self.0.lock().unwrap();
        if s.visible
            .as_deref()
            .map(ark30_keystore::FileStore::record_fingerprint)
            != prior
        {
            return Err(ark30_keystore::Error::Conflict);
        }
        s.visible = Some(data.to_vec());
        if std::mem::take(&mut s.interrupt) {
            return Err(ark30_keystore::Error::CommitUncertain);
        }
        s.durable = s.visible.clone();
        Ok(())
    }
}

#[test]
fn visible_replacements_require_durability_before_releasing_proof_or_receipt() {
    type HostStore = Host<PowerStore, MemoryStore>;
    let (a, i) = enrollment();
    let pin = a.fingerprint().unwrap();
    let (s, w, v) = (
        PowerStore::default(),
        PowerStore::default(),
        MemoryStore::new(),
    );
    let mut host = HostStore::install(w.clone(), v.clone(), "north", a.clone(), pin).unwrap();
    host.register(terms()).unwrap();
    let mut issuer = DurableIssuer::create(s.clone(), &a, &i, false, b"test").unwrap();
    let cp = host.checkpoint().unwrap();
    let payload = terms().action("r").unwrap();
    let proof = issuer
        .prepare(&cp, "r", OPERATION, &payload, Profile::Standard, NOW)
        .unwrap();
    w.interrupt();
    assert_eq!(
        host.accept("approve", "r", &proof, || NOW),
        Err(Error::CommitUncertain)
    );
    let position = HostStore::inspect(&w, "north", pin).unwrap();
    let restore = || HostStore::restore(w.clone(), v.clone(), "north", pin, &position);
    w.interrupt();
    assert!(matches!(restore(), Err(Error::CommitUncertain)));
    let recovered = restore().unwrap();
    w.power_loss();
    assert!(recovered.lookup("r").unwrap().is_some());
    let cp = recovered.checkpoint().unwrap();
    s.interrupt();
    assert!(matches!(
        issuer.prepare(&cp, "promote", OPERATION, &payload, Profile::Standard, NOW),
        Err(Error::CommitUncertain)
    ));
    let open = || DurableIssuer::open(s.clone(), &a, false, b"test");
    s.interrupt();
    assert!(matches!(open(), Err(Error::CommitUncertain)));
    let released = open().unwrap().lookup(&a, "promote").unwrap().unwrap();
    s.power_loss();
    let mut after = open().unwrap();
    assert_eq!(
        after.lookup(&a, "promote").unwrap().unwrap().nonce,
        released.nonce
    );
    let cp = cp.verify(&released, OPERATION, &payload, NOW.0).unwrap();
    let next = after
        .prepare(&cp, "next", OPERATION, &payload, Profile::Standard, NOW)
        .unwrap();
    cp.verify(&next, OPERATION, &payload, NOW.0).unwrap();
}

#[test]
fn dual_and_additional_only_wallets_check_every_slot() {
    let cfg: Config = serde_json::from_str(include_str!("../config/two-wallets.json")).unwrap();
    let ec = Wallet::generate_ecdsa();
    let ed = Wallet::generate_ed25519();
    let (anchor, mut i) = Issuer::enroll_accounts(cfg, ec.public(), ed.public()).unwrap();
    let cp = Checkpoint::install(anchor.clone(), &anchor.fingerprint().unwrap()).unwrap();
    for (op, reverse) in [
        (OPERATION, false),
        ("beneficiary.change", false),
        ("beneficiary.change", true),
    ] {
        let (proof, msg) = cp.prepare(op, b"terms", None, NOW.0, Some(&mut i)).unwrap();
        let profile = proof.profile;
        let mut plan = SigningPlan::new(&cp, proof, op, b"terms", profile, NOW).unwrap();
        assert_eq!(plan.message(), msg);
        assert!(matches!(plan.complete(NOW), Err(Error::AwaitingSignature)));
        assert!(
            plan.attach(Classical::Ed25519, &ec.sign(&msg), NOW)
                .is_err()
        );
        let mut slots = plan.slots().to_vec();
        if reverse {
            slots.reverse();
        }
        assert_eq!(slots.len(), if op == OPERATION { 1 } else { 2 });
        for slot in slots {
            let key = if slot.algorithm == Classical::Ed25519 {
                &ed
            } else {
                &ec
            };
            let sig = key.sign(plan.message());
            plan.attach(slot.algorithm, &sig, NOW).unwrap();
            assert!(plan.attach(slot.algorithm, &sig, NOW).is_err());
        }
        plan.complete(NOW).unwrap();
        assert!(matches!(plan.complete(plan.expiry()), Err(Error::Expired)));
    }
}

#[test]
fn governance_retains_approved_effect_and_checks_independent_pin() {
    let key = Wallet::generate_ed25519();
    let enroll = |config: &str| {
        Issuer::enroll(serde_json::from_str(config).unwrap(), key.public())
            .unwrap()
            .0
    };
    let first = enroll(include_str!("../config/starter.json"));
    let second = enroll(include_str!("../config/example.json"));
    let pin = first.fingerprint().unwrap();
    deployment(&first, &pin, Lifecycle::Governed, "retire-1").unwrap();
    assert!(deployment(&first, &pin, Lifecycle::Fixed, "retire-1").is_err());
    assert!(
        policy_changes(&first, &second)
            .unwrap()
            .iter()
            .any(|c| c.field == "config.operations")
    );
    let mut h = Book::install(MemoryStore::new(), MemoryStore::new(), "north", first, pin).unwrap();
    let inv = Invoice {
        profile: Profile::Classical,
        ..terms()
    };
    h.register(inv.clone()).unwrap();
    let sign = |cp: Checkpoint, op: &str, payload: &[u8]| {
        let (mut p, msg) = cp.prepare(op, payload, None, NOW.0, None).unwrap();
        p.account_signature = key.sign(&msg);
        p
    };
    let p = sign(
        h.checkpoint().unwrap(),
        OPERATION,
        &inv.action("r").unwrap(),
    );
    h.accept("approve", "r", &p, || NOW).unwrap();
    let next = second.fingerprint().unwrap();
    let upgrade = sign(h.checkpoint().unwrap(), UPGRADE, &next);
    assert!(h.upgrade(&upgrade, second.clone(), pin, || NOW).is_err());
    h.upgrade(&upgrade, second, next, || NOW).unwrap();
    assert_eq!(h.checkpoint().unwrap().sequence(), 2);
    assert!(matches!(
        h.accept("approve", "r", &p, || NOW),
        Ok(Outcome::AlreadyAccepted(_))
    ));
}
