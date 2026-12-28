#![cfg(feature = "app")]
//! Public API conformance for the application host, with no CLI dependency.
use ark30_adaptive::{
    Anchor, Checkpoint, Classical, Config, Issuer, PROTOCOL, Profile, Proof, Rule, UPGRADE,
    app::*,
    checked,
    host::{Invoice, MemoryStore},
};
use ed25519_dalek::{Signer, SigningKey};
use std::sync::Barrier;

#[cfg(feature = "sqlite")]
#[path = "application/sqlite.rs"]
mod sqlite;

const TENANT: &str = "north";
const NOW: UnixSeconds = UnixSeconds(2000);
fn key() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}
fn actor(principal: &str, role: Role) -> Actor {
    Actor {
        tenant: TENANT.into(),
        principal: principal.into(),
        role,
    }
}
fn proposer() -> Actor {
    actor("agent", Role::Proposer)
}
fn approver() -> Actor {
    actor("maintainer", Role::Approver)
}
fn ops() -> Actor {
    actor("ops", Role::Operator)
}
fn auditor() -> Actor {
    actor("read", Role::Auditor)
}
fn governor() -> Actor {
    actor("admin", Role::Governor)
}
fn worker() -> Actor {
    actor("delivery", Role::Worker)
}
fn specs() -> Vec<ActionSpec> {
    vec![ActionSpec::invoice(), ActionSpec::preview()]
}
fn policy() -> Config {
    Config {
        protocol: PROTOCOL.into(),
        domain: "preview.example".into(),
        network: "local".into(),
        identity: "id-7".into(),
        version: 1,
        classical_algorithm: Some(Classical::Ed25519),
        account_requirements: vec![],
        operation_accounts: Default::default(),
        max_age_seconds: 60,
        operations: ["invoice.approve", "preview.queue", UPGRADE]
            .into_iter()
            .map(|op| Rule {
                operation: op.into(),
                profile: Profile::Classical,
                step_up: vec![],
            })
            .collect(),
    }
}
fn enroll(cfg: Config) -> (Anchor, Digest) {
    let anchor = Issuer::enroll(cfg, key().verifying_key().to_bytes().to_vec())
        .unwrap()
        .0;
    let pin = anchor.fingerprint().unwrap();
    (anchor, pin)
}
fn fresh<S: DecisionStore>(store: S) -> (Host<S>, Digest) {
    let (anchor, pin) = enroll(policy());
    (
        Host::install(store, TENANT, anchor, pin, specs()).unwrap(),
        pin,
    )
}
fn invoice(id: &str) -> Invoice {
    Invoice {
        tenant: TENANT.into(),
        invoice: id.into(),
        revision: 1,
        beneficiary: "vendor".into(),
        currency: "USD".into(),
        amount_minor: 12345,
        effect: format!("pay-{id}"),
        profile: Profile::Classical,
    }
}
fn preview(id: &str) -> Terms {
    Terms {
        operation: "preview.queue".into(),
        schema_version: 1,
        resource: id.into(),
        revision: 1,
        effect: format!("job-{id}"),
        profile: Profile::Classical,
        fields: [
            ("project".into(), "docs".into()),
            ("artifact".into(), "ab".repeat(32)),
            ("environment".into(), "preview".into()),
            ("requestedBy".into(), "agent".into()),
        ]
        .into(),
    }
}
fn sign(r: &Review) -> Proof {
    let mut plan = r.plan(&r.predecessor, &r.spec, &r.terms, NOW).unwrap();
    let signature = key().sign(plan.message());
    plan.attach(Classical::Ed25519, &signature.to_bytes(), NOW)
        .unwrap();
    plan.complete(NOW).unwrap().proof().clone()
}
fn raw(cp: &Checkpoint, op: &str, payload: &[u8]) -> Proof {
    let (mut proof, message) = cp.prepare(op, payload, None, NOW.0, None).unwrap();
    proof.account_signature = key().sign(&message).to_bytes().to_vec();
    proof
}
fn ready<S: DecisionStore>(host: &Host<S>, terms: Terms, request: &str) -> Proof {
    let effect = host.register(&proposer(), terms).unwrap();
    sign(&host.prepare(&approver(), &effect, request, NOW).unwrap())
}
fn position<S: DecisionStore>(host: &Host<S>) -> Position {
    host.position(&auditor()).unwrap()
}

#[test]
fn frozen_schema_new_payload_and_unchanged_v1_invoice() {
    let spec = ActionSpec::preview();
    let bytes = spec.payload(TENANT, &preview("a"), "r").unwrap();
    assert_eq!(
        hex::encode(bytes),
        concat!(
            "484f4c2d41524b2d33302f414354494f4e2f7631000d707265766965772e717565756500000001",
            "2cefddaf76ef1f7ac746e0a080009d9a7286b1077313dad960a2fc3b4176da9b5f7bd28ef11477bda4445feb3a33003315ead8fb5bb881bcffd88a2016fab990",
            "056e6f72746801610000000000000001056a6f622d61017204646f6373",
            "abababababababababababababababababababababababababababababababab0770726576696577056167656e74"
        )
    );
    let legacy = invoice("a");
    let payload = ActionSpec::invoice()
        .payload(TENANT, &Terms::from(&legacy), "r")
        .unwrap();
    assert_eq!(legacy.action("r").unwrap(), payload);
    assert_eq!(
        hex::encode(payload),
        "484f4c2d41524b2d33302f494e564f4943452f763100056e6f727468016100000000000000010676656e646f725553440000000000003039057061792d610172"
    );
}

#[test]
fn strict_schema_types_versions_and_pinned_catalog() {
    let (anchor, pin) = enroll(policy());
    let install = |specs| Host::install(Memory::default(), TENANT, anchor.clone(), pin, specs);
    let v1 = ActionSpec::preview();
    assert!(install(vec![v1.clone(), v1.clone()]).is_err());
    for case in 0..8 {
        let mut invalid = v1.clone();
        invalid.schema_version = 2;
        match case {
            0 => invalid.operation = UPGRADE.into(),
            1 => invalid.fields.push(invalid.fields[0].clone()),
            2 => invalid.fields[0].kind = Kind::Enum(vec!["a".into(), "a".into()]),
            3 => invalid.fields[0].kind = Kind::Enum(vec!["z".into(), "a".into()]),
            4 => invalid.fields[0].kind = Kind::Uint(String::new()),
            5 => invalid.fields.clear(),
            6 => invalid.schema_version = 0,
            _ => {
                invalid.schema_version = 1;
                invalid.queued = false;
            }
        }
        assert!(invalid.digest().is_err());
    }
    let mut v2 = v1.clone();
    v2.schema_version = 2;
    v2.fields.push(Field {
        name: "limit".into(),
        kind: Kind::Uint("bytes".into()),
    });
    let mut terms = preview("b");
    terms.schema_version = 2;
    for bad in ["0.1", "-1", "+2", "01", "1e3", " 1", "18446744073709551616"] {
        terms.fields.insert("limit".into(), bad.into());
        assert!(v2.payload(TENANT, &terms, "r").is_err());
    }
    terms.fields.insert("limit".into(), u64::MAX.to_string());
    assert!(v2.payload(TENANT, &terms, "r").is_ok());
    let db = Memory::default();
    let host = Host::install(db.clone(), TENANT, anchor, pin, vec![v1.clone()]).unwrap();
    let old = ready(&host, preview("a"), "r");
    assert!(host.register(&proposer(), terms.clone()).is_err());
    let host = Host::open(db.clone(), TENANT, pin, vec![v1.clone(), v2.clone()]).unwrap();
    host.activate(&governor(), "preview.queue", 2, &position(&host))
        .unwrap();
    host.register(&proposer(), terms).unwrap();
    assert!(host.register(&proposer(), preview("new")).is_err());
    assert!(matches!(
        Host::open(db.clone(), TENANT, pin, vec![v2.clone()]),
        Err(Error::UpgradeBlocked)
    ));
    host.accept(&approver(), "r", &old, || NOW).unwrap();
    let reopened = Host::open(db.clone(), TENANT, pin, vec![v2.clone()]).unwrap();
    assert_eq!(reopened.evidence(&auditor(), "r").unwrap().spec, v1);
    v2.queued = false;
    assert!(Host::open(db, TENANT, pin, vec![v2]).is_err());
}

#[test]
fn bad_trust_authorization_and_noncanonical_fields_fail_closed() {
    let (anchor, pin) = enroll(policy());
    assert!(Host::install(Memory::default(), TENANT, anchor.clone(), [0; 64], specs()).is_err());
    let db = Memory::default();
    let host = Host::install(db.clone(), TENANT, anchor, pin, specs()).unwrap();
    assert!(Host::open(db.clone(), "south", pin, specs()).is_err());
    assert!(Host::open(db, TENANT, [1; 64], specs()).is_err());
    let first = position(&host);
    let wrong = Actor {
        tenant: "south".into(),
        ..proposer()
    };
    assert!(host.register(&wrong, preview("a")).is_err());
    assert!(host.register(&approver(), preview("a")).is_err());
    assert!(host.lookup(&wrong, "r").is_err());
    assert!(host.position(&approver()).is_err());
    for case in 0..11 {
        let mut t = preview("a");
        match case {
            0 => {
                t.fields.insert("environment".into(), "prod".into());
            }
            1 => {
                t.fields.insert("requestedBy".into(), "other".into());
            }
            2 => {
                t.fields.insert("artifact".into(), "AB".repeat(32));
            }
            3 => {
                t.fields.insert("artifact".into(), "ab".repeat(31));
            }
            4 => {
                t.fields.insert("extra".into(), "new".into());
            }
            5 => {
                t.fields.remove("artifact");
            }
            6 => t.revision = 0,
            7 => t.operation = UPGRADE.into(),
            8 => t.resource = "<html>".into(),
            9 => t.effect = "e".repeat(65),
            _ => t.profile = Profile::HybridStandard,
        }
        assert!(host.register(&proposer(), t).is_err());
    }
    let json = serde_json::to_string(&preview("a")).unwrap().replace(
        r#""project":"docs""#,
        r#""project":"docs","pro\u006aect":"x""#,
    );
    assert!(checked::decode::<Terms>(json.as_bytes()).is_err());
    assert_eq!(first, position(&host));
    let proof = ready(&host, preview("a"), "r");
    assert!(
        host.prepare(&actor("agent", Role::Approver), "job-a", "s", NOW)
            .is_err()
    );
    assert!(
        host.accept(&actor("other", Role::Approver), "r", &proof, || NOW)
            .is_err()
    );
    assert!(host.accept(&proposer(), "r", &proof, || NOW).is_err());
    assert!(host.prepare(&approver(), "job-a", "bad/id", NOW).is_err());
    let mut wrong_signature = proof.clone();
    wrong_signature.account_signature[1] ^= 1;
    assert_eq!(
        host.accept(&approver(), "r", &wrong_signature, || NOW),
        Err(Error::Rejected)
    );
    let mut no_signature = proof.clone();
    no_signature.account_signature.clear();
    assert_eq!(
        host.accept(&approver(), "r", &no_signature, || NOW),
        Err(Error::AwaitingSignature)
    );
    let unsolicited = raw(
        &host.checkpoint(&auditor()).unwrap(),
        &proof.operation,
        &proof.payload,
    );
    assert_ne!(unsolicited.nonce, proof.nonce);
    assert_eq!(
        host.accept(&approver(), "r", &unsolicited, || NOW),
        Err(Error::Rejected)
    );
    assert_eq!(host.stats(&auditor()).unwrap().jobs, 0);
}

fn lifecycle<S: DecisionStore>(open: impl Fn() -> S) {
    let (host, pin) = fresh(open());
    let original = preview("a");
    let signed = ready(&host, original.clone(), "r");
    let first = position(&host);
    assert_eq!(
        host.register(&proposer(), original.clone()).unwrap(),
        "job-a"
    );
    assert_eq!(
        host.prepare(&approver(), "job-a", "r", NOW)
            .unwrap()
            .proof
            .nonce,
        signed.nonce
    );
    let mut update = original.clone();
    update.fields.insert("artifact".into(), "bb".repeat(32));
    assert_eq!(
        host.register(&proposer(), update.clone()),
        Err(Error::Conflict)
    );
    assert_eq!(host.observe(&approver(), "r", &signed, || NOW), Ok(false));
    assert_eq!(position(&host), first);
    update.revision += 1;
    host.revise(&proposer(), 1, update.clone()).unwrap();
    assert_eq!(
        host.accept(&approver(), "r", &signed, || NOW),
        Err(Error::Conflict)
    );
    assert!(host.prepare(&approver(), "job-a", "r", NOW).is_err());
    assert_eq!(
        host.cancel(&ops(), "job-a", "decline", &first),
        Err(Error::StaleCheckpoint)
    );
    let review = host.prepare(&approver(), "job-a", "r2", NOW).unwrap();
    let signed = sign(&review);
    let current = position(&host);
    assert_eq!(
        host.suspend(&ops(), true, &first),
        Err(Error::StaleCheckpoint)
    );
    assert_eq!(
        host.suspend(&approver(), true, &current),
        Err(Error::Rejected)
    );
    host.suspend(&ops(), true, &current).unwrap();
    assert_eq!(
        host.accept(&approver(), "r2", &signed, || NOW),
        Err(Error::Suspended)
    );
    assert_eq!(host.stats(&auditor()).unwrap().jobs, 0);
    let paused = position(&host);
    drop(host);
    let host = Host::open_at(open(), TENANT, pin, specs(), &paused).unwrap();
    assert!(host.stats(&auditor()).unwrap().suspended);
    host.suspend(&ops(), false, &paused).unwrap();
    let pos = position(&host);
    for times in [
        [1999, 2000, 2000],
        [2001, 2000, 2000],
        [2000, 2002, 2001],
        [2000, 2001, signed.expires_at],
    ] {
        let mut clock = times.into_iter();
        assert!(
            host.accept(&approver(), "r2", &signed, || UnixSeconds(
                clock.next().unwrap()
            ))
            .is_err()
        );
        assert_eq!(position(&host), pos);
    }
    let decision = host.accept(&approver(), "r2", &signed, || NOW).unwrap();
    assert!(matches!(decision, Outcome::Accepted(_)));
    let receipt = decision.receipt().clone();
    let witness = position(&host);
    drop(host);
    let host = Host::open_at(open(), TENANT, pin, specs(), &witness).unwrap();
    assert_eq!(
        host.lookup(&auditor(), "r2").unwrap(),
        Some(receipt.clone())
    );
    assert!(host.lookup(&actor("other", Role::Approver), "r2").is_err());
    assert_eq!(
        host.accept(&approver(), "r2", &signed, || panic!()),
        Ok(Outcome::AlreadyAccepted(receipt.clone()))
    );
    let mut changed = signed;
    changed.nonce[1] ^= 1;
    assert_eq!(
        host.accept(&approver(), "r2", &changed, || NOW),
        Err(Error::Conflict)
    );
    assert!(host.prepare(&approver(), "job-a", "r3", NOW).is_err());
    update.effect = "new-id".into();
    assert_eq!(host.register(&proposer(), update), Err(Error::Conflict));
    assert_eq!(position(&host), witness);
    let evidence = host.evidence(&auditor(), "r2").unwrap();
    assert_eq!(
        Evidence::verify_bytes(&evidence.bytes().unwrap(), &receipt, pin).unwrap(),
        review.terms
    );
    assert!(evidence.verify(&receipt, [0; 64]).is_err());
    let mut fake = receipt.clone();
    fake.accepted_at += 1;
    assert!(evidence.verify(&fake, pin).is_err());
    for case in 0..7 {
        let mut altered = evidence.clone();
        match case {
            0 => altered.terms.resource = "changed".into(),
            1 => altered.proof.nonce[0] ^= 1,
            2 => altered.receipt.approver = "other".into(),
            3 => altered.spec.queued = false,
            4 => altered.proof.account_signature[0] ^= 1,
            5 => altered
                .terms
                .fields
                .get_mut("requestedBy")
                .unwrap()
                .push('z'),
            _ => altered.format = "next".into(),
        }
        assert!(altered.verify(&receipt, pin).is_err());
    }
    let b = ready(&host, preview("b"), "r4");
    let before = position(&host);
    host.cancel(&ops(), "job-b", "denied", &before).unwrap();
    host.cancel(&ops(), "job-b", "denied", &before).unwrap();
    assert_eq!(
        host.accept(&approver(), "r4", &b, || NOW),
        Err(Error::Cancelled)
    );
    assert_eq!(
        host.register(&proposer(), preview("b")),
        Err(Error::Cancelled)
    );
    let stats = host.stats(&auditor()).unwrap();
    assert_eq!((stats.accepted, stats.jobs, stats.cancelled), (1, 1, 1));
}

#[test]
fn memory_revisions_clock_pause_cancellation_and_offline_receipts() {
    let db = Memory::default();
    lifecycle(|| db.clone());
}

fn race<S: DecisionStore + Send>(open: impl Fn() -> S, same_effect: bool) {
    let (left, pin) = fresh(open());
    let reviewer = actor("other", Role::Approver);
    let proof1 = ready(&left, preview("a"), "left");
    let effect = if same_effect {
        "job-a".to_owned()
    } else {
        left.register(&proposer(), Terms::from(&invoice("a")))
            .unwrap()
    };
    let proof2 = sign(&left.prepare(&reviewer, &effect, "right", NOW).unwrap());
    let right = Host::open(open(), TENANT, pin, specs()).unwrap();
    assert_eq!(proof1.sequence, proof2.sequence);
    let gate = &Barrier::new(2);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(move || {
            gate.wait();
            left.accept(&approver(), "left", &proof1, || NOW)
        });
        let b = scope.spawn(move || {
            gate.wait();
            right.accept(&reviewer, "right", &proof2, || NOW)
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_ne!(a.is_ok(), b.is_ok());
    let err = a.err().or_else(|| b.err()).unwrap();
    assert_eq!(
        err,
        if same_effect {
            Error::Conflict
        } else {
            Error::StaleCheckpoint
        }
    );
    let host = Host::open(open(), TENANT, pin, specs()).unwrap();
    assert_eq!(host.checkpoint(&auditor()).unwrap().sequence(), 1);
    assert_eq!(host.stats(&auditor()).unwrap().accepted, 1);
}

#[test]
fn memory_same_sequence_and_same_effect_races() {
    for same in [false, true] {
        let db = Memory::default();
        race(|| db.clone(), same);
    }
}

#[test]
fn queue_headroom_and_receiver_reconciliation() {
    let (host, pin) = fresh(Memory::default());
    for i in 0..MAX_QUEUE {
        let id = i.to_string();
        let proof = ready(&host, preview(&id), &id);
        host.accept(&approver(), &id, &proof, || NOW).unwrap();
    }
    let proof = ready(&host, preview("overflow"), "last");
    let witness = position(&host);
    assert_eq!(
        host.accept(&approver(), "last", &proof, || NOW),
        Err(Error::Capacity)
    );
    assert_eq!(position(&host), witness);
    let store = Memory::default();
    let sink = Synthetic::open(store.clone(), TENANT, pin).unwrap();
    assert!(host.deliver(&proposer(), "job-0", &sink).is_err());
    let wrong = Synthetic::open(Memory::default(), TENANT, [1; 64]).unwrap();
    assert_eq!(
        host.deliver(&worker(), "job-0", &wrong),
        Err(Error::Rejected)
    );
    assert_eq!(wrong.count(), Ok(0));
    assert_eq!(
        host.deliver(&worker(), "job-0", &sink),
        Ok(Delivery::Observed)
    );
    assert_eq!(
        host.deliver(&worker(), "job-0", &sink),
        Ok(Delivery::Observed)
    );
    assert!(Synthetic::open(store.clone(), "south", pin).is_err());
    assert!(Synthetic::open(store, TENANT, [1; 64]).is_err());
    // Simulate a misconfigured second writer that reused an effect ID.
    let anchor = host.checkpoint(&auditor()).unwrap().anchor().clone();
    let fork = Host::install(Memory::default(), TENANT, anchor, pin, specs()).unwrap();
    let mut changed = preview("0");
    changed.revision = 10;
    let other = ready(&fork, changed, "other");
    fork.accept(&approver(), "other", &other, || NOW).unwrap();
    assert_eq!(
        fork.deliver(&worker(), "job-0", &sink),
        Err(Error::Conflict)
    );
    assert_eq!(sink.count(), Ok(1));
    host.accept(&approver(), "last", &proof, || NOW).unwrap();
}

#[test]
fn hybrid_issuer_busy_across_routes_and_exact_profile() {
    let mut cfg = policy();
    cfg.operations.retain(|r| r.operation != UPGRADE);
    for r in &mut cfg.operations {
        r.step_up.push(Profile::HybridStandard);
    }
    let (anchor, source) = Issuer::enroll(cfg, key().verifying_key().to_bytes().to_vec()).unwrap();
    let pin = anchor.fingerprint().unwrap();
    let journal = MemoryStore::new();
    let mut issuer =
        DurableIssuer::create(journal.clone(), &anchor, &source, false, b"test-only").unwrap();
    let db = Memory::default();
    let host = Host::install(db.clone(), TENANT, anchor.clone(), pin, specs()).unwrap();
    let mut a = preview("a");
    let mut b = Terms::from(&invoice("a"));
    a.profile = Profile::HybridStandard;
    b.profile = Profile::HybridStandard;
    host.register(&proposer(), a).unwrap();
    host.register(&proposer(), b).unwrap();
    let review = host
        .prepare_with_issuer(&approver(), "job-a", "r", NOW, &mut issuer)
        .unwrap();
    assert!(matches!(
        host.prepare_with_issuer(&approver(), "pay-a", "s", NOW, &mut issuer),
        Err(Error::Busy)
    ));
    let fallback = raw(
        &review.predecessor,
        &review.proof.operation,
        &review.proof.payload,
    );
    assert_eq!(
        host.accept(&approver(), "r", &fallback, || NOW),
        Err(Error::Rejected)
    );
    drop(host);
    drop(issuer);
    let mut issuer = DurableIssuer::open(journal, &anchor, false, b"test-only").unwrap();
    let host = Host::open(db.clone(), TENANT, pin, specs()).unwrap();
    let retry = host
        .prepare_with_issuer(&approver(), "job-a", "r", NOW, &mut issuer)
        .unwrap();
    assert_eq!(review.proof.nonce, retry.proof.nonce);
    host.accept(&approver(), "r", &sign(&retry), || NOW)
        .unwrap();
    let next = host
        .prepare_with_issuer(&approver(), "pay-a", "s", NOW, &mut issuer)
        .unwrap();
    host.accept(&approver(), "s", &sign(&next), || NOW).unwrap();
    assert_eq!(
        Host::open(db, TENANT, pin, specs())
            .unwrap()
            .checkpoint(&auditor())
            .unwrap()
            .head(Profile::HybridStandard)
            .unwrap()
            .epoch,
        2
    );
}

#[test]
fn policy_preflight_blocks_loss_of_pending_profile_until_operator_closes_it() {
    let db = Memory::default();
    let (host, pin) = fresh(db.clone());
    let proof = ready(&host, preview("accepted"), "first");
    let committed = host.accept(&approver(), "first", &proof, || NOW).unwrap();
    let pending = ready(&host, Terms::from(&invoice("pending")), "stale");
    let stale = ready(&host, preview("stale"), "fresh");
    host.register(&proposer(), preview("cancel")).unwrap();
    host.cancel(&ops(), "job-cancel", "audit-cancel", &position(&host))
        .unwrap();
    let mut cfg = policy();
    cfg.version += 1;
    cfg.operations[0].profile = Profile::HybridStandard;
    cfg.operations[2].profile = Profile::Root;
    let (successor, next_pin) = enroll(cfg);
    let upgrade = raw(&host.checkpoint(&auditor()).unwrap(), UPGRADE, &next_pin);
    assert_eq!(
        host.preflight(&ops(), &successor, next_pin),
        Err(Error::Rejected)
    );
    assert_eq!(
        host.preflight(&governor(), &successor, pin),
        Err(Error::Rejected)
    );
    let report = host.preflight(&governor(), &successor, next_pin).unwrap();
    assert_eq!(report.blockers, ["pay-pending"]);
    assert_eq!(report.pending, 2);
    assert_eq!(
        host.upgrade(
            &governor(),
            successor.clone(),
            next_pin,
            &upgrade,
            &report.position,
            || NOW
        ),
        Err(Error::UpgradeBlocked)
    );
    assert_eq!(
        host.cancel(&governor(), "pay-pending", "blocked", &report.position),
        Err(Error::Rejected)
    );
    host.cancel(&ops(), "pay-pending", "blocked", &report.position)
        .unwrap();
    assert_eq!(
        host.accept(&approver(), "stale", &pending, || NOW),
        Err(Error::Cancelled)
    );
    assert_eq!(
        host.upgrade(
            &governor(),
            successor.clone(),
            next_pin,
            &upgrade,
            &report.position,
            || NOW
        ),
        Err(Error::StaleCheckpoint)
    );
    let report = host.preflight(&governor(), &successor, next_pin).unwrap();
    assert!(report.blockers.is_empty());
    let mut invalid = upgrade.clone();
    invalid.account_signature[0] ^= 1;
    assert_eq!(
        host.upgrade(
            &governor(),
            successor.clone(),
            next_pin,
            &invalid,
            &report.position,
            || NOW
        ),
        Err(Error::Rejected)
    );
    host.upgrade(
        &governor(),
        successor,
        next_pin,
        &upgrade,
        &report.position,
        || NOW,
    )
    .unwrap();
    assert_eq!(
        host.accept(&approver(), "fresh", &stale, || NOW),
        Err(Error::StaleCheckpoint)
    );
    let signed = sign(
        &host
            .prepare(&approver(), "job-stale", "reviewed-again", NOW)
            .unwrap(),
    );
    let new = host
        .accept(&approver(), "reviewed-again", &signed, || NOW)
        .unwrap();
    let current = position(&host);
    drop(host);
    let host = Host::open_at(db, TENANT, pin, specs(), &current).unwrap();
    assert_eq!(host.checkpoint(&auditor()).unwrap().sequence(), 3);
    assert_eq!(
        host.checkpoint(&auditor())
            .unwrap()
            .anchor()
            .fingerprint()
            .unwrap(),
        next_pin
    );
    let historical = host.evidence(&auditor(), "first").unwrap();
    assert_eq!(
        historical.verify(committed.receipt(), pin),
        Ok(preview("accepted"))
    );
    let mut current = host.evidence(&auditor(), "reviewed-again").unwrap();
    assert_eq!(current.transitions.len(), 1);
    assert_eq!(current.verify(new.receipt(), pin), Ok(preview("stale")));
    current.transitions[0].pin[0] ^= 1;
    assert!(current.verify(new.receipt(), pin).is_err());
}

struct LoseReply(Memory);
impl DecisionStore for LoseReply {
    fn read(&self) -> Result<Option<Vec<u8>>> {
        self.0.read()
    }
    fn transaction<T>(
        &self,
        change: impl FnOnce(Option<&[u8]>) -> Result<(T, Option<Vec<u8>>)>,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<T> {
        self.0.transaction(change, check)?;
        Err(Error::CommitUncertain)
    }
}
#[test]
fn ambiguous_commit_fences_writes_but_preserves_reads_until_reconciliation() {
    let db = Memory::default();
    let (host, pin) = fresh(db.clone());
    let proof = ready(&host, preview("a"), "r");
    let host = Host::open(LoseReply(db.clone()), TENANT, pin, specs()).unwrap();
    assert_eq!(
        host.accept(&approver(), "r", &proof, || NOW),
        Err(Error::CommitUncertain)
    );
    let receipt = host.lookup(&approver(), "r").unwrap().unwrap();
    assert_eq!(
        host.register(&proposer(), preview("b")),
        Err(Error::RecoveryRequired)
    );
    let reopened = Host::open(db, TENANT, pin, specs()).unwrap();
    assert_eq!(
        reopened.accept(&approver(), "r", &proof, || NOW),
        Ok(Outcome::AlreadyAccepted(receipt))
    );
}
