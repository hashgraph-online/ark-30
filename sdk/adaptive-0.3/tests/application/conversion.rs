//! Actual legacy file-host snapshots are the source, including retained
//! approval proof, cancellation record, signed upgrade and signer reservation.
use super::*;
use ark30_adaptive::host::{FileStore, invoice as legacy};
use ark30_keystore::{Error as StoreError, PersistStep, SnapshotStore};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct InterruptRead {
    file: FileStore,
    countdown: Arc<AtomicUsize>,
}
impl SnapshotStore for InterruptRead {
    fn read(&self) -> std::result::Result<Option<Vec<u8>>, StoreError> {
        if self
            .countdown
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
            == Ok(1)
        {
            return Err(StoreError::Storage);
        }
        self.file.read()
    }
    fn commit(
        &mut self,
        expected: Option<Digest>,
        data: &[u8],
        fault: &mut dyn FnMut(PersistStep) -> bool,
    ) -> std::result::Result<(), StoreError> {
        self.file.commit(expected, data, fault)
    }
}

#[test]
fn frozen_v1_and_v2_import_requires_complete_history_and_is_repeatable() {
    for closed in [false, true] {
        let dir = tempdir().unwrap();
        let countdown = Arc::new(AtomicUsize::new(0));
        let witness = InterruptRead {
            file: FileStore::open(dir.path().join("witness")).unwrap(),
            countdown: countdown.clone(),
        };
        let view = FileStore::open(dir.path().join("view")).unwrap();
        let file = dir.path().join("import.sqlite");
        let (anchor, pin) = enroll(policy());
        let mut old = legacy::Host::install(witness, view, TENANT, anchor.clone(), pin).unwrap();
        let first = invoice("a");
        old.register(first.clone()).unwrap();
        old.register(invoice("b")).unwrap();
        let pending = invoice("c");
        old.register(pending.clone()).unwrap();
        let predecessor = old.checkpoint().unwrap();
        let proof = raw(
            &predecessor,
            legacy::OPERATION,
            &first.action("paid").unwrap(),
        );
        let legacy::Outcome::Accepted(receipt) =
            old.accept(&first.effect, "paid", &proof, || NOW).unwrap()
        else {
            panic!()
        };
        let bytes =
            legacy::Evidence::export(first, predecessor, proof.clone(), receipt.clone()).unwrap();
        let stale = old.position().unwrap();
        let mut cfg = policy();
        cfg.version += 1;
        let (next, next_pin) = enroll(cfg);
        let cp = old.checkpoint().unwrap();
        let governance = raw(&cp, UPGRADE, &next_pin);
        old.upgrade(&governance, next.clone(), next_pin, || NOW)
            .unwrap();
        let mut inventory = Migration {
            origin: anchor,
            proposers: ["a", "b", "c"]
                .into_iter()
                .map(|s| (invoice(s).effect, "agent".into()))
                .collect(),
            approvers: [("paid".into(), "maintainer".into())].into(),
            operators: Default::default(),
            signer_inventory: "issuer-inventory-1".into(),
            evidence: Default::default(),
            transitions: vec![Transition {
                predecessor: cp,
                proof: governance,
                successor: next,
                pin: next_pin,
                accepted_at: NOW.0,
            }],
            preparations: vec![],
        };
        let cp = old.checkpoint().unwrap();
        let (prepared, _) = cp
            .prepare(
                legacy::OPERATION,
                &pending.action("reserved").unwrap(),
                None,
                NOW.0,
                None,
            )
            .unwrap();
        inventory.preparations.push(Review {
            tenant: TENANT.into(),
            approver: "maintainer".into(),
            request: "reserved".into(),
            spec: ActionSpec::invoice(),
            terms: Terms::from(&pending),
            predecessor: cp,
            proof: prepared,
        });
        if closed {
            old.cancel(&old.position().unwrap(), &invoice("b"), "closed")
                .unwrap();
            inventory.operators.insert("pay-b".into(), "ops".into());
            old.suspend().unwrap();
        }
        let prior = old.position().unwrap();
        let audit = |i: &Migration| Host::audit_invoice(&old, &prior, pin, i);
        assert!(audit(&inventory).is_err());
        inventory.evidence.insert("paid".into(), bytes);
        assert!(Host::audit_invoice(&old, &stale, pin, &inventory).is_err());
        assert!(Host::audit_invoice(&old, &prior, [0; 64], &inventory).is_err());
        let transition = inventory.transitions.pop().unwrap();
        assert!(audit(&inventory).is_err());
        inventory.transitions.push(transition);
        let expected = audit(&inventory).unwrap();
        let import =
            || Host::import_invoice(Sqlite::open(&file).unwrap(), &old, &prior, pin, &inventory);
        // Interrupt the last witness read after SQLite has staged the import.
        countdown.store(3, Ordering::SeqCst);
        assert!(matches!(import(), Err(Error::Storage)));
        assert!(Sqlite::open(&file).unwrap().read().unwrap().is_none());
        assert_eq!(old.position().unwrap(), prior);
        let converted = import().unwrap();
        assert_eq!(position(&converted), expected);
        drop(converted);
        let converted = import().unwrap();
        assert_eq!(position(&converted), expected);
        assert_eq!(old.position().unwrap(), prior);
        let current = converted.checkpoint(&auditor()).unwrap();
        assert_eq!(
            serde_json::to_vec(&current).unwrap(),
            serde_json::to_vec(&old.checkpoint().unwrap()).unwrap()
        );
        let stats = converted.stats(&auditor()).unwrap();
        assert_eq!(
            (stats.accepted, stats.cancelled, stats.jobs, stats.suspended),
            (1, usize::from(closed), 0, closed)
        );
        let stored = converted.lookup(&auditor(), "paid").unwrap().unwrap();
        assert_eq!(stored.proof, receipt.proof);
        assert_eq!(stored.checkpoint, receipt.checkpoint);
        assert_eq!(stored.predecessor, receipt.predecessor);
        assert_eq!(
            converted.accept(&approver(), "paid", &proof, || panic!()),
            Ok(Outcome::AlreadyAccepted(stored.clone()))
        );
        assert_eq!(
            converted
                .evidence(&auditor(), "paid")
                .unwrap()
                .verify(&stored, pin),
            Ok(Terms::from(&invoice("a")))
        );
        if closed {
            assert_eq!(
                converted
                    .cancellation(&ops(), "pay-b")
                    .unwrap()
                    .unwrap()
                    .reference,
                "closed"
            );
            converted.suspend(&ops(), false, &expected).unwrap();
            assert_eq!(
                converted.register(&proposer(), Terms::from(&invoice("b"))),
                Err(Error::Cancelled)
            );
        }
        let review = converted
            .prepare(&approver(), "pay-c", "reserved", NOW)
            .unwrap();
        assert_eq!(review.proof.nonce, inventory.preparations[0].proof.nonce);
        converted
            .accept(&approver(), "reserved", &sign(&review), || NOW)
            .unwrap();
        assert_eq!(converted.stats(&auditor()).unwrap().jobs, 0);
        assert!(matches!(import(), Err(Error::Conflict)));
        assert_eq!(old.position().unwrap(), prior);
    }
}
