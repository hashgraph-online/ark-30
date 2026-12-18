//! Qualification only. Each case owns a private temporary directory.
use adaptive_qualification::{
    connect,
    database::{Boundary, Grant, Role},
    fixture::{NOW, Workers, setup, terms},
};
use anyhow::Result;
use ark30_adaptive::{
    Anchor, Issuer, checked,
    host::{
        MemoryStore, UnixSeconds,
        invoice::{Host, OPERATION, Outcome},
    },
};
use rusqlite::Connection;
use std::{
    fs,
    path::Path,
    process::Command,
    sync::{Arc, Barrier},
};

fn proof(
    w: &Workers,
    db: &Connection,
    keys: &mut Issuer,
    tenant: &str,
    n: usize,
    id: &str,
) -> Result<Vec<u8>> {
    let cp = w.ops.checkpoint(db)?;
    let payload = terms(tenant, n).action(id)?;
    Ok(serde_json::to_vec(
        &cp.prepare(OPERATION, &payload, None, NOW, Some(keys))?.0,
    )?)
}

#[test]
fn scope_role_validity_and_reference_equivalence() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut db = connect(&tmp.path().join("book"))?;
    let (anchor, mut keys) = setup()?;
    let pin = anchor.fingerprint()?;
    assert!(Grant::provision("a", &anchor, [0; 64], Role::Operations).is_err());
    let a = Workers::new("a", &anchor)?;
    let b = Workers::new("b", &anchor)?;
    for (w, tenant) in [(&a, "a"), (&b, "b")] {
        w.ops.install(&db, anchor.clone())?;
        w.reg.register(&mut db, &terms(tenant, 1))?;
    }
    let initial = a.ops.inspect(&db)?;
    assert!(a.reg.register(&mut db, &terms("b", 2)).is_err());
    assert!(a.approve.register(&mut db, &terms("a", 2)).is_err());
    assert!(a.deliver.suspend(&db).is_err());
    let signed = proof(&a, &db, &mut keys, "a", 1, "r")?;
    let approve = |worker: &Grant, db: &mut Connection| {
        worker.accept(db, "approve-1", "r", &signed, || NOW, |_| Ok(()))
    };
    assert!(approve(&b.approve, &mut db).is_err());
    assert!(approve(&a.reg, &mut db).is_err());
    let times = [NOW, NOW, NOW + 300];
    let mut clock = times.into_iter();
    assert!(
        a.approve
            .accept(
                &mut db,
                "approve-1",
                "r",
                &signed,
                || clock.next().unwrap(),
                |_| Ok(())
            )
            .is_err()
    );
    assert_eq!(a.ops.inspect(&db)?, initial);
    let mut reference = Host::install(
        MemoryStore::new(),
        MemoryStore::new(),
        "a",
        anchor.clone(),
        pin,
    )?;
    reference.register(terms("a", 1))?;
    let expected = reference.accept("approve-1", "r", &checked::proof(&signed)?, || {
        UnixSeconds(NOW)
    })?;
    assert_eq!(approve(&a.approve, &mut db)?.0, expected);
    assert_eq!(
        serde_json::to_vec(&a.ops.checkpoint(&db)?)?,
        serde_json::to_vec(&reference.checkpoint()?)?
    );
    assert!(b.ops.lookup(&db, "r")?.is_none());
    let other = proof(&b, &db, &mut keys, "b", 1, "r")?;
    assert!(matches!(
        b.approve
            .accept(&mut db, "approve-1", "r", &other, || NOW, |_| Ok(()))?
            .0,
        Outcome::Accepted(_)
    ));
    assert_ne!(a.ops.lookup(&db, "r")?, b.ops.lookup(&db, "r")?);
    let mut sink = connect(&tmp.path().join("receiver"))?;
    assert!(a.deliver.deliver(&mut db, &mut sink, |_| Ok(()))?);
    assert!(b.deliver.deliver(&mut db, &mut sink, |_| Ok(()))?);
    assert_eq!(
        sink.query_row("SELECT COUNT(*) FROM received", [], |r| r.get::<_, i64>(0))?,
        2
    );
    a.ops.suspend(&db)?;
    assert!(a.reg.register(&mut db, &terms("a", 3)).is_err());
    assert!(matches!(
        approve(&a.approve, &mut db)?.0,
        Outcome::AlreadyAccepted(_)
    ));
    assert!(a.ops.health(&db, NOW)?.suspended);
    assert!(!b.ops.health(&db, NOW)?.suspended);
    Ok(())
}

#[test]
fn independent_connections_race_competing_proofs() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("book");
    let (anchor, mut issuer) = setup()?;
    let w = Workers::new("a", &anchor)?;
    let mut db = connect(&path)?;
    w.ops.install(&db, anchor)?;
    w.reg.register(&mut db, &terms("a", 1))?;
    let barrier = Arc::new(Barrier::new(8));
    let mut jobs = vec![];
    let signed = [
        proof(&w, &db, &mut issuer, "a", 1, "first")?,
        proof(&w, &db, &mut issuer, "a", 1, "second")?,
    ];
    for i in 0..8 {
        let id = ["first", "second"][i % 2];
        let payload = signed[i % 2].clone();
        let start = barrier.clone();
        let worker = w.approve.clone();
        let mut connection = connect(&path)?;
        jobs.push(std::thread::spawn(move || {
            start.wait();
            worker
                .accept(
                    &mut connection,
                    "approve-1",
                    id,
                    &payload,
                    || NOW,
                    |_| Ok(()),
                )
                .map(|r| r.0)
        }));
    }
    let mut outcomes = [0usize; 3];
    for job in jobs {
        match job.join().unwrap() {
            Ok(Outcome::Accepted(_)) => outcomes[0] += 1,
            Ok(Outcome::AlreadyAccepted(_)) => outcomes[1] += 1,
            Err(_) => outcomes[2] += 1,
        }
    }
    assert_eq!(outcomes, [1, 3, 4]);
    assert_eq!(w.ops.inspect(&db)?.sequence, 1);
    Ok(())
}

fn child(root: &Path, phase: &str) -> Result<()> {
    let anchor: Anchor = checked::decode(&fs::read(root.join("anchor"))?)?;
    let w = Workers::new("a", &anchor)?;
    let mut db = connect(&root.join("book"))?;
    let stop = |at: Boundary| {
        if format!("{at:?}") == phase {
            std::process::exit(72);
        }
        Ok(())
    };
    if phase == "AfterDelivery" {
        let mut sink = connect(&root.join("receiver"))?;
        w.deliver.deliver(&mut db, &mut sink, stop)?;
    } else {
        w.approve.accept(
            &mut db,
            "approve-1",
            "r",
            &fs::read(root.join("proof"))?,
            || NOW,
            stop,
        )?;
    }
    anyhow::bail!("fault boundary missed")
}

#[test]
fn abrupt_exit_and_idempotent_receiver() -> Result<()> {
    if let Some(path) = std::env::var_os("ADAPTIVE_SQL_FIXTURE") {
        return child(Path::new(&path), &std::env::var("ADAPTIVE_SQL_PHASE")?);
    }
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let (anchor, mut issuer) = setup()?;
    let w = Workers::new("a", &anchor)?;
    let mut db = connect(&root.join("book"))?;
    w.ops.install(&db, anchor.clone())?;
    w.reg.register(&mut db, &terms("a", 1))?;
    fs::write(root.join("anchor"), serde_json::to_vec(&anchor)?)?;
    let bytes = proof(&w, &db, &mut issuer, "a", 1, "r")?;
    fs::write(root.join("proof"), &bytes)?;
    let position = w.ops.inspect(&db)?;
    drop(db);
    for phase in ["BeforeCommit", "AfterCommit", "AfterDelivery"] {
        let child = Command::new(std::env::current_exe()?)
            .args(["--exact", "abrupt_exit_and_idempotent_receiver"])
            .env("ADAPTIVE_SQL_FIXTURE", root)
            .env("ADAPTIVE_SQL_PHASE", phase)
            .status()?;
        assert_eq!(child.code(), Some(72));
        let mut db = connect(&root.join("book"))?;
        if phase == "BeforeCommit" {
            w.ops.confirm_restore(&db, &position)?;
            assert!(w.ops.lookup(&db, "r")?.is_none());
        } else {
            let (outcome, _) =
                w.approve
                    .accept(&mut db, "approve-1", "r", &bytes, || NOW + 3600, |_| Ok(()))?;
            assert!(matches!(outcome, Outcome::AlreadyAccepted(_)));
            let health = w.ops.health(&db, NOW + 60)?;
            assert_eq!(
                (
                    health.approvals,
                    health.pending_delivery,
                    health.oldest_pending_age_s
                ),
                (1, 1, 60)
            );
        }
    }
    let mut db = connect(&root.join("book"))?;
    let mut sink = connect(&root.join("receiver"))?;
    let count =
        |s: &Connection| s.query_row("SELECT count(*) FROM received", [], |r| r.get::<_, i64>(0));
    assert_eq!(count(&sink)?, 1);
    assert!(w.deliver.deliver(&mut db, &mut sink, |_| Ok(()))?);
    assert!(!w.deliver.deliver(&mut db, &mut sink, |_| Ok(()))?);
    assert_eq!(count(&sink)?, 1);
    assert_eq!(w.ops.health(&db, NOW)?.pending_delivery, 0);
    Ok(())
}

#[test]
fn backup_and_failover_retain_history_and_reject_stale_positions() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut db = connect(&tmp.path().join("active"))?;
    let (anchor, mut keys) = setup()?;
    let w = Workers::new("a", &anchor)?;
    w.ops.install(&db, anchor)?;
    let backup = |db: &Connection, id: &str| -> Result<()> {
        db.execute("VACUUM INTO ?1", [tmp.path().join(id).to_str().unwrap()])?;
        Ok(())
    };
    for i in 0..100 {
        let item = terms("a", i);
        let id = format!("r{i}");
        w.reg.register(&mut db, &item)?;
        let bytes = proof(&w, &db, &mut keys, "a", i, &id)?;
        w.approve
            .accept(&mut db, &item.effect, &id, &bytes, || NOW, |_| Ok(()))?;
        if i == 63 {
            backup(&db, "stale")?;
        }
    }
    let expected = w.ops.inspect(&db)?;
    let first = w.ops.lookup(&db, "r0")?.unwrap();
    backup(&db, "standby")?;
    drop(db);
    assert!(
        w.ops
            .confirm_restore(&connect(&tmp.path().join("stale"))?, &expected)
            .is_err()
    );
    let mut standby = connect(&tmp.path().join("standby"))?;
    w.ops.confirm_restore(&standby, &expected)?;
    assert_eq!(w.ops.lookup(&standby, "r0")?, Some(first));
    assert!(w.reg.register(&mut standby, &terms("a", 0)).is_err());
    assert!(
        standby
            .execute("DELETE FROM approval WHERE seq=1", [])
            .is_err()
    );
    w.reg.register(&mut standby, &terms("a", 100))?;
    let bytes = proof(&w, &standby, &mut keys, "a", 100, "r100")?;
    w.approve.accept(
        &mut standby,
        "approve-100",
        "r100",
        &bytes,
        || NOW,
        |_| Ok(()),
    )?;
    assert_eq!(w.ops.inspect(&standby)?.sequence, 101);
    Ok(())
}
