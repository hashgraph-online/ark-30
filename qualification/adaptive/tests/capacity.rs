//! Exercise writer scheduling, capacity limits and independent receiver recovery.
//! No network, real funds, operator key or external identity is involved.
use adaptive_qualification::{
    connect,
    database::{Boundary, Position},
    fixture::{NOW, PASSWORD, Workers, setup, terms},
    writer::WriterQueue,
};
use anyhow::{Result, ensure};
use ark30_adaptive::{
    Issuer,
    host::{
        FileStore, UnixSeconds,
        invoice::{OPERATION, Outcome},
        issuer::DurableIssuer,
    },
};
use rusqlite::{Connection, TransactionBehavior, ffi};
use std::{collections::BTreeMap, path::Path, time::Duration};

fn initialize(db: &Connection) -> Result<(Workers, Issuer)> {
    let (anchor, issuer) = setup()?;
    let w = Workers::new("t", &anchor)?;
    w.ops.install(db, anchor)?;
    Ok((w, issuer))
}

fn prepare(w: &Workers, db: &mut Connection, keys: &mut Issuer, n: usize) -> Result<Vec<u8>> {
    let item = terms("t", n);
    let request = format!("r-{n}");
    w.reg.register(db, &item)?;
    let cp = w.ops.checkpoint(db)?;
    Ok(serde_json::to_vec(
        &cp.prepare(OPERATION, &item.action(&request)?, None, NOW, Some(keys))?
            .0,
    )?)
}

fn decide(w: &Workers, db: &mut Connection, n: usize, proof: &[u8]) -> Result<Outcome> {
    Ok(w.approve
        .accept(
            db,
            &terms("t", n).effect,
            &format!("r-{n}"),
            proof,
            || NOW,
            |_| Ok(()),
        )?
        .0)
}

fn expect_sqlite(error: &anyhow::Error, expected: i32) {
    match error.downcast_ref::<rusqlite::Error>() {
        Some(rusqlite::Error::SqliteFailure(code, _)) => {
            assert_eq!(code.extended_code & 255, expected)
        }
        _ => panic!("Unexpected error class {error:?}"),
    }
}

fn cap_database(db: &Connection) -> Result<()> {
    let pages: i64 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let limited: i64 = db.query_row(&format!("PRAGMA max_page_count={pages}"), [], |r| r.get(0))?;
    ensure!(limited == pages);
    Ok(())
}

fn restore_capacity(db: &Connection) -> Result<()> {
    let pages: i64 = db.query_row("PRAGMA max_page_count=65536", [], |r| r.get(0))?;
    ensure!(pages == 65536);
    Ok(())
}

#[test]
fn full_authority_rolls_back_and_recovers_original_durable_proof() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let book = dir.path().join("book");
    let mut db = connect(&book)?;
    let (anchor, keys) = setup()?;
    let w = Workers::new("t", &anchor)?;
    w.ops.install(&db, anchor.clone())?;
    let store = || FileStore::open(dir.path().join("issuer"));
    let mut issuer = DurableIssuer::create(store()?, &anchor, &keys, false, PASSWORD)?;
    drop(keys);
    let item = terms("t", 1);
    w.reg.register(&mut db, &item)?;
    let cp = w.ops.checkpoint(&db)?;
    let proof = issuer.prepare(
        &cp,
        "r-1",
        OPERATION,
        &item.action("r-1")?,
        item.profile,
        UnixSeconds(NOW),
    )?;
    let bytes = serde_json::to_vec(&proof)?;
    drop(issuer);
    let prior = w.ops.inspect(&db)?;
    cap_database(&db)?;
    let failed = decide(&w, &mut db, 1, &bytes).unwrap_err();
    expect_sqlite(&failed, ffi::SQLITE_FULL);
    ensure!(db.is_autocommit());
    drop(db);
    let mut db = connect(&book)?;
    w.ops.confirm_restore(&db, &prior)?;
    assert!(w.ops.lookup(&db, "r-1")?.is_none());
    assert_eq!(w.ops.health(&db, NOW)?.pending_delivery, 0);
    restore_capacity(&db)?;
    assert!(DurableIssuer::open(store()?, &anchor, false, b"incorrect").is_err());
    assert!(DurableIssuer::open(store()?, &anchor, true, PASSWORD).is_err());
    let mut issuer = DurableIssuer::open(store()?, &anchor, false, PASSWORD)?;
    let recovered = serde_json::to_vec(&issuer.lookup(&anchor, "r-1")?.unwrap())?;
    assert_eq!(recovered, bytes);
    assert!(matches!(
        decide(&w, &mut db, 1, &recovered)?,
        Outcome::Accepted(_)
    ));
    assert!(matches!(
        decide(&w, &mut db, 1, &recovered)?,
        Outcome::AlreadyAccepted(_)
    ));
    assert_eq!(w.ops.inspect(&db)?.sequence, 1);
    assert_eq!(w.ops.health(&db, NOW)?.pending_delivery, 1);
    Ok(())
}

#[test]
fn locked_writer_times_out_then_accepts_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("book");
    let mut db = connect(&path)?;
    let mut other = connect(&path)?;
    let (w, mut issuer) = initialize(&db)?;
    let signed = prepare(&w, &mut db, &mut issuer, 1)?;
    let prior = w.ops.inspect(&db)?;
    let tx = other.transaction_with_behavior(TransactionBehavior::Immediate)?;
    db.busy_timeout(Duration::from_millis(60))?;
    let failed = decide(&w, &mut db, 1, &signed).unwrap_err();
    expect_sqlite(&failed, ffi::SQLITE_BUSY);
    w.ops.confirm_restore(&db, &prior)?;
    tx.rollback()?;
    assert!(matches!(
        decide(&w, &mut db, 1, &signed)?,
        Outcome::Accepted(_)
    ));
    assert!(matches!(
        decide(&w, &mut db, 1, &signed)?,
        Outcome::AlreadyAccepted(_)
    ));
    assert_eq!(w.ops.inspect(&db)?.sequence, 1);
    Ok(())
}

#[test]
fn full_receiver_leaves_the_outbox_pending_until_retry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut db = connect(&dir.path().join("authority"))?;
    let mut sink = connect(&dir.path().join("receiver"))?;
    let (w, mut issuer) = initialize(&db)?;
    let proof = prepare(&w, &mut db, &mut issuer, 1)?;
    decide(&w, &mut db, 1, &proof)?;
    let prior = w.ops.inspect(&db)?;
    cap_database(&sink)?;
    let failed = w
        .deliver
        .deliver(&mut db, &mut sink, |_| Ok(()))
        .unwrap_err();
    expect_sqlite(&failed, ffi::SQLITE_FULL);
    w.ops.confirm_restore(&db, &prior)?;
    let health = w.ops.health(&db, NOW + 100)?;
    assert_eq!(
        (health.pending_delivery, health.oldest_pending_age_s),
        (1, 100)
    );
    restore_capacity(&sink)?;
    assert!(w.deliver.deliver(&mut db, &mut sink, |_| Ok(()))?);
    assert!(!w.deliver.deliver(&mut db, &mut sink, |_| Ok(()))?);
    let count: i64 = sink.query_row("SELECT count(*) FROM received", [], |r| r.get(0))?;
    assert_eq!(count, 1);
    assert_eq!(w.ops.health(&db, NOW)?.pending_delivery, 0);
    Ok(())
}

fn snapshot(db: &Connection, path: &Path) -> Result<()> {
    db.execute("VACUUM INTO ?1", [path.to_str().unwrap()])?;
    Ok(())
}

fn integrity(db: &Connection) -> Result<()> {
    let result: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    ensure!(result == "ok");
    let errors: i64 = db.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
        r.get(0)
    })?;
    ensure!(errors == 0);
    Ok(())
}

// Run while both services are fenced. Reject an older receiver independently
// of the approval head. An applied but unacknowledged decision may be retried.
fn reconcile(w: &Workers, db: &Connection, sink: &Connection, position: &Position) -> Result<()> {
    integrity(db)?;
    integrity(sink)?;
    w.ops.confirm_restore(db, position)?;
    let mut remote = BTreeMap::new();
    let mut q = sink.prepare("SELECT scope,effect,receipt FROM received")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = (row.get::<_, String>(0)?, row.get::<_, String>(1)?);
        ensure!(remote.insert(key, row.get::<_, Vec<u8>>(2)?).is_none());
    }
    let mut q = db.prepare(
        "SELECT a.scope,a.effect,a.receipt,k.effect IS NOT NULL FROM approval a
        LEFT JOIN acknowledgement k USING(scope,effect)",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = (row.get::<_, String>(0)?, row.get::<_, String>(1)?);
        let received = remote.remove(&key);
        if let Some(saved) = received {
            ensure!(saved == row.get::<_, Vec<u8>>(2)?, "contradictory receiver");
        } else {
            ensure!(!row.get::<_, bool>(3)?, "acknowledged effect missing");
        }
    }
    ensure!(remote.is_empty(), "receiver ahead of authority");
    Ok(())
}

#[test]
fn fenced_restore_compares_both_databases_and_detects_same_sequence_rollback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = |name: &str| dir.path().join(name);
    let mut db = connect(&p("book"))?;
    let mut sink = connect(&p("receiver"))?;
    let (w, mut issuer) = initialize(&db)?;
    for n in 0..130 {
        let proof = prepare(&w, &mut db, &mut issuer, n)?;
        assert!(matches!(
            decide(&w, &mut db, n, &proof)?,
            Outcome::Accepted(_)
        ));
        if n == 129 {
            snapshot(&sink, &p("old-receiver"))?;
            snapshot(&db, &p("pre-ack"))?;
            let failed = w
                .deliver
                .deliver(&mut db, &mut sink, |at| {
                    ensure!(at != Boundary::AfterDelivery, "acknowledgement lost");
                    Ok(())
                })
                .unwrap_err();
            assert_eq!(failed.to_string(), "acknowledgement lost");
            reconcile(&w, &db, &sink, &w.ops.inspect(&db)?)?;
        }
        assert!(w.deliver.deliver(&mut db, &mut sink, |_| Ok(()))?);
    }
    let saved = w.ops.inspect(&db)?;
    ensure!(saved.sequence == 130);
    let original = w.ops.lookup(&db, "r-0")?.unwrap();
    snapshot(&db, &p("standby"))?;
    snapshot(&sink, &p("standby-receiver"))?;
    drop(db);
    drop(sink);
    let old_db = connect(&p("pre-ack"))?;
    let old_sink = connect(&p("old-receiver"))?;
    let mut db = connect(&p("standby"))?;
    let sink = connect(&p("standby-receiver"))?;
    assert_eq!(w.ops.inspect(&old_db)?.sequence, saved.sequence);
    assert!(w.ops.confirm_restore(&old_db, &saved).is_err());
    assert_eq!(
        reconcile(&w, &db, &old_sink, &saved)
            .unwrap_err()
            .to_string(),
        "acknowledged effect missing"
    );
    reconcile(&w, &db, &sink, &saved)?;
    assert_eq!(w.ops.lookup(&db, "r-0")?, Some(original));
    let proof = prepare(&w, &mut db, &mut issuer, 130)?;
    decide(&w, &mut db, 130, &proof)?;
    assert_eq!(w.ops.inspect(&db)?.sequence, 131);
    Ok(())
}

#[test]
fn fifo_turns_and_overload_do_not_skip_waiters() -> Result<()> {
    use std::{sync::Mutex, thread, time::Instant};
    let queue = WriterQueue::new(4, Duration::from_secs(10));
    let owner = queue.acquire()?;
    let events = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for index in 0..3 {
            let queue = &queue;
            let events = &events;
            scope.spawn(move || {
                let _turn = queue.acquire().unwrap();
                events.lock().unwrap().push(index);
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            while queue.depth() != index + 2 {
                assert!(Instant::now() < deadline, "worker failed to enqueue");
                thread::yield_now();
            }
        }
        let refused = scope.spawn(|| queue.acquire().err().unwrap().to_string());
        assert_eq!(refused.join().unwrap(), "writer queue at capacity");
        assert_eq!(queue.depth(), 4);
        drop(owner);
    });
    assert_eq!(*events.lock().unwrap(), [0, 1, 2]);
    assert_eq!(queue.depth(), 0);
    Ok(())
}

#[test]
fn timed_out_and_failed_writers_release_their_slots() -> Result<()> {
    let queue = WriterQueue::new(2, Duration::from_millis(40));
    let owner = queue.acquire()?;
    assert_eq!(
        queue.acquire().err().unwrap().to_string(),
        "recursive writer"
    );
    std::thread::scope(|scope| {
        let timed_out = scope.spawn(|| queue.acquire().err().unwrap().to_string());
        assert_eq!(timed_out.join().unwrap(), "writer admission timed out");
    });
    assert_eq!(queue.depth(), 1);
    drop(owner);
    let failed: Result<()> = queue.run(|| anyhow::bail!("write aborted"));
    assert_eq!(failed.unwrap_err().to_string(), "write aborted");
    assert_eq!(queue.run(|| Ok(42))?, 42);
    assert_eq!(queue.depth(), 0);
    Ok(())
}
