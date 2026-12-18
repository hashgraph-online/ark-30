//! Synthetic, local measurements. Clocks for proof validity are fixtures, elapsed times use Instant.
use adaptive_qualification::{
    connect,
    fixture::{NOW, PASSWORD, Workers, setup, terms},
    writer::WriterQueue,
};
use anyhow::{Result, ensure};
use ark30_adaptive::{
    Checkpoint, Classical, Config, Issuer, PROTOCOL, Profile, Rule,
    host::{
        FileStore, UnixSeconds,
        invoice::{OPERATION, Outcome},
        issuer::DurableIssuer,
    },
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};

fn us(start: Instant) -> u64 {
    start.elapsed().as_micros() as u64
}
fn summary(mut v: Vec<u64>) -> Value {
    v.sort_unstable();
    let q = |p: usize| v[(v.len() * p).div_ceil(100) - 1];
    json!({"n":v.len(),"p50":q(50),"p95":q(95),"p99":q(99),"max":v.last()})
}

fn profile_cost(profile: Profile, bytes: usize, n: usize) -> Result<Value> {
    let payload = vec![0x42; bytes];
    let signing = SigningKey::from_bytes(&ark30_crypto::random_array()?);
    let classical = profile.has_classical();
    let public = if classical {
        signing.verifying_key().to_bytes().to_vec()
    } else {
        vec![]
    };
    let cfg = Config {
        protocol: PROTOCOL.into(),
        domain: "cost.example".into(),
        network: "local".into(),
        identity: "sample".into(),
        version: 1,
        classical_algorithm: classical.then_some(Classical::Ed25519),
        account_requirements: vec![],
        operation_accounts: Default::default(),
        max_age_seconds: 300,
        operations: vec![Rule {
            operation: "sample".into(),
            profile,
            step_up: vec![],
        }],
    };
    let (anchor, mut issuer) = Issuer::enroll(cfg, public)?;
    let pin = anchor.fingerprint()?;
    let mut cp = Checkpoint::install(anchor, &pin)?;
    let (mut signing_times, mut verifying, mut sizes) = (vec![], vec![], vec![]);
    for _ in 0..n {
        let start = Instant::now();
        let (mut proof, message) = cp.prepare("sample", &payload, None, NOW, Some(&mut issuer))?;
        if classical {
            proof.account_signature = signing.sign(&message).to_bytes().to_vec();
        }
        signing_times.push(us(start));
        sizes.push(serde_json::to_vec(&proof)?.len() as u64);
        let start = Instant::now();
        cp = cp.verify_as(&proof, "sample", &payload, profile, NOW)?;
        verifying.push(us(start));
    }
    Ok(
        json!({"profile":profile,"payloadBytes":bytes,"signUs":summary(signing_times),
             "verifyUs":summary(verifying),"proofBytes":summary(sizes)}),
    )
}

struct Samples {
    rows: Vec<[u64; 7]>,
    start: Instant,
    end: Instant,
    provision: u64,
    reopen: u64,
    recovery: u64,
    store: u64,
}

fn worker(
    base: &Path,
    index: usize,
    n: usize,
    barrier: Arc<Barrier>,
    writers: &WriterQueue,
) -> Result<Samples> {
    barrier.wait();
    let tenant = format!("tenant-{index}");
    let (anchor, keys) = setup()?;
    let workers = Workers::new(&tenant, &anchor)?;
    let mut db = writers.run(|| connect(&base.join("authority")))?;
    let store = || FileStore::open(base.join(format!("issuer-{index}")));
    writers.run(|| workers.ops.install(&db, anchor.clone()))?;
    let started = Instant::now();
    let mut issuer = DurableIssuer::create(store()?, &anchor, &keys, false, PASSWORD)?;
    drop(keys);
    let provision = us(started);
    let mut rows = vec![];
    let mut reopen = 0;
    let start = Instant::now();
    for i in 0..n {
        let item = terms(&tenant, i);
        let request = format!("request-{i}");
        let begin = Instant::now();
        writers.run(|| workers.reg.register(&mut db, &item))?;
        let registration = us(begin);
        let cp = workers.ops.checkpoint(&db)?;
        let action = item.action(&request)?;
        let issuing = Instant::now();
        let proof = issuer.prepare(
            &cp,
            &request,
            OPERATION,
            &action,
            item.profile,
            UnixSeconds(NOW),
        )?;
        let sign = us(issuing);
        let bytes = serde_json::to_vec(&proof)?;
        let waiting = Instant::now();
        let (outcome, t, admission_us) = writers.run(|| {
            let admission_us = us(waiting);
            let (outcome, metrics) = workers.approve.accept(
                &mut db,
                &item.effect,
                &request,
                &bytes,
                || NOW,
                |_| Ok(()),
            )?;
            Ok((outcome, metrics, admission_us))
        })?;
        let total = us(begin);
        ensure!(matches!(outcome, Outcome::Accepted(_)));
        rows.push([
            registration,
            sign,
            admission_us + t.queue_us,
            t.verify_us,
            t.commit_us,
            total,
            bytes.len() as u64,
        ]);
        if i + 1 == n / 2 {
            drop(issuer);
            let restart = Instant::now();
            issuer = DurableIssuer::open(store()?, &anchor, false, PASSWORD)?;
            ensure!(serde_json::to_vec(&issuer.lookup(&anchor, &request)?.unwrap())? == bytes);
            reopen = us(restart);
        }
    }
    let end = Instant::now();
    let prior = workers.ops.inspect(&db)?;
    let stats = workers.ops.health(&db, NOW)?;
    ensure!(stats.approvals == n as u64 && stats.pending_delivery == n as u64);
    drop(db);
    let restart = Instant::now();
    let mut db = writers.run(|| connect(&base.join("authority")))?;
    workers.ops.confirm_restore(&db, &prior)?;
    let recovery = us(restart);
    let mut sink = writers.run(|| connect(&base.join("receiver")))?;
    // A delivery gets one turn. A backlog must not starve another tenant.
    while writers.run(|| workers.deliver.deliver(&mut db, &mut sink, |_| Ok(())))? {}
    let stats = workers.ops.health(&db, NOW)?;
    ensure!(stats.pending_delivery == 0);
    Ok(Samples {
        rows,
        start,
        end,
        provision,
        reopen,
        recovery,
        store: stats.database_bytes,
    })
}

fn load(clients: usize, n: usize) -> Result<Value> {
    let temp = tempfile::tempdir()?;
    let base = temp.path();
    drop(connect(&base.join("authority"))?);
    drop(connect(&base.join("receiver"))?);
    let barrier = Arc::new(Barrier::new(clients));
    let queue = WriterQueue::new(clients, Duration::from_secs(10));
    let writers = &queue;
    let results = thread::scope(|s| {
        let handles: Vec<_> = (0..clients)
            .map(|i| {
                let barrier = barrier.clone();
                s.spawn(move || worker(base, i, n, barrier, writers))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Result<Vec<_>>>()
    })?;
    ensure!(writers.depth() == 0);
    let total = clients * n;
    let delivered: i64 =
        connect(&base.join("receiver"))?
            .query_row("SELECT COUNT(*) FROM received", [], |r| r.get(0))?;
    ensure!(delivered == i64::try_from(total)?);
    let first = results.iter().map(|s| s.start).min().unwrap();
    let last = results.iter().map(|s| s.end).max().unwrap();
    let seconds = last.duration_since(first).as_secs_f64();
    let field = |i: usize| {
        summary(
            results
                .iter()
                .flat_map(|s| s.rows.iter().map(|row| row[i]))
                .collect(),
        )
    };
    let per_worker = |f: fn(&Samples) -> u64| results.iter().map(f).collect::<Vec<_>>();
    Ok(
        json!({"clients":clients,"profile":"standard","approvals":total,"receiverCount":delivered,
      "approvalWindowSeconds":seconds,"approvalsPerSecond":total as f64/seconds,
      "registerUs":field(0),"durableIssueUs":field(1),"writerWaitUs":field(2),"verifyUs":field(3),
      "writeAndSyncUs":field(4),"decisionUs":field(5),"proofBytes":field(6),
      "provisionWithKdfUs":per_worker(|s|s.provision),"issuerReopenWithKdfUs":per_worker(|s|s.reopen),
      "databaseReopenAndHistoryUs":per_worker(|s|s.recovery),"maxLogicalDatabaseBytes":per_worker(|s|s.store).iter().max()}),
    )
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let n = args
        .get(2)
        .map(|v| v.parse::<usize>())
        .transpose()?
        .unwrap_or(128);
    ensure!((2..=4096).contains(&n));
    match args.get(1).map(String::as_str) {
        Some("profiles") => {
            for profile in [
                Profile::Classical,
                Profile::Standard,
                Profile::HybridStandard,
                Profile::Protected,
                Profile::HybridProtected,
                Profile::Root,
            ] {
                for bytes in [64, 4096] {
                    println!("{}", profile_cost(profile, bytes, n)?);
                }
            }
        }
        Some("load") => {
            for clients in [1, 4] {
                println!("{}", load(clients, n)?);
            }
        }
        _ => anyhow::bail!("use profiles or load and the optional number of operations per worker"),
    }
    Ok(())
}
