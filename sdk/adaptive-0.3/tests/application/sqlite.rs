//! The restart tests kill a child process at a durable boundary. The child
//! touches only files inside a fresh per-test temporary directory.
use super::*;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
use tempfile::tempdir;

#[cfg(feature = "invoice")]
#[path = "conversion.rs"]
mod conversion;

#[test]
fn durable_revisions_clock_pause_cancellation_and_offline_receipts() {
    let dir = tempdir().unwrap();
    lifecycle(|| Sqlite::open(dir.path().join("app.sqlite")).unwrap());
}
#[test]
fn independent_writers_shared_sequence_and_one_effect() {
    for same in [false, true] {
        let dir = tempdir().unwrap();
        race(
            || Sqlite::open(dir.path().join("race.sqlite")).unwrap(),
            same,
        );
    }
}

#[test]
fn stale_backup_and_corruption_are_detected_on_restore() {
    let dir = tempdir().unwrap();
    let current = dir.path().join("app.sqlite");
    let stale = dir.path().join("stale.sqlite");
    let (host, pin) = fresh(Sqlite::open(&current).unwrap());
    let proof = ready(&host, preview("a"), "r");
    let before = position(&host);
    drop(host);
    fs::copy(&current, &stale).unwrap();
    let host = Host::open_at(
        Sqlite::open(&current).unwrap(),
        TENANT,
        pin,
        specs(),
        &before,
    )
    .unwrap();
    host.accept(&approver(), "r", &proof, || NOW).unwrap();
    let after = position(&host);
    drop(host);
    assert!(matches!(
        Host::open_at(Sqlite::open(&stale).unwrap(), TENANT, pin, specs(), &after),
        Err(Error::RecoveryRequired)
    ));
    assert!(Host::open_at(Sqlite::open(&stale).unwrap(), TENANT, pin, specs(), &before).is_ok());
    let db = rusqlite::Connection::open(&current).unwrap();
    db.execute("UPDATE adaptive_v1 SET body=zeroblob(length(body))", [])
        .unwrap();
    drop(db);
    assert!(matches!(
        Host::open(Sqlite::open(&current).unwrap(), TENANT, pin, specs()),
        Err(Error::RecoveryRequired)
    ));
}

#[test]
fn sqlite_full_rolls_back_the_entire_write() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("small.sqlite");
    let conn = rusqlite::Connection::open(&file).unwrap();
    conn.execute_batch("PRAGMA page_size=4096; PRAGMA max_page_count=2;")
        .unwrap();
    let (host, pin) = fresh(Sqlite::from_connection(conn).unwrap());
    let mut failed = None;
    for i in 0..20 {
        let position = position(&host);
        let id = i.to_string();
        match host.register(&proposer(), preview(&id)) {
            Ok(_) => (),
            Err(Error::Capacity) => {
                failed = Some((i, position));
                break;
            }
            Err(e) => panic!("{e}"),
        }
    }
    let (count, before) = failed.expect("expected SQLITE_FULL");
    assert_eq!(position(&host), before);
    drop(host);
    let host = Host::open_at(Sqlite::open(&file).unwrap(), TENANT, pin, specs(), &before).unwrap();
    assert_eq!(host.stats(&auditor()).unwrap().pending, count);
    assert_eq!(host.stats(&auditor()).unwrap().accepted, 0);
}

fn pause(dir: &Path, stage: &str) -> ! {
    fs::write(dir.join(stage), b"ready").unwrap();
    loop {
        std::thread::park();
    }
}

struct Fault {
    store: Sqlite,
    dir: PathBuf,
    stage: String,
}
impl DecisionStore for Fault {
    fn read(&self) -> Result<Option<Vec<u8>>> {
        self.store.read()
    }
    fn transaction<T>(
        &self,
        change: impl FnOnce(Option<&[u8]>) -> Result<(T, Option<Vec<u8>>)>,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<T> {
        let value = self.store.transaction(change, || {
            check()?;
            if self.stage.ends_with("before") {
                pause(&self.dir, &self.stage);
            }
            Ok(())
        })?;
        if self.stage.ends_with("after") {
            pause(&self.dir, &self.stage);
        }
        Ok(value)
    }
}
struct Interrupted<'a> {
    dir: &'a Path,
    pin: Digest,
}
impl Receiver for Interrupted<'_> {
    fn receive(&self, job: CommittedJob<'_>) -> Result<()> {
        Synthetic::open(
            Sqlite::open(self.dir.join("receiver.sqlite"))?,
            TENANT,
            self.pin,
        )?
        .receive(job)?;
        pause(self.dir, "receiver");
    }
}

#[test]
fn boundary_child() {
    let Some(dir) = std::env::var_os("ADAPTIVE_APP_TEST_DIR").map(PathBuf::from) else {
        return;
    };
    let stage = std::env::var("ADAPTIVE_APP_TEST_STAGE").unwrap();
    let (pin_hex, proof, next): (String, Proof, Anchor) =
        checked::decode(&fs::read(dir.join("public.json")).unwrap()).unwrap();
    let pin = hex::FromHex::from_hex(pin_hex).unwrap();
    let store = Fault {
        store: Sqlite::open(dir.join("app.sqlite")).unwrap(),
        dir: dir.clone(),
        stage: stage.clone(),
    };
    let host = Host::open(store, TENANT, pin, specs()).unwrap();
    if stage == "receiver" {
        host.deliver(&worker(), "job-a", &Interrupted { dir: &dir, pin })
            .unwrap();
    } else if stage.starts_with("upgrade") {
        let next_pin = next.fingerprint().unwrap();
        let p = raw(&host.checkpoint(&governor()).unwrap(), UPGRADE, &next_pin);
        host.upgrade(&governor(), next, next_pin, &p, &position(&host), || NOW)
            .unwrap();
    } else {
        host.accept(&approver(), "r", &proof, || NOW).unwrap();
    }
    panic!("did not reach test boundary")
}

fn interrupt(dir: &Path, stage: &str) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "sqlite::boundary_child", "--nocapture"])
        .env("ADAPTIVE_APP_TEST_DIR", dir)
        .env("ADAPTIVE_APP_TEST_STAGE", stage)
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !dir.join(stage).is_file() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("child exited early at {stage}: {status}");
        }
        if start.elapsed() > Duration::from_secs(30) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("child did not reach {stage}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
}

#[test]
fn hard_kill_around_commit_upgrade_and_receiver_acknowledgement() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let file = dir.join("app.sqlite");
    let (host, pin) = fresh(Sqlite::open(&file).unwrap());
    let proof = ready(&host, preview("a"), "r");
    let mut cfg = policy();
    cfg.version += 1;
    let (next, next_pin) = enroll(cfg);
    fs::write(
        dir.join("public.json"),
        serde_json::to_vec(&(hex::encode(pin), proof.clone(), next)).unwrap(),
    )
    .unwrap();
    let before = position(&host);
    drop(host);
    let reopen = || Host::open(Sqlite::open(&file).unwrap(), TENANT, pin, specs()).unwrap();
    interrupt(dir, "decision-before");
    assert_eq!(position(&reopen()), before);
    assert!(reopen().lookup(&auditor(), "r").unwrap().is_none());
    interrupt(dir, "decision-after");
    let host = reopen();
    let trusted = host.lookup(&auditor(), "r").unwrap().unwrap();
    assert_eq!(
        host.accept(&approver(), "r", &proof, || panic!()),
        Ok(Outcome::AlreadyAccepted(trusted.clone()))
    );
    let before = position(&host);
    drop(host);
    interrupt(dir, "upgrade-before");
    assert_eq!(position(&reopen()), before);
    interrupt(dir, "upgrade-after");
    let host = reopen();
    assert_eq!(
        host.checkpoint(&governor())
            .unwrap()
            .anchor()
            .fingerprint()
            .unwrap(),
        next_pin
    );
    assert_eq!(host.checkpoint(&governor()).unwrap().sequence(), 2);
    let archived = host.evidence(&auditor(), "r").unwrap();
    assert_eq!(archived.verify(&trusted, pin), Ok(preview("a")));
    assert_eq!(
        host.delivery(&worker(), "job-a"),
        Ok(Some(Delivery::Pending))
    );
    drop(host);
    interrupt(dir, "receiver");
    let host = reopen();
    assert_eq!(
        host.delivery(&worker(), "job-a"),
        Ok(Some(Delivery::Uncertain))
    );
    let receiver = Synthetic::open(
        Sqlite::open(dir.join("receiver.sqlite")).unwrap(),
        TENANT,
        pin,
    )
    .unwrap();
    assert_eq!(receiver.count(), Ok(1));
    assert_eq!(
        host.deliver(&worker(), "job-a", &receiver),
        Ok(Delivery::Observed)
    );
    assert_eq!(receiver.count(), Ok(1));
    assert_eq!(
        host.job(&worker(), "job-a"),
        receiver.lookup(TENANT, "job-a")
    );
    let stats = host.stats(&auditor()).unwrap();
    assert_eq!((stats.accepted, stats.jobs, stats.observed), (1, 1, 1));
}
