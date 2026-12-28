#![cfg(feature = "invoice")]
//! Kill a real file-backed writer at the durability boundaries and reconcile
//! using a new process. The fixture never uses production state or credentials.
#![cfg(unix)]

use ark30_adaptive::host::{
    Error, UnixSeconds, checked,
    invoice::{CancellationOutcome, Host, Invoice, OPERATION, Outcome, Position},
    sdk::{Config, Issuer, Profile, Proof},
};
use ark30_keystore::{Error as StorageError, FileStore, PersistStep, SnapshotStore};
use std::{fs, path::Path, process::Command, time::Duration};

const TIME: UnixSeconds = UnixSeconds(1_800_000_000);
type Book = Host<FileStore, FileStore>;
struct Crash(FileStore, String);
impl SnapshotStore for Crash {
    fn read(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.0.read()
    }
    fn commit(
        &mut self,
        old: Option<[u8; 64]>,
        data: &[u8],
        _: &mut dyn FnMut(PersistStep) -> bool,
    ) -> Result<(), StorageError> {
        self.0.commit(old, data, &mut |step| {
            if matches!(
                (self.1.as_str(), step),
                ("before" | "cancel-before", PersistStep::AfterFileSync)
                    | ("after" | "cancel-after", PersistStep::AfterDirectorySync)
            ) {
                std::process::exit(72)
            }
            false
        })
    }
}

fn files(root: &Path) -> (FileStore, FileStore) {
    let witness = (0..200)
        .find_map(|_| match FileStore::open(root.join("witness")) {
            Ok(s) => Some(s),
            Err(StorageError::Conflict) => {
                std::thread::sleep(Duration::from_millis(10));
                None
            }
            Err(e) => panic!("{e}"),
        })
        .expect("writer lock unavailable");
    (witness, FileStore::open(root.join("view")).unwrap())
}

#[test]
fn file_drill() {
    if let Ok(dir) = std::env::var("ARK30_DISPOSABLE_INVOICE_TEST") {
        let root = Path::new(&dir);
        let mode = std::env::var("ARK30_INVOICE_TEST_PHASE").unwrap();
        let id = std::env::var("ARK30_INVOICE_TEST_ID").unwrap();
        let pin = fs::read(root.join("pin")).unwrap().try_into().unwrap();
        let (w, v) = files(root);
        let mut host = Host::open(Crash(w, mode.clone()), v, "north", pin).unwrap();
        if id == "cancel" {
            let (position, invoice): (Position, Invoice) =
                checked::decode(&fs::read(root.join("review")).unwrap()).unwrap();
            match host.cancel(&position, &invoice, "operator-1") {
                Ok(CancellationOutcome::Cancelled) if mode == "cancel-reply" => {
                    std::process::exit(72)
                }
                Ok(CancellationOutcome::Cancelled) => std::process::exit(73),
                Err(Error::Conflict) => std::process::exit(75),
                other => panic!("unexpected cancellation {other:?}"),
            }
        }
        let p: Proof = checked::proof(&fs::read(root.join(&id)).unwrap()).unwrap();
        match host.accept("approve", &id, &p, || TIME) {
            Ok(Outcome::Accepted(_)) if mode == "reply" => std::process::exit(72),
            Ok(Outcome::Accepted(_)) => std::process::exit(73),
            Ok(Outcome::AlreadyAccepted(_)) => std::process::exit(74),
            Err(Error::Conflict | Error::Cancelled) => std::process::exit(75),
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    let cfg: Config = serde_json::from_str(
        r#"{"protocol":"ARK-30/ADAPTIVE/1","domain":"billing.example",
        "network":"local","identity":"ap","version":1,"max_age_seconds":60,
        "operations":[{"operation":"invoice.approve","profile":"standard"}]}"#,
    )
    .unwrap();
    let (a, mut issuer) = Issuer::enroll(cfg, vec![]).unwrap();
    let pin = a.fingerprint().unwrap();
    for mode in [
        "before",
        "after",
        "reply",
        "identical",
        "competing",
        "cancel-before",
        "cancel-after",
        "cancel-reply",
        "race",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (w, v) = files(root);
        let mut host = Book::install(w, v, "north", a.clone(), pin).unwrap();
        let invoice = Invoice {
            tenant: "north".into(),
            invoice: "1042".into(),
            revision: 1,
            beneficiary: "v7".into(),
            currency: "EUR".into(),
            amount_minor: 7500,
            effect: "approve".into(),
            profile: Profile::Standard,
        };
        host.register(invoice.clone()).unwrap();
        let reviewed = host.position().unwrap();
        fs::write(
            root.join("review"),
            serde_json::to_vec(&(&reviewed, &invoice)).unwrap(),
        )
        .unwrap();
        fs::write(root.join("pin"), pin).unwrap();
        for id in ["r1", "r2"] {
            let (p, _) = host
                .checkpoint()
                .unwrap()
                .prepare(
                    OPERATION,
                    &invoice.action(id).unwrap(),
                    None,
                    TIME.0,
                    Some(&mut issuer),
                )
                .unwrap();
            fs::write(root.join(id), serde_json::to_vec(&p).unwrap()).unwrap();
        }
        drop(host);
        let spawn = |id: &str| {
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "file_drill"])
                .env("ARK30_DISPOSABLE_INVOICE_TEST", root)
                .env("ARK30_INVOICE_TEST_PHASE", mode)
                .env("ARK30_INVOICE_TEST_ID", id)
                .spawn()
                .unwrap()
        };
        let mut first = spawn(if mode.starts_with("cancel-") {
            "cancel"
        } else {
            "r1"
        });
        if matches!(mode, "identical" | "competing" | "race") {
            let mut second = spawn(match mode {
                "identical" => "r1",
                "race" => "cancel",
                _ => "r2",
            });
            let mut results = [
                first.wait().unwrap().code().unwrap(),
                second.wait().unwrap().code().unwrap(),
            ];
            results.sort();
            assert_eq!(results, [73, if mode == "identical" { 74 } else { 75 }]);
        } else {
            assert_eq!(first.wait().unwrap().code(), Some(72));
        }
        let (w, v) = files(root);
        let mut host = if matches!(mode, "after" | "cancel-after") {
            let position = Book::inspect(&w, "north", pin).unwrap();
            assert_ne!(w.read().unwrap(), v.read().unwrap());
            Book::restore(w, v, "north", pin, &position).unwrap()
        } else {
            Book::open(w, v, "north", pin).unwrap()
        };
        let cancelled = host.cancellation("approve").unwrap().is_some();
        if mode != "race" {
            assert_eq!(cancelled, matches!(mode, "cancel-after" | "cancel-reply"));
        }
        if cancelled {
            assert_eq!(
                host.cancel(&reviewed, &invoice, "operator-1").unwrap(),
                CancellationOutcome::AlreadyCancelled
            );
            let proof = checked::proof(&fs::read(root.join("r1")).unwrap()).unwrap();
            assert_eq!(
                host.accept("approve", "r1", &proof, || TIME),
                Err(Error::Cancelled)
            );
        }
        let expected = u64::from(!cancelled && !matches!(mode, "before" | "cancel-before"));
        assert_eq!(host.checkpoint().unwrap().sequence(), expected);
        assert_eq!(
            host.position().unwrap().generation,
            reviewed.generation + expected + u64::from(cancelled)
        );
        let receipts = ["r1", "r2"]
            .iter()
            .filter(|id| host.lookup(id).unwrap().is_some())
            .count();
        assert_eq!(receipts as u64, expected);
    }
}
