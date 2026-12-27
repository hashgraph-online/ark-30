//! Upgrade and recovery with the same identity, enrolled wallet and retained history.
#![cfg(feature = "invoice")]

use ark30_adaptive::{
    Classical, Issuer, Profile, Proof, UPGRADE,
    host::{
        Error, UnixSeconds,
        invoice::{
            CancellationOutcome, Host, Invoice, MAX_BOOK_BYTES, MAX_INVOICES, OPERATION, Outcome,
        },
    },
};
use ark30_keystore::{MemoryStore, SnapshotStore};
use ed25519_dalek::{Signer, SigningKey};

const NOW: UnixSeconds = UnixSeconds(1_800_000_000);
const STARTER: &str = include_str!("../config/starter.json");
const HYBRID: &str = include_str!("../config/example.json");
type Book = Host<MemoryStore, MemoryStore>;

fn invoice(n: usize) -> Invoice {
    Invoice {
        tenant: "north".into(),
        invoice: format!("invoice-{n}"),
        revision: 1,
        beneficiary: "vendor".into(),
        currency: "EUR".into(),
        amount_minor: 7500,
        effect: format!("approve-{n}"),
        profile: Profile::Classical,
    }
}
fn wallet() -> SigningKey {
    SigningKey::from_bytes(&[37u8; 32])
}
fn setup() -> anyhow::Result<(Book, MemoryStore, MemoryStore, [u8; 64])> {
    let (anchor, _) = Issuer::enroll(
        serde_json::from_str(STARTER)?,
        wallet().verifying_key().to_bytes().to_vec(),
    )?;
    let pin = anchor.fingerprint()?;
    let w = MemoryStore::new();
    let v = MemoryStore::new();
    Ok((
        Book::install(w.clone(), v.clone(), "north", anchor, pin)?,
        w,
        v,
        pin,
    ))
}
fn signed(book: &Book, operation: &str, payload: &[u8]) -> anyhow::Result<Proof> {
    let (mut p, message) = book
        .checkpoint()?
        .prepare(operation, payload, None, NOW.0, None)?;
    p.account_signature = wallet().sign(&message).to_bytes().to_vec();
    Ok(p)
}
fn store(data: &[u8]) -> anyhow::Result<MemoryStore> {
    let mut s = MemoryStore::new();
    s.commit(None, data, &mut |_| false)?;
    Ok(s)
}

#[test]
fn preflight_closure_and_governance_preserve_history() -> anyhow::Result<()> {
    let (mut book, w, v, pin) = setup()?;
    let (next, _) = Issuer::enroll(
        serde_json::from_str(HYBRID)?,
        wallet().verifying_key().to_bytes().to_vec(),
    )?;
    let next_pin = next.fingerprint()?;
    let settled = invoice(1);
    book.register(settled.clone())?;
    let proof = signed(&book, OPERATION, &settled.action("first")?)?;
    let Outcome::Accepted(receipt) = book.accept(&settled.effect, "first", &proof, || NOW)? else {
        panic!()
    };
    let stale = book.position()?;
    let a = invoice(2);
    let b = invoice(3);
    book.register(a.clone())?;
    book.register(b.clone())?;
    let pending = signed(&book, OPERATION, &a.action("second")?)?;
    let before = book.position()?;
    assert_eq!(book.preflight_upgrade(&next, pin), Err(Error::Rejected));
    let review = book.preflight_upgrade(&next, next_pin)?;
    assert_eq!(review.position, before);
    assert_eq!(review.successor_profile, Profile::HybridStandard);
    assert_eq!(review.successor_accounts, [Classical::Ed25519]);
    assert_eq!(review.blockers.len(), 2);
    assert_eq!(review.blockers[0].invoice, a);
    assert_eq!(review.blockers[0].required, [Classical::Ed25519]);
    assert!(review.blockers[0].proposed.is_none());
    assert_eq!(review.blockers[1].invoice, b);
    let upgrade = signed(&book, UPGRADE, &next_pin)?;
    assert_eq!(
        book.upgrade(&upgrade, next.clone(), next_pin, || NOW),
        Err(Error::UpgradeBlocked)
    );
    assert_eq!(
        book.cancel(&before, &settled, "audit"),
        Err(Error::Conflict)
    );
    assert_eq!(
        book.cancel(&stale, &a, "audit"),
        Err(Error::StaleCheckpoint)
    );
    let mut changed = a.clone();
    changed.amount_minor += 1;
    assert_eq!(
        book.cancel(&before, &changed, "audit"),
        Err(Error::Conflict)
    );
    assert_eq!(book.cancel(&before, &a, ""), Err(Error::Rejected));
    assert_eq!(book.position()?, before);
    let old_bytes = w.read()?.unwrap();
    assert_eq!(
        book.cancel(&before, &a, "audit-1")?,
        CancellationOutcome::Cancelled
    );
    assert_eq!(
        book.cancel(&before, &b, "audit-2"),
        Err(Error::StaleCheckpoint)
    );
    let remaining = book.preflight_upgrade(&next, next_pin)?;
    assert_eq!(remaining.blockers.len(), 1);
    assert_eq!(
        book.cancel(&remaining.position, &b, "audit-2")?,
        CancellationOutcome::Cancelled
    );
    assert_eq!(
        book.accept(&a.effect, "second", &pending, || NOW),
        Err(Error::Cancelled)
    );
    assert_eq!(book.checkpoint()?.sequence(), 1);
    assert!(book.preflight_upgrade(&next, next_pin)?.blockers.is_empty());
    let mut invalid = upgrade.clone();
    invalid.account_signature.clear();
    assert_eq!(
        book.upgrade(&invalid, next.clone(), next_pin, || NOW),
        Err(Error::Rejected)
    );
    book.upgrade(&upgrade, next, next_pin, || NOW)?;
    let latest = book.position()?;
    drop(book);
    assert!(matches!(
        Book::open_at(
            store(&old_bytes)?,
            store(&old_bytes)?,
            "north",
            pin,
            &latest
        ),
        Err(Error::RecoveryRequired)
    ));
    let mut book = Book::open_at(w, v, "north", pin, &latest)?;
    assert_eq!(book.checkpoint()?.sequence(), 2);
    assert_eq!(book.lookup("first")?, Some(receipt.clone()));
    assert_eq!(
        book.accept(&settled.effect, "first", &proof, || UnixSeconds(
            proof.expires_at
        ))?,
        Outcome::AlreadyAccepted(receipt)
    );
    assert_eq!(
        book.cancel(&before, &a, "audit-1")?,
        CancellationOutcome::AlreadyCancelled
    );
    assert_eq!(book.cancel(&before, &a, "different"), Err(Error::Conflict));
    assert_eq!(book.cancellation(&a.effect)?.unwrap().0, a);
    assert_eq!(
        book.accept(&a.effect, "second", &pending, || NOW),
        Err(Error::Cancelled)
    );
    assert_eq!(
        book.revise(
            1,
            Invoice {
                revision: 2,
                ..a.clone()
            }
        ),
        Err(Error::Cancelled)
    );
    for replacement in [
        Invoice {
            profile: Profile::HybridStandard,
            invoice: "different".into(),
            ..a.clone()
        },
        Invoice {
            profile: Profile::HybridStandard,
            effect: "different".into(),
            ..a
        },
    ] {
        assert_eq!(book.register(replacement), Err(Error::Conflict));
    }
    let cap = book.capacity()?;
    assert_eq!(
        (cap.approved, cap.pending, cap.cancelled, cap.remaining),
        (1, 0, 2, 61)
    );
    assert_eq!(book.position()?, latest);
    Ok(())
}

#[test]
fn slots_and_bytes_have_independent_bounds() -> anyhow::Result<()> {
    let (mut book, w, v, pin) = setup()?;
    for i in 0..MAX_INVOICES {
        book.register(invoice(i))?;
    }
    book.cancel(&book.position()?, &invoice(0), "operator-1")?;
    let cap = book.capacity()?;
    assert_eq!(cap.remaining, 0);
    assert_eq!(cap.bytes_used, w.read()?.unwrap().len());
    assert_eq!(cap.bytes_remaining + cap.bytes_used, MAX_BOOK_BYTES);
    let current = book.position()?;
    assert_eq!(book.register(invoice(MAX_INVOICES)), Err(Error::Capacity));
    assert_eq!(book.position()?, current);
    let mut bytes = w.read()?.unwrap();
    drop(book);
    assert_eq!(
        Book::open_at(w, v, "north", pin, &current)?.capacity()?,
        cap
    );
    // Exercise the independent read limit with syntactically valid JSON.
    bytes.resize(MAX_BOOK_BYTES, b' ');
    assert_eq!(
        Book::open(store(&bytes)?, store(&bytes)?, "north", pin)?
            .capacity()?
            .bytes_remaining,
        0
    );
    bytes.push(b' ');
    assert!(matches!(
        Book::open(store(&bytes)?, store(&bytes)?, "north", pin),
        Err(Error::RecoveryRequired)
    ));
    Ok(())
}

#[test]
fn suspension_and_invalid_closures_fail_closed() -> anyhow::Result<()> {
    let (mut book, w, _, pin) = setup()?;
    let a = invoice(1);
    book.register(a.clone())?;
    book.register(invoice(2))?;
    book.cancel(&book.position()?, &a, "audit")?;
    book.suspend()?;
    let position = book.position()?;
    assert_eq!(
        book.cancel(&position, &invoice(2), "another"),
        Err(Error::Suspended)
    );
    assert_eq!(book.position()?, position);
    let valid: serde_json::Value = serde_json::from_slice(&w.read()?.unwrap())?;
    for field in [
        "/format",
        "/entries/0/cancellation/reference",
        "/entries/0/cancellation/previous/generation",
    ] {
        let mut invalid = valid.clone();
        *invalid.pointer_mut(field).unwrap() = match field {
            "/format" => "ARK-30/INVOICE-BOOK/1".into(),
            "/entries/0/cancellation/reference" => "".into(),
            _ => position.generation.into(),
        };
        let bytes = serde_json::to_vec(&invalid)?;
        assert!(matches!(
            Book::open(store(&bytes)?, store(&bytes)?, "north", pin),
            Err(Error::RecoveryRequired)
        ));
    }
    Ok(())
}
