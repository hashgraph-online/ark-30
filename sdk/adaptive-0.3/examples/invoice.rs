//! One disposable supplier, one external wallet and one authoritative invoice book.
//! Run with cargo run --release --features invoice --example invoice.
#[path = "invoice/wallet.rs"]
mod wallet;

use anyhow::{Result, ensure};
use ark30_adaptive::{
    Anchor, Checkpoint, Classical, Issuer, Profile, Proof, UPGRADE, checked,
    host::{
        Error, UnixSeconds,
        invoice::{Evidence, Host, Invoice, OPERATION, Outcome},
        issuer::DurableIssuer,
        signing::{Lifecycle, SigningPlan, deployment},
    },
};
use ark30_keystore::FileStore;
use std::fs;
use wallet::Wallet;

const NOW: UnixSeconds = UnixSeconds(1_800_000_000);
const FIXTURE_PASSWORD: &[u8] = b"disposable-operations-fixture";
type Book = Host<FileStore, FileStore>;

// This function models an independently trusted registration ceremony. It
// provisions the public anchor and a separate trusted pin before delivery.
fn provision(config: &str, key: Vec<u8>) -> Result<(Anchor, [u8; 64], Issuer)> {
    let (anchor, issuer) = Issuer::enroll(checked::decode(config.as_bytes())?, key)?;
    let pin = anchor.fingerprint()?;
    Ok((anchor, pin, issuer))
}

fn terms(id: &str, profile: Profile) -> Invoice {
    Invoice {
        tenant: "north".into(),
        invoice: id.into(),
        revision: 1,
        beneficiary: "vendor7".into(),
        currency: "EUR".into(),
        amount_minor: 7500,
        effect: format!("approve-{id}-1"),
        profile,
    }
}

// Review the exact business terms on the wallet side before asking the child
// to sign. The host independently reconstructs them from its own registration.
fn sign(
    wallet: &mut Wallet,
    state: &Checkpoint,
    invoice: &Invoice,
    request: &str,
    proof: Proof,
    now: UnixSeconds,
) -> Result<Proof> {
    let mut plan = SigningPlan::new(
        state,
        proof,
        OPERATION,
        &invoice.action(request)?,
        invoice.profile,
        now,
    )?;
    ensure!(plan.slots().len() == 1 && plan.slots()[0].algorithm == Classical::Ed25519);
    ensure!(matches!(plan.complete(now), Err(Error::AwaitingSignature)));
    let signature = wallet.sign(plan.message())?;
    plan.attach(Classical::Ed25519, &signature, now)?;
    Ok(plan.complete(now)?.proof().clone())
}

fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--fixture-wallet") {
        return wallet::serve();
    }
    let dir = tempfile::tempdir()?;
    let file = |name: &str| FileStore::open(dir.path().join(name));
    let (mut wallet, public) = Wallet::start()?;
    let (original, pin, _) = provision(include_str!("../config/starter.json"), public.clone())?;
    let (next, next_pin, mut keys) = provision(include_str!("../config/example.json"), public)?;
    let root = keys.separate_root().expect("offline Root");
    DurableIssuer::create(
        file("root")?,
        &next,
        &root,
        true,
        b"separate-offline-fixture",
    )?;
    drop(root);
    DurableIssuer::create(file("issuer")?, &next, &keys, false, FIXTURE_PASSWORD)?;
    drop(keys);

    // Model separate channels. The verifier does not compute its pin from the received file.
    let delivered: Anchor = checked::decode(&serde_json::to_vec(&original)?)?;
    deployment(&delivered, &pin, Lifecycle::Governed, "retirement-1")?;
    ensure!(matches!(
        Book::install(
            file("witness")?,
            file("view")?,
            "north",
            delivered.clone(),
            next_pin
        ),
        Err(Error::Rejected)
    ));
    let mut book = Book::install(file("witness")?, file("view")?, "north", delivered, pin)?;
    let invoice = terms("1042", Profile::Classical);
    book.register(invoice.clone())?;
    let state = book.checkpoint()?;
    let review = book.position()?;
    let request = "request-1";
    let draft = |i: &Invoice| -> Result<Proof> {
        Ok(state
            .prepare(OPERATION, &i.action(request)?, Some(i.profile), NOW.0, None)?
            .0)
    };
    let different = Invoice {
        amount_minor: 7501,
        ..invoice.clone()
    };
    let wrong = sign(
        &mut wallet,
        &state,
        &different,
        request,
        draft(&different)?,
        NOW,
    )?;
    ensure!(book.accept(&invoice.effect, request, &wrong, || NOW) == Err(Error::Rejected));
    let unsigned = draft(&invoice)?;
    ensure!(book.accept(&invoice.effect, request, &unsigned, || NOW) == Err(Error::Rejected));
    ensure!(book.position()? == review);
    println!("Verified pin. Rejected a wrong pin, changed amount and missing signature.");

    let proof = sign(&mut wallet, &state, &invoice, request, unsigned, NOW)?;
    // The application archives public inputs before it submits an approval.
    let archive = dir.path().join("original.json");
    fs::write(&archive, serde_json::to_vec(&(&invoice, &state, &proof))?)?;
    let _lost_response = book.accept(&invoice.effect, request, &proof, || NOW)?;
    drop(book);
    let mut book = Book::open(file("witness")?, file("view")?, "north", pin)?;
    let receipt = book.lookup(request)?.expect("committed receipt");
    let later = UnixSeconds(proof.expires_at);
    ensure!(
        book.accept(&invoice.effect, request, &proof, || later)?
            == Outcome::AlreadyAccepted(receipt.clone())
    );
    ensure!(book.accept(&invoice.effect, "replay", &proof, || later) == Err(Error::Conflict));
    println!(
        "Recovered EUR 75.00 at sequence {} after expiry. Replay rejected.",
        receipt.sequence
    );

    let abandoned = terms("1043", Profile::Classical);
    book.register(abandoned.clone())?;
    let review = book.preflight_upgrade(&next, next_pin)?;
    ensure!(review.blockers.len() == 1 && review.blockers[0].invoice == abandoned);
    // The trusted accounting operator separately authorizes this exact closure.
    book.cancel(&review.position, &abandoned, "disposable-operator-review")?;
    ensure!(book.preflight_upgrade(&next, next_pin)?.blockers.is_empty());
    let old = book.checkpoint()?;
    let (mut upgrade, message) = old.prepare(UPGRADE, &next_pin, None, later.0, None)?;
    upgrade.account_signature = wallet.sign(&message)?;
    book.upgrade(&upgrade, next.clone(), next_pin, || later)?;
    let current = book.checkpoint()?;
    ensure!(current.anchor().config.identity == original.config.identity);
    ensure!(
        old.upgrade(&upgrade, next.clone(), &next_pin, later.0)?
            .anchor()
            .fingerprint()?
            == next_pin
    );
    println!(
        "Closed an abandoned invoice and installed policy 2 for {}.",
        next.config.identity
    );

    let second = terms("1044", Profile::HybridProtected);
    ensure!(book.capacity()?.remaining > 0);
    book.register(second.clone())?;
    let mut signer = DurableIssuer::open(file("issuer")?, &next, false, FIXTURE_PASSWORD)?;
    let less = Invoice {
        profile: Profile::HybridStandard,
        ..second.clone()
    };
    let too_weak = signer.prepare(
        &current,
        "weak",
        OPERATION,
        &less.action("weak")?,
        less.profile,
        later,
    )?;
    let too_weak = sign(&mut wallet, &current, &less, "weak", too_weak, later)?;
    let before = book.position()?;
    ensure!(book.accept(&second.effect, "weak", &too_weak, || later) == Err(Error::Rejected));
    ensure!(book.position()? == before);
    let now = UnixSeconds(too_weak.expires_at);
    let signed = signer.prepare(
        &current,
        "request-2",
        OPERATION,
        &second.action("request-2")?,
        second.profile,
        now,
    )?;
    let complete = sign(&mut wallet, &current, &second, "request-2", signed, now)?;
    ensure!(matches!(
        book.accept(&second.effect, "request-2", &complete, || now)?,
        Outcome::Accepted(_)
    ));
    drop(signer);
    wallet.finish()?;

    // For this temporary demo only, an in-memory variable models the externally
    // retained position. Real deployments need a separate authenticated store.
    let latest = book.position()?;
    drop(book);
    let book = Book::open_at(file("witness")?, file("view")?, "north", pin, &latest)?;
    let (terms, predecessor, historical) = checked::decode(&fs::read(archive)?)?;
    let evidence = Evidence::export(terms, predecessor, historical, receipt)?;
    let trusted = book.lookup(request)?.expect("retained receipt");
    ensure!(Evidence::verify_bytes(&evidence, &trusted)? == invoice);
    let capacity = book.capacity()?;
    ensure!((capacity.approved, capacity.cancelled, capacity.pending) == (2, 1, 0));
    println!(
        "Rejected the weaker profile. Verified receipt 1 after restart at sequence {}. Two approvals, one cancellation, no payments.",
        book.checkpoint()?.sequence()
    );
    Ok(())
}
