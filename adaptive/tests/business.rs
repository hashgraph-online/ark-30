#![cfg(feature = "invoice")]
//! Exercise the separately locked invoice SDK with disposable software signers.
//! Only the public host and re-exported verifier APIs are used for approvals.
use ark30_adaptive::host::{
    Error, UnixSeconds, checked,
    invoice::{Evidence, Host, Invoice, OPERATION, Outcome, Position},
    sdk::{Anchor, Checkpoint, Classical, Config, Issuer, Profile, Proof, Rule, UPGRADE},
    signing::SigningPlan,
};
use ark30_keystore::MemoryStore;
use ed25519_dalek::{Signer, SigningKey};
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use sha3::{Digest, Keccak256, Sha3_512};

const NOW: UnixSeconds = UnixSeconds(2_000_000_000);
const TENANT: &str = "audit-north";
const HYBRID: Profile = Profile::HybridStandard;
type Book = Host<MemoryStore, MemoryStore>;

fn policy() -> Config {
    serde_json::from_str(r#"{
        "protocol":"ARK-30/ADAPTIVE/1","domain":"invoice.example","network":"local",
        "identity":"approver","version":1,"max_age_seconds":60,
        "classical_algorithm":"ecdsa-secp256k1",
        "account_requirements":[{"profile":"hybrid-standard","require":["ed25519","ecdsa-secp256k1"]}],
        "operations":[{"operation":"invoice.approve","profile":"classical","step_up":["hybrid-standard"]}]
    }"#).unwrap()
}

fn terms(id: &str) -> Invoice {
    Invoice {
        tenant: TENANT.into(),
        invoice: format!("invoice-{id}"),
        revision: 1,
        beneficiary: "b7".into(),
        currency: "GBP".into(),
        amount_minor: 50_001,
        effect: format!("approve-{id}"),
        profile: HYBRID,
    }
}

struct Wallets {
    primary: SecretKey,
    additional: SigningKey,
}

impl Wallets {
    fn new() -> Self {
        Self {
            primary: SecretKey::from_byte_array(ark30_crypto::random_array().unwrap()).unwrap(),
            additional: SigningKey::from_bytes(&ark30_crypto::random_array().unwrap()),
        }
    }

    fn enroll(&self, cfg: Config) -> (Anchor, Issuer) {
        let primary = PublicKey::from_secret_key(&Secp256k1::signing_only(), &self.primary);
        Issuer::enroll_accounts(
            cfg,
            primary.serialize().to_vec(),
            self.additional.verifying_key().to_bytes().to_vec(),
        )
        .unwrap()
    }

    fn sign(&self, algorithm: Classical, message: &[u8]) -> [u8; 64] {
        match algorithm {
            Classical::Ed25519 => self.additional.sign(message).to_bytes(),
            Classical::Secp256k1 => {
                let digest = Message::from_digest(Keccak256::digest(message).into());
                Secp256k1::signing_only()
                    .sign_ecdsa(digest, &self.primary)
                    .serialize_compact()
            }
        }
    }

    fn complete(&self, plan: &mut SigningPlan, reverse: bool) -> Proof {
        let mut slots = plan.slots().to_vec();
        if reverse {
            slots.reverse();
        }
        for slot in slots {
            let signature = self.sign(slot.algorithm, plan.message());
            plan.attach(slot.algorithm, &signature, NOW).unwrap();
            assert_eq!(
                plan.attach(slot.algorithm, &signature, NOW),
                Err(Error::Rejected)
            );
        }
        plan.complete(NOW).unwrap().proof().clone()
    }
}

struct Fixture {
    wallets: Wallets,
    issuer: Issuer,
    host: Book,
    witness: MemoryStore,
    view: MemoryStore,
    pin: [u8; 64],
}

impl Fixture {
    fn new(cfg: Config) -> Self {
        let wallets = Wallets::new();
        let (anchor, issuer) = wallets.enroll(cfg);
        let pin = anchor.fingerprint().unwrap();
        let (witness, view) = (MemoryStore::new(), MemoryStore::new());
        let host = Book::install(witness.clone(), view.clone(), TENANT, anchor, pin).unwrap();
        Self {
            wallets,
            issuer,
            host,
            witness,
            view,
            pin,
        }
    }

    fn position(&self) -> Position {
        Book::inspect(&self.witness, TENANT, self.pin).unwrap()
    }

    fn plan(&mut self, invoice: &Invoice, id: &str) -> SigningPlan {
        let cp = self.host.checkpoint().unwrap();
        let payload = invoice.action(id).unwrap();
        let (prepared, message) = cp
            .prepare(
                OPERATION,
                &payload,
                Some(HYBRID),
                NOW.0,
                Some(&mut self.issuer),
            )
            .unwrap();
        let proof = checked::proof(&serde_json::to_vec(&prepared).unwrap()).unwrap();
        let plan = SigningPlan::new(&cp, proof, OPERATION, &payload, HYBRID, NOW).unwrap();
        assert_eq!(plan.message(), message);
        plan
    }

    fn proof(&mut self, invoice: &Invoice, id: &str) -> Proof {
        let mut plan = self.plan(invoice, id);
        self.wallets.complete(&mut plan, false)
    }
}

#[test]
fn both_wallets_and_the_pq_signature_are_mandatory_in_either_order() {
    for reverse in [true, false] {
        let mut fixture = Fixture::new(policy());
        let invoice = terms("a");
        fixture.host.register(invoice.clone()).unwrap();
        let before = fixture.position();
        let mut plan = fixture.plan(&invoice, "r");
        assert_eq!(plan.slots().len(), 2);
        let wrong = fixture.wallets.sign(Classical::Ed25519, plan.message());
        assert_eq!(
            plan.attach(Classical::Secp256k1, &wrong, NOW),
            Err(Error::Rejected)
        );
        assert!(matches!(plan.complete(NOW), Err(Error::AwaitingSignature)));
        let proof = fixture.wallets.complete(&mut plan, reverse);

        for case in 0..5 {
            let mut invalid = proof.clone();
            match case {
                0 => invalid.account_signature.clear(),
                1 => invalid.additional_signature.clear(),
                2 => invalid.account_signature[0] ^= 1,
                3 => invalid.additional_signature[0] ^= 1,
                _ => *invalid.pq.as_mut().unwrap().signatures.last_mut().unwrap() ^= 1,
            }
            assert_eq!(
                fixture.host.accept(&invoice.effect, "r", &invalid, || NOW),
                Err(Error::Rejected)
            );
            assert_eq!(before, fixture.position());
        }
        assert!(matches!(
            fixture.host.accept(&invoice.effect, "r", &proof, || NOW),
            Ok(Outcome::Accepted(_))
        ));
        let after = fixture.host.checkpoint().unwrap();
        assert_eq!(after.sequence(), 1);
        assert_eq!(after.head(HYBRID).unwrap().epoch, 1);
    }
}

#[test]
fn additional_wallet_only_rejects_an_extra_primary_signature() {
    let mut cfg = policy();
    cfg.operations[0].profile = HYBRID;
    cfg.operations[0].step_up.clear();
    cfg.account_requirements[0].require = vec![Classical::Ed25519];
    let mut fixture = Fixture::new(cfg);
    let invoice = terms("a");
    fixture.host.register(invoice.clone()).unwrap();
    let mut plan = fixture.plan(&invoice, "r");
    assert_eq!(plan.slots().len(), 1);
    assert_eq!(plan.slots()[0].algorithm, Classical::Ed25519);
    let proof = fixture.wallets.complete(&mut plan, false);
    assert!(proof.account_signature.is_empty());
    let mut extra = proof.clone();
    extra.account_signature = fixture
        .wallets
        .sign(Classical::Secp256k1, plan.message())
        .to_vec();
    assert_eq!(
        fixture.host.accept(&invoice.effect, "r", &extra, || NOW),
        Err(Error::Rejected)
    );
    assert!(matches!(
        fixture.host.accept(&invoice.effect, "r", &proof, || NOW),
        Ok(Outcome::Accepted(_))
    ));
}

#[test]
fn a_policy_permitted_fallback_does_not_meet_the_registered_invoice_floor() {
    let mut weaker = policy();
    weaker.account_requirements[0].require = vec![Classical::Ed25519];
    assert!(
        weaker.validate().is_err(),
        "step-up dropped the default signer"
    );
    let mut fixture = Fixture::new(policy());
    let invoice = terms("a");
    fixture.host.register(invoice.clone()).unwrap();
    let cp = fixture.host.checkpoint().unwrap();
    let payload = invoice.action("r").unwrap();
    let (mut fallback, message) = cp.prepare(OPERATION, &payload, None, NOW.0, None).unwrap();
    fallback.account_signature = fixture
        .wallets
        .sign(Classical::Secp256k1, &message)
        .to_vec();
    cp.verify(&fallback, OPERATION, &payload, NOW.0).unwrap();
    let before = fixture.position();
    assert_eq!(
        fixture.host.accept(&invoice.effect, "r", &fallback, || NOW),
        Err(Error::Rejected)
    );
    assert_eq!(before, fixture.position());
    assert!(fixture.host.lookup("r").unwrap().is_none());
}

#[test]
fn individually_signed_substitutions_and_stale_revisions_leave_no_approval() {
    let mut fixture = Fixture::new(policy());
    let invoice = terms("a");
    fixture.host.register(invoice.clone()).unwrap();
    let before = fixture.position();
    for case in 0..8 {
        let mut altered = invoice.clone();
        let mut id = "r";
        match case {
            0 => altered.tenant = "audit-south".into(),
            1 => altered.invoice = "invoice-b".into(),
            2 => altered.revision += 1,
            3 => altered.beneficiary = "b8".into(),
            4 => altered.currency = "EUR".into(),
            5 => altered.amount_minor += 1,
            6 => altered.effect = "approve-b".into(),
            _ => id = "another",
        }
        let proof = fixture.proof(&altered, id);
        assert_eq!(
            fixture.host.accept(&invoice.effect, "r", &proof, || NOW),
            Err(Error::Rejected)
        );
        assert_eq!(fixture.position(), before);
    }
    let original = fixture.proof(&invoice, "r");
    let revised = Invoice {
        revision: 2,
        amount_minor: 50_002,
        ..invoice
    };
    fixture.host.revise(1, revised.clone()).unwrap();
    assert_eq!(
        fixture.host.accept(&revised.effect, "r", &original, || NOW),
        Err(Error::Rejected)
    );
    assert!(fixture.host.lookup("r").unwrap().is_none());
    let predecessor = fixture.host.checkpoint().unwrap();
    let approved = fixture.proof(&revised, "fresh");
    let Outcome::Accepted(receipt) = fixture
        .host
        .accept(&revised.effect, "fresh", &approved, || NOW)
        .unwrap()
    else {
        panic!()
    };
    let bytes = Evidence::export(revised.clone(), predecessor, approved, receipt.clone()).unwrap();
    assert_eq!(Evidence::verify_bytes(&bytes, &receipt).unwrap(), revised);
    let mut document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    document["invoice"]["beneficiary"] = "b8".into();
    assert!(Evidence::verify_bytes(&serde_json::to_vec(&document).unwrap(), &receipt).is_err());
    let mut wrong = receipt;
    wrong.accepted_at += 1;
    assert!(Evidence::verify_bytes(&bytes, &wrong).is_err());
}

#[test]
fn expiry_blocks_new_work_but_reopening_preserves_exact_retries_and_conflicts() {
    let mut fixture = Fixture::new(policy());
    let first = terms("a");
    let second = terms("b");
    fixture.host.register(first.clone()).unwrap();
    fixture.host.register(second.clone()).unwrap();
    let mut plan = fixture.plan(&first, "r");
    let proof = fixture.wallets.complete(&mut plan, false);
    let expiry = UnixSeconds(proof.expires_at);
    assert!(matches!(plan.complete(expiry), Err(Error::Expired)));
    let before = fixture.position();
    let mut clock = [NOW, expiry].into_iter();
    assert_eq!(
        fixture
            .host
            .accept(&first.effect, "r", &proof, || clock.next().unwrap()),
        Err(Error::Expired)
    );
    assert_eq!(fixture.position(), before);
    let Outcome::Accepted(receipt) = fixture
        .host
        .accept(&first.effect, "r", &proof, || UnixSeconds(expiry.0 - 1))
        .unwrap()
    else {
        panic!()
    };
    let committed = fixture.position();
    fixture.host = Book::open(
        fixture.witness.clone(),
        fixture.view.clone(),
        TENANT,
        fixture.pin,
    )
    .unwrap();
    assert_eq!(
        fixture.host.accept(&first.effect, "r", &proof, || expiry),
        Ok(Outcome::AlreadyAccepted(receipt.clone()))
    );
    let mut changed = proof.clone();
    changed.nonce[0] ^= 1;
    assert_eq!(
        fixture.host.accept(&first.effect, "r", &changed, || expiry),
        Err(Error::Conflict)
    );
    let same_id = fixture.proof(&second, "r");
    assert_eq!(
        fixture
            .host
            .accept(&second.effect, "r", &same_id, || UnixSeconds(expiry.0 - 1)),
        Err(Error::Conflict)
    );
    let same_effect = fixture.proof(&first, "fresh");
    assert_eq!(
        fixture
            .host
            .accept(&first.effect, "fresh", &same_effect, || UnixSeconds(
                expiry.0 - 1
            )),
        Err(Error::Conflict)
    );
    assert_eq!(fixture.position(), committed);
    assert_eq!(fixture.host.lookup("r").unwrap(), Some(receipt));
    assert!(fixture.host.lookup("fresh").unwrap().is_none());
}

#[test]
fn governance_cannot_reduce_the_default_dual_wallet_requirement() {
    let mut cfg = policy();
    cfg.operations[0].profile = HYBRID;
    cfg.operations[0].step_up.clear();
    cfg.operations.push(Rule {
        operation: "audit".into(),
        profile: Profile::Classical,
        step_up: vec![],
    });
    cfg.operation_accounts
        .insert("audit".into(), Classical::Ed25519);
    cfg.operations.push(Rule {
        operation: UPGRADE.into(),
        profile: Profile::Root,
        step_up: vec![],
    });
    let mut fixture = Fixture::new(cfg.clone());
    let before = fixture.position();
    let cp: Checkpoint = fixture.host.checkpoint().unwrap();
    cfg.version += 1;
    cfg.account_requirements.clear();
    cfg.validate().unwrap();
    let (weaker, _) = fixture.wallets.enroll(cfg);
    let pin = weaker.fingerprint().unwrap();
    let upgrade = cp
        .prepare(UPGRADE, &pin, None, NOW.0, Some(&mut fixture.issuer))
        .unwrap()
        .0;
    // There are no pending invoices. The policy itself must preserve the former default floor.
    assert!(cp.upgrade(&upgrade, weaker.clone(), &pin, NOW.0).is_err());
    assert_eq!(
        fixture.host.upgrade(&upgrade, weaker, pin, || NOW),
        Err(Error::Rejected)
    );
    assert_eq!(fixture.position(), before);
}

#[test]
fn typed_proof_identity_survives_json_formatting_and_rejects_ambiguous_fields() {
    let mut fixture = Fixture::new(policy());
    let invoice = Invoice {
        amount_minor: u64::MAX,
        ..terms("max")
    };
    let raw = serde_json::to_string(&invoice).unwrap();
    assert_eq!(checked::decode::<Invoice>(raw.as_bytes()).unwrap(), invoice);
    let rounded = raw.replace(&u64::MAX.to_string(), "1.0");
    assert!(checked::decode::<Invoice>(rounded.as_bytes()).is_err());
    fixture.host.register(invoice.clone()).unwrap();
    let proof = fixture.proof(&invoice, "r");
    let compact = serde_json::to_string(&proof).unwrap();
    let duplicate = compact.replacen(r#""epoch":0"#, r#""epoch":0,"\u0065poch":0"#, 1);
    assert_ne!(compact, duplicate);
    assert!(checked::proof(duplicate.as_bytes()).is_err());
    let trailing = format!("{compact} {{}}");
    assert!(checked::proof(trailing.as_bytes()).is_err());

    let formatted = serde_json::to_vec_pretty(&proof).unwrap();
    let imported = checked::proof(&formatted).unwrap();
    let Outcome::Accepted(receipt) = fixture
        .host
        .accept(&invoice.effect, "r", &imported, || NOW)
        .unwrap()
    else {
        panic!("unexpected prior decision")
    };
    let expected: [u8; 64] = Sha3_512::digest(compact.as_bytes()).into();
    assert_eq!(receipt.proof, expected);
    let committed = fixture.position();
    assert_eq!(
        fixture
            .host
            .accept(&invoice.effect, "r", &proof, || panic!()),
        Ok(Outcome::AlreadyAccepted(receipt))
    );
    assert_eq!(fixture.position(), committed);
}
