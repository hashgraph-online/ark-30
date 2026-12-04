//! Interoperability and authority-boundary regressions for the adaptive wire.
use ark30_adaptive::{
    Anchor, Checkpoint, Classical, Config, Issuer, Profile, Proof, Rule, UPGRADE,
};
use ark30_core::{PublicKeyBundle, SignatureBundle};
use hiero_sdk::PrivateKey;
use secp256k1::SecretKey;

const NOW: u64 = 1_800_000_000;
const DATA: &[u8] = b"invoice 1042, EUR 75.00";

#[test]
fn two_wallet_policy_can_select_either_account_or_require_both_and_both_pq_signatures() {
    let cfg: Config = serde_json::from_str(include_str!("../config/two-wallets.json")).unwrap();
    let ed = PrivateKey::generate_ed25519();
    let ec = PrivateKey::generate_ecdsa();
    let primary = ec.public_key().to_bytes_raw();
    assert!(Issuer::enroll(cfg.clone(), primary.clone()).is_err());
    let mut invalid = cfg.clone();
    invalid.operations[0].step_up.push(Profile::HybridStandard);
    assert!(invalid.validate().is_err()); // Would drop ECDSA during this login's step-up.
    let (anchor, mut issuer) =
        Issuer::enroll_accounts(cfg, primary, ed.public_key().to_bytes_raw()).unwrap();
    let pin = anchor.fingerprint().unwrap();
    let mut state = Checkpoint::install(anchor, &pin).unwrap();
    for (op, primary, additional) in [
        ("session.open", true, false),
        ("invoice.approve", false, true),
        ("beneficiary.change", true, true),
    ] {
        let (mut proof, message) = state
            .prepare(op, DATA, None, NOW, Some(&mut issuer))
            .unwrap();
        if primary {
            proof.account_signature = ec.sign(&message);
        }
        if additional {
            assert!(state.verify(&proof, op, DATA, NOW).is_err());
            proof.additional_signature = ed.sign(&message);
        }
        if primary && additional {
            let mut missing = proof.clone();
            missing.account_signature.clear();
            assert!(state.verify(&missing, op, DATA, NOW).is_err());
            let mut swapped = proof.clone();
            std::mem::swap(
                &mut swapped.account_signature,
                &mut swapped.additional_signature,
            );
            assert!(state.verify(&swapped, op, DATA, NOW).is_err());
        }
        if !primary || !additional {
            let mut extra = proof.clone();
            if !primary {
                extra.account_signature = ec.sign(&message);
            }
            if !additional {
                extra.additional_signature = ed.sign(&message);
            }
            assert!(state.verify(&extra, op, DATA, NOW).is_err());
        }
        state = state.verify(&proof, op, DATA, NOW).unwrap();
    }
}

fn starter() -> Config {
    serde_json::from_str(include_str!("../config/starter.json")).unwrap()
}
fn expansion() -> Config {
    serde_json::from_str(include_str!("../config/example.json")).unwrap()
}
fn enroll(cfg: Config, account: &PrivateKey) -> (Checkpoint, Issuer) {
    let (anchor, issuer) = Issuer::enroll(cfg, account.public_key().to_bytes_raw()).unwrap();
    let pin = anchor.fingerprint().unwrap();
    (Checkpoint::install(anchor, &pin).unwrap(), issuer)
}
fn sign(
    state: &Checkpoint,
    issuer: &mut Issuer,
    wallet: &PrivateKey,
    op: &str,
    data: &[u8],
    requested: Option<Profile>,
) -> Proof {
    let (mut proof, message) = state
        .prepare(op, data, requested, NOW, Some(issuer))
        .unwrap();
    if proof.profile.has_classical() {
        // A separate SDK owns this account and signs exactly the bytes a wallet receives.
        proof.account_signature = wallet.sign(&message);
        wallet
            .public_key()
            .verify(&message, &proof.account_signature)
            .unwrap();
    }
    proof
}

#[test]
fn independent_hiero_accounts_sign_classical_and_hybrid_without_private_key_import() {
    for (algorithm, wallet) in [
        (Classical::Ed25519, PrivateKey::generate_ed25519()),
        (Classical::Secp256k1, PrivateKey::generate_ecdsa()),
    ] {
        let mut cfg = starter();
        cfg.classical_algorithm = Some(algorithm);
        cfg.operations.retain(|r| r.operation != UPGRADE);
        cfg.operations[1].profile = Profile::HybridStandard;
        let (state, mut issuer) = enroll(cfg, &wallet);
        let classical = sign(&state, &mut issuer, &wallet, "session.open", DATA, None);
        let next = state.verify(&classical, "session.open", DATA, NOW).unwrap();
        assert_eq!(
            state.head(Profile::HybridStandard).unwrap(),
            next.head(Profile::HybridStandard).unwrap()
        );
        let hybrid = sign(&next, &mut issuer, &wallet, "invoice.approve", DATA, None);
        let after = next.verify(&hybrid, "invoice.approve", DATA, NOW).unwrap();
        assert_eq!(after.sequence(), 2);
        assert_eq!(after.head(Profile::HybridStandard).unwrap().epoch, 1);
        assert!(after.verify(&hybrid, "invoice.approve", DATA, NOW).is_err());
        assert!(next.verify(&hybrid, "session.open", DATA, NOW).is_err());
        assert!(
            next.verify(&hybrid, "invoice.approve", b"other invoice", NOW)
                .is_err()
        );
        assert!(
            next.verify(&hybrid, "invoice.approve", DATA, hybrid.expires_at)
                .is_err()
        );
        assert!(
            next.verify(&hybrid, "invoice.approve", DATA, NOW - 1)
                .is_err()
        );
        let mut wrong = hybrid.clone();
        wrong.account_signature = classical.account_signature;
        assert!(next.verify(&wrong, "invoice.approve", DATA, NOW).is_err());
        assert!(
            next.verify(&hybrid, "invoice.approve", DATA, hybrid.expires_at - 1)
                .is_ok()
        );
    }
}

#[test]
fn classical_registry_uses_strict_ed25519_and_compact_low_s_ecdsa() {
    // RFC 8032 section 7.1 TEST 1, verification of the empty message.
    let key =
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    let sig = hex::decode(concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    ))
    .unwrap();
    Classical::Ed25519.verify(&key, b"", &sig).unwrap();
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1;
    assert!(Classical::Ed25519.validate_key(&identity_point).is_err());
    assert!(Classical::Ed25519.verify(&key, b"", &sig[..63]).is_err());
    let wallet = PrivateKey::generate_ecdsa();
    let key = wallet.public_key().to_bytes_raw();
    let mut sig = wallet.sign(DATA);
    Classical::Secp256k1.verify(&key, DATA, &sig).unwrap();
    let high_s = SecretKey::from_byte_array(sig[32..].try_into().unwrap())
        .unwrap()
        .negate();
    sig[32..].copy_from_slice(&high_s.secret_bytes());
    assert!(Classical::Secp256k1.verify(&key, DATA, &sig).is_err());
    assert!(Classical::Secp256k1.validate_key(&[4; 65]).is_err());
    assert!(Classical::Secp256k1.validate_key(&[0; 33]).is_err());
}

#[test]
fn config_is_closed_and_step_ups_preserve_the_floor() {
    let cfg = expansion();
    cfg.validate().unwrap();
    assert_eq!(
        cfg.select("invoice.approve", None).unwrap(),
        Profile::HybridStandard
    );
    assert_eq!(
        cfg.select("invoice.approve", Some(Profile::HybridProtected))
            .unwrap(),
        Profile::HybridProtected
    );
    for p in [Profile::Classical, Profile::Standard, Profile::Root] {
        assert!(cfg.select("invoice.approve", Some(p)).is_err());
        let mut weak = cfg.clone();
        weak.operations[1].step_up = vec![p];
        assert!(weak.validate().is_err());
    }
    assert!(cfg.select("unknown", None).is_err());
    let mut dup = cfg.clone();
    dup.operations.push(dup.operations[0].clone());
    assert!(dup.validate().is_err());
    let mut invalid_root = cfg;
    invalid_root.operations[3].profile = Profile::Classical;
    assert!(invalid_root.validate().is_err());
    assert!(serde_json::from_str::<Profile>("\"ml-dsa-or-ed25519\"").is_err());
    let text = include_str!("../config/starter.json")
        .replace("\"version\": 1", "\"version\": 1, \"version\": 2");
    assert!(serde_json::from_str::<Config>(&text).is_err());
    let text = include_str!("../config/starter.json")
        .replace("\"version\": 1", "\"version\": 1, \"fallback\": true");
    assert!(serde_json::from_str::<Config>(&text).is_err());
}

#[test]
fn commitment_and_every_mandatory_signature_are_enforced() {
    let wallet = PrivateKey::generate_ed25519();
    let (s, mut issuer) = enroll(expansion(), &wallet);
    let op = "beneficiary.change";
    assert!(
        s.prepare(op, DATA, Some(Profile::Classical), NOW, None)
            .is_err()
    );
    assert!(s.prepare(op, DATA, None, NOW, None).is_err());
    let proof = sign(&s, &mut issuer, &wallet, op, DATA, None);
    let check = |p: &Proof| s.verify(p, op, DATA, NOW).is_err();
    assert!(!check(&proof));
    let mut p = proof.clone();
    p.pq = None;
    assert!(check(&p));
    let mut p = proof.clone();
    p.account_signature.clear();
    assert!(check(&p));
    let mut p = proof.clone();
    p.profile = Profile::Classical;
    assert!(check(&p));
    let mut p = proof.clone();
    p.nonce[0] ^= 1;
    assert!(check(&p));
    let mut p = proof.clone();
    p.pq.as_mut().unwrap().next[0] ^= 1;
    assert!(check(&p));
    let mut p = proof.clone();
    p.pq.as_mut().unwrap().salt[0] ^= 1;
    assert!(check(&p));
    let mut p = proof.clone();
    p.anchor_id[0] ^= 1;
    assert!(check(&p));
    let mut p = proof.clone();
    p.protocol = "ARK-30/2.0".into();
    assert!(check(&p));
    let rotation = proof.pq.as_ref().unwrap();
    for i in 0..2 {
        let mut p = proof.clone();
        let mut signatures = SignatureBundle::decode(&rotation.signatures).unwrap();
        signatures.entries[i].signature[0] ^= 1;
        p.pq.as_mut().unwrap().signatures = signatures.encode().unwrap();
        assert!(check(&p));
    }
    let mut p = proof.clone();
    let mut signatures = SignatureBundle::decode(&rotation.signatures).unwrap();
    signatures.entries.remove(0);
    p.pq.as_mut().unwrap().signatures = signatures.encode().unwrap();
    assert!(check(&p));
    let mut keys = PublicKeyBundle::decode(&rotation.public_keys).unwrap();
    keys.entries.remove(1);
    p.pq.as_mut().unwrap().public_keys = keys.encode().unwrap();
    assert!(check(&p));
    assert_eq!(s.sequence(), 0);
    let base = sign(&s, &mut issuer, &wallet, "session.open", DATA, None);
    assert!(
        s.verify_as(&base, "session.open", DATA, Profile::HybridProtected, NOW)
            .is_err()
    );
    let stronger = sign(
        &s,
        &mut issuer,
        &wallet,
        "session.open",
        DATA,
        Some(Profile::HybridProtected),
    );
    s.verify_as(
        &stronger,
        "session.open",
        DATA,
        Profile::HybridProtected,
        NOW,
    )
    .unwrap();
}

#[test]
fn issuer_restart_retries_and_competing_actions_preserve_the_next_key() {
    let wallet = PrivateKey::generate_ed25519();
    let mut cfg = starter();
    cfg.operations = vec![Rule {
        operation: "pay".into(),
        profile: Profile::HybridStandard,
        step_up: vec![],
    }];
    let (s, mut issuer) = enroll(cfg, &wallet);
    let initial = issuer.snapshot().unwrap();
    let a = sign(&s, &mut issuer, &wallet, "pay", DATA, None);
    let b = sign(&s, &mut issuer, &wallet, "pay", b"competing", None);
    assert_ne!(a.nonce, b.nonce);
    assert_eq!(a.pq.as_ref().unwrap().next, b.pq.as_ref().unwrap().next);
    let s = s.verify(&a, "pay", DATA, NOW).unwrap();
    assert!(s.verify(&b, "pay", b"competing", NOW).is_err());
    let mut restored = Issuer::restore(s.anchor(), &initial).unwrap();
    let second = sign(&s, &mut restored, &wallet, "pay", DATA, None);
    let head = s.head(Profile::HybridStandard).unwrap();
    assert_eq!(head.epoch, 1);
    assert_eq!(head.commitment, a.pq.unwrap().next);
    let next = s.verify(&second, "pay", DATA, NOW).unwrap();
    assert!(
        next.prepare("pay", DATA, None, NOW, Some(&mut issuer))
            .is_err()
    );
    let third = sign(&next, &mut restored, &wallet, "pay", DATA, None);
    assert_eq!(
        next.verify(&third, "pay", DATA, NOW)
            .unwrap()
            .head(Profile::HybridStandard)
            .unwrap()
            .epoch,
        3
    );
}

#[test]
fn pq_only_suites_and_offline_root_use_the_original_ark_components() {
    let wallet = PrivateKey::generate_ed25519();
    let mut cfg = starter();
    cfg.operations = vec![
        Rule {
            operation: "sign".into(),
            profile: Profile::Standard,
            step_up: vec![Profile::Protected],
        },
        Rule {
            operation: "govern".into(),
            profile: Profile::Root,
            step_up: vec![],
        },
    ];
    let (mut state, mut operational) = enroll(cfg, &wallet);
    let root = operational.separate_root().unwrap();
    let mut root = Issuer::restore(state.anchor(), &root.snapshot().unwrap()).unwrap();
    let mut operational =
        Issuer::restore(state.anchor(), &operational.snapshot().unwrap()).unwrap();
    assert!(
        state
            .prepare("govern", DATA, None, NOW, Some(&mut operational))
            .is_err()
    );
    assert!(
        state
            .prepare("sign", DATA, None, NOW, Some(&mut root))
            .is_err()
    );
    for p in [Profile::Standard, Profile::Protected, Profile::Root] {
        let (op, signer) = if p == Profile::Root {
            ("govern", &mut root)
        } else {
            ("sign", &mut operational)
        };
        let proof = sign(&state, signer, &wallet, op, DATA, Some(p));
        assert!(proof.account_signature.is_empty());
        let mut extra = proof.clone();
        extra.account_signature = vec![0; 64];
        assert!(state.verify(&extra, op, DATA, NOW).is_err());
        state = state.verify(&proof, op, DATA, NOW).unwrap();
    }
}

#[test]
fn migration_binds_both_setups_and_rejects_rollback_and_weaker_revisions() {
    let wallet = PrivateKey::generate_ed25519();
    let (old, mut original) = enroll(starter(), &wallet);
    let (new, mut issuer) = enroll(expansion(), &wallet);
    let pin = new.anchor().fingerprint().unwrap();
    let proof = sign(&old, &mut original, &wallet, UPGRADE, &pin, None);
    assert!(old.verify(&proof, UPGRADE, &pin, NOW).is_err());
    assert!(
        old.upgrade(&proof, new.anchor().clone(), &[0; 64], NOW)
            .is_err()
    );
    let upgraded = old
        .upgrade(&proof, new.anchor().clone(), &pin, NOW)
        .unwrap();
    assert_eq!(upgraded.sequence(), 1);
    assert!(
        upgraded
            .upgrade(&proof, new.anchor().clone(), &pin, NOW)
            .is_err()
    );
    assert!(
        upgraded
            .prepare("invoice.approve", DATA, Some(Profile::Classical), NOW, None)
            .is_err()
    );
    let mut weak = expansion();
    weak.version += 1;
    weak.operations[1].profile = Profile::Classical;
    let (bad, _) = enroll(weak, &wallet);
    let bad_pin = bad.anchor().fingerprint().unwrap();
    let weak_proof = sign(&upgraded, &mut issuer, &wallet, UPGRADE, &bad_pin, None);
    assert!(
        upgraded
            .upgrade(&weak_proof, bad.anchor().clone(), &bad_pin, NOW)
            .is_err()
    );
    let mut cfg = expansion();
    cfg.version += 1;
    let (third, _) = enroll(cfg, &wallet);
    let third_pin = third.anchor().fingerprint().unwrap();
    assert!(
        upgraded
            .upgrade(&weak_proof, third.anchor().clone(), &third_pin, NOW)
            .is_err()
    );
    let root_proof = sign(&upgraded, &mut issuer, &wallet, UPGRADE, &third_pin, None);
    assert_eq!(root_proof.profile, Profile::Root);
    let next = upgraded
        .upgrade(&root_proof, third.anchor().clone(), &third_pin, NOW)
        .unwrap();
    assert_eq!(next.anchor().config.version, 3);
    assert_eq!(next.sequence(), 2);
}

#[test]
fn public_setup_fingerprint_binds_rules_scope_account_and_every_initial_commitment() {
    let wallet = PrivateKey::generate_ed25519();
    let (s, _) = enroll(expansion(), &wallet);
    let pin = s.anchor().fingerprint().unwrap();
    let mut reordered = s.anchor().clone();
    reordered.config.operations.reverse();
    for rule in &mut reordered.config.operations {
        rule.step_up.reverse();
    }
    assert_eq!(pin, reordered.fingerprint().unwrap());
    let rejects = |a: Anchor| Checkpoint::install(a, &pin).is_err();
    let mut a = reordered.clone();
    a.config.network.push('x');
    assert!(rejects(a));
    let mut a = reordered.clone();
    a.config.version += 1;
    assert!(rejects(a));
    let mut a = reordered.clone();
    a.genesis[1].commitment[0] ^= 1;
    assert!(rejects(a));
    let mut a = reordered.clone();
    a.account_key = PrivateKey::generate_ed25519().public_key().to_bytes_raw();
    assert!(rejects(a));
    let mut a = reordered;
    a.genesis.pop();
    assert!(rejects(a));
}
