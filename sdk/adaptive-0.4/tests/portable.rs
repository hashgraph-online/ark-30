//! Extra checks for the portable verifier and the wallet prompt boundary.
use ark30_adaptive::{
    Ark30Id, Checkpoint, Classical, Profile, Proof,
    app::{Evidence, MAX_EVIDENCE, Receipt, SigningPlan, UnixSeconds},
    checked,
};
use ark30_codec::Value;
use ark30_core::SignatureBundle;
use serde::Deserialize;

#[rustfmt::skip]
#[path = "../../adaptive-0.3/tests/compat.rs"]
mod compat;

#[derive(Deserialize)]
struct Vector {
    before: Checkpoint,
    proof: Proof,
}

#[test]
fn issuer_signatures_are_verified_before_the_wallet_prompt() {
    let vectors: Vec<Vector> =
        serde_json::from_slice(include_bytes!("../../adaptive-0.3/tests/openssl-v1.json")).unwrap();
    for Vector { before, mut proof } in vectors {
        if !matches!(
            proof.profile,
            Profile::HybridStandard | Profile::HybridProtected
        ) {
            continue;
        }
        proof.account_signature.clear();
        let plan = |p| {
            SigningPlan::new(
                &before,
                p,
                "fixture.approve",
                b"portable approval 1042",
                proof.profile,
                UnixSeconds(proof.issued_at),
            )
        };
        let prepared = plan(proof.clone()).unwrap();
        assert_eq!(prepared.slots().len(), 1);
        assert!(!prepared.slots()[0].attached);
        let bundle = SignatureBundle::decode(&proof.pq.as_ref().unwrap().signatures).unwrap();
        for index in 0..bundle.entries.len() {
            let mut broken = proof.clone();
            let mut damaged = bundle.clone();
            damaged.entries[index].signature[0] ^= 1;
            broken.pq.as_mut().unwrap().signatures = damaged.encode().unwrap();
            assert!(plan(broken).is_err());
        }
        let mut missing = proof.clone();
        missing.pq = None;
        assert!(plan(missing).is_err());
        let mut unknown = proof.clone();
        let bytes = &mut unknown.pq.as_mut().unwrap().signatures;
        let mut encoded = ark30_codec::decode(bytes).unwrap();
        let Value::Map(fields) = &mut encoded else {
            panic!()
        };
        let Value::Array(entries) = &mut fields[1].1 else {
            panic!()
        };
        let Value::Array(pair) = &mut entries[0] else {
            panic!()
        };
        pair[0] = Value::Unsigned(65535);
        *bytes = ark30_codec::encode(&encoded).unwrap();
        assert!(checked::proof(&serde_json::to_vec(&unknown).unwrap()).is_err());
        assert!(plan(unknown).is_err());
    }
    assert!(checked::decode::<Profile>(br#""unsupported""#).is_err());
}

#[test]
fn classical_keys_and_signatures_preserve_reference_rejections() {
    let fixture: serde_json::Value = checked::decode(include_bytes!("dual-reversed.json")).unwrap();
    let cp: Checkpoint = serde_json::from_value(fixture["checkpoint"].clone()).unwrap();
    let key = &cp.anchor().account_key;
    let message = hex::decode(fixture["message"].as_str().unwrap()).unwrap();
    let signature =
        hex::decode(fixture["signatures"]["ecdsa-secp256k1"].as_str().unwrap()).unwrap();
    let ec = Classical::Secp256k1;
    ec.verify(key, &message, &signature).unwrap();
    for invalid in [&signature[..63], &[0; 64], &[0xff; 64]] {
        assert!(ec.verify(key, &message, invalid).is_err());
    }
    // Same reference test as 0.3, using the established library for encoding.
    let low = k256::ecdsa::Signature::from_slice(&signature).unwrap();
    let high =
        k256::ecdsa::Signature::from_scalars(low.r().to_bytes(), (-*low.s()).to_bytes()).unwrap();
    assert_eq!(high.normalize_s(), low);
    assert!(ec.verify(key, &message, &high.to_bytes()).is_err());
    let uncompressed = k256::ecdsa::VerifyingKey::from_sec1_bytes(key)
        .unwrap()
        .to_sec1_point(false);
    for invalid in [uncompressed.as_bytes(), &[0; 33], &[4; 33], &[0xff; 33]] {
        assert!(ec.validate_key(invalid).is_err());
    }
    let mut identity = [0; 32];
    identity[0] = 1;
    for invalid in [identity, [0; 32], [0xff; 32]] {
        assert!(Classical::Ed25519.validate_key(&invalid).is_err());
    }
    assert!(Ark30Id::generate().is_err());
}

#[test]
fn decode_evidence_enforces_the_original_document_limit_and_duplicate_checks() {
    let raw = include_str!("../../../starters/adaptive-0.3/sample/evidence.json");
    let receipt: Receipt = checked::decode(include_bytes!(
        "../../../starters/adaptive-0.3/sample/receipt.json"
    ))
    .unwrap();
    let pin = hex::decode(include_str!("../../../starters/adaptive-0.3/sample/pin.txt").trim())
        .unwrap()
        .try_into()
        .unwrap();
    let evidence = Evidence::decode_bytes(raw.as_bytes()).unwrap();
    assert_eq!(evidence.verify(&receipt, pin).unwrap(), evidence.terms);
    assert!(evidence.verify(&receipt, [0; 64]).is_err());
    let compact = String::from_utf8(evidence.bytes().unwrap()).unwrap();
    let duplicate = compact.replace(
        r#""project":"docs""#,
        r#""project":"docs","pro\u006aect":"docs""#,
    );
    assert_ne!(compact, duplicate);
    assert!(Evidence::decode_bytes(duplicate.as_bytes()).is_err());
    let mut bytes = compact.into_bytes();
    bytes.resize(MAX_EVIDENCE, b' ');
    assert!(Evidence::decode_bytes(&bytes).is_ok());
    bytes.push(b' ');
    assert!(Evidence::decode_bytes(&bytes).is_err());
}
