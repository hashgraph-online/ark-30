//! Provenance-tracked NIST ACVP required-parameter pure-signature corpus.
//! Hazardous expanded-key/internal APIs are used only with public NIST KAT
//! fixtures, never by the runtime provider or untrusted wallet import.
use ml_dsa::{KeyExport, KeyInit, Keypair};
use serde_json::Value;
use slh_dsa::signature::Keypair as SlhKeypair;

fn hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}
fn bytes(case: &Value, field: &str) -> Vec<u8> {
    hex(case[field].as_str().unwrap())
}
fn context(case: &Value) -> Vec<u8> {
    case.get("context")
        .map(|v| hex(v.as_str().unwrap()))
        .unwrap_or_default()
}

#[allow(deprecated)] // NIST sigGen supplies only expanded keys, not generation seeds.
fn ml<P: ml_dsa::MlDsaParams>(mode: &str, group: &Value, case: &Value) -> bool {
    let pk = bytes(case, "pk");
    match mode {
        "keyGen" => {
            let key = ml_dsa::SigningKey::<P>::new_from_slice(&bytes(case, "seed")).unwrap();
            key.verifying_key().to_bytes().as_slice() == pk
                && key.expanded_key().to_expanded().as_slice() == bytes(case, "sk")
        }
        "sigGen" => {
            let secret =
                ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(bytes(case, "sk").as_slice())
                    .unwrap();
            let key = ml_dsa::ExpandedSigningKey::<P>::from_expanded(&secret);
            let message = bytes(case, "message");
            let ctx = context(case);
            let rnd = if group["deterministic"].as_bool().unwrap() {
                vec![0; 32]
            } else {
                bytes(case, "rnd")
            };
            let rnd = ml_dsa::B32::try_from(rnd.as_slice()).unwrap();
            let prefix = [0, u8::try_from(ctx.len()).unwrap()];
            let signature = key.sign_internal(&[&prefix, &ctx, &message], &rnd);
            signature.encode().as_slice() == bytes(case, "signature")
                && key.verifying_key().to_bytes().as_slice() == pk
        }
        "sigVer" => {
            let key = ml_dsa::VerifyingKey::<P>::new_from_slice(&pk).unwrap();
            let signature = ml_dsa::Signature::<P>::try_from(bytes(case, "signature").as_slice());
            let valid = signature.is_ok_and(|signature| {
                key.verify_with_context(&bytes(case, "message"), &context(case), &signature)
            });
            valid == case["testPassed"].as_bool().unwrap()
        }
        _ => panic!("unsupported corpus mode"),
    }
}
fn slh<P: slh_dsa::ParameterSet>(mode: &str, group: &Value, case: &Value) -> bool {
    let pk = bytes(case, "pk");
    match mode {
        "keyGen" => {
            let key = slh_dsa::SigningKey::<P>::slh_keygen_internal(
                &bytes(case, "skSeed"),
                &bytes(case, "skPrf"),
                &bytes(case, "pkSeed"),
            );
            key.verifying_key().to_bytes().as_slice() == pk && key.to_vec() == bytes(case, "sk")
        }
        "sigGen" => {
            let key = slh_dsa::SigningKey::<P>::try_from(bytes(case, "sk").as_slice()).unwrap();
            let random = if group["deterministic"].as_bool().unwrap() {
                None
            } else {
                Some(bytes(case, "additionalRandomness"))
            };
            let signature = key
                .try_sign_with_context(&bytes(case, "message"), &context(case), random.as_deref())
                .unwrap();
            signature.to_vec() == bytes(case, "signature")
                && key.verifying_key().to_bytes().as_slice() == pk
        }
        "sigVer" => {
            let key = slh_dsa::VerifyingKey::<P>::try_from(pk.as_slice()).unwrap();
            let signature = slh_dsa::Signature::<P>::try_from(bytes(case, "signature").as_slice());
            let valid = signature.is_ok_and(|signature| {
                key.try_verify_with_context(&bytes(case, "message"), &context(case), &signature)
                    .is_ok()
            });
            valid == case["testPassed"].as_bool().unwrap()
        }
        _ => panic!("unsupported corpus mode"),
    }
}

fn corpus(json: &str, expected: usize) {
    let data: Value = serde_json::from_str(json).unwrap();
    let mode = data["mode"].as_str().unwrap();
    let mut total = 0;
    for group in data["testGroups"].as_array().unwrap() {
        for case in group["tests"].as_array().unwrap() {
            let passed = match group["parameterSet"].as_str().unwrap() {
                "ML-DSA-65" => ml::<ml_dsa::MlDsa65>(mode, group, case),
                "ML-DSA-87" => ml::<ml_dsa::MlDsa87>(mode, group, case),
                "SLH-DSA-SHAKE-192s" => slh::<slh_dsa::Shake192s>(mode, group, case),
                "SLH-DSA-SHAKE-256s" => slh::<slh_dsa::Shake256s>(mode, group, case),
                "SLH-DSA-SHA2-192s" => slh::<slh_dsa::Sha2_192s>(mode, group, case),
                "SLH-DSA-SHA2-256s" => slh::<slh_dsa::Sha2_256s>(mode, group, case),
                _ => panic!("unsupported corpus parameter"),
            };
            assert!(
                passed,
                "NIST {} {} group {} case {} failed",
                data["algorithm"], mode, group["tgId"], case["tcId"]
            );
            total += 1;
        }
    }
    assert_eq!(total, expected, "corpus coverage changed");
}
#[test]
fn nist_ml_dsa_keygen_50_cases() {
    corpus(include_str!("../../../vectors/nist/ml-keygen.json"), 50);
}
#[test]
fn nist_ml_dsa_siggen_60_cases() {
    corpus(include_str!("../../../vectors/nist/ml-siggen.json"), 60);
}
#[test]
fn nist_ml_dsa_sigver_30_cases() {
    corpus(include_str!("../../../vectors/nist/ml-sigver.json"), 30);
}
#[test]
fn nist_slh_dsa_keygen_20_cases() {
    corpus(include_str!("../../../vectors/nist/slh-keygen.json"), 20);
}
#[test]
fn nist_slh_dsa_siggen_28_cases() {
    corpus(include_str!("../../../vectors/nist/slh-siggen.json"), 28);
}
#[test]
fn nist_slh_dsa_sigver_28_cases() {
    corpus(include_str!("../../../vectors/nist/slh-sigver.json"), 28);
}

#[test]
fn nist_v2_sha2_keygen_20_cases() {
    corpus(include_str!("../../../vectors/nist-v2/slh-keygen.json"), 20);
}
#[test]
fn nist_v2_sha2_siggen_28_cases() {
    corpus(include_str!("../../../vectors/nist-v2/slh-siggen.json"), 28);
}
#[test]
fn nist_v2_sha2_sigver_28_cases() {
    corpus(include_str!("../../../vectors/nist-v2/slh-sigver.json"), 28);
}
