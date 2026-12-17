//! Public OpenSSL-generated Adaptive/1 fixtures. Verify historical signatures
//! using the recorded decision clock, never the machine's present time.
use ark30_adaptive::{Checkpoint, Profile, Proof};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    profile: Profile,
    before: Checkpoint,
    proof: Proof,
    message: String,
    after: Checkpoint,
}

#[test]
fn all_profiles_agree_with_openssl() {
    let rows: Vec<Vector> = serde_json::from_slice(include_bytes!("openssl-v1.json")).unwrap();
    let profiles = [
        Profile::Classical,
        Profile::HybridStandard,
        Profile::HybridProtected,
        Profile::Standard,
        Profile::Protected,
        Profile::Root,
    ];
    assert_eq!(rows.len(), profiles.len());
    for (row, profile) in rows.into_iter().zip(profiles) {
        assert_eq!(row.profile, profile);
        let mut proof = row.proof;
        let installed = Checkpoint::install(row.before.anchor().clone(), &proof.anchor_id).unwrap();
        assert_eq!(
            serde_json::to_vec(&installed).unwrap(),
            serde_json::to_vec(&row.before).unwrap()
        );
        let operation = "fixture.approve";
        let payload = b"portable approval 1042";
        let now = proof.issued_at;
        assert_eq!(
            installed
                .signing_message(&proof, operation, payload, now)
                .unwrap(),
            hex::decode(&row.message).unwrap()
        );
        let next = installed
            .verify_as(&proof, operation, payload, profile, now)
            .unwrap();
        assert_eq!(
            serde_json::to_vec(&next).unwrap(),
            serde_json::to_vec(&row.after).unwrap()
        );
        for bad in [now - 1, proof.expires_at] {
            assert!(
                installed
                    .verify_as(&proof, operation, payload, profile, bad)
                    .is_err()
            );
        }
        assert!(
            next.verify_as(&proof, operation, payload, profile, now)
                .is_err()
        );
        if let Some(rotation) = &mut proof.pq {
            *rotation.signatures.last_mut().unwrap() ^= 1;
        } else {
            proof.account_signature[0] ^= 1;
        }
        assert!(
            installed
                .verify_as(&proof, operation, payload, profile, now)
                .is_err()
        );
    }
}
