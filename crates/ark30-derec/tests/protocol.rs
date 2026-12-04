//! Real upstream protocol and fresh-authority boundary, on disposable keys.
use ark30_core::v2::Profile;
use ark30_derec::{Action, Error, Prototype, RecoveryCapsule};
use zeroize::Zeroizing;

#[tokio::test]
async fn real_upstream_recovery_for_all_three_profiles() {
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        for profile in [Profile::Standard, Profile::Protected, Profile::Root] {
            let report = handle.block_on(ark30_derec::run(profile)).unwrap();
            assert_eq!(report["recovery_epoch"], 1);
            assert_eq!(report["key_epoch"], 3);
            assert_eq!(report["derec"]["share_version"], 2);
            assert!(
                report["assertions"]
                    .as_object()
                    .unwrap()
                    .values()
                    .all(|v| v == true)
            );
            assert_eq!(report["historical_restore_authorizes_transactions"], false);
            assert_eq!(report["zkbc"]["enforced"], false);
            assert_eq!(report["ledger"]["chain_enforced"], false);
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn out_of_order_recovery_cannot_grant_authority() {
    let mut p = Prototype::new(Profile::Standard).unwrap();
    let before = p.status();
    assert!(matches!(
        p.step(Action::RotateAfterRecovery).await,
        Err(Error::Phase)
    ));
    assert!(matches!(p.step(Action::Recover).await, Err(Error::Phase)));
    assert_eq!(p.status(), before);
}
#[test]
fn capsule_malformed_versions_sizes_and_types_reject() {
    let c = RecoveryCapsule::credential(
        b"identity".to_vec(),
        2,
        [3; 64],
        4,
        5,
        Zeroizing::new([6; 32]),
    )
    .unwrap();
    let bytes = c.encode().unwrap();
    let restored = RecoveryCapsule::decode(&bytes).unwrap();
    assert_eq!(restored.digest().unwrap(), c.digest().unwrap());
    for end in 0..bytes.len() {
        assert!(RecoveryCapsule::decode(&bytes[..end]).is_err());
    }
    assert!(RecoveryCapsule::decode(&vec![0; 2049]).is_err());
    let ark30_codec::Value::Map(original) = ark30_codec::decode(&bytes).unwrap() else {
        panic!()
    };
    for i in [0, 5, 6] {
        let mut fields = original.clone();
        fields[i].1 = ark30_codec::Value::Unsigned(99);
        assert!(
            RecoveryCapsule::decode(
                &ark30_codec::encode(&ark30_codec::Value::Map(fields)).unwrap()
            )
            .is_err()
        );
    }
}
