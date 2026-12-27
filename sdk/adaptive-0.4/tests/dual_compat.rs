//! This test runs against both the isolated 0.3 reference and the 0.4 verifier.
use ark30_adaptive::{
    Checkpoint, Classical,
    app::{Review, UnixSeconds},
    checked,
};
use serde::Deserialize;
use std::collections::BTreeMap;

#[rustfmt::skip]
#[path = "../../adaptive-0.3/tests/openssl.rs"]
mod openssl;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Fixture {
    pub review: Review,
    pub checkpoint: Checkpoint,
    #[serde(with = "hex::serde")]
    pub pin: [u8; 64],
    pub now: u64,
    pub signatures: BTreeMap<Classical, String>,
    #[serde(with = "hex::serde")]
    pub message: Vec<u8>,
    pub after: Checkpoint,
}

pub(crate) fn fixtures() -> [Fixture; 2] {
    [
        checked::decode(include_bytes!("dual.json")).unwrap(),
        checked::decode(include_bytes!("dual-reversed.json")).unwrap(),
    ]
}

#[test]
fn both_enrollments_accept_either_attachment_order_and_match_the_host() {
    for (f, primary) in fixtures()
        .into_iter()
        .zip([Classical::Ed25519, Classical::Secp256k1])
    {
        let review = &f.review;
        let now = UnixSeconds(f.now);
        let cp = Checkpoint::install(f.checkpoint.anchor().clone(), &f.pin).unwrap();
        let spec = &review.spec;
        let terms = &review.terms;
        let payload = spec
            .payload(&review.tenant, terms, &review.request)
            .unwrap();
        let signature = |a| hex::decode(&f.signatures[&a]).unwrap();
        for first in [primary, primary.other()] {
            let mut plan = review.plan(&cp, spec, terms, now).unwrap();
            assert_eq!(plan.message(), f.message);
            let slots: Vec<_> = plan.slots().iter().map(|slot| slot.algorithm).collect();
            assert_eq!(slots, [primary, primary.other()]);
            assert!(plan.slots().iter().all(|s| !s.attached));
            assert!(plan.attach(first, &signature(first.other()), now).is_err());
            assert!(
                plan.attach(first, &signature(first), plan.expiry())
                    .is_err()
            );
            plan.attach(first, &signature(first), now).unwrap();
            assert!(plan.attach(first, &signature(first), now).is_err());
            assert!(plan.complete(now).is_err());
            plan.attach(first.other(), &signature(first.other()), now)
                .unwrap();
            let completed = plan.complete(now).unwrap();
            let proof = completed.proof();
            assert_eq!(proof.account_signature, signature(primary));
            assert_eq!(proof.additional_signature, signature(primary.other()));
            let verify = |cp: &Checkpoint| {
                cp.verify_as(proof, &terms.operation, &payload, terms.profile, f.now)
            };
            let after = verify(&cp).unwrap();
            assert_eq!(
                serde_json::to_vec(&after).unwrap(),
                serde_json::to_vec(&f.after).unwrap()
            );
            assert!(verify(&after).is_err());
        }
    }
}
