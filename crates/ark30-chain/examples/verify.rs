//! Verify the public v1 Root audit fixture against a known policy and checkpoint.
use ark30_chain::AuthorizationArtifact;
use ark30_core::{
    ArkPolicy, IdentityState, PolicyManifest, Profile, VerificationContext, VerificationError,
    verify_authorization,
};
use ark30_crypto::RustCryptoProvider;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // These trust inputs come from the public corpus's Root checkpoint before
    // the audit. A live verifier obtains them from its own trusted state.
    let policy = ArkPolicy::new(PolicyManifest {
        profile: Profile::Root,
        domain: "HOL-ARK-30".into(),
        network_id: "hedera:local".into(),
        identity_id: "hol:ark:public-corpus".into(),
        allowed_purposes: vec!["audit".into(), "register-policy".into()],
        root_authority: [0; 64],
        max_lifetime_secs: 600,
    })?;
    let state = IdentityState {
        identity_id: policy.manifest().identity_id.clone(),
        policy_id: *policy.policy_id(),
        current_epoch: 2,
        next_sequence: 2,
        current_commitment: [
            0xaf, 0x70, 0x84, 0xc2, 0xa6, 0x13, 0xeb, 0x02, 0x90, 0xf8, 0x5f, 0x02, 0x3c, 0xc3,
            0x10, 0x76, 0x3e, 0xb2, 0xde, 0xc8, 0x98, 0xb6, 0xb2, 0x96, 0x81, 0x64, 0xbf, 0x76,
            0x6e, 0xf1, 0x6b, 0x87, 0x90, 0x13, 0x03, 0x62, 0x92, 0x1b, 0x48, 0x51, 0xb1, 0x7b,
            0x2f, 0x30, 0x4c, 0xec, 0xd2, 0x94, 0x62, 0x52, 0xbd, 0xf9, 0x0d, 0x9d, 0x4b, 0xf9,
            0x3e, 0x48, 0xda, 0xdb, 0x8d, 0xcf, 0xd2, 0x85,
        ],
        recovery_epoch: 0,
    };
    let context = VerificationContext::new(1_700_000_000, "audit");
    let crypto = RustCryptoProvider::new();
    let artifact = AuthorizationArtifact::decode(include_bytes!("fixtures/root-audit.cbor"))?;
    artifact.validate_links()?;
    let verified = verify_authorization(&crypto, &policy, &state, artifact.signed(), context)?;
    assert_eq!(verified.next_state(&state)?.next_sequence, 3);

    let mut altered = artifact.signed().clone();
    altered.signatures.entries[0].signature[0] ^= 1;
    assert!(matches!(
        verify_authorization(&crypto, &policy, &state, &altered, context),
        Err(VerificationError::InvalidSignature)
    ));
    println!("Verified the Root audit with ML-DSA and SLH-DSA. Rejected the modified signature.");
    Ok(())
}
