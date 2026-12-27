//! Frozen, public-only files from both archived CLIs. No trusted live state.
use ark30_adaptive::{Checkpoint, Profile, checked};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    version: String,
    archive: String,
    before: Checkpoint,
    after: Checkpoint,
    proof: serde_json::Value,
    message: String,
    pin: String,
}

#[test]
fn published_cli_transcripts_and_successors_are_unchanged() -> anyhow::Result<()> {
    for (version, checksum, bytes) in [
        (
            "0.1.0",
            "2e77df9a00e90144b037c93e7e14301b6d73cc2e28c282c8a30e0bc3d09691c6",
            include_bytes!("compat/cli-0.1.0.json").as_slice(),
        ),
        (
            "0.1.1",
            "9f659335d68cbf03ffc1dbfc9b0eff9171fa5ecd9fed2551dfd53546dbf3b87c",
            include_bytes!("compat/cli-0.1.1.json").as_slice(),
        ),
    ] {
        let fixture: Fixture = checked::decode(bytes)?;
        assert_eq!(fixture.version, version);
        assert_eq!(fixture.archive, checksum);
        let state = fixture.before;
        checked::validate(&state)?;
        checked::validate(&fixture.after)?;
        assert_eq!(hex::encode(state.anchor().fingerprint()?), fixture.pin);
        let proof = checked::proof(&serde_json::to_vec(&fixture.proof)?)?;
        let operation = "invoice.approve";
        let payload = b"invoice 1042 / EUR 75.00";
        let now = proof.issued_at;
        let message = state.signing_message(&proof, operation, payload, now)?;
        assert_eq!(hex::encode(message), fixture.message);
        let next = state.verify_as(&proof, operation, payload, Profile::Classical, now)?;
        assert_eq!(
            serde_json::to_vec(&next)?,
            serde_json::to_vec(&fixture.after)?
        );
        assert!(next.verify(&proof, operation, payload, now).is_err());
        assert!(
            state
                .verify(&proof, operation, b"invoice 1042 / EUR 75.01", now)
                .is_err()
        );
    }
    Ok(())
}
