# ARK-30 Adaptive 0.4.0 for Rust

Verify signed actions against an independently trusted checkpoint. Use typed terms to review a preview request, invoice or custom action, check each required signature, and verify a historical receipt. The package includes the native issuer and the `ark30-adaptive` CLI.

**Alpha software for evaluation with disposable identities.** Version `0.4.0` is a regular Cargo version. Independent reviews and developer trials remain open. Keep production identities, funds and custody systems out of these trials. An application must authenticate the parties and enforce current policy, a trusted clock, cancellation, replay protection and durable atomic acceptance.

## Try the CLI

Use Rust 1.88 or newer and a C toolchain. Install this version from crates.io and try a local demo.

```sh
cargo install --locked --version '=0.4.0' hol-ark30-adaptive
ark30-adaptive --version
ark30-adaptive demo
```

The demo uses fresh test keys. Use `ark30-adaptive --help` for commands and `ark30-adaptive --json version` for version discovery. Keep private keys and passphrases out of command arguments and logs.

## Add the library

The package name is `hol-ark30-adaptive`. The Rust library name is `ark30_adaptive`. For typed actions without the CLI, use this Cargo dependency.

```toml
[dependencies]
ark30-adaptive = { package = "hol-ark30-adaptive", version = "=0.4.0", default-features = false, features = ["app"] }
```

The default features are `app` and `cli`. The core library provides policies, enrollment, issuance, checked decoding and proof verification. The `app` feature adds signing plans, schema and receipt checks, and the reference host. The optional `sqlite` and `invoice` features enable SQLite storage and the earlier invoice adapter respectively. SQLite requires Rust 1.89 or newer.

```rust
use ark30_adaptive::{Checkpoint, Profile, checked};

fn verify(
    state: &Checkpoint,
    trusted_pin: [u8; 64],
    proof_bytes: &[u8],
    payload: &[u8],
    now: u64,
) -> Result<Checkpoint, Box<dyn std::error::Error>> {
    checked::validate(state)?;
    if state.anchor().fingerprint()? != trusted_pin {
        return Err("untrusted enrollment".into());
    }
    let proof = checked::proof(proof_bytes)?;
    let next = state.verify_as(&proof, "invoice.approve", payload, Profile::Standard, now)?;
    Ok(next)
}
```

Choose the operation, exact payload and required profile from your own authorized record. Use a current checkpoint, since a fingerprint alone cannot establish freshness. The result is a candidate. Commit it with the business decision in a single authoritative transaction.

## Review an action or a past decision

Authenticate the tenant, approver and request ID first. Compare them against a trusted record. Call `Review::plan` with the current checkpoint, independent schema, expected terms and clock. Present the action, units, resource, revision, effect, identity, policy, expiry and signer fingerprints for confirmation. The signing plan checks required issuer signatures before exposing signer slots. Attach signatures with `SigningPlan::attach` and call `complete` before submitting the proof. Recheck the live request at the host.

For history use `Evidence::decode_bytes`, compare the schema and terms to independently retained values, then call `Evidence::verify` with an authenticated receipt and the original enrollment fingerprint. A valid historical receipt does not imply delivery or authorize execution.

The native crate uses the registry's full provider. For a verification-only WebAssembly build, Node or browser workers, see the [portable kit](https://github.com/hashgraph-online/ark-30/blob/fe0dd8f852f2d760685d1d716b46c0219822739dee1afbb40777625e9bef030e/sdk/portable-0.4/npm/README.md) and its [build and qualification guide](https://github.com/hashgraph-online/ark-30/blob/fe0dd8f852f2d760685d1d716b46c0219822739dee1afbb40777625e9bef030e/docs/adaptive-0.4.0.md). The package includes Apache-2.0 license terms and the project NOTICE.
