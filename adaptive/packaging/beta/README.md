# ARK-30 Adaptive for Rust

[HOL](https://hol.org/ark-30) · [Protocol](https://github.com/hashgraph-online/ark-30/blob/main/adaptive/REPORT.md) · [Wallet integration](https://github.com/hashgraph-online/ark-30/blob/main/adaptive/WALLET.md) · [Security status](https://github.com/hashgraph-online/ark-30/blob/main/SECURITY.md)

Keep a stable identity as the keys required for an action change. A supplier
can sign in with an Ed25519 wallet, then add post-quantum signatures for
invoice approvals without changing the supplier ID.

**Experimental prerelease for local evaluation.** Use disposable keys and
synthetic data. The examples record approvals and never dispatch payments.
Use Rust 1.88 or newer on macOS or Linux with a C toolchain.

## Try the beta

Select the exact prerelease explicitly. The default build includes the CLI.

```sh
cargo install --locked --version '=0.2.0-beta.1' hol-ark30-adaptive
ark30-adaptive --json version
ark30-adaptive new-id
```

Check for `"version":"0.2.0-beta.1"` and protocol `ARK-30/ADAPTIVE/1`.
A new `ark30:v1:` identifier is independent of its signing keys.

## Add the library

```toml
[dependencies.ark30_adaptive]
package = "hol-ark30-adaptive"
version = "=0.2.0-beta.1"
default-features = false
features = ["invoice"]
```

Omit `features` for the base verifier and issuer. The `invoice` feature adds
a durable approval book, wallet signing plans and a recoverable issuer journal.
From the unpacked crate directory, try both examples.

```sh
cargo run --locked --release --example authorize
cargo run --locked --release --no-default-features --features invoice --example invoice
```

The first example rejects a replay. The second recovers a €75 receipt after
expiry, cancels an abandoned invoice and checks the original receipt after
a policy upgrade. Expect two approvals and one cancellation at sequence 3.

## Integrate the verifier

1. Authenticate the enrollment fingerprint independently. Load the latest
   checkpoint for the authenticated tenant, domain, network and identity.
2. Decode incoming proofs with `checked::proof`. Use `Checkpoint::verify_as`
   with your operation, exact payload, required profile and trusted time.
3. Commit the business decision and successor checkpoint atomically against
   the current predecessor. In the example, `Host::accept` records the internal
   approval, checkpoint and receipt together. A retry of the same request and
   proof returns the original receipt. Reconcile lost responses by request ID.

Books hold up to 64 registrations and 128 KiB including closed entries.
The first cancellation writes book v2 and reserves both invoice and effect IDs.
Keep a v2 reader and preserve the latest independently authenticated position
on rollback. Keep governance keys separate from online signing keys.

See the [developer guide](https://github.com/hashgraph-online/ark-30/blob/main/adaptive/README.md)
for recovery, migration and CLI decisions. Distributed consensus, custody,
external settlement and general recovery from key loss remain outside the SDK.

## License

Apache-2.0. See the included `LICENSE` and `NOTICE` files.
