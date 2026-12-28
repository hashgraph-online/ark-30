# ARK-30 Adaptive Resilient Keys for Rust

[![Rust 1.88+](https://img.shields.io/badge/Rust-1.88%2B-B7410E?logo=rust&logoColor=white)](#quickstart)
[![Adaptive 0.4.0 experimental](https://img.shields.io/badge/Adaptive-0.4.0%20experimental-3F4073)](#whats-new-in-adaptive)
[![Rust SDK CI](https://github.com/hashgraph-online/ark-30/actions/workflows/ci.yml/badge.svg)](https://github.com/hashgraph-online/ark-30/actions/workflows/ci.yml)
[![License Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-1e3970)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/hashgraph-online/ark-30?style=social)](https://github.com/hashgraph-online/ark-30/stargazers)

| <a href="https://hol.org/ark-30"><img src="assets/hol-logo.png" alt="HOL" width="200"></a> | **Keep the same identity as signing keys change.** ARK-30 is HOL’s experimental Rust SDK for signing and verifying actions. Start with a wallet and add post-quantum signatures one operation at a time.<br><br>[Run the Rust SDK](#quickstart)<br>[Try the browser demo](https://hol.org/ark-30/signing-demo)<br>[Read the whitepaper](https://hol.org/ark-30/whitepaper)<br>[Explore ARK-30 at HOL](https://hol.org/ark-30) |
| :--- | :--- |

A supplier signs in with an Ed25519 wallet. Your service can require two signatures to approve an invoice and three to change the beneficiary. The supplier keeps one `ark30:v1:` ID. Your service keeps a **checkpoint** that records the current policy, key commitments and next expected sequence.

**Adaptive 0.4.0 is alpha software.** [Review the native Rust crate and CLI](distribution/adaptive-0.4/REVIEW.md), [build the npm package](docs/adaptive-0.4.0.md), [verify a file offline](starters/adaptive-0.4/README.md) or [inspect the worker tests and benchmarks](qualification/adaptive-0.4/README.md). The TypeScript API embeds the Rust verifier as WebAssembly. The reference host stays on 0.3.0. Use disposable keys and synthetic data.

The root workspace still contains Adaptive `0.2.0-beta.1` and Rust libraries at `0.2.0`. The standalone [crates.io package](https://crates.io/crates/hol-ark30-adaptive) has its own manifest. Independent reviews and developer trials remain open. [Security status](SECURITY.md) · [0.4 checklist](distribution/adaptive-0.4/REVIEW.md#decisions-still-open)

[Quickstart](#quickstart) · [New features](#whats-new-in-adaptive) · [Invoice walkthrough](#try-the-invoice-workflow) · [Rust integration](#use-it-in-a-rust-application) · [Signing profiles](#signing-profiles) · [Documentation](#documentation)

## Quickstart

Use macOS or Linux with [rustup](https://rustup.rs/) and a C toolchain. Install Xcode Command Line Tools on macOS or `build-essential` on Debian and Ubuntu. The repository selects Rust 1.88.0.

For the standalone [0.4.0 CLI and library](distribution/adaptive-0.4/README.md), check availability on [crates.io](https://crates.io/crates/hol-ark30-adaptive) and pin the exact version.

```sh
cargo install --locked --version '=0.4.0' hol-ark30-adaptive
ark30-adaptive --json version
ark30-adaptive demo
```

### Earlier workspace beta

The [HOL developer guide](https://hol.org/ark-30/developers) covers the 0.1 series. To try the earlier beta, clone the review branch.

```bash
git clone --branch release/adaptive-0.2.0-beta.1 https://github.com/hashgraph-online/ark-30.git
cd ark-30
```

You can also choose **Code → Download ZIP** on the review branch. Check that [adaptive/Cargo.toml](adaptive/Cargo.toml) lists `0.2.0-beta.1`. Run the following commands from the repository root.

```bash
cargo build --locked --release -p hol-ark30-adaptive
./target/release/ark30-adaptive --json version
./target/release/ark30-adaptive demo --from adaptive/config/starter.json
```

The demo creates a disposable Ed25519 wallet, signs a session and upgrades the [starter policy](adaptive/config/starter.json). Watch `invoice.approve` move to hybrid signing. The last line should read **`Final checkpoint sequence 9`**.

Try the same migration with ECDSA on secp256k1. The `--json` flag gives you a machine-readable result with either wallet.

```bash
./target/release/ark30-adaptive --json demo --from adaptive/config/starter.json --algorithm ecdsa-secp256k1
```

Look for `"code":"DemoCompleted"` and `"sequence":9`. For a fresh public ID without creating a signing key, run `./target/release/ark30-adaptive new-id`.

## What's New in Adaptive

The [0.4.0 portable candidate](sdk/portable-0.4/npm/CHANGELOG.md) adds Node and browser workers in separate workspaces. The [standalone 0.4 Rust crate](distribution/adaptive-0.4/README.md) combines the native issuer and CLI with the new verifier and signing plans. The following two earlier candidates describe the root workspace.

| Candidate | What you can build |
| :--- | :--- |
| **0.1.2** · Maintenance | Validate bounded JSON and reject duplicate fields with `checked`. Automate CLI decisions with `--json` or turn off the default `cli` feature to use the library alone. |
| **0.2.0-beta.1** · Beta | Keep the maintenance changes and enable `invoice` for a durable approval book, wallet signing plans, a password-protected issuer journal, receipt recovery and policy migration checks. |

Both candidates keep the `ARK-30/ADAPTIVE/1` wire format. The [migration notes](adaptive/CHANGELOG.md) cover historical proofs, dependency requirements and storage compatibility. The [archive checks](docs/adaptive-release-gates.md#reproduce-locally) build and test both candidates separately.

## Try the Invoice Workflow

What happens if your service records an approval and loses the response? The [invoice example](adaptive/examples/invoice.rs) signs a €75 invoice in a separate wallet process, reopens the book and recovers the original receipt after the proof expires.

Install the [native dependencies for examples](#verify-the-sdk), then run the example with the CLI disabled.

```bash
cargo run --locked --release -p hol-ark30-adaptive --no-default-features --features invoice --example invoice
```

Check the final line of output.

```text
Rejected the weaker profile. Verified receipt 1 after restart at sequence 3. Two approvals, one cancellation, no payments.
```

| When this happens | How the example handles it |
| :--- | :--- |
| A wallet signs a different amount or omits a signature | The host rejects the proof and leaves the checkpoint unchanged. |
| The caller loses the response | `Host::lookup` finds the receipt by request ID. Retrying the identical request and proof returns `AlreadyAccepted`. A new request for the same approved effect fails. |
| A pending invoice blocks a policy change | `preflight_upgrade` identifies the blocker. An authorized accounting operator cancels the abandoned invoice before governance signs the upgrade. |
| An auditor checks an older approval | `Evidence::verify_bytes` checks the retained invoice, prior checkpoint and proof against a separately trusted receipt. The original policy determines what that approval proves. |

**Storage limits.** Each book holds up to 64 registrations and 128 KiB of serialized state, including closed entries. The first cancellation writes a v2 book and permanently reserves both invoice and effect IDs. Keep a v2 reader and track the latest authenticated position independently of the book. Restoring an earlier checkpoint can allow replay. [Recovery runbook](qualification/adaptive/README.md#recovery-runbook)

## Use It in a Rust Application

For an application next to the `ark-30` checkout, add this dependency to its `Cargo.toml`. The package is `hol-ark30-adaptive`, the Rust import is `ark30_adaptive` and the executable is `ark30-adaptive`.

```toml
[dependencies.ark30_adaptive]
package = "hol-ark30-adaptive"
path = "../ark-30/adaptive"
version = "=0.2.0-beta.1"
default-features = false
features = ["invoice"]
```

At enrollment, authenticate the anchor’s fingerprint through a separate trusted channel before calling `Checkpoint::install`. For each approval, load the current checkpoint for the authenticated tenant, domain, network and identity.

The verifier below rebuilds the expected bytes from your registered invoice and request ID. Take the required profile from your invoice record and the time in Unix seconds from your service’s clock.

```rust
use ark30_adaptive::{Checkpoint, checked};
use ark30_adaptive::host::invoice::{Invoice, OPERATION};

pub fn verify_invoice(
    current: &Checkpoint,
    invoice: &Invoice,
    request_id: &str,
    proof_json: &[u8],
    now: u64,
) -> Result<Checkpoint, Box<dyn std::error::Error>> {
    let proof = checked::proof(proof_json)?;
    let expected = invoice.action(request_id)?;
    Ok(current.verify_as(&proof, OPERATION, &expected, invoice.profile, now)?)
}
```

**Verification returns a successor checkpoint.** If you own the database, commit the approval and successor in one transaction only if the predecessor is still current. With the beta invoice book, `Host::accept` records the internal approval, checkpoint and receipt together. Your application handles payment separately.

For a smaller example without the invoice book, [authorize.rs](adaptive/examples/authorize.rs) enrolls a new identity with ML-DSA-65, verifies an approval and rejects a replay.

```bash
cargo run --locked --release -p hol-ark30-adaptive --example authorize
```

## Signing Profiles

Choose a profile per operation. Every required signature must verify. The [sample policy](adaptive/config/example.json) keeps wallet sign-in and requires additional signatures for invoice approvals and beneficiary changes.

| Profile | Wallet signature | Post-quantum signatures |
| :--- | :--- | :--- |
| **Classical** | Required | None |
| **Hybrid Standard** | Required | ML-DSA-65 |
| **Hybrid Protected** | Required | ML-DSA-87 and SLH-DSA-SHA2-192s |
| **Standard** | None | ML-DSA-65 |
| **Protected** | None | ML-DSA-87 and SLH-DSA-SHA2-192s |
| **Root** | None | ML-DSA-87 and SLH-DSA-SHA2-256s |

Wallet policies support Ed25519, ECDSA on secp256k1 or [both together](adaptive/config/two-wallets.json). A new identity can also start with post-quantum keys alone. A signed Adaptive upgrade can strengthen an existing operation while retaining its required wallet keys. Keep Root governance keys separate from online signing keys.

## Why ARK-30

If your access lists use a public key as the account ID, changing algorithms can mean updating every service that recognizes that key. ARK-30 separates the ID from the keys authorized to act for it. An approved policy change advances the checkpoint while the ID and prior receipts stay usable.

The 30-year design goal concerns identity continuity. Each algorithm has its own security lifetime. [Migration and custody](adaptive/REPORT.md#migration-and-custody) · [NIST guidance on cryptographic agility](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)

## Verify the SDK

The Rust examples and workspace tests compile the Hiero development dependency. Install a C/C++ toolchain and the Protobuf compiler (`protoc`). On macOS, use `brew install protobuf`. On Debian or Ubuntu, install `build-essential`, `protobuf-compiler`, `pkg-config`, `libssl-dev` and `libdbus-1-dev`.

```bash
protoc --version
cargo test --release --workspace --all-features --locked
python3 scripts/reference_vectors.py --check
python3 scripts/check_corpus.py
python3 scripts/check_ark_corpus.py
python3 scripts/check_vendor.py
```

The isolated Adaptive archives and the full workspace use different dependency locks. Review [open Hiero advisories](SECURITY.md#historical-dependency-findings) before evaluating the ledger adapter.

## Documentation

| Goal | Start here |
| :--- | :--- |
| Use an existing wallet | [Wallet enrollment and migration](adaptive/WALLET.md) · [CLI automation](adaptive/README.md#cli-automation) |
| Implement a verifier | [Adaptive SDK guide](adaptive/README.md) · [Signing transcript](adaptive/REPORT.md#transcript-for-implementers) · [Test vectors](vectors/ark30/README.md) |
| Plan recovery and upgrades | [Storage compatibility](adaptive/CHANGELOG.md) · [Load and recovery tests](qualification/adaptive/README.md) · [Release gates](docs/adaptive-release-gates.md) |
| Explore the workspace | [SDK crates](docs/crates.md) · [Wallet](crates/ark30-wallet/) · [Client](crates/ark30-client/) · [Hiero adapter](crates/ark30-hedera/) · [Reference host](crates/ark30-alpha/) |

## Community

Maintained by [HOL](https://github.com/hashgraph-online). [Contribute](CONTRIBUTING.md) · [Report a bug or request a feature](https://github.com/hashgraph-online/ark-30/issues) · [Report a vulnerability privately](SECURITY.md#report-a-vulnerability)

## License

HOL licenses ARK-30 under [Apache-2.0](LICENSE). Keep the [NOTICE](NOTICE), retain applicable attributions and identify modified files when redistributing. Third-party code and public fixtures retain their original terms.

[Distribution and third-party terms](docs/licensing.md) · [Vendor provenance](vendor/README.md) · [NIST fixture notice](vectors/NIST-NOTICE.txt)
