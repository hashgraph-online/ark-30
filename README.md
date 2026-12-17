<a href="https://hol.org"><img src="assets/hol-logo.png" width="160" alt="HOL"></a>

# ARK-30 Rust SDK

ARK-30 lets an application keep the same identity as its signing keys and signature requirements change. An invoice service, for example, can enroll a supplier’s Ed25519 key today, require a post-quantum co-signature on invoices later, and keep the supplier’s approval history under one ARK-30 ID.

This is HOL’s experimental Rust implementation. The SDK libraries are at **0.2.0**. The six-profile authorization API is **`hol-ark30-adaptive` 0.2.0-beta.1 (local review)**, with wire identifier `ARK-30/ADAPTIVE/1`. [ARK-30 at HOL](https://hol.org/ark-30) · [Security and review status](SECURITY.md)

## Local release review

The maintenance and beta candidates use [Apache-2.0](LICENSE). Test them with disposable data.
The manifests disable publication to crates.io while HOL checks the release.

```sh
cargo run --release --locked -p hol-ark30-adaptive --features invoice --example invoice
python3 -B scripts/check_adaptive_archives.py --test
```

Expect two approvals and one cancellation at sequence 3. See [wallet integration](adaptive/WALLET.md)
and [migration limits](adaptive/CHANGELOG.md). The isolated package locks omit the workspace's Hiero
integration. Check both graphs before enabling any additional adapter.
The [qualification record](docs/adaptive-release-gates.md) includes local measurements,
reproduction commands, outstanding reviews and the operator runbook.

## Try it from a download

Download and extract the ZIP, or clone `https://github.com/hashgraph-online/ark-30.git`. Open the directory containing the top-level `Cargo.toml`. On macOS or Linux, install Rust through rustup and a C toolchain (Xcode Command Line Tools on macOS or `build-essential` on Debian/Ubuntu). The repository selects Rust 1.88.0. Cargo downloads the pinned dependencies on the first build. [Download the main branch ZIP](https://github.com/hashgraph-online/ark-30/archive/refs/heads/main.zip)

```sh
cargo build --release --locked -p hol-ark30-adaptive
./target/release/ark30-adaptive new-id
./target/release/ark30-adaptive demo --from adaptive/config/starter.json
```

The first command-line action prints a fresh `ark30:v1:` identifier. The second uses a disposable Ed25519 account to sign an action, authorize a policy upgrade and sign again under the stronger policy. Run it with ECDSA to compare the same migration. Both runs operate locally.

```sh
./target/release/ark30-adaptive demo --from adaptive/config/starter.json --algorithm ecdsa-secp256k1
```

## Use it in a Rust application

Add the local SDK to your application’s `Cargo.toml`.

```toml
[dependencies]
hol-ark30-adaptive = { path = "../ark-30/adaptive", version = "=0.2.0-beta.1" }
```

The library exposes the issuer, public enrollment anchor, checkpoint and verifier. This example creates a public ID without provisioning a signing key.

```rust
use ark30_adaptive::Ark30Id;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let id = Ark30Id::generate()?;
    println!("{id}");
    Ok(())
}
```

For a complete signing example, run the short Rust program below from the SDK checkout with the development prerequisites listed under **Verify the SDK**. It enrolls a new ID under ML-DSA-65, verifies an invoice approval and checks that the accepted proof cannot be reused. The wallet guide covers bringing an existing classical public key and keeping its private key with its current signer. [Rust example](adaptive/examples/authorize.rs) · [Wallet enrollment and migration](adaptive/WALLET.md)

```sh
cargo run --release --locked -p hol-ark30-adaptive --example authorize
```

## Why ARK-30

A long-lived account can outlive several generations of cryptography. If the public key doubles as the account identifier, changing its algorithm can mean reissuing the account and updating every access list, audit record and counterparty that refers to it. ECDSA and Ed25519 both rely on elliptic-curve discrete logarithms. A sufficiently capable quantum computer would change the cost of recovering either signing key. NIST’s transition plan calls for moving quantum-vulnerable signatures to post-quantum alternatives. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)

Cryptanalysis also changes the evidence available when choosing a replacement. In December 2026 the UK NCSC assessed new AI-assisted lattice research as theoretical, continued to recommend migration to standardized PQC, and called for systems that can change algorithms again. NIST has standardized signatures from two different families, lattice-based ML-DSA and hash-based SLH-DSA. An organization can now decide which operations warrant both, and how it will change that policy as the evidence develops. [NCSC assessment](https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)

ARK-30’s 30-year design horizon applies to continuity of identity. The identifier and the authority to use it are separate. Each relying service decides which profiles it accepts for each operation. An authorized policy change preserves the identifier and advances the checkpoint. Adding a new signature primitive still requires an implementation, a wire identifier and verifier support. Existing approvals retain the assurance of the policy that accepted them. [NIST guidance on cryptographic agility](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) · [Protocol and migration rules](adaptive/REPORT.md)

## Signing profiles

| Profile | Classical signer | Post-quantum signers |
| --- | --- | --- |
| Classical | Ed25519 or ECDSA (secp256k1) | None |
| Hybrid Standard | Ed25519 or ECDSA (secp256k1) | ML-DSA-65 |
| Hybrid Protected | Ed25519 or ECDSA (secp256k1) | ML-DSA-87 and SLH-DSA-SHA2-192s |
| Standard | None | ML-DSA-65 |
| Protected | None | ML-DSA-87 and SLH-DSA-SHA2-192s |
| Root | None | ML-DSA-87 and SLH-DSA-SHA2-256s |

A new identity can start with post-quantum keys alone. A classical or hybrid policy can select either enrolled classical key or explicitly require both. Every signature required by the operation must verify. The signed policy upgrade implemented here can enroll additional classical keys and strengthen existing operation requirements. Existing operations retain their required classical signers through that upgrade. [Profile definitions](adaptive/src/policy.rs) · [Two-wallet configuration](adaptive/config/two-wallets.json)

## What the verifier checks

1. **Enroll.** Generate the ID independently of its keys. Install a public anchor using a fingerprint authenticated through the relying service’s enrollment channel.
2. **Sign.** The signer binds the operation, exact payload, identity, policy revision, sequence and validity window into the signing transcript. A post-quantum action also opens its current key commitment and binds its successor.
3. **Verify and accept.** The service supplies the operation and payload it expects, its trusted checkpoint and its clock. Verification returns the successor checkpoint. The host must commit the business effect and checkpoint in one transaction, conditioned on the predecessor still being current.

## Verify the SDK

The full development suite includes optional Hiero interoperability tests. Install a C/C++ toolchain and `protoc`. Linux also needs `pkg-config`, OpenSSL and D-Bus development headers for the native integrations. With dependencies cached, Cargo accepts `--offline` on the build and test commands.

```sh
cargo test --release --workspace --all-features --locked
python3 scripts/reference_vectors.py --check
python3 scripts/check_corpus.py
python3 scripts/check_ark_corpus.py
python3 scripts/check_vendor.py
```

| Where to start | What it provides |
| --- | --- |
| [Adaptive SDK and CLI](adaptive/) | Six-profile enrollment, signing, verification and policy upgrades |
| [Core](crates/ark30-core/), [codec](crates/ark30-codec/), [crypto](crates/ark30-crypto/) | Protocol types, canonical CBOR and signature providers |
| [Keystore](crates/ark30-keystore/), [wallet](crates/ark30-wallet/), [client](crates/ark30-client/) | Key custody, durable wallet state and application orchestration |
| [Chain](crates/ark30-chain/), [Hiero adapter](crates/ark30-hedera/), [CLI](crates/ark30-cli/) | Receipts, optional ledger integration and the `ark` command |
| [Headless reference host](crates/ark30-alpha/), [DeRec adapter](crates/ark30-derec/) | Separate experimental host and recovery interfaces |

## License

HOL licenses ARK-30, including Adaptive, under [Apache-2.0](LICENSE). You can use, modify and redistribute the software under those terms. Keep the [NOTICE](NOTICE) and applicable attributions, and identify modified files. Third-party code and public fixtures retain their original terms.

[Distribution and third-party terms](docs/licensing.md) · [Vendor provenance](vendor/README.md) · [NIST fixture notice](vectors/NIST-NOTICE.txt) · [Contributing and release verification](CONTRIBUTING.md)
