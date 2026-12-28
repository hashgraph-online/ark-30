# Security and review status

ARK-30 is an experimental authorization protocol and Rust SDK. The implementation has local integration tests, public signature fixtures and NIST test-vector coverage. An independent review of the complete protocol, key custody and deployment has yet to be completed. The 30-year horizon is a design objective. It does not express a security lifetime for any algorithm or implementation.

## Adaptive 0.4.0 portable candidate

The [release evidence](qualification/adaptive-0.4/README.md) covers the isolated verifier, WebAssembly bridge, reference host and worker package. The [dependency review](qualification/adaptive-0.4/evidence/dependencies.json) identifies five Cargo locks, the npm development lock and the advisory snapshots. This scope excludes the root workspace and deployed services.

Verify exact business terms and use independently authenticated receipts, pins and current checkpoints. A verified historical receipt gives no permission to perform a new action. Keep the current host as sole writer and review wallet confirmation, custody and the effect transaction separately. See the [release controls](docs/adaptive-0.4.0.md#release-controls).

## Adaptive review candidates

The local candidates require serde_json 1.0.157 or a compatible update. Run the archive CI checks on
the isolated package locks and separately audit the complete workspace before any release. A passing
archive check does not cover Hiero, external key custody or a deployment. Official HOL releases require
independent review, release approval and authenticated provenance. Preserve the current recovery
position on rollback. The v1 reader cannot open books after the first cancellation.

## Historical dependency findings

On December 4, 2026, the release lockfile was checked against RustSec revision `8dd68b7c`. The 98 packages in the normal and build dependency tree for `ark30-adaptive` on Apple Silicon had no matching RustSec advisory or warning. Target, features and lockfile all affect that result. [Advisory database snapshot](https://github.com/RustSec/advisory-db/tree/8dd68b7c17215d78c6e099d5b13e1443128276df)

The full workspace includes Hiero SDK 0.45.0. Its cryptographic dependencies have two open findings. They affect the dependency tree for `ark30-hedera`, the separate `ark` CLI, and Hiero-based development tests and examples. The adaptive SDK uses `secp256k1` and `ed25519-dalek` 3.0.0 in its own signing and verification paths.

| Dependency in the Hiero tree | Advisory |
| --- | --- |
| `crypto-bigint` 0.5.5 via `k256` | Timing variability in operations intended to be constant-time. [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) |
| `curve25519-dalek` 4.1.3 via `ed25519-dalek` 2.2.0 | An arithmetic error in the AVX-512 backend. [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) |

Hiero’s current dependency ranges exclude the patched major versions. Treat its integration as evaluation-only pending an upstream update and retest. The full lockfile also has unmaintained-package notices in optional integrations, including the Linux native keyring. To inspect a particular deployment, run `cargo audit` on its lockfile and compare its findings with `cargo tree -p hol-ark30-adaptive -e normal,build` or the corresponding adapter tree.

## Trust boundaries

- Enroll the initial anchor through an authenticated channel. A fingerprint supplied alongside an untrusted proof gives a verifier no independent basis for trusting it.
- Store the current checkpoint durably. A host accepting a proof must commit the application effect and the successor checkpoint atomically against the expected predecessor. Restoring old verifier state can re-enable replay.
- Preserve a separation between operational and governance keys. A classical bootstrap relies on that key until the authorized upgrade completes. Each action retains the assurance it had at acceptance.
- The bundled SLH-DSA provider has documented limits on clearing temporary signing material. The protocol report describes supported policy transitions and custody assumptions. [Provider notes](crates/ark30-crypto/src/lib.rs) · [Protocol report](adaptive/REPORT.md)

## Report a vulnerability

Contact HOL privately and request a secure channel for the ARK-30 maintainers. Include the affected package, version and impact in the initial message. Share sensitive details through the agreed channel. [Contact HOL](https://hol.org/contact)
