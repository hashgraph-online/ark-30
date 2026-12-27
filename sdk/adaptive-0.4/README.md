# Adaptive 0.4 public verifier

This isolated Rust workspace builds the public part of Adaptive/1 for the [portable bridge](../portable-0.4/). Keep the repository layout when building. The [0.3 SDK](../adaptive-0.3/) still owns enrollment, issuance, persistence, replay recovery and the decision to commit an effect.

## What runs

- `checked::proof` and `checked::validate` check input structure. Supply an independently trusted, current checkpoint and the exact expected operation, payload and profile to `Checkpoint::verify_as`. The returned checkpoint is only a candidate for the authority.
- A caller authenticates the tenant, approver and request before calling `Review::plan` with a trusted checkpoint, schema, terms and clock. The plan checks the PQ opening and issuer signatures before exposing wallet slots. Each attached signature must verify. Completion checks the entire proof again.
- `Evidence::decode_bytes` preserves the original bounded JSON decoder, including duplicate key rejection. Compare the expected schema and terms, then call `Evidence::verify` with a separately authenticated receipt and genesis pin. This confirms history only. Delivery remains unknown.

## Source and dependency boundaries

Modules without issuer dependencies are compiled directly by path. [build.rs](build.rs) selects the public definitions in mixed 0.3 files and factors the existing PQ checks into a function shared by plan construction and full verification. [verify/build.rs](verify/build.rs) selects the registry, hash and verification code from the repository's [original provider](../../crates/ark30-crypto/src/). Both scripts emit Rust only into Cargo's build directory. Missing or ambiguous source boundaries stop the build. Review changes to these source files with the projection scripts and rerun both sets of tests.

The local provider has no key store. The registry core's unused `Ark30Id::generate` API returns an entropy error. No code supplies fabricated entropy. The portable dependency graph contains random-number traits used by upstream libraries and no OS randomness backend. A separate Cargo workspace using this crate must repeat the `[patch.crates-io]` entry in [the bridge manifest](../portable-0.4/Cargo.toml) so the registry core resolves the same provider.

[The account adapter](src/classical.rs) uses RustCrypto `k256` 0.14.0 for compressed SEC1 public keys and low-S compact ECDSA signatures over Keccak-256. The 0.3 Ed25519 subgroup and encoding checks are retained. The native fixture generator uses the original 0.3 provider and libsecp256k1 in isolation.

## Reproduce the checks

Run from `sdk/adaptive-0.4` with Rust 1.88.0, its `wasm32-unknown-unknown` target and a native C compiler for the separate reference tests. Add `--offline` after the locked dependencies have been cached.

```sh
cargo +1.88.0 build --release --locked
cargo +1.88.0 build --release --locked --target wasm32-unknown-unknown
cargo +1.88.0 test --workspace --release --locked
cargo +1.88.0 test --manifest-path tests/reference/Cargo.toml --release --locked
cargo +1.88.0 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.88.0 fmt --all -- --check
```

[The shared tests](tests/dual_compat.rs) run the six original OpenSSL profiles and both hybrid account orders against both workspaces. The reference program created [Ed25519 first](tests/dual.json) and [secp256k1 first](tests/dual-reversed.json) using fresh disposable keys. It accepted each synthetic preview in memory before writing the public inputs, signatures, message and successor. To exercise fixture creation again, pass a new output file to the reference program. Fresh runs have different keys, nonces and commitments.

```sh
cargo +1.88.0 run --manifest-path tests/reference/Cargo.toml --release --locked -- ed25519 target/new-ed-first.json
cargo +1.88.0 run --manifest-path tests/reference/Cargo.toml --release --locked -- ecdsa-secp256k1 target/new-ec-first.json
```
