# Native Adaptive 0.4.0 release review

**December 28, 2026** · Experimental distribution for evaluation with disposable identities. Cargo treats 0.4.0 as a regular version. Check the [registry](https://crates.io/crates/hol-ark30-adaptive) for availability. Independent reviews and developer trials remain open. This workflow has no registry credentials and grants no production approval.

| Review subject | Value |
| --- | --- |
| Package | `hol-ark30-adaptive-0.4.0.crate` |
| [SHA-256](SHA256SUMS) | `f2297159f778b22a0f17f118df829199b3ce5082a3b450f01fc7f1637198d5d4` |
| Size | 246,957 bytes in 58 files |
| License | [Apache-2.0](../../LICENSE) with the [project notice](../../NOTICE) |
| Dependency graph | [147 registry dependencies](Cargo.lock.in) across all features and tests |
| Toolchains | Cargo and Rust 1.88.0 for packaging, CLI, default and minimal tests. Rust 1.89.0 for SQLite and the full feature set. |

See the [package guide](README.md), [changes since 0.1.1](CHANGELOG.md), [manifest template](Cargo.toml.in), and [local check results](review.json). The archive is built outside the Git working tree. Its hash identifies the review bytes. Use the exact GitHub Actions head revision to identify the source.

## What the reviewer receives

The [0.4 verifier](../../sdk/adaptive-0.4/) uses sibling source files and a local verification-only provider. An isolated crates.io download cannot rely on those relative paths or a consumer-side Cargo patch. The [assembler](prepare.py) takes the following steps before packaging.

1. Verify all 118 entries in the [existing source inventory](../../qualification/adaptive-0.4/evidence/source.json), including the license and notices. Copy only the selected sources, test fixtures, examples and configuration files.
2. Run the [same Rust source projection](../../sdk/adaptive-0.4/build.rs) used by the portable build. Materialize the verifier, pre-signing checks, account encodings, portable secp256k1 verification and bounded evidence decoder as ordinary Rust.
3. Retain the [native reference](../../sdk/adaptive-0.3/) issuer, CLI, durability and host code. The native build uses the published 0.2.0 codec, core, crypto and keystore. Its provider supports native entropy, so the corresponding Wasm-only entropy failure assertion stays in the portable suite.
4. Check the archive against its independently pinned digest, original manifest and full file list. The package has no installation build script, sibling paths, registry replacements or workspace patches. Cargo normalizes the manifest and includes its original.

The native crate targets native Rust consumers. For WebAssembly and workers use the [portable kit](../../docs/adaptive-0.4.0.md). This distribution leaves the existing workspace, npm package, host source and mobile pin unchanged. Existing SDK manifests retain their publication settings. Only a new isolated staging directory receives this registry manifest.

## Reproduce locally

Use a clean checkout, Python 3.13+, Node 24, rustup and a native C toolchain. From the repository root run the following commands. Use a fresh output directory.

```sh
rustup toolchain install 1.88.0 --profile minimal --component rustfmt
rustup toolchain install 1.89.0 --profile minimal --component clippy
cargo +stable install cargo-audit --locked --version 0.22.2
cargo +stable audit --file distribution/adaptive-0.4/Cargo.lock.in --deny warnings
python3 -B qualification/adaptive-0.4/verify.py
python3 -B qualification/adaptive-0.4/test_review.py -v
python3 -B distribution/adaptive-0.4/test_review.py -v
python3 -B distribution/adaptive-0.4/check.py --fetch target/native-review
```

Once the locked dependencies are cached, omit `--fetch` and choose a new destination to repeat the archive checks offline. The [review runner](check.py) prepares two separate source directories, requires both archives to match the pin, checks the exact members and tests an extracted copy. It compiles a separate consumer with the README example, installs the CLI under a temporary prefix, checks the JSON version envelope, runs its demo, migrates both wallet algorithms and verifies a historical receipt. Counts in the report overlap across feature configurations.

To include the [live upgrade test](test_upgrade.py), install the [0.1.1 predecessor](https://crates.io/crates/hol-ark30-adaptive/0.1.1) in a temporary directory and supply its executable. Use OpenSSL 3 or newer. The test starts from a real 0.1.1 checkpoint, checks its enrollment fingerprint, refuses stale and changed requests, races eight processes on one pending proof and confirms the next operation succeeds.

```sh
previous="$(mktemp -d)"
cargo +1.88.0 install --locked --registry crates-io --version '=0.1.1' --root "$previous" hol-ark30-adaptive
python3 -B distribution/adaptive-0.4/check.py --fetch --previous-cli "$previous/bin/ark30-adaptive" target/native-upgrade
```

The [read-only workflow](../../.github/workflows/adaptive-crate-040.yml) repeats the process including the upgrade on Ubuntu x64, Ubuntu ARM64 and macOS. For 14 days each successful job retains only the review archive, `SHA256SUMS` and `review.json`. The report records what the test runner did. Its `published` field is always false because this runner never uploads packages to crates.io. Verify the inner crate against the pinned SHA-256. The downloadable GitHub artifact wrapper has a separate checksum.

For a [Cargo publication dry run](https://doc.rust-lang.org/cargo/commands/cargo-publish.html), stage a fresh directory outside the checkout. Cargo consults the public index and stops before upload. Compare the resulting digest with the review pin.

```sh
review_dir="$(mktemp -d)"
python3 -B distribution/adaptive-0.4/prepare.py "$review_dir/native"
cargo +1.88.0 publish --dry-run --registry crates-io --locked --package hol-ark30-adaptive --manifest-path "$review_dir/native/Cargo.toml"
shasum -a 256 "$review_dir/native/target/package/hol-ark30-adaptive-0.4.0.crate"
```

## Decisions still open

The [0.4 controls](../../docs/adaptive-0.4.0.md#release-controls) apply to this candidate. The existing signed gate for 0.1.2 and 0.2.0-beta.1 is scoped to those earlier archives.

- [ ] Independently review the source projection, native API compatibility, rights, notices and dependency licenses.
- [ ] Complete independent security and operational reviews. Record scope, dispositions, retests and rollback responsibilities.
- [ ] Verify successful native hosted runs and matching hashes on the exact proposed release commit. Recheck any subsequent merge commit.
- [ ] Record independent developer trials of a clean install, upgrade, refusal, replay, receipt verification and recovery.
- [ ] Obtain the release owner's approval of the exact final bytes. Rebuild and repeat review after any changes.
- [ ] After a separate publication decision, verify the downloaded registry checksum, downstream install, documentation and release references.

The evidence produced here describes the candidate and its tests. It does not establish independent approval. The generic workspace publishing workflow continues to exclude Adaptive.
