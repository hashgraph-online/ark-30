# Adaptive 0.4.0 release candidate

The [ESM package](../sdk/portable-0.4/npm/README.md) verifies proofs and receipts offline in Node and browser workers. Its [Rust core](../sdk/adaptive-0.4/README.md) builds to WebAssembly. Reviewed signing uses a detached callback or WebCrypto Ed25519. The [0.3 reference host](../sdk/adaptive-0.3/README.md) retains sole authority over decisions and effects. Adaptive/1, invoice v1 and application evidence v1 are unchanged. Existing Cargo workspace consumers can stay on their current version.

Use the [walkthrough](../starters/adaptive-0.4/README.md) to verify a file, recover a lost response and confirm that a retry creates no second job. See the [migration and rollback notes](../sdk/portable-0.4/npm/CHANGELOG.md), [benchmark method](../sdk/portable-0.4/BENCHMARKS.md) and [qualification evidence](../qualification/adaptive-0.4/README.md).

## Build an evaluation kit

Use an isolated checkout with a C compiler, Python 3.13+, Node 24.22.1, npm 11.19.1 and rustup. The [CI workflow](../.github/workflows/adaptive-040.yml) shows the platform matrix. From the repository root, prepare the tools, public advisory data and locked dependencies once.

```sh
rustup toolchain install 1.88.0 --profile minimal --component rustfmt,clippy --target wasm32-unknown-unknown
rustup toolchain install 1.89.0 --profile minimal
cargo +stable install cargo-audit --locked --version 0.22.2
for project in sdk/adaptive-0.3 sdk/adaptive-0.4 sdk/adaptive-0.4/tests/reference sdk/portable-0.4 starters/adaptive-0.3/service; do
  cargo +1.89.0 fetch --locked --manifest-path "$project/Cargo.toml"
done
cargo +stable audit --file sdk/portable-0.4/Cargo.lock --deny warnings
npm ci --prefix sdk/portable-0.4/npm --ignore-scripts --no-fund --no-audit
node sdk/portable-0.4/npm/node_modules/playwright/cli.js install --with-deps chromium webkit
```

Then run the isolated build. It uses local dependency caches, starts a disposable loopback host, launches headless browsers and compiles the package twice in separate directories. Choose a fresh output directory. The kit includes synthetic receipts, which change on every run. Compare the npm archive digest separately from the kit digest.

```sh
python3 -B scripts/qualify_adaptive_040.py target/adaptive-040-results
python3 -B scripts/check_adaptive_040.py target/adaptive-040-results --compare-source
```

The checker validates the kit inventory, package members, license, WebAssembly, runtime and worker coverage, workflow, required commands and source digests. Use `--expected` with a separately authenticated SHA-256 of the kit's `SHA256SUMS` for an independent pin. The packager accepts the same digest. The source ZIP contains the isolated build inputs. The extended matrix and evidence live in this repository.

```sh
python3 -B scripts/package_adaptive_040.py target/adaptive-040-results target/ark30-0.4.0.zip --expected "$KIT_PIN"
python3 -B scripts/package_adaptive_040.py target/adaptive-040-results target/ark30-0.4.0-source.zip --source --expected "$KIT_PIN"
```

If the offline build lacks a dependency, repeat the cache preparation using the same locks and toolchains. A browser launch failure requires the matching Playwright binaries and their system libraries. A changed hash requires another review and qualification. Never install an archive solely on the strength of its own checksum file.

## Release controls

The code is under [Apache-2.0](../LICENSE) with the [project notice](../NOTICE) and [third-party terms](licensing.md). The npm archive includes a build inventory and dependency notices. Use the dependency review and worker evidence before a release decision. The offline npm tree check only verifies the installed graph. It makes no live advisory query.

The npm manifest sets `private: true` and the isolated Cargo manifests set `publish = false`. The 0.4 workflow has read-only permissions. Registry publication, tags and production use remain separate decisions. Follow the [project release gates](adaptive-release-gates.md) for their stated versions. For 0.4, require independent source and license review, security and operational review, native hosted results on the exact release commit, developer trials and release-owner approval of the final bytes. Requalify any changes to publication metadata. No benchmark establishes an SLA or custody guarantee.
