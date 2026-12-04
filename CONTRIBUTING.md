# Contributing to ARK-30

Use Rust 1.88.0 and the checked-in `Cargo.lock`. The adaptive library and CLI are the default workspace member. For changes to wire encoding, signing policy or state transitions, include the expected result and a regression test using public fixtures. For security reports, contact the maintainers privately. [Security policy](SECURITY.md)

## Run the checks

```sh
cargo fmt --all -- --check
cargo test --release --workspace --all-features --locked
python3 scripts/reference_vectors.py --check
python3 scripts/check_corpus.py
python3 scripts/check_ark_corpus.py
python3 scripts/check_vendor.py
```

The persistent CLI has an additional interoperability test on Unix. Install OpenSSL 3 and make its `openssl` command available on `PATH`.

```sh
cargo build --release --locked -p ark30-adaptive
python3 adaptive/tests/cli_workflow.py target/release/ark30-adaptive
```

## Prepare Cargo archives

The source ZIP from GitHub includes the workspace, lockfile, public fixtures and third-party notices. Developers can also package all SDK crates and locked registry dependencies for an offline installation. Use Python 3.12 or later for these two scripts. Run these commands from a clean checkout.

```sh
cargo fetch --locked
python3 scripts/package_sdk.py ../ark30-cargo-bundle --offline
python3 scripts/check_sdk_package.py ../ark30-cargo-bundle
```

The bundle contains `archives/` with the Cargo packages and `sources/` with a local registry replacement. Its consumer check builds and runs against those packaged sources. A public registry release starts with `ark30-signature-slh`, followed by `ark30-slh-dsa`, then the HOL crates in the dependency order computed by the packager. Packaging locally does not submit any crate. [Third-party provenance](vendor/README.md)
