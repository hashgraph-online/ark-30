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
cargo build --release --locked -p hol-ark30-adaptive
python3 adaptive/tests/cli_workflow.py target/release/ark30-adaptive
```

## Prepare Cargo archives

The [Apache-2.0 license](LICENSE) covers HOL's SDK and Adaptive code. Preserve the
[third-party notices](docs/licensing.md) in source bundles. Run the
[Adaptive release checks](docs/adaptive-release-gates.md) for the two isolated
archives. The workspace bundle includes development and Hiero dependencies
and has a separate lock.

The source ZIP from GitHub includes the workspace, lockfile, public fixtures and third-party notices. Developers can also package all SDK crates and locked registry dependencies for an offline installation. Use Python 3.12 or later for these two scripts. Run these commands from a clean checkout.

```sh
cargo fetch --locked
python3 scripts/package_sdk.py ../ark30-cargo-bundle --offline
python3 scripts/check_sdk_package.py ../ark30-cargo-bundle
```

The bundle contains `archives/` with the Cargo packages and `sources/` with a local registry replacement. Its consumer check builds and runs against those packaged sources. A public registry release starts with `hol-ark30-signature-slh`, followed by `hol-ark30-slh-dsa`, then the HOL crates in the dependency order computed by the packager. Packaging locally does not submit any crate. [Third-party provenance](vendor/README.md)

## Publish to crates.io

**Hold Adaptive publication pending signed review.** Keep `0.1.1` stable.
The workspace and `0.1.2` comparison package disable publication. Only the
isolated `0.2.0-beta.1` package targets crates.io. To compare Cargo’s dry run
with the reviewed bytes, run the following from the repository root with
Rust 1.88.0 and access to the public registry index.

```sh
python3 -B scripts/check_adaptive_archives.py --beta-dry-run
```

Follow the [Adaptive release checklist](docs/adaptive-release-gates.md) for
the required reviews, hashes, approvals and release handoff. The generic
workflow below supports only the dependency crates listed in its inputs.

For a package's first upload, a maintainer signs in to crates.io, verifies their email and authenticates locally with `cargo login`. For later versions, configure GitHub Trusted Publishing in that crate’s settings for owner `hashgraph-online`, repository `ark-30`, workflow `release.yml` and environment `crates-io`. Select **Publish a crate** in GitHub Actions, choose the package and run the workflow on `main` at the tested version. The workflow verifies the package and publishes it with a short-lived registry token. [Release workflow](.github/workflows/release.yml) · [crates.io Trusted Publishing](https://crates.io/docs/trusted-publishing)
