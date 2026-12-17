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

**Hold Adaptive publication.** The general workflow below describes previous
releases. It cannot qualify either local candidate. Both manifests disable
publication. Obtain the decisions in the release checklist and requalify the
final bytes before publishing an official HOL release.

The adaptive library and CLI share the `hol-ark30-adaptive` package. For its first registry release, publish `hol-ark30-signature-slh`, `hol-ark30-slh-dsa`, `hol-ark30-codec`, `hol-ark30-crypto`, `hol-ark30-core`, `hol-ark30-keystore` and `hol-ark30-adaptive` in that order. Wait for each dependency to appear in the crates.io index before continuing. Cargo uses the separate `vendor/Cargo.toml` workspace for the first two packages and the root workspace with `--locked` for the others. [Cargo publishing guide](https://doc.rust-lang.org/cargo/reference/publishing.html)

For a package's first upload, a maintainer signs in to crates.io, verifies their email and authenticates locally with `cargo login`. For later versions, configure GitHub Trusted Publishing in that crate’s settings for owner `hashgraph-online`, repository `ark-30`, workflow `release.yml` and environment `crates-io`. Select **Publish a crate** in GitHub Actions, choose the package and run the workflow on `main` at the tested version. The workflow verifies the package and publishes it with a short-lived registry token. [Release workflow](.github/workflows/release.yml) · [crates.io Trusted Publishing](https://crates.io/docs/trusted-publishing)
