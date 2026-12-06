# Source-preserving signature API isolation

The official Hiero SDK 0.45.0 uses stable signature 2.x through its Ed25519/ECDSA dependencies. SLH-DSA 0.1.0 requires signature 2.3.0-pre.4. Cargo cannot resolve those incompatible constraints under the same package identity. Updating the SLH API or weakening either algorithm was not assumed safe.

These directories retain the **complete original public registry source** of slh-dsa 0.1.0 and signature 2.3.0-pre.4, including licenses, upstream tests, manifests and VCS metadata. The original normalized manifest is also retained as `Cargo.toml.upstream`. Only two normalized manifests change:

- HOL packages the signature traits as `hol-ark30-signature-slh` 2.3.0-pre.4 and SLH as `hol-ark30-slh-dsa` 0.1.0. Both retain their upstream Rust library names and Apache-2.0 OR MIT licenses.
- SLH's `signature` dependency selects the exact HOL traits package. Each manifest credits RustCrypto and HOL, points to HOL's homepage and excludes the two upstream filenames Cargo regenerates when packaging.

The workspace declares the package names, exact versions and development paths. Cargo retains the names and versions in the distributed manifests. A consumer can therefore resolve both the SLH traits and the native SDK's stable signature traits without patching its workspace. Upstream sources remain outside workspace formatting and lints.

`provenance.json` pins original registry archive SHA-256 and every extracted file hash, verified against the prior Cargo.lock and cached public archives before import. `python3 scripts/check_vendor.py` checks complete file inventories, byte-identical upstream source/licenses and the exact allowed manifest transformations without relying on a machine-local cache. This metadata patch must appear in SBOM/provenance and the independent audit. It does not fix the separately documented SLH temporary-key cleanup limitation, confer an audit, or establish SDK/native integration acceptance.
