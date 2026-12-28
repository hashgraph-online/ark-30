# Check a file and approve a preview

The [locally built kit](../../docs/adaptive-0.4.0.md) contains the npm tarball, a preview file and a synthetic receipt. The [qualification report](../../qualification/adaptive-0.4/README.md) identifies the tested bytes. Consult the [library guide](../../sdk/portable-0.4/npm/README.md) for the API and [release notes](../../sdk/portable-0.4/npm/CHANGELOG.md) for migration and rollback.

## Verify a file offline

Use a fresh copy of the evaluation kit with Node 24 and npm. Check the digest of SHA256SUMS using an independent record before installing. From the kit directory run

```sh
npm install --offline --no-save --no-package-lock --ignore-scripts --no-audit --no-fund ./hashgraphonline-ark30-0.4.0.tgz
node verify.mjs
```

The program hashes `preview.txt` with SHA-256, checks the digest and independently specified business fields, and confirms the original job. It also rejects a changed file. The sample trust inputs share the same directory for this exercise. Supply authenticated receipt storage and an independent pin in your application. Do not rely on the provenance of a receipt bundle to establish the provenance of a build.

## Run the complete workflow from a checkout

The existing 0.3.0 application host requires Rust 1.89 and a C compiler. With the locked dependencies cached, start from the repository root. Use a disposable copy of the checkout for installation.

```sh
cargo +1.89.0 build --locked --offline --release --manifest-path starters/adaptive-0.3/service/Cargo.toml
npm install --prefix starters/adaptive-0.4 --offline --no-save --no-package-lock --ignore-scripts --no-audit --no-fund ./target/adaptive-040-results/hashgraphonline-ark30-0.4.0.tgz
node starters/adaptive-0.4/preview.mjs
```

[The example](preview.mjs) uses a new disposable WebCrypto key and temporary SQLite database. A simulated agent requests a preview. The signing callback checks the fixture and automatically consents only for this sandbox. A real maintainer needs a trusted display and explicit confirmation. The loopback host observes the proof, accepts the job and restarts. A retry returns the original receipt. The example then changes policy, verifies the first receipt and approves a report export under the updated policy. It leaves one synthetic job and performs no deployment.

The host is a single-tenant example. Its separate roles and custody share one process boundary for this exercise. Enforce authentication and access controls at your own executor. Protect mutable records in the decision transaction or restrict the integration to immutable proposals. Leave your build provenance and delivery checks in place.

## Browser workers

Serve the installed package's `dist/index.js` and `dist/module.js` together from the same trusted origin, or import the ESM package with a bundler. A module worker can import `verifyReceipt` and receive byte arrays via structured clone. Keep trusted inputs in the application, away from untrusted page content. Preload the module before disconnecting. See the [worker qualification program](../../sdk/portable-0.4/npm/test/worker.mjs) and the [offline test setup](../../sdk/portable-0.4/npm/test/qualify.mjs).

Use the [worker testing guide](../../sdk/portable-0.4/BENCHMARKS.md) to run the same checks in an installed npm package, an offline Chromium worker and an offline WebKit worker. It covers fresh launches, detached buffers, malformed messages, restart, expiry, and reproducible paired comparisons.
