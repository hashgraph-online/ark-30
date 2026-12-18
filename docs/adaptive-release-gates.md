# Adaptive release qualification

**18 December 2026 · Prepare only `0.2.0-beta.1`. Publication and production remain on hold.**

Keep `0.1.1` stable on crates.io. The `0.1.2` archive remains an unpublished compatibility comparison. Only the isolated [beta manifest](../adaptive/packaging/0.2.0-beta.1.toml) permits crates.io. The workspace manifest disables publication to prevent uploading a different package. The wire format remains `ARK-30/ADAPTIVE/1`.

## Candidate selection

| Package version | Intended use | SHA-256 of the isolated Cargo archive |
| --- | --- | --- |
| 0.1.2 | Comparison only, publication disabled | `0d52f19d1977277985acbcaef3dee821628cb9ff61a1c22039472ee88a18c223` |
| 0.2.0-beta.1 | Only proposed upload, with opt-in invoices and receipt recovery | `f2f8684f17a96dcc5c7e4fbb3155825f84fcc4b371fad13dd6b12cab5fb1c2e2` |

Both candidates use [Apache-2.0](../LICENSE) and contain HOL's [NOTICE](../NOTICE). The [license inventory](licensing.md) covers both locks, the workspace and the qualification application. Earlier beta archives have different bytes. Select the exact archive by hash. The [registry README](../adaptive/packaging/beta/README.md) describes the beta once it is published.

Use [the walkthrough](../adaptive/README.md) with disposable credentials and review [migration limits](../adaptive/CHANGELOG.md). The isolated archives are built with the [packaging manifests](../adaptive/packaging/candidates.json) and individual locks. Each lock is an inventory of registry identities, dependency edges and checksums. The beta adds invoice approval, cancellation, migration preflight and historical verification. The first cancellation requires a v2 book reader. Retain the latest authenticated state when changing readers.

The complete workspace uses local crates and Hiero development tests. Its offline bundle and the isolated packages have different manifests and dependency graphs. Use the isolated archives for the hashes above. Changing notices, metadata, source, lockfiles, release tooling or publication settings requires rebuilding, comparing and qualifying the new result. Do not reuse these checksums or signatures for a changed archive.

## Local evidence

- [Public source reconciliation](../qualification/adaptive/evidence/public-source.json) matches all 19 source and notice files from the registry's 0.1.1 package to [PR 3](https://github.com/hashgraph-online/ark-30/pull/3) head `37745bbd738829b058045b7ebca88d5b29fbe1926db89766c83c4c709313c8ec`. Cargo also produces a normalized manifest and package lock. The [merge of PR 4](https://github.com/hashgraph-online/ark-30/pull/4) includes the `0.1.1` source. Its tag still needs reconciliation with `37745bbd738829b058045b7ebca88d5b29fbe1926db89766c83c4c709313c8ec`.
- [Integration results](../qualification/adaptive/evidence/workspace.json) cover the Rust 1.88 macOS ARM64 workspace, 60 Adaptive tests and 67 tests across both extracted archives. Suites overlap. Both CLIs passed the OpenSSL wallet and detached-signature checks. Historical CLI transcripts cover 0.1.0 and 0.1.1. The reference verifier, issuer, governance and acceptance tests include recoverable failures and replay checks.
- [API comparison](../qualification/adaptive/evidence/api-diff.json) retained all 318 default public declarations from 0.1.1. Both candidates add checked decoding, proof parsing, checkpoint validation and a size bound. The comparison omits platform-specific surfaces and downstream semantic changes. Check the lock of every consumer, particularly its serde_json constraints.
- [Clean local walkthroughs](../qualification/adaptive/evidence/onboarding.json) took 19.67 s for authorization and replay rejection, and 27.08 s for two approvals and one cancellation. Timings start after dependency vendoring and use separate new Cargo homes and build directories. Other checks shared this host. No independent developer trial has been recorded.
- The [offline SDK consumer](../scripts/check_sdk_package.py) checks 12 HOL packages under Apache-2.0 and two vendored RustCrypto packages under Apache-2.0 OR MIT. It runs the Root, Adaptive, invoice and native signing examples, installs the ark CLI and verifies its packaged lock. The gate hashes staged workspace manifests, Rust toolchain, Adaptive, crates, fixtures and vendor files to catch subsequent source drift.
- [Operations and recovery](../qualification/adaptive/README.md) cover the exact isolated beta, including process termination, bounded writer admission, recovery and load. The queue coordinates threads in one process. Production still requires enforced fencing, an independent durable position, custody, service authentication and operational verification.
- [RustSec results](../qualification/adaptive/evidence/dependencies.json) use [revision 79da0be5](https://github.com/RustSec/advisory-db/tree/79da0be5562ad9d0ef2455b2ec0144c376375db4). Each standalone lock has 111 packages, the operations application has 126, the native default graph has 98 and the invoice graph has 84. These checks found no matches in those scopes. The 481-package workspace still includes two vulnerability advisories through Hiero and six unmaintained-package warnings. See [security status](../SECURITY.md). Repeat on every supported platform with current data and check registry withdrawals before promotion.
- [Distribution snapshot](../qualification/adaptive/evidence/public-surfaces.json) records the precommit check. The registry's stable checksum matches 0.1.1. Its historical tag is missing and the HOL guide still shows 0.1.0. The beta was unavailable and the checker attempted no registry install. Repeat from the approved commit during rollout.

## Reproduce locally

Use Python 3.12 or newer, Rust 1.88.0 with rustfmt and Clippy, OpenSSL 3 or newer and the [native prerequisites](../README.md#verify-the-sdk). Run at the repository root. Output directories and JSON files must be new. The archive command can fetch locked dependencies. The beta dry run needs network access to the crates.io index. It builds in a separate target directory, compares the resulting SHA-256 and stops before upload. For offline package tests replace `--beta-dry-run` with `--offline`. Offline tests cannot replace the CI dry run.

```sh
python3 -B scripts/check_adaptive_archives.py --test --beta-dry-run --output dist/adaptive
python3 -B scripts/adaptive_onboarding.py dist/adaptive dist/onboarding.json
python3 -B scripts/test_adaptive_release_gate.py -v
```

The operational test uses Rust 1.92.0 and a separate SQLite dependency lock. Install the toolchain with rustfmt and Clippy. Use `--fetch` for the first run if any dependencies are missing. The second command repeats the full performance study and can take over 20 minutes.

```sh
python3 -B scripts/qualify_adaptive.py dist/adaptive dist/operations-tests.json --tests-only --fetch
python3 -B scripts/qualify_adaptive.py dist/adaptive dist/operations.json --per-worker 4096
```

For comparison, put the [0.1.1 registry archive](https://static.crates.io/crates/hol-ark30-adaptive/hol-ark30-adaptive-0.1.1.crate) in `dist/hol-ark30-adaptive-0.1.1.crate`. Its SHA-256 is `9f659335d68cbf03ffc1dbfc9b0eff9171fa5ecd9fed2551dfd53546dbf3b87c`. Cache the dependencies in its lock as well. Use a full checkout with the PR base available, cargo-audit 0.22.2 and a clean checkout of the recorded RustSec revision in `dist/rustsec`. Use a clean or fully staged source tree. Keep all outputs under ignored paths.

```sh
python3 -B scripts/adaptive_api_review.py dist/hol-ark30-adaptive-0.1.1.crate dist/adaptive dist/api-diff.json
python3 -B scripts/adaptive_release_gate.py rehearse dist/adaptive --db dist/rustsec
python3 -B scripts/adaptive_release_gate.py verify dist/adaptive --db dist/rustsec
python3 -B scripts/adaptive_release_gate.py promote dist/adaptive --db dist/rustsec
```

The [gate](../scripts/adaptive_release_gate.py) recomputes the Git tree, archive inventories, historical source matches and scoped dependency checks. It checks committed measurements and binds the reports to the subject. A new benchmark produces a separate record for review. The verifier does not execute a hosted job or authenticate the contents of a third-party report. Rehearsal uses a temporary Ed25519 key under a separate signing domain. Its transcript at `dist/adaptive-rehearsal.json` has no release authority. Use `--rehearsal` for a new path when repeating. Promotion must exit nonzero for this review. None of these commands uploads a package or changes a remote branch.

## Open decisions

| Owner | Evidence required before approval |
| --- | --- |
| Rights holder or authorized delegate | For the `rights` receipt, verify Apache-2.0 coverage, contributor provenance, provider licenses, fixture notices and attributions in the final artifacts. Record the results of the [license checks](licensing.md). This check applies to official HOL releases. |
| Source maintainer | Authenticate the `0.1.1` source tag against the reconciled commit. Review the final commit, API additions, compatibility, package notices, vulnerability reporting channel and supported versions. Confirm the beta tag target at the reviewed release commit. Leave `0.1.2` untagged. |
| CI maintainer | Preserve green hosted runs for the release commit on Linux x86-64, Linux ARM64 and macOS ARM64 with Rust 1.88 and stable. Check the beta dry run, isolated hashes, current dependency and withdrawal checks, fixtures, full workspace, CLI and recovery logs. A prior commit's run cannot approve this one. |
| Two independent developers | Separately record OS, toolchain, installation time, first approval time, errors and assistance. Start with a clean host. Run both examples, attempt replay, recover the lost response, migrate the policy and verify the original receipt after reopening. Record actual failures and retests. |
| Independent security reviewer | Assess enrollment, signature and parser integration, role separation, time, provider key lifetime, authorization, storage, compromise recovery and dependencies. Provide scope, findings, disposition and retest. Resolve critical and high findings. Keep affected Hiero paths outside supported deployment pending fixes and retest. |
| Operations and custody owners | Specify supported topology, identity and secrets systems, storage and backup domains, receiver transaction, retention, quotas and recovery objectives. Prove alarms, saturation handling, lost acknowledgements, fencing, key loss and retirement, restore and failover with representative data. Follow the [runbook](../qualification/adaptive/README.md#recovery-runbook). |
| Release custodian | Authenticate reviewer identities and authority separately. Sign the exact approved payload and retain provenance and independent verification. A signed source commit alone cannot authorize release. |
| Registry and HOL maintainers | After approval, coordinate authorized publication, tags, docs.rs, the [landing page](https://hol.org/ark-30) and [developer guide](https://hol.org/ark-30/developers). Verify downloads and installs before announcing availability. |

## Hosted CI evidence

The generic [crate publishing workflow](../.github/workflows/release.yml) excludes Adaptive. Its workspace manifest differs from the isolated manifests. Leave it excluded. The Ubuntu x86-64 job on Rust 1.88.0 must show a successful **Compare the crates.io dry run to the beta archive** step. The job has read-only repository access and never requests registry credentials.

Once the source owner has authorized hosting, use a clean checkout of the proposed release commit. Select the Adaptive distribution run and the Rust SDK workspace run from this repository. Use push runs at that exact commit or an Adaptive workflow dispatch at it. A pull request can test a different merge tree. A partial rerun may omit successful jobs. Rerun the entire workflow in that case.

Give the [collector](../scripts/check_adaptive_ci.py) the two numeric GitHub run IDs in that order. Create a new directory for the approval records. The command reads public metadata only.

```sh
mkdir dist/approvals
python3 -B scripts/check_adaptive_ci.py "$ADAPTIVE_RUN_ID" "$WORKSPACE_RUN_ID" dist/approvals/ci.evidence
```

The collector uses GitHub's [workflow run](https://docs.github.com/en/rest/actions/workflow-runs#get-a-workflow-run) and [attempt jobs](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt) APIs. Each workflow must have one complete, successful attempt. The six Adaptive jobs and the workspace job must match the source, workflow, runner labels and required steps. The CI owner must check runner provenance, review job logs and hashes, and sign the evidence digest. The offline release gate validates those same bytes against the approved commit. A successful parser test provides no hosted evidence. Recollect and reapprove if either workflow changes or gets rerun.

## Signed approval format

Supply `--trust` with an independently authenticated JSON map of role names to raw 32-byte Ed25519 public keys encoded as hex. Use the roles `rights`, `source`, `ci`, `developer-a`, `developer-b`, `security`, `operations` and `signer`. The two developers, security reviewer and release signer must have distinct keys. The operator must independently verify their identities, authority and current key status. Keep private keys outside this workflow.

The `--receipts` directory contains a nonempty `ROLE.evidence` and `ROLE.json` per reviewer. Each JSON document contains a statement and a hex signature over its canonical JSON bytes. The subject's `distribution` field identifies only `hol-ark30-adaptive` on `crates-io` at `0.2.0-beta.1`, its SHA-256, the unchanged `0.1.1` version and its checksum. `versions` includes both compatibility inputs. `publishDisabled` must contain exactly `0.1.2`. Statements use the exact rehearsal subject plus `releaseCommit`, the corresponding role, decision `approved`, domain `ARK-30/ADAPTIVE-APPROVAL/1` and `evidenceSha256` over the raw evidence. The signing custodian supplies `signer.json` with domain `ARK-30/ADAPTIVE-RELEASE/1`, the same subject and `approvals` mapping each reviewer role to the SHA-256 of its entire canonical decision document. Use the gate's `canonical` function for sorted ASCII JSON without whitespace. Review the actual evidence before signing. This is a proposed verification format. The project has yet to authorize a trust policy or identify signers.

## Approved beta handoff

The release custodian can request a fresh source directory **after** the trust policy, historical tag and all signed decisions are in place. Set `BETA_STAGE` to an unused path outside every Git checkout and `TRUST_FILE` to the authenticated public key map. The command refuses to stage files until promotion succeeds.

```sh
python3 -B scripts/adaptive_release_gate.py promote dist/adaptive --db dist/rustsec --trust "$TRUST_FILE" --receipts dist/approvals --stage-beta "$BETA_STAGE"
```

The gate restores the original Cargo manifest, lock and exact package files from the approved beta. It never uploads or requests credentials. From the staged directory use Rust 1.88.0 to repeat `cargo publish --dry-run --locked --registry crates-io`. Check the archive in `target/package` against the signed beta SHA-256. Stop if anything differs. Only an authorized publisher can then submit that version from the same immutable source using the reviewed toolchain. Keep the maintenance and workspace manifests disabled.

## Draft developer guide update

Use these exact commands in the guide only after the beta is available. Keep the stable release first.

```sh
cargo install --locked --version '=0.1.1' hol-ark30-adaptive
cargo install --locked --version '=0.2.0-beta.1' hol-ark30-adaptive
```

Enable the optional `invoice` feature in a Rust dependency to try the beta host. Explain installation prerequisites, CLI versus library use, trust establishment, upgrade and rollback limits and the experimental status. On the landing page link to the exact crates.io versions. On the developer page link to version-specific docs.rs documentation. Link to the raw `adaptive/` files at `hol-ark30-adaptive-v0.2.0-beta.1`. Include `config/starter.json`, `config/example.json`, `examples/authorize.rs`, `examples/invoice.rs` and `examples/invoice/wallet.rs`.

## Verify public rollout

Run `python3 -B scripts/check_adaptive_rollout.py dist/public-check.json` for a read-only snapshot of the registry, GitHub tags, example files, docs.rs and HOL pages. This mode always leaves rollout on hold. A checkout with staged or unstaged changes has no eligible release commit. The [checker](../scripts/check_adaptive_rollout.py) resolves the actual Git tag references, including annotated tags, and compares the 0.1.1 tag to the reconciled baseline. The beta tag must resolve to the approved release commit. The registry must retain `0.1.1` as the newest available stable version with its original checksum. The source owner's authenticated decision remains necessary to establish authority over these references.

After authorized publication, use the same clean checkout, approved archives and evidence as for promotion. Set `TRUST_FILE` to the independently verified public key map. The command defaults to the local artifact, historical archive and rehearsal paths used above. Supply `--artifacts`, `--previous` or `--rehearsal` if those differ.

```sh
python3 -B scripts/check_adaptive_rollout.py dist/rollout.json --install --db dist/rustsec --trust "$TRUST_FILE" --receipts dist/approvals
```

Install mode rechecks the full offline promotion decision before contacting the registry. Only when the stable version and checksum, beta download, tags, examples and documentation agree does it install the pinned beta in a new Cargo home and run the wallet checks. Retain the report with the approvals. It includes the verified release subject digest and the target commit. Any missing or contradictory evidence keeps rollout on hold.
