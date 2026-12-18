# ARK-30 Adaptive for Rust

**Local evaluation only.** Use synthetic data and disposable keys. This source package has publishing disabled. The package name is `hol-ark30-adaptive`, the library is `ark30_adaptive`, and the command is `ark30-adaptive`. Both candidates keep `ARK-30/ADAPTIVE/1` and `ark30:v1:`. Check the package version in Cargo.toml before choosing a walkthrough.

| Candidate | Default | With default features off | Extra feature |
| --- | --- | --- | --- |
| 0.1.2 | Verifier, issuer and CLI | Verifier and issuer | None |
| 0.2.0-beta.1 | Verifier, issuer and CLI | Verifier and issuer | `invoice` enables the durable host and invoice example |

## First run

Use Rust 1.88 or newer on a Unix host. From the unpacked package directory run

```sh
cargo run --locked --release --example authorize
cargo run --locked --release --bin ark30-adaptive -- --version
cargo run --locked --release --bin ark30-adaptive -- --json demo --from config/starter.json
cargo test --locked --release --all-features -- --test-threads=2
```

The first example verifies a €75 approval in memory and rejects a replay. The migration demo should end at sequence 9. Keep the included starter and successor together. An identity or network mismatch must fail.

For the **beta only**, run the file-backed example. This command also tests the library without the CLI.

```sh
cargo run --locked --release --no-default-features --features invoice --example invoice
```

Expect two approvals and one cancellation at sequence 3. A disposable Ed25519 wallet runs in a child process. The example shows the wrong pin, a changed amount, a missing signature, replay and a valid but insufficient profile all failing. It recovers a receipt after expiry, closes an abandoned invoice and checks the original evidence after a policy change. Temporary files are removed on exit. The same computer models the registration authority, trusted clock and separate storage domains. The fixture wallet signs reviewed bytes over a private pipe. Real wallets must authenticate the request and let the user check the intended action.

## Use a local package from another project

For a project next to the extracted beta directory, add these lines to Cargo.toml. Omit `features` for verifier-only applications. To evaluate maintenance, also change the path and version to `0.1.2`.

```toml
[dependencies]
ark30_adaptive = { package = "hol-ark30-adaptive", path = "../hol-ark30-adaptive-0.2.0-beta.1", version = "=0.2.0-beta.1", default-features = false, features = ["invoice"] }
serde_json = "1.0.157"
```

Enable `cli` for the binary and Clap value enums. A locked local installation uses `cargo install --path . --locked --root ./local` from the extracted package directory. For API documentation use `cargo doc --locked --no-deps --all-features --open`. See [the release notes](CHANGELOG.md) for migration and licensing.

## Trust and decisions

Enroll a fingerprint independently of the received anchor. Use `checked::decode` for bounded JSON, `checked::validate` on imported checkpoints and `checked::proof` on proof bytes. A valid encoding alone conveys no trust. Check the authenticated tenant, domain, network and identity before choosing a store. Reconstruct the payload from application records and use `Checkpoint::verify_as` for the required profile. It returns the next checkpoint. The CLI's `accept` commits only its checkpoint. A business approval requires an application transaction.

**Beta invoice workflow**

1. Use one authoritative `host::invoice::Host` per scope. Install once with a trusted pin. Protect the witness separately from its replaceable view. Authenticate and authorize each caller outside the SDK, including accounting staff who register, revise or cancel work.
2. Check `capacity()` before preparing a proof. Register integer minor units, a stable business effect and a required profile. Keep one request ID across identical retries. Derive the bytes with `Invoice::action`. Use `SigningPlan` to review each required account slot and attach raw wallet signatures. Provision Root separately from the online `DurableIssuer`.
3. Keep the invoice, predecessor, proof and each signed policy change. Call `Host::accept` with a trusted Unix clock. `Accepted` commits an internal approval, checkpoint and receipt together. `AlreadyAccepted` returns that original result even after expiry. Neither outcome dispatches a payment. A new request against a consumed effect fails.
4. On lost response, reopen and reconcile the original ID. A matching pair of files can both be stale. With writers paused, check `open_at` against the latest separately authenticated `Position`. For a mismatched view use `restore` only after confirming the authoritative witness position independently. Never derive trust solely from the backup being checked. Preserve both copies on ambiguity.
5. Before governance signs, call `preflight_upgrade` with the independently enrolled successor pin. Review the proposed default profile and wallets, then each blocking invoice and its exact profile and signers. For unwanted work, obtain separate accounting authorization, then call `cancel` with the reviewed position, full terms and an audit reference. This permanently reserves both IDs. Rerun preflight after each write. A new invoice needs new IDs and fresh review. An upgrade still requires the original governance proof and an independent successor pin.
6. Export `Evidence` using the retained public inputs. Verify it against a receipt obtained through a separate authenticated lookup. The issuer journal retains only its latest preparation. Historical validity establishes neither present authority nor external settlement.

Cancellation acts on the book only. If a PQ issuer still has a live preparation at the same sequence, a different request can return `Busy` until expiry. Reconcile the original ID before preparing fresh work. Do not erase the journal. Retry an uncertain cancellation with the original position, terms and reference. `AlreadyCancelled` confirms that exact decision.

Each book holds **64 registrations and at most 128 KiB of serialized state**. Approval and cancellation retain their slots. Byte headroom is a snapshot. Concurrent work and receipt size can change it. Stop at the limit and preserve the book. There is no tested compaction, multi-host consensus, archival rollover or in-place unsuspension.

| Host result | Application action |
| --- | --- |
| `AwaitingSignature`, `Busy` | Complete the requested slots or reconcile the existing live preparation. |
| `Rejected`, `Expired`, `Conflict`, `Cancelled` | Stop. Review trust, validity and the original decision. Never retry changed terms under an old ID. |
| `StaleCheckpoint`, `UpgradeBlocked` | Refresh state, review current blockers and repeat the authorization process as needed. |
| `CommitUncertain`, `RecoveryRequired` | Pause writers. Reconcile the latest externally trusted position and original request before any further decision. |
| `Storage`, `Suspended`, `Capacity` | Stop new work and involve the operator. Retain receipts, witness and view. |

## CLI automation

Use `ark30-adaptive --json version` for discovery. Operational success writes one JSON object to stdout and exits 0. A failure writes a redacted object to stderr and exits 1. Invalid arguments with `--json` exit 2. The envelope contains `schema` equal to `ARK-30/CLI/1`, `version`, `protocol`, `ok`, `code` and `data`. Use `--password-stdin` with a private pipe for noninteractive vault operations. Keep secrets out of arguments and logs. Help and `--version` remain text. `fingerprint --raw` is binary and cannot be combined with JSON.

For `verify` and `accept`, check for `Verified` or `Accepted` and read `data.committed`. The proof's sequence appears as `sequence` and its successor as `next_sequence`. Supply `--state` to `attach` for slot and signature checks. `validated: false` means detached assembly only. Handle `StaleCheckpoint`, `Expired`, `Busy`, `Unavailable`, `Rejected` and `CommitUncertain` explicitly. Treat lost process output as uncertain. Legacy `--json-errors` retains its single `code` field. Unknown outcomes should stop automation.

## License

ARK-30 Adaptive is licensed under [Apache-2.0](LICENSE). Keep the [NOTICE](NOTICE) and applicable third-party notices with redistributions. See section 4 of the license for the terms, including how to identify modified files.
