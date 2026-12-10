# ARK-30 Adaptive

The invoice quickstart needs Rust 1.88.0 and a C compiler. Start in an empty directory.

```sh
cargo +1.88.0 new --bin invoice-demo
cd invoice-demo
cargo +1.88.0 add hol-ark30-adaptive@=0.1.1
curl --fail --location --output src/main.rs https://raw.githubusercontent.com/hashgraph-online/ark-30/hol-ark30-adaptive-v0.1.1/adaptive/examples/authorize.rs
cargo +1.88.0 run --release --locked
```

The program enrolls a disposable identity, signs invoice 1042, verifies the approval, and checks that accepting the same proof again fails. For the CLI, run `cargo install --locked --version 0.1.1 hol-ark30-adaptive`, then `ark30-adaptive demo`. HOL distributes the SDK under Apache-2.0. [Public source and license](https://github.com/hashgraph-online/ark-30/blob/hol-ark30-adaptive-v0.1.1/LICENSE)

An ARK-30 ID can begin with post-quantum authority alone. Generate a public identifier with `Ark30Id::generate()` or `ark30-adaptive new-id`, use its canonical string in `Config::identity`, and omit `classical_algorithm` for a policy containing only Standard, Protected and Root. Enroll with an empty classical public key vector, or omit `--public-key` when using the CLI.

For a classical or hybrid profile, enroll an Ed25519 or ECDSA (secp256k1) public key. A governed policy update can add a first or second classical key under the same ID. The optional `operation_accounts` map pins a specific classical algorithm to each named operation. The separate `account_requirements` configuration supports profiles that require both classical signatures. A wire transcript binds the chosen operation, algorithms and identity to the action. [Signing profiles](src/policy.rs)

This folder contains a Rust library, a local issuer and verifier CLI, sample policies and a protocol report. The experimental wire identifier is `ARK-30/ADAPTIVE/1`. The example policies share a public fixture ID so their upgrades refer to the same identity. For a real enrollment, use a fresh ARK-30 ID and retain it in subsequent revisions. [Protocol design](REPORT.md) · [Runnable Rust example](examples/authorize.rs)

## Try the migration

From the repository root, run these commands with the workspace's Rust 1.88 toolchain and a C compiler. The demos generate disposable accounts and use real signatures throughout. After the locked dependencies have been fetched, add `--offline` to the Cargo commands for disconnected use.

```sh
cargo run --release --locked -p hol-ark30-adaptive -- demo --from adaptive/config/starter.json
cargo run --release --locked -p hol-ark30-adaptive -- demo --from adaptive/config/starter.json --algorithm ecdsa-secp256k1
cargo run --release --locked -p hol-ark30-adaptive -- demo --config adaptive/config/two-wallets.json
```

The first two demos open a session with the original account, upgrade the same identity, approve invoices with hybrid signatures, and authorize a subsequent policy revision with the PQ Root. The last shows one setup using both wallet types. Its beneficiary change needs four signatures.

| Configuration | How it routes an action |
| --- | --- |
| [starter.json](config/starter.json) | The existing account signs sessions, invoices and the first policy upgrade. Enrollment generates zero PQ keys. |
| [example.json](config/example.json) | Sessions start classical, invoices require the account and ML-DSA-65, beneficiary changes require the account and both PQ families, and policy changes require Root. |
| [two-wallets.json](config/two-wallets.json) | ECDSA signs sessions, Ed25519 co-signs invoices with ML-DSA-65, and both accounts co-sign beneficiary changes with ML-DSA-87 and SLH-DSA-SHA2-192s. |

## Enroll a wallet

The file-backed CLI runs on Unix. Use a directory owned by the verifier user and writable only by that user. Set `ACCOUNT_PUBLIC_HEX` to your wallet's raw 32-byte Ed25519 key or compressed 33-byte SEC1 secp256k1 key in hexadecimal. Match `classical_algorithm` in the configuration. A Hiero public key exposes this encoding through `to_bytes_raw()`.

```sh
cargo build --release --locked -p hol-ark30-adaptive
ark=./target/release/ark30-adaptive
mkdir -m 700 adaptive-run
"$ark" init --config adaptive/config/starter.json \
  --public-key "$ACCOUNT_PUBLIC_HEX" --out adaptive-run/starter
```

Enrollment prints a SHA3-512 fingerprint. Deliver it to the verifier through an authenticated channel, then set `ENROLLMENT_PIN` to that independently obtained value. The verifier can run on another machine with the public `anchor.json`.

```sh
"$ark" trust --anchor adaptive-run/starter/anchor.json \
  --pin "$ENROLLMENT_PIN" --state adaptive-run/verifier.json
```

For an enrollment that combines an existing account with PQC, use `example.json` in `init` and supply the account public key. It prompts for separate operational and Root passphrases and creates `pq.vault` and `root.vault`. Move `root.vault` to offline custody after enrollment. For `two-wallets.json`, pass the ECDSA key to `--public-key` and the Ed25519 key to `--additional-public-key`. For a post-quantum-only enrollment, omit `classical_algorithm` and `--public-key` and select PQ-only profiles for every operation. [PQ-only enrollment in Rust](examples/authorize.rs)

## Sign one action

The application supplies the operation and the exact payload independently of the submitted proof. In this example the payload has no trailing newline.

```sh
printf '%s' 'invoice 1042 / EUR 75.00' > adaptive-run/invoice.txt
"$ark" prepare --state adaptive-run/verifier.json --operation invoice.approve \
  --payload adaptive-run/invoice.txt --out adaptive-run/request.json
"$ark" message --state adaptive-run/verifier.json --operation invoice.approve \
  --payload adaptive-run/invoice.txt --proof adaptive-run/request.json --out adaptive-run/message.bin
```

Have the current wallet sign `message.bin`. Ed25519 signs the bytes directly. ECDSA signs Keccak-256 of those bytes and returns compact low-S `r || s`. Both signatures are 64 raw bytes. Hiero's `PrivateKey::sign(&message)` applies the correct scheme for each key. Wallet interfaces that automatically add a personal-message prefix or only sign native transactions need a compatible message-signing interface. [Runnable Hiero integration](examples/hiero_account.rs)

With the wallet's result saved as `adaptive-run/account.sig`, complete and accept the authorization.

```sh
"$ark" attach --request adaptive-run/request.json --signature adaptive-run/account.sig \
  --out adaptive-run/proof.json
"$ark" verify --state adaptive-run/verifier.json --operation invoice.approve \
  --payload adaptive-run/invoice.txt --proof adaptive-run/proof.json
"$ark" accept --state adaptive-run/verifier.json --operation invoice.approve \
  --payload adaptive-run/invoice.txt --proof adaptive-run/proof.json
```

`verify` is a read-only check. `accept` consumes the sequence under an exclusive lock. A second acceptance fails, including after process restart. Each CLI output artifact uses a new filename. The verifier checkpoint and encrypted vaults are the mutable files.

For a PQ action, add `--vault path/to/pq.vault` to `prepare`. The request already contains the PQ signatures. Choose an allowed step-up with `--profile hybrid-protected` and enforce that specific choice with `--require-profile hybrid-protected` on `message`, `verify` or `accept`. For an additional wallet use `attach --additional`. If both accounts are required, pass the output of the first `attach` as the input to the second. A PQ-only request is already a complete proof.

## Upgrade the same identity

1. Run `init` for `adaptive/config/example.json` with the same account public key and a fresh directory such as `adaptive-run/expanded`. Authenticate the new fingerprint to the verifier as `NEXT_PIN`.
2. Export the binary successor fingerprint. The current governance authority signs exactly these 64 bytes as the payload of `policy.upgrade`.

   ```sh
   "$ark" fingerprint --raw --anchor adaptive-run/expanded/anchor.json > adaptive-run/next.id
   "$ark" prepare --state adaptive-run/verifier.json --operation policy.upgrade \
     --payload adaptive-run/next.id --out adaptive-run/upgrade-request.json
   "$ark" message --state adaptive-run/verifier.json --operation policy.upgrade \
     --payload adaptive-run/next.id --proof adaptive-run/upgrade-request.json --out adaptive-run/upgrade.bin
   ```

3. Have the current wallet sign `upgrade.bin`. Attach its signature and install the successor.

   ```sh
   "$ark" attach --request adaptive-run/upgrade-request.json --signature adaptive-run/upgrade.sig \
     --out adaptive-run/upgrade-proof.json
   "$ark" upgrade --state adaptive-run/verifier.json --proof adaptive-run/upgrade-proof.json \
     --anchor adaptive-run/expanded/anchor.json --pin "$NEXT_PIN"
   ```

The next invoice now requires a PQ co-signature. Later revisions use the current `root.vault` to prepare `policy.upgrade`. Its two signatures complete the proof. An operator can require PQ policy from first enrollment by starting with `example.json`.

## Verify the implementation

```sh
cargo test --release --locked -p hol-ark30-adaptive
cargo run --release --locked -p hol-ark30-adaptive --example hiero_account
python3 adaptive/tests/cli_workflow.py target/release/ark30-adaptive
```

The last command uses Python 3, a local pseudo-terminal and OpenSSL 3. It creates a disposable external wallet, independently reconstructs the signing bytes and key commitments, and runs the persistent CLI through two policy upgrades. [End-to-end test](tests/cli_workflow.py)
