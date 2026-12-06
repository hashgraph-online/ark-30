# Experimental durable ARK-30 v2 alpha SDK

`ark30-alpha` is an additive, experimental adapter. It leaves existing SDK APIs
and archived v1 artifacts intact. Its policy wire is `ARK-30/ALPHA-POLICY/1`;
operational authorization uses real `ARK-30/2.0` envelopes, canonical CBOR,
ML-DSA and SLH-DSA signatures from `hol-ark30-crypto`. Reference units are local demo
units. This crate does not connect to a network, submit a spend, or claim a final
standardized policy/recovery protocol.

## Durable calling sequence

For a fresh human and agent, use `let config = AlphaConfig::with_fresh_ids()?;`. Each gets a public `ark30:v1:` ID before its signing keys are generated. Keep the configuration’s IDs for later calls. Existing configurations can continue using their original identity strings.

Create a private parent directory, `FileStore::open(wallet_path)`, and
`Arc::new(FileProofStore::open(public_archive_directory)?)`. Generate public
metadata with `AlphaConfig::metadata()`, persist that metadata for reopening,
then call:

```rust,ignore
let mut sdk = AlphaRuntime::create(store, metadata, password, config, archive)?;
let prepared = sdk.prepare(command, now_ms)?;
let inspected = sdk.inspect(&prepared.id)?;
// Display the complete inspected action and obtain explicit user approval.
sdk.approve(&inspected.id)?;
let receipt = sdk.execute(&inspected.id, now_ms + 1)?;
```

`FileRuntime` aliases `AlphaRuntime<FileStore>`. `open(store, &metadata,
password, archive)` authenticates the vault, independently replays accepted
public proofs and validates persisted key openings. Password bytes are supplied
by the caller, are never written into the public model, and must not be logged.
Dropping the runtime drops its zeroizing session/key allocations. Prepare and
approve each persist their outbox step. `cancel(exact_id)` abandons a pending
action without consuming its authority checkpoint. `execute` requires approval
and an unexpired full matching ID. An accepted-ID retry returns the original
receipt. Every failed encrypted commit invalidates the runtime; reopen and call
`reconcile()` to resolve an uncertain result.

The encrypted snapshot atomically accepts **local reference-host effects**,
checkpoint consumption, grant spending and the receipt reference. Public proof
objects are durably archived first. Orphan archive objects confer no acceptance;
only references in the authenticated encrypted snapshot enter accepted history.
The unchanged keystore 120 KiB bound contains compact references and private key
material, rather than growing post-quantum signatures. This alpha bounds accepted
events at 256 and grants at 64; archive compaction/checkpoint rollover is future work.

## JSON command schema

Commands are internally tagged by `type` and reject unknown fields. Names and
scopes use exact matching. All timestamps are Unix milliseconds. Core examples:

```json
{"type":"transfer","actor":"human","recipient":"lab","amount":7,"tool":"wallet.transfer","scope":"lab","grant_id":null}
{"type":"grant","agent":"agent","tools":["wallet.transfer"],"scopes":["lab"],"budget":100,"expires_at_ms":200000}
{"type":"transfer","actor":"agent","recipient":"lab","amount":7,"tool":"wallet.transfer","scope":"lab","grant_id":"<complete creating human action ID>"}
{"type":"revise_grant","grant_id":"<id>","tools":["wallet.transfer"],"scopes":["lab"],"budget":50,"expires_at_ms":300000}
{"type":"pause_grant","grant_id":"<id>","paused":true}
{"type":"revoke_grant","grant_id":"<id>"}
{"type":"migrate","actor":"human","profile":"protected","suite":"sha2"}
{"type":"rotate_root","actor":"human"}
{"type":"set_mode","actor":"human","mode":"bunker"}
{"type":"set_algorithm_status","actor":"human","algorithm":513,"status":"disabled"}
{"type":"external","actor":"agent","operation":"matter.secret.release","context":[161,0,1],"tool":"matter.release","scope":"lab","grant_id":"<id>"}
```

Profiles are `standard`, `protected`, `root`. Suites are `current` (the profile's
SHA2 definition), `sha2`, or an explicitly Root-governed `shake` suite. Migration
never accepts a subset or opportunistically falls back to another algorithm.
Modes are `normal`, `guarded`, `bunker`, `critical_migration`, `recovery`; only
normal and guarded allow operational actions, and guarded requires both signature
families. Algorithm status is `allowed`, `deprecated`, `disabled`, with monotone
retirement. A required operational algorithm must first be migrated away before
disabling it. Root and recovery signing retain the exact v2 Root suite; this alpha
does not claim unlimited Root algorithm agility.

| Wire ID (JSON decimal) | Operational algorithm |
| --- | --- |
| 257 | ML-DSA-65 |
| 258 | ML-DSA-87 |
| 513 | SLH-DSA-SHAKE-192s |
| 514 | SLH-DSA-SHAKE-256s |
| 515 | SLH-DSA-SHA2-192s |
| 516 | SLH-DSA-SHA2-256s |

Grants retain lifetime spent units through revision and cannot be resumed after
revocation. Agent transfers consume their amount; an accepted external request
consumes one unit. Expiry, tools, scopes, actor, budget and current revision are
checked again at acceptance. Recovery revokes grants affecting that recovered
identity. A new human authorization must establish replacement authority.

`external.context` must contain public action bytes, never a released secret.
Those exact bytes appear as `receipt.operation_context` and the v2 envelope's
action context. A signed `org.ark.alpha.command.v1` extension also binds the
complete typed command and grant revision. The embedding adapter owns external
execution, idempotency and reconciliation. A local ARK receipt does not establish
that Matter, a remote host or a ledger accepted an external operation.

## Independent recovery and verification

`recovery_credential()` returns a bounded, non-Debug `SecretBytes` object combining
the two independently generated per-identity recovery credentials. Pass it to a
real DeRec protection backend through its secret boundary. Status, history and
`export_proof()` never include it. On successful DeRec reconstruction, pass the
returned secret object to `prepare_recovery(actor, &credential, now_ms)`, inspect
and explicitly approve its ID, then execute. The signed policy transition is
verified against the previous independently precommitted recovery public bundle,
not a key revealed by the recovery request. It installs independently sampled new
Root, operational and recovery keys, preserves sequence and increases recovery
epoch. The old credential no longer authorizes that identity. Protect the new
credential after recovery; helper transport and storage belong to the DeRec adapter.

`restore_from_checkpoint` creates an absent replacement vault from a public
checkpoint plus separately supplied expected genesis and fresh checkpoint digests.
Both pins must come from an independent trust source; the current checkpoint pin
rejects an older valid history prefix with the same genesis. It imports no old
operational or Root private keys. A matching recovered credential can then install
fresh authority. This is distinct from restoring the old operational private key.
The reference local vault co-custodies operational, Root and separately generated
recovery keys until an embedding deployment separates them; it is not offline
Root hardware or a demonstration that a stolen unlocked vault cannot recover.

`export_proof()` contains base64 public policies/signatures and exact accepted
actions. `verify_public_proof` uses a fresh stateless verifier, replays governance,
operational checkpoints, grant constraints and local host effects without opening
a secret store. `verify_public_proof_pinned` additionally checks independently
pinned Root digests. Pin `PublicProof::genesis_digest()` separately to authenticate
the full host genesis descriptor. Authentic public policy and fresh acceptance
checkpoints must come from an independent trust source: copying an old vault and
its old archive is not rollback detection. A self-contained transcript proves
internal consistency, not external freshness or independent genesis trust.

Run the headless local example with:

```sh
cargo run --offline -p ark30-alpha --example headless
```
