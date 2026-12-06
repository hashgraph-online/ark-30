# ARK-30 Adaptive protocol report

**An existing wallet can adopt ARK-30 with its public key and one ordinary message signature.** The verifier can then require that same wallet and ML-DSA on invoices, add SLH-DSA on beneficiary changes, or require a second existing wallet on the highest-value actions. Each operation gets the protection of the signatures its verifier actually requires.

This is an experimental, local application-authorization protocol. The deliverable includes the issuer, encrypted custody, external-wallet signing, an independently pinned verifier, key rotation, and signed policy migration. [Run the prototype](README.md)

## How the existing ARK-30 works

ARK-30/2 starts with a trusted policy and a commitment to the current public keys. A signer reveals those keys and the salt that opens the commitment. It signs a canonical action that names its scope, freshness window, sequence, required algorithms and next commitment. The verifier checks the opening, compares the signature set with its policy, verifies each signature and advances its checkpoint after acceptance. Standard uses ML-DSA-65. Protected and Root combine ML-DSA-87 with SHA2-based SLH-DSA. The alpha lifecycle separately implements Root-governed policy changes and independent recovery authority. [V2 verifier](../crates/ark30-core/src/v2.rs) · [Alpha lifecycle](../crates/ark30-core/ALPHA-LIFECYCLE.md)

Adaptive keeps the PQ suites, pure-signature provider, strict CBOR codec, salted v2 commitment function and authenticated vault. It introduces a separate wire identifier, persistent classical account pins, a configurable operation policy, and a single replay sequence across profiles. Adaptive proofs require the adaptive verifier. Archived v1 and v2 proofs use their original verifiers. Each enabled PQ profile has its own current commitment and epoch. A classical login can advance the sequence without touching the keys for payments or Root. [Adaptive verifier](src/lib.rs) · [Issuer](src/signer.rs)

## Profiles and cost

In this table, **account** means one enrolled Ed25519 or secp256k1 key by default. A profile can explicitly require the other key or both keys. Each extra classical signature adds exactly 64 bytes. Requiring both wallets enforces two approvals. Both algorithms rely on elliptic-curve discrete logarithms, so a two-wallet profile acquires post-quantum protection when it also requires a PQ signature.

| Profile | Every required signer | Raw signature bytes with one account where applicable | Example use |
| --- | --- | ---: | --- |
| `classical` | Account | 64 | Open a session or bootstrap |
| `hybrid-standard` | Account + ML-DSA-65 | 3,373 | Approve a routine invoice |
| `hybrid-protected` | Account + ML-DSA-87 + SLH-DSA-SHA2-192s | 20,915 | Change a beneficiary |
| `standard` | ML-DSA-65 | 3,309 | PQ-only operational signer |
| `protected` | ML-DSA-87 + SLH-DSA-SHA2-192s | 20,851 | PQ-only high-value authorization |
| `root` | ML-DSA-87 + SLH-DSA-SHA2-256s | 34,419 | Authorize a policy revision |

The mixed-wallet beneficiary example produces 20,979 signature bytes. A PQ proof also carries the revealed public keys and the commitment opening. Standard reveals 1,952 bytes of key material, Protected 2,640 and Root 2,656, before framing. The reference CLI uses human-inspectable hex JSON for transport. Binary wallet messages use deterministic CBOR.

In the file-backed walkthrough, a classical invoice proof occupied **599 bytes** on disk. A Hybrid Standard invoice occupied **11,460 bytes**, a Hybrid Protected session **47,958 bytes**, and a Root policy upgrade **75,084 bytes**. These are measured sizes for those payloads and this JSON encoding. A transport with a small message limit needs a separate delivery mechanism for the complete proof. [Reproduce the measurements](tests/cli_workflow.py)

**Classical** provides continuity with today's account and ordinary replay, scope and expiry checks. Its actions have classical forgery resistance. **Hybrid Standard** requires a valid wallet signature and a valid lattice-based signature on the same action. **Hybrid Protected** adds a hash-based signature on every action, so defeating just the classical and lattice components would still leave a required signer. The authentication argument assumes independent keys, a trustworthy verifier, a binding commitment hash and at least one uncompromised mandatory component. Shared devices, software faults and approval of the wrong action can defeat that independence. The PQ schemes are specified in FIPS 204 and FIPS 205. The composition here is an ARK protocol design. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [IETF hybrid terminology](https://www.rfc-editor.org/rfc/rfc9794)

## How the policy selects keys

Each operation has a default profile and an optional list of permitted step-ups. Omitted account overrides use `classical_algorithm`. An `account_requirements` entry lists the exact classical signers for one profile. Unknown operations, duplicate rules, invalid account rosters and step-ups that drop a required account or reduce the PQ level fail validation. Root requires a separate explicit operation.

For example, the two-wallet policy routes `session.open` to ECDSA, `invoice.approve` to Ed25519 plus ML-DSA-65, and `beneficiary.change` to both wallets plus both PQ families. A session may step up to Hybrid Protected. Stepping that session up to the Ed25519-only account roster of Hybrid Standard would lose the required ECDSA approval and the configuration validator rejects it. [Two-wallet setup](config/two-wallets.json) · [Policy implementation](src/policy.rs)

Signer availability never selects a weaker suite. The verifier derives the requirements again from its own checkpoint and application-supplied operation and payload. If an application demands a particular step-up for a particular invoice, `verify_as` or `--require-profile` enforces that choice. Applications must map real business actions to these routes consistently, including every path capable of executing the same effect.

## What is signed and verified

1. **Enroll.** The application supplies the public identity. A policy with classical or hybrid routes also enrolls the relevant classical public keys. The issuer generates independent current and staged PQ key bundles and random salts for each enabled PQ profile. The public anchor contains the policy, any classical key pins, random enrollment ID and initial PQ commitments. The verifier installs it after checking its fingerprint against an independently authenticated value.
2. **Prepare.** The signer resolves the trusted route and checks its current PQ opening. The authorization includes the exact next commitment. Each required provider signs the same domain-prefixed canonical transcript. The wallet can reconstruct it from the public request, its trusted state and the expected action.
3. **Verify.** Check the enrollment, suite, exact application bytes, global sequence, profile epoch, time window, nonce and key opening. Verify each required classical and PQ signature and reject extras. Issuance is inclusive and expiry exclusive. The configured lifetime is 1–600 seconds.
4. **Accept.** Commit the next global sequence and the selected PQ profile's successor commitment together. The CLI holds a stable file lock, performs a final freshness check and uses the existing store's atomic compare-and-swap. On its next signing request, the issuer promotes the already-staged keys only after their commitment matches the verifier checkpoint. Competing requests for the same epoch share the staged successor. At most one consumes that sequence.

The wire identifiers for Ed25519 and ECDSA are `0x0001` and `0x0002`. The PQ identifiers are the existing `0x0101`, `0x0102`, `0x0203` and `0x0204`. Pure Ed25519 signs the complete transcript bytes. Its verifier checks canonical prime-order account public keys and uses strict signature verification. ECDSA uses secp256k1 with one Keccak-256 digest, compressed SEC1 public keys and compact low-S `r || s`. These encodings interoperate with the tested Hiero raw-message signers. [Classical verifier](src/classical.rs) · [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) · [Account integration example](examples/hiero_account.rs)

### Transcript for implementers

`H` is SHA3-512. `CBOR` uses the project's deterministic encoding. Each quoted domain prefix below ends with a single zero byte. Profile IDs in table order above are 1 through 6. Rules sort by operation name, profile overrides by profile ID, and algorithm lists by numeric ID. Fields such as hashes and payloads are binary strings inside CBOR. [Independent Python reconstruction](tests/cli_workflow.py)

```text
config = [protocol, domain, network, identity, revision, primary_algorithm_id,
          max_age_seconds, [[operation, default_profile, sorted_step_ups], ...],
          [[profile, sorted_account_ids], ...]]
policy_id = H("HOL-ARK-30/ADAPTIVE/POLICY/v1\0" ||
              CBOR([config, primary_public, additional_public_or_empty, enrollment_id]))
anchor_id = H("HOL-ARK-30/ADAPTIVE/ANCHOR/v1\0" || policy_id ||
              CBOR([[profile, initial_commitment], ...]))
profile_scope = H("HOL-ARK-30/ADAPTIVE/PROFILE/v1\0" || policy_id || u64be(profile))
current = ark30_core::v2::commitment(public_bundle, salt, epoch, profile_scope)
rotation = [epoch, current, next] for a PQ profile, [] for classical
message = "HOL-ARK-30/ADAPTIVE/AUTH/v1\0" ||
          CBOR([protocol, domain, network, identity, revision, anchor_id,
                operation, profile, sorted_required_algorithm_ids, global_sequence,
                issued_at, expires_at, nonce, payload, rotation])
```

For a PQ-only enrollment, the primary algorithm ID is zero and both classical public-key byte strings are empty. A nonempty `operation_accounts` map appends a tenth field to the configuration array. It contains pairs of operation name and classical algorithm ID, sorted by operation name. The selected route’s classical algorithm appears in the signing transcript alongside the complete PQ suite. Policies using the original nine fields retain their fingerprints.

The initial fingerprint binds the starting keys as well as the rules. Profile scoping prevents a bundle from one profile from opening a commitment in another, even when the underlying PQ suites match. Future PQ keys remain hidden behind salted commitments until use. Existing classical public keys retain their ordinary exposure and lifetime.

## Migration and custody

The starter can authorize its first upgrade with the current wallet. The signed payload is exactly the successor anchor's 64-byte fingerprint. The verifier also requires the expected successor fingerprint from its enrollment administrator. It checks the same scope and enrolled account pins, revision `+1`, continued operation rules, and preservation of their signing floors. Additional public keys may be enrolled in the successor. The global sequence continues and each new PQ profile begins at its authenticated genesis. An old proof fails against the new anchor.

Once PQ profiles are enrolled, a setup that supports live upgrades requires the exact Root pair for `policy.upgrade`. The sample CLI writes separate Argon2id/AES-256-GCM operational and Root vaults with different passphrases. The operational vault cannot produce Root signatures. The trusted enrollment process creates both sets initially. An offline Root machine can prepare a governance proof against the current public checkpoint and return only the proof. [Vault design](../crates/ark30-keystore/src/vault.rs) · [Migration walkthrough](README.md#upgrade-the-same-identity)

The first enrollment and distribution of its fingerprint are trust decisions. Inspect the intended successor configuration and key pins before approving its fingerprint. Each earlier action retains the assurance of the profile that authorized it. A subsequent upgrade provides stronger protection to future operations. The monotonic migration implemented here preserves previously required classical accounts on existing operations. Retiring a lost account key would require a separately governed recovery or retirement procedure.

## Enforcement boundary

- **Assets and execution.** The prototype authorizes application instructions locally. Direct spending paths on a native account still follow the ledger's native key rules. Protecting an asset requires the application or custody mechanism controlling every spending path to enforce the ARK proof. A live integration must commit the business effect and the accepted checkpoint atomically.
- **Cryptanalysis.** Requiring signatures from different families reduces dependence on any one family's continued strength. An attacker who obtains all required keys, compromises the verifier or persuades every signer to approve the wrong action can still authorize it. Both PQ signers in one software vault share a custody risk. These signatures provide authentication. Payload confidentiality requires separate encryption.
- **Availability and recovery.** Loss of a mandatory key blocks its profile. The prototype implements signed upgrades and local encrypted custody. Hardware-backed PQ custody, independent disaster recovery, DeRec integration for this wire, and rollback-resistant distributed checkpoints remain deployment work. Restoring both the issuer and verifier from old backups can restore an old acceptance state. The repository also documents temporary-key cleanup limits in the SLH provider. [Provider notes](../crates/ark30-crypto/src/lib.rs)

## Reproduce the checks

Run the protocol tests with `cargo test --release --locked -p hol-ark30-adaptive`. The tests exercise the six profiles, policy upgrades, key commitments and stale-proof rejection. The Unix CLI test independently reconstructs signing bytes and drives two policy upgrades using a disposable account. The dependency versions for this edition are recorded in the workspace lockfile. [CLI workflow](tests/cli_workflow.py) · [Lockfile](../Cargo.lock) · [Dependency findings and trust boundaries](../SECURITY.md)
