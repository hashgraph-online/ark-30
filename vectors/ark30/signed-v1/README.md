# Archived primitive-valid ARK corpus

`manifest.json` records seventeen cases backed by fifteen exact hex artifacts. Five are valid: Root registration of Standard, Root registration of Protected, Root audit, Standard audit and Protected audit. The three Root actions form one ordered epoch 0→3 chain. Operational policies/genesis are established by their exact Root registrations. These are protocol fixtures, not actual consensus observations or custody credentials.

The twelve negative cases cover independently changed operation/signature bytes for all three profiles, commitment salt, Protected downgrade, a missing Root signature, wrong network, expiration and sequence replay. Hashes/compact receipts remain consistent with each negative's actual stored bytes. Rust checks exact failure classes and no mutation of supplied state; matching a receipt/hash never implies a valid signature.

Current revealed public keys are the public NIST ACVP keyGen cases named in each case's `nist_key_sources`. The retained input corpus revision is `975de31eb83d87039ec88934fdc47d8c312b892d`; full input SHA3-512 hashes appear in this manifest and original upstream/subset SHA-256 provenance in vectors/nist/provenance.json. Keys/seeds here are known public test fixtures. They must never be used for custody or a network identity. The exact pinned primitive libraries are ml-dsa 0.1.1 and slh-dsa 0.1.0.

The generator selects public NIST keys and derives reproducible fixture salts/nonces from labeled hashes. Next commitments use distinct NIST key cases. ML signs deterministically through the regular provider; SLH fixture signing uses the pinned library's deterministic pure API with empty FIPS context. This fixture-only behavior does not change independent OS entropy or randomized SLH signing in the runtime provider. No runtime deterministic-RNG option exists.

Positive complete artifact sizes are 38343 bytes for each Root registration, 38127 for Root audit, 6281 for Standard audit and 24527 for Protected audit. Canonical receipt bytes stay <=1024. The local artifact store preserves exact bytes without signature compression.

Reproduce existing accepted bytes without writing:

```sh
cargo run -p ark30-chain --example archive_vectors --release --locked --offline -- --check vectors/ark30/signed-v1
python3 scripts/check_ark_corpus.py
cargo test -p ark30-chain --test archive --release --locked --offline
```

The packaged `verify` example includes the Root audit artifact. The corpus checker
also compares that copy to the accepted bytes. To run the generator separately,
pass the directory containing `ml-keygen.json` and `slh-keygen.json` as the final
argument to `archive_vectors`.

The generator's `--write` creates missing files only and refuses to replace changed accepted bytes. Vector updates need protocol/crypto review. Python independently decodes/re-encodes canonical CBOR and checks SHA3-512, named NIST public keys, receipt links, Root chain and operational trust. It does not implement PQ signatures. Rust verifies archived signatures through the runtime provider. Independent cryptographic implementation interoperability and targeted duplicate-hint/UseHint regressions remain separate pending evidence.
