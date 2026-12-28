# Changes in 0.4.0

This release moves the native package from 0.1.1 to 0.4.0. The 0.2 beta and 0.3 reference host were developed in the repository. They are not prerequisites for installation.

- The native CLI remains `ark30-adaptive`, with signed application checks and historical receipt verification enabled by default.
- The library adds typed action schemas, checked review and signing plans, optional two-account approvals, historical evidence and application host APIs. The verifier checks post-quantum issuer signatures before a wallet prompt.
- ARK-30/ADAPTIVE/1, the invoice v1 encoding and application evidence v1 are preserved. Tests replay the 0.1.0 and 0.1.1 CLI fixtures, six OpenSSL profiles and both dual-signer orders.

## Migration and rollback

This pre-1.0 version can require source changes. Pin your existing version until you have tested a separate consumer, reviewed its dependency graph and checked your own fixtures. Code constructing public Rust structs may need the new fields. Use checked decoding for imported records. Keep CLI and library versions aligned and test with disposable state first.

Back up authenticated state before migration. Keep one authoritative writer. Resolve uncertain operations using the original request ID. Never rewind a checkpoint, reuse a signing epoch or open newer storage with an older reader without independently establishing compatibility. To roll back a client, pin its previous version while retaining the latest authoritative state. Suspend writes if the old client cannot interpret it.
