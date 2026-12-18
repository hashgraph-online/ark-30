# Adaptive release notes

## 0.2.0-beta.1 · Local candidate

Enable the optional `invoice` feature for a durable approval book, a password-protected issuer journal, wallet signing plans and independently verifiable receipts. Preflight lists incompatible pending work. An authorized accounting closure permanently preserves the invoice and effect IDs. The first closure upgrades the book format. Rehearse recovery before using it. The [developer guide](README.md) includes an executable migration.

## 0.1.2 · Local maintenance candidate

Keep the default CLI, library names and signed data from the 0.1 line. Use Serde 1.0.230 or a compatible update and serde_json 1.0.157 or a compatible update. The library can disable the `cli` feature to omit Clap, terminal password prompts and CLI temporary files. This also disables the Clap derives. The `checked` module rejects ambiguous input. The CLI adds structured decisions, version discovery, optional state checks when attaching signatures and time checks before durable writes. Older malformed documents may now fail validation. Review the application lock and rerun the verifier tests before adopting a new dependency resolution.

## Compatibility boundaries

| Input | Supported path |
| --- | --- |
| 0.1.0 and 0.1.1 API | Keep default features for source compatibility. Existing identity, public anchor, verifier and issuer APIs remain. Use the same operation, profile and exact bytes. |
| Adaptive/1 proof and checkpoint | Both candidate readers exercise both historical CLI transcripts and the OpenSSL vectors. Import only authenticated, current state. Never reset the sequence to resolve an error. |
| CLI vault | Use the matching anchor and role. The CLI stores an issuer snapshot. A beta issuer journal adds a request and a recoverable preparation. Cross-opening these containers is unsupported. |
| Prior local invoice kit | The beta reads valid book v1 and evidence v1. Before the first cancellation it continues to write book v1. A cancellation creates book v2. Retain the latest trusted position and a v2-capable reader. Older readers must reject the new book. No downgrade through restoring an earlier snapshot. |
| Beta issuer journal | Journal v1 remains bound to enrollment, network and role. Opening reseals the state. Retain the latest operational and offline inventories in distinct restore domains. No automated migration of deployed keys or general recovery from key loss is provided. |

Both candidates use [Apache-2.0](LICENSE) and retain the SDK [NOTICE](NOTICE). This replaces the conflicting licensing metadata in earlier local builds. The published 0.1.1 package is unchanged. Official releases still require source reconciliation, independent assessment and release authorization.
