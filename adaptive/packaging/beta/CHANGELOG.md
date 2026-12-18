# Adaptive 0.2.0-beta.1

This experimental prerelease retains the `ARK-30/ADAPTIVE/1` wire format and
the default CLI. It adds bounded JSON decoding, structured CLI decisions and
an option to disable the CLI dependencies with `default-features = false`.
Ambiguous documents that previously parsed can now fail validation.

Enable `invoice` to evaluate wallet signing plans, a password-protected issuer
journal, durable approvals, receipt recovery and policy migration preflight.
Keep the original request ID on retries. Check outstanding invoices before
authorizing a policy upgrade. The first cancellation requires a v2 reader.
Preserve the current trusted position and complete decision history on rollback.

See [migration and compatibility](https://github.com/hashgraph-online/ark-30/blob/main/adaptive/CHANGELOG.md)
for historical proofs, dependency versions and storage formats.
