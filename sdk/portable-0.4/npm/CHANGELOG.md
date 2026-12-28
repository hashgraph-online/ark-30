# 0.4.0 release candidate

- Added in-process ESM and TypeScript support for Node and browser workers with the Rust verifier embedded as WebAssembly.
- Added exact-action and receipt checks, one-use reviews, detached signing callbacks and a WebCrypto Ed25519 adapter.
- Reduced startup cost by decoding the embedded module directly into a byte array. Reviewed signing rechecks all earlier signatures before each new prompt and validates every attachment on completion.
- Added worker conformance, restart and performance tests to the source distribution for Node, Chromium and WebKit. The npm tarball contains only the runtime, types, documentation and notices.
- Preserved Adaptive/1 proof encodings, application evidence v1, invoice v1 and the original checkpoint and receipt formats. The reference service remains 0.3.0.

- Included an offline package review, dependency snapshot, cross-platform worker checks and per-request timing replay in the source repository.

## Migrating a sandbox

1. Keep the current 0.3.0 host, sole writer, stored records, witness, signer inventory and original evidence. Back up and authenticate the current position. No database conversion is required.
2. Run read-only comparisons on old receipts with your original genesis pin, authenticated receipts and independent terms. Verify changed data is rejected by the candidate. The older starter returned a summary. The new API requires complete expected fields.
3. Compare live reviews with the host's existing wallet helper using disposable keys. Only the authoritative workflow should issue or accept actions. Keep the same request ID and stable business effect across clients.
4. Check policy upgrades and old receipts separately. Preserve the original genesis pin for history. Refresh the independently verified current pin and checkpoint for new work.

On a difference, stop issuing new work and reconcile pending requests by their original IDs. Use the previously approved client against the same authoritative database and current position. Never roll back the checkpoint, restore a stale backup, replay an already consumed effect or create a second writer. Pin the exact archive digest and rerun qualification after a package change.
