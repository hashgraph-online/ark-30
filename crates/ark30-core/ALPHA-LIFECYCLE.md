# Experimental alpha lifecycle

`lifecycle` is a separate experimental policy wire (`ARK-30/ALPHA-POLICY/1`). It
does not standardize or replace either existing authorization format. Real
RustCrypto signatures authenticate policies and actions; this remains an alpha
implementation, without an audit or exhaustive security-testing claim.

`PolicyManifest` pins the stable domain, network, purpose and identity; exact
operational algorithms; complete allowed/deprecated/disabled registry; operating
mode; Root public bundle; and optional independent recovery public bundle and
DeRec metadata. Registry states apply to **operational** algorithms. Root and
recovery authorities retain the exact v2 Root profile in this alpha wire.

The existing v2 profiles keep their exact meanings:

| Profile | Required algorithms |
| --- | --- |
| Standard | ML-DSA-65 |
| Protected | ML-DSA-87 AND SLH-DSA-SHA2-192s |
| Root | ML-DSA-87 AND SLH-DSA-SHA2-256s |

`v2::verify` still requires the exact named profile. `GovernedIdentity::verify`
uses the independently authenticated `required_algorithms` vector, through the
additive `v2::verify_with_algorithms` API. This supports an explicitly governed
custom suite after retirement. An envelope cannot select a suite, omit a required
component or request a fallback. A deprecated algorithm can remain explicitly
required during migration. Disabled algorithms cannot be required, and accepted
policy updates cannot move any registry entry back toward Allowed.

Normal permits actions under the pinned suite. Guarded also requires both a
lattice and hash-based signature family, and the host may add human review.
Bunker, CriticalMigration and Recovery freeze operational authorizations while
leaving authenticated governance and credential recovery available.

## Signed migration

`PolicyUpdate` signs both the new manifest and an exact old/new checkpoint.
Manifest hashes exclude checkpoints so a new key commitment can bind the new
policy hash without a circular hash dependency. The following integration sketch
assumes an existing `identity`, newly generated `next_public_keys`/`next_salt`,
and a Root signer which returns every exact v2 Root signature:

```rust,ignore
let mut manifest = identity.policy().clone();
manifest.policy_version += 1;
manifest.previous_policy_id = *identity.policy_id();
manifest.operational_profile = v2::Profile::Protected;
manifest.required_algorithms = vec![AlgorithmId::MlDsa87]; // explicit custom suite
for (algorithm, status) in &mut manifest.algorithm_status {
    if *algorithm == AlgorithmId::MlDsa65 {
        *status = AlgorithmStatus::Disabled;
    }
}
let mut next_state = identity.state().clone();
next_state.key_epoch += 1;
next_state.commitment = v2::commitment(
    &next_public_keys, &next_salt, next_state.key_epoch, &manifest.id()?,
)?;
let update = PolicyUpdate {
    manifest,
    previous_state: Some(identity.state().clone()),
    next_state,
};
let signed = SignedPolicy {
    signatures: sign_all_root(&update.signing_bytes()?)?,
    update: update.encode()?,
};
identity.apply_policy(&signed, &verifier)?;
```

Every update requires version +1, the exact previous policy ID and checkpoint,
a greater key epoch, unchanged action sequence, and unchanged recovery epoch.
The prior Root signs Root rotation too: the new manifest names the replacement
Root keys. Replaying a previously accepted signed update fails its predecessor
and version checks. The host must generate and retain the replacement operational
key material matching the new commitment before installing the update.

## Persistence and recovery

`PolicyManifest`, `PolicyUpdate` and `SignedPolicy` provide strict canonical
`encode`/`decode` methods. Keep the initial externally pinned Root bundle and
accepted signed genesis artifact, then replay accepted policy updates and v2
authorizations in their original order using `bootstrap`, `apply_policy`,
`verify` and `apply_authorization`. The read-only `state()` accessor exposes the
exact checkpoint; public `PolicyUpdate` fields include its canonical encoding.
Decoded snapshots alone do not authenticate state. Durably record accepted
artifacts, custody changes and business effects atomically, and use an independent
checkpoint or observer when protection against whole-journal rollback is needed.

`apply_recovery` verifies the same canonical transition under the previous
manifest's independent recovery authority, rather than Root. It requires recovery
epoch +1 and fresh Root and recovery components distinct from both previous authorities.
Root and recovery bundles cannot share a key component. This replaces authority;
the runtime must generate fresh custody and an operational checkpoint and retire
obsolete credentials. DeRec helper counts and threshold hints never authorize an
update or create a new Root by themselves.
