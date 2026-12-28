# ARK-30 Adaptive 0.4.0

Verify a signed action or a historical approval locally. Check the fields that matter to your application before asking a user to sign. The TypeScript declarations and WebAssembly verifier ship together as ESM. No runtime dependencies, subprocesses, remote module downloads or install hooks are required.

**0.4.0 release candidate.** This Apache-2.0 source build is for evaluation with synthetic data. Registry publication is disabled. Production use requires independent review.

## First check

Use Node 24. From the extracted evaluation kit, verify the kit checksum through an independent channel. In its directory run the following commands.

```sh
npm install --offline --ignore-scripts --no-audit --no-fund ./hashgraphonline-ark30-0.4.0.tgz
node verify.mjs
```

Expect the original job to verify, an altered digest to fail and delivery to remain unknown. The bundled sample contains public synthetic inputs together for convenience. In a deployment keep the receipt in an authenticated audit record and obtain the enrollment pin independently. Never copy either from the evidence being checked.

```ts
import { verifyReceipt, type ReceiptInput } from "@hashgraphonline/ark30"

export async function checkApproval(input: ReceiptInput) {
  const approval = await verifyReceipt(input)
  return { approved: approval.effect, policy: approval.policy, delivery: approval.delivery }
}
```

Supply `evidence` and `receipt` as original UTF-8 strings or Uint8Array values, `genesisPin` as the original enrollment fingerprint in hexadecimal, and `expected` from the application's trusted records. Independently hash the exact artifact bytes and match the agreed algorithm. In the preview example the field is SHA-256 in lowercase hex. An application should keep a separate build provenance check.

```ts
const expected = {
  tenant: "sandbox", approver: "maintainer", request: "req-814",
  operation: "preview.queue", schemaVersion: 1, resource: "814",
  revision: "1", effect: "job-814", profile: "classical",
  fields: { project: "docs", artifact: digest, environment: "preview", requestedBy: "agent-7" }
} as const

const approval = await verifyReceipt({ evidence, receipt, genesisPin, expected })
```

## Review and sign

```ts
import { reviewAction, signReviewed, webCryptoSigner } from "@hashgraphonline/ark30"

const display = await reviewAction({ review, checkpoint, pin, expected })
const proof = await signReviewed(display, {
  confirm: async action => showAllFieldsAndRequestApproval(action),
  sign: webCryptoSigner(privateCryptoKey)
})
```

Here `review` is the complete prepared review. The current `checkpoint` and `pin` must come from trusted application state. They can differ from the genesis enrollment after an upgrade. Use the same authenticated request ID, approver, tenant and expected record throughout. The application supplies the confirmation UI, permitted keys and trusted clock. The optional second argument to `reviewAction` is a Unix-seconds clock returning decimal text. The default uses system time. Display the operation, fields, units, resource, revision, environment, identity, policy, signer slots, expiry and effect. Only literal `true` approves. A review is immutable and single use. Obtain a new review after refusal or an error.

The built-in adapter uses an Ed25519 CryptoKey. For another compatible provider, supply `sign(slot, message)` and select the enrolled key by its slot fingerprint. Return a Uint8Array of 64 signature bytes. Ed25519 signs the exact message. The secp256k1 callback must use Keccak-256 of the message and compact low-S encoding. The display digest is for comparison only. The application retains its keys. A prepared hybrid proof must already include its required issuer signatures. The library checks the reviewed message, each detached signature and the complete proof.

Send the resulting opaque string to the one authoritative host. That host must recheck current state, time, authorization, cancellation, uniqueness and the current record, then commit the decision atomically. Recover an uncertain response by the same request ID. Never requeue a job based on an approval response. A receiver separately reconciles delivery.

## API boundaries

| Operation | Successful result |
| --- | --- |
| `initialize()` | Optional asynchronous prewarming of the embedded verifier. |
| `verifyProof({ proof, checkpoint, pin, operation, payload, profile, now })` | Exact-profile proof checked at the supplied Unix seconds. The returned candidate checkpoint requires authoritative atomic acceptance. `committed` is always false. |
| `verifyReceipt({ evidence, receipt, genesisPin, expected })` | The confirmed historical terms, policy, sequence and decision time. No permission to execute. |
| `reviewAction(input, clock?)` | A frozen display bound to a private snapshot of the verified review. |
| `signReviewed(display, { confirm, sign })` | A checked proof for submission to the host. No state is committed. |

For built-in v1 `preview.queue` and `invoice.approve` the trusted schema is included. For a custom action supply `expected.spec` from your registered catalog in the host's wire format with `schema_version`, ordered fields and `queued`. All field values, revisions, times and sequences cross the API as strings. The schema version is a u32 number. Keep signed documents opaque. Parsing and re-encoding them in JavaScript may lose integer precision or repeated keys.

Use workers for browser checks. Allow the packaged module under your WebAssembly policy. Support is limited to the tested environments in the qualification report. The library has no polyfill for a missing signing algorithm. Its verification path supports classical, hybrid-standard, hybrid-protected, standard, protected and root fixtures. Policy upgrades remain an operation of the authority.

The evidence input is bounded at 8 MiB. Each other JSON document and the metadata envelope is bounded at 256 KiB. Proof payloads are bounded at 16 KiB. A host can have lower limits. Handle all errors by stopping the operation. `Rejected` means a malformed input or failed check, `TooLarge` a size limit, `Refused` a declined confirmation, `Unsupported` an incompatible signing key, `SignerFailed` a failed provider call and `Unavailable` a runtime or module failure. Do not retry with weaker protection or log artifacts, message bytes, keys or private fields.

See CHANGELOG.md for migration and rollback. The artifact includes the local rights notice and dependency inventory.
