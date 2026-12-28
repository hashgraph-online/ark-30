import { binary } from "./module.js"

export const version = "0.4.0"
export const limits = Object.freeze({ document: 262144, evidence: 8388608, payload: 16384 })
export type Profile = "classical" | "hybrid-standard" | "hybrid-protected" | "standard" | "protected" | "root"
export type Algorithm = "ed25519" | "ecdsa-secp256k1"
export type DocumentBytes = string | Uint8Array
export type Clock = () => string
export type FieldKind = "id" | "digest32" | { readonly enum: readonly string[] } | { readonly uint: string }
/** Wire form used by the 0.3 host. Obtain from your own registered catalog. */
export interface ActionSpec {
  readonly operation: string
  readonly schema_version: number
  readonly queued: boolean
  readonly fields: readonly { readonly name: string, readonly kind: FieldKind }[]
}
export interface ExpectedAction {
  readonly tenant: string
  readonly approver: string
  readonly request: string
  readonly operation: string
  readonly schemaVersion: number
  readonly resource: string
  readonly revision: string
  readonly effect: string
  readonly profile: Profile
  readonly fields: Readonly<Record<string, string>>
  /** Required for every custom schema. Built-in v1 invoice and preview definitions may be omitted. */
  readonly spec?: ActionSpec
}
interface CheckpointInput {
  /** Authenticated current state. The pin alone cannot establish freshness. */
  readonly checkpoint: DocumentBytes
  readonly pin: string
}
export interface ProofInput extends CheckpointInput {
  readonly proof: DocumentBytes
  readonly operation: string
  readonly payload: Uint8Array
  readonly profile: Profile
  /** Trusted Unix seconds in canonical decimal notation. */
  readonly now: string
}
export interface ProofResult {
  readonly kind: "proof"
  readonly committed: false
  readonly profile: Profile
  readonly nextSequence: string
  readonly candidateCheckpoint: string
}
export interface ReceiptInput {
  readonly evidence: DocumentBytes
  /** An authenticated receipt retained independently of evidence. */
  readonly receipt: DocumentBytes
  readonly genesisPin: string
  readonly expected: ExpectedAction
}
interface CheckedAction extends Omit<ExpectedAction, "spec"> {
  readonly schemaDigest: string
  readonly domain: string
  readonly network: string
  readonly identity: string
  readonly policy: string
  readonly sequence: string
}
export interface HistoricalApproval extends CheckedAction {
  readonly kind: "historical"
  readonly delivery: "unknown"
  readonly acceptedAt: string
}
export interface ReviewInput extends CheckpointInput {
  readonly review: DocumentBytes
  readonly expected: ExpectedAction
}
export interface Slot {
  readonly algorithm: Algorithm
  readonly keyId: string
  readonly attached: boolean
}
declare const reviewed: unique symbol
export interface ReviewedAction extends CheckedAction {
  readonly [reviewed]: true
  readonly issuedAt: string
  readonly expiresAt: string
  readonly messageDigest: string
  readonly pin: string
  readonly slots: readonly Slot[]
  readonly definition: ActionSpec
}
export type Signer = (slot: Slot, message: Uint8Array) => Uint8Array | Promise<Uint8Array>
export interface SigningOptions {
  /** Present all fields in a trusted UI and obtain affirmative consent. */
  readonly confirm: (display: ReviewedAction) => boolean | Promise<boolean>
  readonly sign: Signer
}

export class Ark30Error extends Error {
  constructor(readonly code: "Rejected" | "Refused" | "Unsupported" | "TooLarge" | "Unavailable" | "SignerFailed") {
    super(code)
    this.name = "Ark30Error"
  }
}
function fail(code: Ark30Error["code"] = "Rejected"): never { throw new Ark30Error(code) }
const encoder = new TextEncoder()
const decoder = new TextDecoder("utf-8", { fatal: true })
function bytes(value: DocumentBytes, max: number = limits.document): Uint8Array {
  if (typeof value === "string") {
    if (value.length > max) fail("TooLarge")
    value = encoder.encode(value)
  } else {
    if (!(value instanceof Uint8Array)) fail()
    if (value.byteLength > max) fail("TooLarge")
    // Buffer.slice() may alias user storage. Keep a fresh snapshot through async calls.
    value = new Uint8Array(value)
  }
  if (value.length > max) fail("TooLarge")
  return value
}
function hex(value: Uint8Array, max: number): string {
  if (!(value instanceof Uint8Array)) fail()
  if (value.length > max) fail("TooLarge")
  return Array.from(value, x => x.toString(16).padStart(2, "0")).join("")
}
function unhex(s: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})+$/.test(s)) fail()
  return Uint8Array.from(s.match(/../g)!, x => parseInt(x, 16))
}
function immutable<T>(v: T): T {
  if (v && typeof v === "object") {
    for (const item of Object.values(v)) immutable(item)
    Object.freeze(v)
  }
  return v
}
function metadata(v: unknown): Uint8Array {
  try { return bytes(JSON.stringify(v)) } catch (e) {
    if (e instanceof Ark30Error) throw e
    return fail()
  }
}
interface Engine {
  memory: WebAssembly.Memory
  ark_reserve(length: number): number
  ark_run(mode: number, meta: number, first: number): number
  ark_size(): number
}
let engine: Promise<Engine> | undefined
// Use the native typed-array decoder where available. The indexed fallback
// avoids constructing an intermediate array of boxed numbers on older engines.
function moduleBytes(): Uint8Array<ArrayBuffer> {
  const type = Uint8Array as typeof Uint8Array & { fromBase64?: (s: string) => Uint8Array<ArrayBuffer> }
  if (typeof type.fromBase64 === "function") return type.fromBase64(binary)
  const source = atob(binary)
  const result = new Uint8Array(source.length)
  for (let i = 0; i < source.length; i++) result[i] = source.charCodeAt(i)
  return result
}

async function instantiate(): Promise<Engine> {
  try {
    const { instance } = await WebAssembly.instantiate(moduleBytes(), {})
    return instance.exports as unknown as Engine
  } catch { return fail("Unavailable") }
}

/** Optional prewarming. The verifier uses only the module bundled in this package. */
export async function initialize(): Promise<void> {
  await (engine ??= instantiate())
}

async function call<T>(mode: number, meta: Uint8Array, first: Uint8Array, second: Uint8Array): Promise<T> {
  const wasm = await (engine ??= instantiate())
  // No await or user code between reservation and copying the result.
  try {
    const ptr = wasm.ark_reserve(meta.length + first.length + second.length)
    if (!ptr) fail("TooLarge")
    const buffer = new Uint8Array(wasm.memory.buffer)
    buffer.set(meta, ptr)
    buffer.set(first, ptr + meta.length)
    buffer.set(second, ptr + meta.length + first.length)
    const out = wasm.ark_run(mode, meta.length, first.length)
    if (!out) fail()
    // Memory can grow during the call, invalidating the original view.
    const result = new Uint8Array(wasm.memory.buffer, out, wasm.ark_size())
    return JSON.parse(decoder.decode(result)) as T
  } catch (e) {
    if (e instanceof Ark30Error) throw e
    engine = undefined
    return fail("Unavailable")
  }
}

/** Check the exact expected proof. The caller still owns atomic acceptance. */
export async function verifyProof(input: ProofInput): Promise<ProofResult> {
  const { proof, checkpoint, profile, operation, payload, now, pin } = input
  return immutable(await call<ProofResult>(1, metadata({
    profile, operation, payload: hex(payload, limits.payload), now, pin
  }), bytes(proof), bytes(checkpoint)))
}

/** Check historical approval against independent inputs. Never dispatch from this result. */
export async function verifyReceipt(input: ReceiptInput): Promise<HistoricalApproval> {
  const { evidence, receipt, genesisPin, expected } = input
  return immutable(await call<HistoricalApproval>(4, metadata({ genesisPin, expected }),
    bytes(evidence, limits.evidence), bytes(receipt)))
}

interface State {
  review: Uint8Array
  checkpoint: Uint8Array
  expected: ExpectedAction
  pin: string
  clock: Clock
}
interface Attachment { algorithm: Algorithm, signature: string }
interface Plan { display: ReviewedAction, message: string }
const states = new WeakMap<ReviewedAction, State>()
const systemClock = () => Math.floor(Date.now() / 1000).toString()
function request(s: State, signatures: Attachment[]) {
  return metadata({ expected: s.expected, pin: s.pin, now: s.clock(), signatures })
}
function plan(s: State, signatures: Attachment[]) {
  return call<Plan>(2, request(s, signatures), s.review, s.checkpoint)
}

/** Reconstruct the exact action using locally trusted terms and a trusted clock. */
export async function reviewAction(input: ReviewInput, clock: Clock = systemClock): Promise<ReviewedAction> {
  const s: State = {
    review: bytes(input.review), checkpoint: bytes(input.checkpoint),
    expected: JSON.parse(decoder.decode(metadata(input.expected))) as ExpectedAction,
    pin: input.pin, clock
  }
  const { display } = await plan(s, [])
  states.set(display, s)
  return immutable(display)
}

/** One-use review. Recheck time and every returned signature before returning an opaque proof. */
export async function signReviewed(display: ReviewedAction, options: SigningOptions): Promise<string> {
  const state = states.get(display)
  if (!state) fail()
  states.delete(display)
  const { confirm, sign } = options
  if (typeof confirm !== "function" || typeof sign !== "function") fail()
  if (await confirm(display) !== true) fail("Refused")
  const signatures: Attachment[] = []
  for (const slot of display.slots) {
    if (slot.attached) continue
    // Check time and all prior attachments before each prompt. The final
    // Rust call below checks every attachment again and completes the proof.
    const current = await plan(state, signatures)
    let signature: Uint8Array
    try { signature = await sign(slot, unhex(current.message)) } catch (e) {
      if (e instanceof Ark30Error) throw e
      return fail("SignerFailed")
    }
    if (!(signature instanceof Uint8Array) || signature.length !== 64) fail()
    signatures.push({ algorithm: slot.algorithm, signature: hex(signature, 64) })
  }
  const result = await call<{proof: string}>(3, request(state, signatures), state.review, state.checkpoint)
  return result.proof
}

/** Use a compatible Ed25519 private CryptoKey without exporting key material. */
export function webCryptoSigner(key: CryptoKey): Signer {
  if (!globalThis.crypto?.subtle || key?.type !== "private" ||
      key.algorithm.name !== "Ed25519" || !key.usages.includes("sign")) fail("Unsupported")
  return async (slot, message) => {
    if (slot.algorithm !== "ed25519") fail("Unsupported")
    const data = new Uint8Array(message)
    return new Uint8Array(await globalThis.crypto.subtle.sign("Ed25519", key, data))
  }
}
