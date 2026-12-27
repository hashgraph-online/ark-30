// Shared by installed npm workers and both offline browser engines.
import { conformance, proofInput } from "./conformance.mjs"
import { runtime } from "./runtime.mjs"

const bytes = s => new TextEncoder().encode(s)
const fromHex = s => Uint8Array.from(s.match(/../g), pair => parseInt(pair, 16))
function expect(ok, message) {
  if (!ok) throw new Error(message)
}

function wallet(fixtures) {
  const row = fixtures.wallets[0]
  const input = {
    checkpoint: JSON.stringify(row.checkpoint), pin: row.pin, review: JSON.stringify(row.review),
    expected: { ...fixtures.receipt.expected, profile: "hybrid-standard" }
  }
  const signatures = Object.fromEntries(Object.entries(row.signatures).map(([k,v]) => [k, fromHex(v)]))
  const options = { confirm: () => true, sign: slot => signatures[slot.algorithm] }
  return { input, options, now: String(row.now) }
}

export async function stress(api, fixtures, records) {
  const base = fixtures.receipt
  const coverage = records
    ? await runtime(api, fixtures, records.history, records.current)
    : await conformance(api, fixtures)
  let refused = 0
  async function reject(promise, code = "Rejected") {
    try { await promise } catch (error) {
      expect(error instanceof api.Ark30Error && error.code === code, "unexpected failure " + error)
      refused++
      return
    }
    throw Error("unexpected success, expected " + code)
  }
  // Mix different-size snapshots in one microtask queue, then reuse their buffers.
  const tasks = Array.from({length: 48}, (_, i) => {
    const evidence = bytes(base.evidence.padEnd(base.evidence.length + i * 211))
    const request = api.verifyReceipt({...base, evidence, ...(i % 3 === 0 ? {genesisPin:"00".repeat(64)} : {})})
    evidence.fill(0)
    return i % 3 === 0 ? reject(request) : request.then(result => {
      expect(result.effect === "job-814" && result.delivery === "unknown", "snapshot contamination")
    })
  })
  await Promise.all(tasks)
  const atLimit = bytes(base.evidence.padEnd(api.limits.evidence))
  expect((await api.verifyReceipt({...base, evidence: atLimit})).kind === "historical", "8 MiB input")
  await reject(api.verifyReceipt({...base, evidence: new Uint8Array(atLimit.length + 1)}), "TooLarge")
  await reject(api.verifyReceipt({...base, evidence: new Uint8Array([0xc3, 0x28])}))
  await reject(api.verifyReceipt({...base, receipt: bytes(base.receipt + "\u0000")}))
  await reject(api.verifyReceipt({...base, receipt: base.receipt.padEnd(api.limits.document + 1)}), "TooLarge")
  expect((await api.verifyProof(proofInput(fixtures.proofs[0]))).committed === false, "recovery after rejection")

  const {input, options, now} = wallet(fixtures)
  let time = now
  const review = () => api.reviewAction(input, () => time)
  const once = await review()
  let prompts = 0
  const confirm = async () => { prompts++; return true }
  const first = api.signReviewed(once, {...options, confirm})
  await reject(api.signReviewed(once, {...options, confirm}))
  await first
  expect(prompts === 1, "duplicated prompt")
  await reject(api.signReviewed(structuredClone(await review()), options))
  await reject(api.signReviewed(await review(), {...options, confirm: () => 1}), "Refused")
  for (const expireAt of [1, 2]) {
    time = now
    const display = await review()
    let calls = 0
    await reject(api.signReviewed(display, {...options, sign: async slot => {
      if (++calls === expireAt) time = display.expiresAt
      return options.sign(slot)
    }}))
    expect(calls === expireAt, "prompt after expiry")
  }
  time = now
  for (const failAt of [1, 2]) {
    let calls = 0
    await reject(api.signReviewed(await review(), {...options, sign: slot =>
      ++calls === failAt ? new Uint8Array(64) : options.sign(slot)
    }))
    expect(calls === failAt, "prompt after bad signature")
  }
  const pair = await crypto.subtle.generateKey("Ed25519", false, ["sign","verify"])
  const message = bytes("disposable worker signer")
  const sig = await api.webCryptoSigner(pair.privateKey)({algorithm:"ed25519"}, message)
  expect(!pair.privateKey.extractable && await crypto.subtle.verify("Ed25519", pair.publicKey, sig, message),
    "WebCrypto round trip")
  return {...coverage, mixed: tasks.length, refused, boundary: atLimit.length}
}

// Count fixed-size groups rather than trusting sub-millisecond worker clocks.
// Every invocation performs a real check. Setup and fixture encoding are outside the timer.
export async function batches(api, fixtures, count, rotation) {
  const cases = []
  const repeats = { classical:24, "hybrid-standard":10, "hybrid-protected":4, standard:16, protected:4, root:3 }
  for (const row of fixtures.proofs) {
    const input = proofInput(row)
    cases.push([row.profile, repeats[row.profile], async () => {
      const result = await api.verifyProof(input)
      expect(!result.committed && result.profile === row.profile && result.nextSequence === String(row.after.sequence),
        "wrong proof result")
    }])
  }
  const receipt = fixtures.receipt
  for (const [name, n, evidence] of [
    ["receiptText", 24, receipt.evidence],
    ["receiptBytes", 24, bytes(receipt.evidence)],
    ["receipt1MiB", 5, bytes(receipt.evidence.padEnd(1 << 20))]
  ]) {
    const input = {...receipt, evidence}
    cases.push([name, n, async () => {
      const result = await api.verifyReceipt(input)
      expect(result.effect === "job-814" && result.delivery === "unknown", name)
    }])
  }
  const {input, options, now} = wallet(fixtures)
  const clock = () => now
  const expected = await api.signReviewed(await api.reviewAction(input, clock), options)
  cases.push(["reviewAndAttach", 2, async () => {
    const proof = await api.signReviewed(await api.reviewAction(input, clock), options)
    expect(proof === expected, "signature assembly")
  }])
  // Rotate which workload goes first across independent worker instances.
  const rows = {}
  for (const [name, calls, run] of cases) {
    for (let i = 0; i < 3; i++) await run()
    rows[name] = { calls, samples: [] }
  }
  for (let pass = 0; pass < count; pass++) {
    const offset = (rotation + pass) % cases.length
    for (const [name, calls, run] of [...cases.slice(offset), ...cases.slice(0, offset)]) {
      const start = performance.now()
      for (let i = 0; i < calls; i++) await run()
      rows[name].samples.push((performance.now() - start) / calls)
    }
  }
  return rows
}
