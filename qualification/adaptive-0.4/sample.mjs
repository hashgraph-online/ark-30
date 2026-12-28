// Runs in the sender (Node parent or browser page) with no automation calls
// in the timing loop. Alternate the transfer mode to balance short load spikes.
export async function sample(send, {receipt, round, perMode}) {
  const data = new TextEncoder().encode(receipt.evidence)
  const clock = () => performance.now()
  let quantum = Infinity
  let then = clock()
  for (let i=0; i<200000; i++) {
    const t = clock()
    if (t > then) quantum = Math.min(quantum, t-then)
    then = t
  }
  const rows = {clone:[], transfer:[]}
  for (let i=-24; i<perMode*2; i++) {
    const transfer = ((i + round) & 1) !== 0
    const start = clock()
    const evidence = data.slice()
    const result = await send({input:{...receipt, evidence}}, transfer ? [evidence.buffer] : [])
    const elapsed = clock() - start
    const v = result.verified
    if (evidence.byteLength !== (transfer ? 0 : data.length) || v.kind !== "historical" ||
        v.effect !== receipt.expected.effect || v.delivery !== "unknown" ||
        v.fields.artifact !== receipt.expected.fields.artifact || v.policy !== "1") throw Error("receipt mismatch")
    if (i >= 0) rows[transfer ? "transfer" : "clone"].push(
      [elapsed, result.elapsed, result.cpu].map(x => x === null ? null : Number(x.toFixed(5))))
  }
  return {clockStepMs:Number.isFinite(quantum) ? quantum : null, rows}
}
