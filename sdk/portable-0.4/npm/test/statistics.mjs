// The independent unit for a paired comparison is one fresh worker per package.
// Batch p95 describes means of groups. It is not a tail estimate for a single request.
export const metrics = [
  "importMs", "initMs", "firstMs", "initAndFirst", "classical", "hybrid-standard",
  "hybrid-protected", "standard", "protected", "root", "receiptText", "receiptBytes",
  "receipt1MiB", "reviewAndAttach", "rpcClone", "rpcTransfer"
]
export const policy = {
  rounds:8, batches:5, maxGrowthPct:10, slowdownPct:15, minimumFraction:0.75,
  minBatchDeltaMs:0.15, minStartupDeltaMs:3
}
function validate(ok) { if (!ok) throw Error("Invalid worker benchmark sample") }
export function median(values) {
  validate(values.length && values.every(Number.isFinite))
  const sorted = [...values].sort((a,b) => a-b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 ? sorted[mid] : (sorted[mid-1] + sorted[mid])/2
}
function describe(samples, calls) {
  const sorted = [...samples].sort((a,b) => a-b)
  const p50 = median(sorted)
  return {samples:samples.length, callsPerSample:calls, p50,
    p95:sorted[Math.ceil(sorted.length * 0.95)-1],
    mad:median(sorted.map(x => Math.abs(x - p50)))}
}

export function summarize(runs, count) {
  validate(Number.isInteger(count) && count >= 1 && runs.length > 0)
  return Object.fromEntries(metrics.map(key => {
    const isCold = metrics.indexOf(key) < 4
    const series = runs.map(({startup, rows}) => {
      if (isCold) return {calls:1, samples:[key === "initAndFirst"
        ? startup.initMs + startup.firstMs : startup[key]]}
      validate(Object.hasOwn(rows,key))
      return rows[key]
    })
    const calls = series[0].calls
    validate(Number.isSafeInteger(calls) && calls > 0 && series.every(row =>
      row.calls === calls && row.samples.length === (isCold ? 1 : count) &&
      row.samples.every(t => Number.isFinite(t) && (isCold ? t >= 0 : t > 0))))
    return [key, {...describe(series.flatMap(row => row.samples), calls),
      perWorker:series.map(row => median(row.samples))}]
  }))
}

export function compare(before, after, eligible) {
  return Object.fromEntries(metrics.map(key => {
    const a = before[key], b = after[key]
    validate(a.callsPerSample === b.callsPerSample && a.samples === b.samples &&
      a.perWorker.length === b.perWorker.length)
    if (eligible) validate(a.perWorker.length >= policy.rounds &&
      (metrics.indexOf(key) < 4 || a.samples >= policy.rounds * policy.batches))
    const delta = a.perWorker.map((v,i) => b.perWorker[i] - v)
    const pairs = delta.length
    const pct = a.perWorker.some(x => x === 0) ? null :
      median(delta.map((v,i) => 100 * v / a.perWorker[i]))
    const slower = delta.filter(x => x > 0).length
    const faster = delta.filter(x => x < 0).length
    const min = key === "initAndFirst" ? policy.minStartupDeltaMs : policy.minBatchDeltaMs
    // An isolated import or first call is too dependent on engine scheduling / timer precision.
    const gated = eligible && metrics.indexOf(key) >= 3
    const regression = gated && pct !== null && pct > policy.slowdownPct &&
      median(delta) > min && slower >= pairs * policy.minimumFraction
    return [key, {pairedPct:pct, deltaMs:median(delta), faster, slower, pairs, gated, regression}]
  }))
}
