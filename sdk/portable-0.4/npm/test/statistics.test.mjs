import assert from "node:assert/strict"
import { test } from "node:test"
import { compare, median, metrics, policy, summarize } from "./statistics.mjs"

const input = values => values.map(value => ({
  startup:{importMs:0, initMs:2, firstMs:1},
  rows:Object.fromEntries(metrics.slice(4).map(key => [key, {calls:4, samples:Array(policy.batches).fill(value)}]))
}))
const summary = values => summarize(input(values), policy.batches)
const ones = Array(policy.rounds).fill(1)
const base = summary(ones)

test("nearest rank p95, median, MAD and batch counts", () => {
  assert.equal(median([8,1,4,2]), 3)
  const sample = summary([1,2,3,4,5,6,7,8])
  assert.deepEqual(sample.receiptBytes, {
    samples:40, callsPerSample:4, p50:4.5, p95:8, mad:2, perWorker:[1,2,3,4,5,6,7,8]
  })
  assert.equal(sample.initAndFirst.p50, 3)
  assert.equal(sample.initAndFirst.samples, 8)
})

test("paired deltas use worker medians and tolerate zero resolution startup timers", () => {
  const after = summary([2,2,2,2,1,1,1,1])
  const before = summary([1,1,1,1,2,2,2,2])
  const result = compare(before, after, true)
  assert.equal(result.classical.pairedPct, 25)
  assert.equal(result.classical.regression, false)
  assert.equal(result.importMs.pairedPct, null)
})

test("fail sustained regressions, ignore noise and one large isolated stall", () => {
  const steady = summary(ones.map(x => x * 1.25))
  assert.equal(compare(base, steady, true).receiptText.regression, true)
  assert.equal(compare(base, steady, false).receiptText.regression, false)
  assert.equal(compare(steady, base, true).receiptText.faster, 8)
  assert.equal(compare(base, summary([50,...ones.slice(1)]), true).standard.regression, false)
  const tiny = summary(ones.map(x => x / 10))
  assert.equal(compare(tiny, summary(ones.map(x => x / 5)), true).root.regression, false)
})

test("missing workload, mismatched samples or invalid timings cannot pass", () => {
  for (const invalid of [0, -1, Infinity, NaN]) assert.throws(() => summary([invalid]))
  const bad = input(ones)
  delete bad[0].rows.root
  assert.throws(() => summarize(bad, policy.batches))
  assert.throws(() => compare(base, summary([1]), true))
  assert.throws(() => compare(summary([1]), summary([1]), true))
  const short = input(ones)
  short[0].rows.receiptBytes.samples.pop()
  assert.throws(() => summarize(short, policy.batches))
})
