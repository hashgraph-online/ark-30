// Recompute the full paired decision without loading either package.
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { fixtures } from "./fixtures.mjs"
import { compare, metrics, policy, summarize } from "./statistics.mjs"

const hash = bytes => createHash("sha256").update(bytes).digest("hex")
const [reportPath, baselinePath, candidatePath] = process.argv.slice(2)
assert.ok(reportPath && baselinePath && candidatePath,
  "usage: node test/verify-benchmark.mjs report.json baseline.tgz candidate.tgz")
const report = JSON.parse(readFileSync(reportPath, "utf8"))
assert.equal(report.schema, 1)
assert.equal(report.mode, "bench")
assert.equal(report.fixtureSha256, hash(JSON.stringify(fixtures)))
assert.deepEqual(report.method.policy, policy)
assert.equal(report.method.eligible, true)
assert.equal(report.method.paired, true)
assert.equal(report.method.rounds, policy.rounds)
assert.equal(report.method.batches, policy.batches)
const problems = []
for (const [role,path] of [["baseline",baselinePath],["candidate",candidatePath]]) {
  const bytes = readFileSync(path)
  assert.equal(hash(bytes), report.packages[role].tarballSha256)
  assert.equal(bytes.length, report.packages[role].tarballBytes)
}
const growth = (report.packages.candidate.tarballBytes / report.packages.baseline.tarballBytes - 1) * 100
assert.equal(report.growthPct, growth)
if (growth > policy.maxGrowthPct) problems.push("archive size")
const engines = ["nodeWorker","chromium","webkit"]
assert.deepEqual(Object.keys(report.engines).sort(), [...engines].sort())
const calls = [24,10,4,16,4,3,24,24,5,2,16,16]
for (const name of engines) {
  const result = report.engines[name]
  assert.ok(result.version)
  assert.equal(result.order.length, policy.rounds)
  for (const [i, order] of result.order.entries()) {
    assert.deepEqual(order, i%2 ? ["candidate","baseline"] : ["baseline","candidate"])
  }
  for (const role of ["baseline","candidate"]) {
    const raw = result.raw[role]
    assert.equal(raw.length, policy.rounds)
    const summary = summarize(raw, policy.batches)
    assert.deepEqual(summary, result[role])
    assert.deepEqual(metrics.slice(4).map(key => summary[key].callsPerSample), calls)
  }
  const changes = compare(result.baseline, result.candidate, true)
  assert.deepEqual(changes, result.changes)
  for (const metric of metrics) if (changes[metric].regression) problems.push(name + "." + metric)
}
assert.deepEqual(report.gate, {status:problems.length ? "review" : "passed", issues:problems})
console.log("Verified archive hashes, fixture digest, paired order, raw samples and decision", report.gate)
if (problems.length) process.exitCode = 2
