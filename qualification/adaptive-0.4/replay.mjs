// Replay committed timing evidence with Node's built-ins. Neither archive is executed.
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { fixtures } from "../../sdk/portable-0.4/npm/test/fixtures.mjs"
import { compare, median, metrics, policy, summarize } from "../../sdk/portable-0.4/npm/test/statistics.mjs"

const read = file => JSON.parse(readFileSync(new URL("./evidence/"+file+".json",import.meta.url)))
const pins = read("artifact")
const fixture = createHash("sha256").update(JSON.stringify(fixtures)).digest("hex")
const engines = ["chromium", "nodeWorker", "webkit"]
const calls = [24,10,4,16,4,3,24,24,5,2,16,16]
const prior = "4e44d09cc9fdb47a2e2ea4245159db2f06777617be93da84c76c02c2a88d0bcd"
function report(file, candidate, baseline, full) {
  const r = read(file)
  assert.equal(r.schema,1)
  assert.equal(r.fixtureSha256,fixture)
  assert.equal(r.packages.candidate.tarballSha256,candidate)
  assert.deepEqual(Object.keys(r.engines).sort(),engines)
  if (candidate === pins.candidate || candidate === prior) {
    assert.equal(r.packages.candidate.wasmSha256,pins.wasmSha256)
  }
  if (candidate === pins.candidate) assert.equal(r.packages.candidate.tarballBytes,pins.tarballBytes)
  if (!baseline) {
    assert.equal(r.mode,"test")
    for (const row of Object.values(r.engines)) {
      assert.ok(row.restart && row.fallback && row.missingWasm === "unavailable")
      assert.deepEqual([row.negativeChecks,row.refused,row.mixed,row.messages,row.transferred],[86,27,48,24,12])
    }
    return
  }
  assert.equal(r.mode,"bench")
  assert.equal(r.packages.baseline.tarballSha256,baseline)
  assert.deepEqual(r.method.policy,policy)
  const rounds = full ? policy.rounds : 2
  const batches = full ? policy.batches : 1
  assert.deepEqual([r.method.rounds,r.method.batches,r.method.eligible,r.method.paired],[rounds,batches,full,true])
  const growth = (r.packages.candidate.tarballBytes / r.packages.baseline.tarballBytes - 1) * 100
  assert.equal(r.growthPct,growth)
  const issues = full && growth > policy.maxGrowthPct ? ["archive size"] : []
  for (const [engine,record] of Object.entries(r.engines)) {
    assert.equal(record.order.length,rounds)
    for (const [i,order] of record.order.entries()) {
      assert.deepEqual(order,i%2 ? ["candidate","baseline"] : ["baseline","candidate"])
    }
    for (const role of ["baseline","candidate"]) {
      const raw = record.raw[role]
      assert.equal(raw.length,rounds)
      const totals = summarize(raw,batches)
      assert.deepEqual(record[role],totals)
      assert.deepEqual(metrics.slice(4).map(k=>totals[k].callsPerSample),calls)
    }
    const changes = compare(record.baseline,record.candidate,full)
    assert.deepEqual(changes,record.changes)
    for (const metric of metrics) if (changes[metric].regression) issues.push(engine+"."+metric)
  }
  assert.deepEqual(r.gate,{status:!full ? "informational" : issues.length ? "review" : "passed",issues})
  assert.deepEqual(issues,[],file+" requires review")
  return r
}

function paired(prefix, candidate) {
  report(prefix+"workers-conformance",candidate)
  const runs = ["final","repeat"].map(name=>report(prefix+"workers-"+name,candidate,pins.original,true))
  for (const engine of engines) {
    const times = role => runs.flatMap(r=>r.engines[engine].raw[role].map(({startup:s})=>
      s.importMs + s.initMs + s.firstMs))
    const a = times("baseline"), b = times("candidate")
    const reductions = a.map((v,i)=>100*(v-b[i])/v)
    console.log(prefix || "current",engine,"first receipt (ms)",median(a).toFixed(2),median(b).toFixed(2),
      "paired reduction (%)",median(reductions).toFixed(1),"faster",reductions.filter(p=>p>0).length,"/",a.length)
  }
  console.log("Warm operations",runs.length * engines.length * 2 * policy.rounds * policy.batches *
    calls.reduce((sum,n)=>sum+n,0))
}

const experiment = name => "prior/workers-"+name
const digest = name => read(experiment(name)).packages.candidate.tarballSha256
for (const name of ["speed","selective","mix","loader"]) {
  report(experiment(name),digest(name),pins.original,name === "loader")
}
report(experiment("comparison"),digest("comparison"),digest("selective"),true)
paired("prior/",prior)
paired("",pins.candidate)
