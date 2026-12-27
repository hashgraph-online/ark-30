import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, mkdtempDisposableSync, readFileSync, writeFileSync } from "node:fs"
import { arch, platform, tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { parseArgs } from "node:util"
import { fixtures } from "./fixtures.mjs"
import { prepare, checkWorkers, withEngine, engines } from "./engines.mjs"
import { compare, summarize, metrics, policy } from "./statistics.mjs"

const mode = process.argv[2]
assert.ok(["test","bench"].includes(mode))
const {values: args} = parseArgs({args: process.argv.slice(3), options: {
  out:{type:"string"}, quick:{type:"boolean"}, baseline:{type:"string"},
  "baseline-sha256":{type:"string"}, candidate:{type:"string"}, "candidate-sha256":{type:"string"}
}})
assert.ok(!args.out || !existsSync(args.out), "use a fresh --out path")
for (const key of ["candidate","baseline"]) {
  assert.equal(Boolean(args[key]), Boolean(args[key+"-sha256"]), "supply both the archive path and its trusted digest")
}
assert.ok(mode === "bench" || !(args.quick || args.baseline))
const hash = data => createHash("sha256").update(data).digest("hex")
const json = path => JSON.parse(readFileSync(path, "utf8"))
const opts = ["--offline","--ignore-scripts","--no-audit","--no-fund"]

function install(dir, role) {
  const folder = join(dir, role)
  mkdirSync(folder)
  const cache = ["--cache",join(folder,"cache")]
  const npm = (cwd, commands) => execFileSync("npm",[...commands, ...opts, ...cache],
    {cwd, encoding:"utf8", stdio:["ignore","pipe","inherit"]})
  let tarball
  if (args[role]) {
    tarball = readFileSync(resolve(args[role]))
    assert.equal(hash(tarball), args[role+"-sha256"], "unexpected "+role+" bytes")
  } else {
    const [info] = JSON.parse(npm(process.cwd(), ["pack","--json","--pack-destination",folder]))
    assert.equal(info.filename, "hashgraphonline-ark30-0.4.0.tgz")
    tarball = readFileSync(join(folder,info.filename))
  }
  // Install a private copy of exactly the bytes we just hashed.
  writeFileSync(join(folder,"archive.tgz"), tarball, {flag:"wx"})
  writeFileSync(join(folder,"package.json"), '{"private":true,"type":"module"}')
  npm(folder, ["install","--no-save","--no-package-lock","./archive.tgz"])
  const root = join(folder,"node_modules/@hashgraphonline/ark30")
  const pkg = json(join(root,"package.json"))
  assert.equal(pkg.name, "@hashgraphonline/ark30")
  assert.equal(pkg.version, "0.4.0")
  assert.ok(pkg.private && !pkg.dependencies && !pkg.optionalDependencies && !pkg.peerDependencies)
  const module = readFileSync(join(root,"dist/module.js"),"utf8")
  const wasm = Buffer.from(/^export const binary = "([A-Za-z0-9+/=]+)"\n$/.exec(module)[1],"base64")
  assert.deepEqual(WebAssembly.Module.imports(new WebAssembly.Module(wasm)), [])
  const info = {tarballSha256:hash(tarball), tarballBytes:tarball.length,
    wasmSha256:hash(wasm), wasmBytes:wasm.length}
  console.log(role, info.tarballBytes, "bytes", info.tarballSha256)
  return {target:prepare(folder), info}
}

async function bench(packages, report) {
  const paired = Boolean(packages.baseline)
  const eligible = paired && !args.quick
  const rounds = args.quick ? 2 : policy.rounds
  const count = args.quick ? 1 : policy.batches
  report.method = {rounds, batches:count, paired, eligible, policy,
    unit:"ms per operation, warm samples are batch means", order:"alternating AB/BA"}
  const issues = []
  if (paired) {
    report.growthPct = (packages.candidate.info.tarballBytes/packages.baseline.info.tarballBytes-1)*100
    if (eligible && report.growthPct > policy.maxGrowthPct) issues.push("archive size")
  }
  for (const name of engines) {
    report.engines[name] = await withEngine(name, async (version, run) => {
      const raw = {candidate:[]}
      if (paired) raw.baseline = []
      const order = []
      console.log("Measuring", name, version, rounds, "rounds")
      for (let i = 0; i < rounds; i++) {
        const roles = paired ? (i%2 ? ["candidate","baseline"] : ["baseline","candidate"]) : ["candidate"]
        order.push(roles)
        for (const role of roles) {
          const result = await run(packages[role].target, {mode:"bench", fixtures, count, rotation:i})
          raw[role].push(result)
        }
      }
      const candidate = summarize(raw.candidate, count)
      const baseline = paired ? summarize(raw.baseline, count) : undefined
      const changes = paired ? compare(baseline, candidate, eligible) : undefined
      for (const key of metrics) {
        const result = candidate[key], delta = changes?.[key]
        if (delta?.regression) issues.push(name + "." + key)
        console.log(" ",key, "p50", result.p50.toFixed(3), "p95", result.p95.toFixed(3),
          delta?.pairedPct == null ? "" : "paired change " + delta.pairedPct.toFixed(1) + "%")
      }
      return {version, order, raw, candidate, baseline, changes}
    })
  }
  report.gate = {status:!eligible ? "informational" : issues.length ? "review" : "passed", issues}
  console.log("Performance gate",report.gate)
  if (issues.length) process.exitCode = 2
}

const work = mkdtempDisposableSync(join(tmpdir(),"ark30-workers-"))
try {
  const packages = {candidate:install(work.path,"candidate")}
  if (args.baseline) packages.baseline = install(work.path,"baseline")
  const report = {schema:1, mode, fixtureSha256:hash(JSON.stringify(fixtures)),
    machine:{platform:platform(), arch:arch(), node:process.version,
      playwright:json("node_modules/playwright/package.json").version},
    packages:Object.fromEntries(Object.entries(packages).map(([k,v])=>[k,v.info])), engines:{}}
  if (mode === "bench") await bench(packages, report)
  else report.engines = await checkWorkers(packages.candidate.target)
  if (args.out) writeFileSync(args.out, JSON.stringify(report,null,2)+"\n",{flag:"wx"})
} finally { work.remove() }
