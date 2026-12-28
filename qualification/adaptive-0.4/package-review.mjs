// Restrict the installed package's module graph and observe a first-use initialization
// race while running the original receipt and signing vectors.
import assert from "node:assert/strict"
import { registerHooks } from "node:module"
import { readFileSync, readdirSync, lstatSync } from "node:fs"
import { createHash } from "node:crypto"
import { pathToFileURL } from "node:url"
import { resolve, join } from "node:path"
import { conformance } from "../../sdk/portable-0.4/npm/test/conformance.mjs"
import { fixtures } from "../../sdk/portable-0.4/npm/test/fixtures.mjs"

const folder = resolve(process.argv[2])
const sha = data => createHash("sha256").update(data).digest("hex")
const tarball = readFileSync(join(folder,"hashgraphonline-ark30-0.4.0.tgz"))
const pins = JSON.parse(readFileSync(new URL("./evidence/artifact.json",import.meta.url)))
assert.equal(sha(tarball),pins.candidate)
const pkg = join(folder,"node_modules/@hashgraphonline/ark30")
const entries = readdirSync(pkg,{recursive:true})
const files = entries.filter(file => {
  const st = lstatSync(join(pkg,file))
  assert.ok(st.isFile() || (file === "dist" && st.isDirectory()))
  return st.isFile()
})
assert.deepEqual(files.sort(),Object.keys(pins.members).sort())
for (const name of files) assert.equal(sha(readFileSync(join(pkg,name))),pins.members[name])
const manifest = JSON.parse(readFileSync(join(pkg,"package.json")))
assert.equal(manifest.private,true)
assert.equal(manifest.license,"Apache-2.0")
assert.equal(manifest.version,"0.4.0")
assert.deepEqual(manifest.exports,{".":{types:"./dist/index.d.ts",import:"./dist/index.js"}})
assert.deepEqual(Object.keys(manifest.scripts).sort(),["bench:workers","build","qualify","test","test:workers"])
for(const name of ["dependencies","optionalDependencies","bundledDependencies","peerDependencies","bin"]) {
  assert.equal(manifest[name],undefined)
}
const allowed = ["index.js","module.js"].map(x=>pathToFileURL(join(pkg,"dist",x)).href)
const seen = new Set()
const hooks = registerHooks({resolve(specifier,context,next) {
  const resolved = next(specifier,context)
  assert.ok(allowed.includes(resolved.url),"unexpected module load")
  seen.add(resolved.url)
  return resolved
}})
const original = WebAssembly.instantiate
const entrypoints = ["ark_reserve","ark_run","ark_size"]
let modules = 0
WebAssembly.instantiate = async function(raw, imports) {
  assert.equal(sha(raw), pins.wasmSha256)
  assert.deepEqual(Object.keys(imports),[])
  const result = await original.call(WebAssembly,raw,imports)
  modules++
  assert.deepEqual(WebAssembly.Module.imports(result.module),[])
  assert.deepEqual(WebAssembly.Module.exports(result.module).filter(e=>e.kind==="function").map(e=>e.name).sort(),entrypoints)
  return result
}
let networkCalls = 0
globalThis.fetch = () => { networkCalls++; throw Error("unexpected fetch") }
const api = await import(allowed[0])
assert.deepEqual(Object.keys(api).sort(),["Ark30Error","initialize","limits","reviewAction","signReviewed","verifyProof","verifyReceipt","version","webCryptoSigner"])
assert.ok(Object.isFrozen(api.limits))
const starts = await Promise.all(Array.from({length:32},()=>api.verifyReceipt(fixtures.receipt)))
assert.ok(starts.every(x=>Object.isFrozen(x) && x.effect==="job-814" && x.delivery==="unknown"))
const coverage = await conformance(api,fixtures)
assert.equal(coverage.negativeChecks,86)
assert.equal(modules,1)
assert.equal(networkCalls,0)
assert.deepEqual(seen,new Set(allowed))
hooks.deregister()
console.log(JSON.stringify({candidate:sha(tarball), node:process.version, moduleCount:modules,
  checkedEntries:entrypoints, wasmImports:0, startupCalls:starts.length, fetchCalls:networkCalls,
  jsGraph:["dist/index.js","dist/module.js"],runtimeDependencies:0,installHooks:0,
  api:Object.keys(api),coverage,passed:true},null,2))
