// Build from the checked-in locks and local caches. No postinstall script.
import { execFileSync } from "node:child_process"
import { readFileSync, writeFileSync, copyFileSync, readdirSync, statSync, mkdirSync } from "node:fs"
import { dirname, join } from "node:path"
import { createHash } from "node:crypto"
import { gzipSync } from "node:zlib"
import assert from "node:assert/strict"

const target = "wasm32-unknown-unknown"
const flags = ["--offline", "--locked", "--manifest-path", "../Cargo.toml"]
const graph = JSON.parse(execFileSync("cargo", ["+1.88.0", "metadata", "--format-version=1",
  "--filter-platform", target, ...flags], { encoding: "utf8", maxBuffer: 8 << 20 }))
const manifest = JSON.parse(readFileSync("package.json", "utf8"))
assert.equal(manifest.private, true)
assert.equal(manifest.license, "Apache-2.0")
assert.equal(manifest.version, "0.4.0")
const required = new Set(graph.resolve.nodes.map(item => item.id))
const dependencies = graph.packages.filter(p => required.has(p.id))
  .sort((a, b) => Buffer.compare(Buffer.from(a.name+"@"+a.version),Buffer.from(b.name+"@"+b.version)))
for (const p of dependencies) {
  assert.ok(!["getrandom","fs2","hol-ark30-keystore","rusqlite","secp256k1-sys"].includes(p.name), p.name)
}
// Isolate the target cache so an earlier non-remapped object cannot be reused.
const wrapperHash = createHash("sha256").update(readFileSync("../build/remap.rs")).digest("hex").slice(0,16)
const folder = join(graph.target_directory, "portable-" + wrapperHash)
mkdirSync(folder, {recursive:true})
const wrapper = join(folder,"remap")
execFileSync("rustc", ["+1.88.0","--edition=2024","-Dwarnings","../build/remap.rs","-o",wrapper], {stdio:"inherit"})
execFileSync("cargo", ["+1.88.0","rustc","--release","--lib","--target",target,"--target-dir",folder,...flags,
  "--","-C","link-arg=--max-memory=134217728","-C","link-arg=-zstack-size=4194304"],
  {stdio:"inherit",env:{...process.env,RUSTC_WRAPPER:wrapper}})
execFileSync(process.execPath, ["node_modules/typescript/bin/tsc", "--project","tsconfig.json"], {stdio:"inherit"})
const bytes = readFileSync(join(folder,target,"release","ark30_portable_bridge.wasm"))
for (const location of ["/Users/","/private/","/home/","/tmp/","/.cargo/",graph.workspace_root,graph.target_directory]) {
  assert.ok(!bytes.includes(location),"Local path found in the built module")
}
const mod = new WebAssembly.Module(bytes)
assert.deepEqual(WebAssembly.Module.imports(mod), [])
assert.deepEqual(WebAssembly.Module.exports(mod).filter(e => e.kind === "function").map(e => e.name).sort(),
  ["ark_reserve","ark_run","ark_size"])
writeFileSync("dist/module.js", 'export const binary = "' + bytes.toString("base64") + '"\n')
for (const name of ["LICENSE","NOTICE"]) copyFileSync("../../../"+name, name)
const licenseFiles = new Map()
const inventory = []
for (const p of dependencies) {
  const dir = dirname(p.manifest_path)
  const notices = []
  if (p.source) {
    for (const name of readdirSync(dir).filter(n => /^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT)([.-]|$)/i.test(n)).sort()) {
      if (!statSync(join(dir, name)).isFile()) continue
      const content = readFileSync(join(dir, name), "utf8").trim()
      if (!licenseFiles.has(content)) licenseFiles.set(content, licenseFiles.size+1)
      notices.push(name + " #" + licenseFiles.get(content))
    }
  }
  inventory.push([p.name, p.version, p.license || "see LICENSE", notices.join(", ") || "see upstream notices"].join(" | "))
}
writeFileSync("THIRD-PARTY.txt", ["ARK-30 Adaptive 0.4.0 WebAssembly build inventory",
  "Includes build-time crates. Review upstream licenses and notices before redistribution.",
  "", ...inventory, "", ...Array.from(licenseFiles, ([text,i]) => "----- #"+i+" -----\n"+text+"\n")].join("\n"))
console.log(JSON.stringify({ version:manifest.version, wasmBytes:bytes.length,
  wasmGzipBytes:gzipSync(bytes).length, wasmSha256:createHash("sha256").update(bytes).digest("hex"),
  wasmImports:0, buildPackages:dependencies.length }))
