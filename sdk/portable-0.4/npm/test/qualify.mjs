// Rehearse installation outside the repository. Only serve the allowlisted
// package files to workers. The local host runs disposable synthetic actions.
import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import { copyFileSync, mkdirSync, mkdtempDisposableSync, readFileSync, writeFileSync } from "node:fs"
import { join, resolve } from "node:path"
import { tmpdir } from "node:os"
import { pathToFileURL } from "node:url"
import { gzipSync } from "node:zlib"
import { checkWorkers, prepare } from "./engines.mjs"
import { fixtures } from "./fixtures.mjs"
import { runtime } from "./runtime.mjs"

const digest=bytes=>createHash("sha256").update(bytes).digest("hex")
const read=name=>readFileSync(name,"utf8")
const moduleAt=name=>import(pathToFileURL(name).href)
const expectedFiles=["CHANGELOG.md","LICENSE","NOTICE","README.md","THIRD-PARTY.txt",
  "dist/index.d.ts","dist/index.js","dist/module.js","package.json"].sort()

async function run(dir,output) {
  const npm=(cwd,args)=>execFileSync("npm",[...args,"--offline","--ignore-scripts","--no-fund","--no-audit",
    "--cache",join(dir,"npm-cache")],{cwd,encoding:"utf8",stdio:["ignore","pipe","inherit"]})
  const pack=destination=>{
    mkdirSync(destination)
    const [info]=JSON.parse(npm(process.cwd(),["pack","--json","--pack-destination",destination]))
    assert.equal(info.filename,"hashgraphonline-ark30-0.4.0.tgz")
    assert.deepEqual(info.files.map(f=>f.path).sort(),expectedFiles)
    return join(destination,info.filename)
  }
  const archive=pack(join(dir,"first"))
  const tarball=readFileSync(archive)
  assert.deepEqual(tarball,readFileSync(pack(join(dir,"second"))))
  const starters=join(dir,"starters")
  const consumer=join(starters,"adaptive-0.4")
  mkdirSync(consumer,{recursive:true})
  writeFileSync(join(consumer,"package.json"),JSON.stringify({type:"module",private:true}))
  npm(consumer,["install","--no-save","--no-package-lock",archive])
  const installed=join(consumer,"node_modules/@hashgraphonline/ark30")
  const pkg=JSON.parse(read(join(installed,"package.json")))
  assert.ok(pkg.private && !pkg.dependencies && !pkg.optionalDependencies && !pkg.peerDependencies)
  assert.equal(pkg.version,"0.4.0")
  for(const name of expectedFiles) assert.deepEqual(readFileSync(join(installed,name)),readFileSync(name))
  copyFileSync("test/consumer.ts",join(consumer,"consumer.ts"))
  execFileSync(process.execPath,[resolve("node_modules/typescript/bin/tsc"),"--module","NodeNext","--noEmit",
    "--strict","--target","ES2022","consumer.ts"],{cwd:consumer,stdio:"inherit"})
  const legacy=join(starters,"adaptive-0.3/node")
  mkdirSync(join(legacy,"bin"),{recursive:true})
  const reference=resolve("../../../starters/adaptive-0.3")
  for (const name of ["client.ts","local.ts","transport.ts","package.json"]) copyFileSync(join(reference,"node",name),join(legacy,name))
  const host=join(reference,"service/target/release/ark30-app")
  copyFileSync(host,join(legacy,"bin/ark30-app"))
  for (const name of ["preview.mjs","preview.txt","verify.mjs"]) copyFileSync(resolve("../../../starters/adaptive-0.4",name),join(consumer,name))
  const {exercise}=await moduleAt(join(consumer,"preview.mjs"))
  const {history,current,summary}=await exercise()
  console.log("Reference host passed",summary)

  const kit=join(dir,"kit")
  mkdirSync(join(kit,"sample"),{recursive:true})
  const files=["verify.mjs","preview.txt","README.md","hashgraphonline-ark30-0.4.0.tgz",
    "sample/evidence.json","sample/receipt.json","sample/pin.txt"]
  for (const name of ["verify.mjs","preview.txt"]) copyFileSync(join(consumer,name),join(kit,name))
  copyFileSync("README.md",join(kit,"README.md"))
  copyFileSync(archive,join(kit,files[3]))
  writeFileSync(join(kit,files[4]),history.evidence)
  writeFileSync(join(kit,files[5]),history.receipt)
  writeFileSync(join(kit,files[6]),history.genesisPin)
  writeFileSync(join(kit,"package.json"),JSON.stringify({name:"ark30-local-check",version:"0.4.0",type:"module",private:true})+"\n")
  files.push("package.json")
  npm(kit,["install","--no-save","--no-package-lock","./"+files[3]])
  execFileSync(process.execPath,["verify.mjs"],{cwd:kit,stdio:"inherit"})
  const {binary}=await moduleAt(join(installed,"dist/module.js"))
  const raw=Buffer.from(binary,"base64")
  const module=new WebAssembly.Module(raw)
  assert.deepEqual(WebAssembly.Module.imports(module),[])
  const memory=new WebAssembly.Instance(module,{}).exports.memory
  const startMemory=memory.buffer.byteLength
  // One isolated instance for observing linear memory after a genuine receipt check.
  const isolated = new WebAssembly.Instance(module,{}).exports
  const meta=Buffer.from(JSON.stringify({expected:history.expected,genesisPin:history.genesisPin}))
  const evidence=Buffer.from(history.evidence)
  const request=Buffer.concat([meta,evidence,Buffer.from(history.receipt)])
  const ptr=isolated.ark_reserve(request.length)
  new Uint8Array(isolated.memory.buffer).set(request,ptr)
  assert.ok(isolated.ark_run(4,meta.length,evidence.length))
  const memoryAfter=isolated.memory.buffer.byteLength

  // Import the package by name from an external consumer, without test path aliases.
  writeFileSync(join(kit,"import.mjs"),'export * from "@hashgraphonline/ark30"\n')
  const before=performance.now()
  const api=await moduleAt(join(kit,"import.mjs"))
  const importMs=Number((performance.now()-before).toFixed(3))
  const node=await runtime(api,fixtures,history,current)
  const {nodeWorker, chromium, webkit} = await checkWorkers(prepare(consumer), {history,current})
  const browsers = {chromium,webkit}
  const report={
    name:pkg.name,version:pkg.version,publicRelease:false,production:false,
    node:{version:process.version,platform:process.platform,arch:process.arch,importMs,...node},
    nodeWorker,browsers,workflow:summary,typescript:"positive and negative examples compiled",packRuns:2,
    hostSha256:digest(readFileSync(host)),tarballSha256:digest(tarball),tarballBytes:tarball.length,
    wasm:{bytes:raw.length,gzipBytes:gzipSync(raw).length,imports:0,sha256:digest(raw),
      initialMemoryBytes:startMemory,afterReceiptMemoryBytes:memoryAfter},files:expectedFiles
  }
  console.log(JSON.stringify(report))
  if(output) {
    mkdirSync(output)
    mkdirSync(join(output,"sample"))
    for(const name of files) copyFileSync(join(kit,name),join(output,name))
    writeFileSync(join(output,"qualification.json"),JSON.stringify(report,null,2)+"\n")
  }
}
const temp=mkdtempDisposableSync(join(tmpdir(),"ark30-qualified-"))
try { await run(temp.path,process.argv[2]) }
finally { temp.remove() }
