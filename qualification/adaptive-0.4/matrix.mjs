// Run from the root of the reviewed source snapshot with its locked npm dev tools.
import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { createHash } from "node:crypto"
import { copyFileSync, mkdirSync, mkdtempDisposableSync, readFileSync, writeFileSync } from "node:fs"
import { createRequire } from "node:module"
import { tmpdir, availableParallelism } from "node:os"
import { join, resolve } from "node:path"
import { pathToFileURL } from "node:url"
import { Worker } from "node:worker_threads"
import { sample } from "./sample.mjs"

const [mode, engine, candidate, original] = process.argv.slice(2)
assert.ok(["check","tail"].includes(mode) && ["nodeWorker","chromium","webkit","firefox","chrome"].includes(engine))
const test = resolve("sdk/portable-0.4/npm/test")
const req = createRequire(join(test,"engines.mjs"))
const {fixtures} = await import(pathToFileURL(join(test,"fixtures.mjs")))
const {prepare} = await import(pathToFileURL(join(test,"engines.mjs")))
const {connect, exercise} = await import(pathToFileURL(join(test,"controller.mjs")))
const {conformance} = await import(pathToFileURL(join(test,"conformance.mjs")))
const pins = JSON.parse(readFileSync(new URL("./evidence/artifact.json",import.meta.url)))
const digest = bytes => createHash("sha256").update(bytes).digest("hex")
const work = mkdtempDisposableSync(join(tmpdir(),"ark30-040-measure-"))

function install(role,path) {
  const bytes = readFileSync(path)
  assert.equal(digest(bytes),pins[role])
  const folder = join(work.path,role)
  mkdirSync(folder)
  writeFileSync(join(folder,"package.json"),'{"private":true,"type":"module"}')
  writeFileSync(join(folder,"kit.tgz"),bytes)
  execFileSync("npm", ["install","--ignore-scripts","--no-save","--offline","--no-package-lock",
    "--no-fund","--no-audit","--cache",join(folder,"cache"),"./kit.tgz"], {cwd:folder,stdio:["ignore","ignore","inherit"]})
  const pkg = JSON.parse(readFileSync(join(folder,"node_modules/@hashgraphonline/ark30/package.json")))
  assert.ok(pkg.private && !pkg.dependencies && pkg.version === "0.4.0")
  const target = prepare(folder)
  for (const file of ["actor.mjs","sample.mjs"]) {
    copyFileSync(new URL(file,import.meta.url),join(folder,file))
    target.files.set("/"+file,readFileSync(join(folder,file),"utf8"))
  }
  return {...target, folder}
}

const entry = trial => trial === "tail" ? "actor.mjs" : "worker.mjs"
async function local(target, args) {
  const w = new Worker(join(target.folder,entry(args.mode)),{execArgv:[]})
  try {
    const send = await connect(w)
    return await (args.mode === "tail" ? sample : exercise)(send,args)
  } finally { await w.terminate() }
}

let browser
async function pageTrial(target, args) {
  const context = await browser.newContext({serviceWorkers:"block"})
  try {
    const origin = "https://ark30.test"
    let offline = false
    const extra = [], loaded = new Set()
    await context.route("**/*", route => {
      const u = new URL(route.request().url())
      if (!offline && u.origin === origin && !u.search) {
        if (u.pathname === "/") return route.fulfill({contentType:"text/html",
          body:'<!doctype html><title>Worker test</title><link rel="icon" href="data:,">'})
        if (target.files.has(u.pathname)) {
          loaded.add(u.pathname)
          return route.fulfill({contentType:"text/javascript",body:target.files.get(u.pathname)})
        }
      }
      extra.push(u.pathname)
      return route.abort()
    })
    const page = await context.newPage()
    await page.goto(origin)
    await page.evaluate(async script => {
      const {connect,exercise} = await import("/controller.mjs")
      const {sample} = await import("/sample.mjs")
      const worker = new Worker("/"+script,{type:"module"})
      const send = await connect(worker)
      window.measure = async args => {
        try { return await (args.mode === "tail" ? sample : exercise)(send,args) }
        finally { worker.terminate() }
      }
    },entry(args.mode))
    assert.ok(loaded.has("/index.js") && loaded.has("/module.js"))
    offline = true
    await context.setOffline(true)
    const value = await page.evaluate(args => window.measure(args),args)
    assert.deepEqual(extra,[])
    return value
  } finally { await context.close() }
}

async function run() {
  const targets = {candidate:install("candidate",candidate)}
  if (mode === "tail") targets.original = install("original",original)
  const isNode = engine === "nodeWorker"
  const trial = isNode ? local : pageTrial
  if (!isNode) {
    const type = req("playwright")[engine === "chrome" ? "chromium" : engine]
    browser = await type.launch({headless:true,...(engine === "chrome" ? {channel:"chrome"} : {})})
  }
  const info = {version:1, mode, engine, node:process.version, platform:process.platform,
    arch:process.arch, ...(mode === "tail" && process.platform === "linux" ?
      {containerCPUs:availableParallelism()} : {}),
    engineVersion:browser?.version() ?? process.version, playwright:req("playwright/package.json").version,
    candidate:pins.candidate,
    fixtures:digest(JSON.stringify(fixtures)), offline:true}
  if (mode === "check") {
    if (isNode) {
      const api = await import(pathToFileURL(join(targets.candidate.folder,"index.js")))
      info.mainThread = await conformance(api, fixtures)
      assert.equal(info.mainThread.negativeChecks,86)
    }
    const coverage = await trial(targets.candidate,{mode:"check",fixtures})
    for (const [key,n] of Object.entries({negativeChecks:86, refused:27, mixed:48, boundary:8388608,
      messages:24,transferred:12})) assert.equal(coverage[key],n)
    assert.equal(await trial(targets.candidate,{mode:"blocked",fixtures}),"unavailable")
    assert.equal(await trial(targets.candidate,{mode:"fallback",fixtures}),"verified")
    return {...info, coverage, fallback:true, unavailable:true, restart:true, passed:true}
  }
  const rounds = []
  const perMode = 128
  for (let i=0; i<8; i++) {
    const order = i % 2 ? ["candidate","original"] : ["original","candidate"]
    const result = {order}
    for (const role of order) {
      result[role] = await trial(targets[role],{mode,receipt:fixtures.receipt,round:i,perMode})
      for (const rows of Object.values(result[role].rows)) assert.equal(rows.length,perMode)
    }
    rounds.push(result)
  }
  return {...info, original:pins.original, rounds, perMode, warmupPerWorker:24,
    samples:["roundTripMs","inWorkerMs","workerThreadCpuMs"]}
}

try {
  const result = await run()
  console.log(JSON.stringify(result))
} finally {
  if (browser) await browser.close()
  work.remove()
}
