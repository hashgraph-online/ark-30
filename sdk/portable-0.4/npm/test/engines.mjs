import assert from "node:assert/strict"
import { copyFileSync, readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { Worker } from "node:worker_threads"
import { chromium, webkit } from "playwright"
import { connect, exercise } from "./controller.mjs"
import { fixtures } from "./fixtures.mjs"

const scripts = ["worker.mjs","conformance.mjs","runtime.mjs","workloads.mjs","controller.mjs"]
export function prepare(consumer) {
  // The npm tests import through the package exports, the browsers use those
  // same installed ESM bytes at a synthetic HTTPS origin with an allowlist.
  for (const name of scripts) copyFileSync(new URL(name,import.meta.url), join(consumer,name))
  writeFileSync(join(consumer,"index.js"), 'export * from "@hashgraphonline/ark30"\n', {flag:"wx"})
  const files = new Map()
  for (const name of scripts) files.set("/"+name, readFileSync(join(consumer,name),"utf8"))
  for (const name of ["index.js","module.js"]) {
    files.set("/"+name, readFileSync(join(consumer,"node_modules/@hashgraphonline/ark30/dist",name),"utf8"))
  }
  return {entry:join(consumer,"worker.mjs"),files}
}

async function nodeRun(target, payload) {
  const worker = new Worker(target.entry, {execArgv:[]})
  try {
    return await exercise(await connect(worker), payload)
  } finally { await worker.terminate() }
}

async function browserRun(browser, target, payload) {
  const context = await browser.newContext({serviceWorkers:"block"})
  try {
    const page = await context.newPage()
    const origin = "https://ark30.test"
    const loaded = new Set()
    const unexpected = []
    let offline = false
    await context.route("**/*", route => {
      const url = new URL(route.request().url())
      if (!offline && url.origin === origin && !url.search) {
        if (url.pathname === "/") return route.fulfill({
          contentType:"text/html", body:"<!doctype html><title>ARK-30 isolated worker</title>"})
        if (target.files.has(url.pathname)) {
          loaded.add(url.pathname)
          return route.fulfill({contentType:"text/javascript",body:target.files.get(url.pathname)})
        }
      }
      unexpected.push(url.pathname)
      return route.abort()
    })
    await page.goto(origin)
    await page.evaluate(async () => {
      const {connect, exercise} = await import("/controller.mjs")
      const worker = new Worker("/worker.mjs", {type:"module"})
      const send = await connect(worker)
      window.run = async payload => {
        try { return await exercise(send, payload) } finally { worker.terminate() }
      }
    })
    assert.deepEqual(loaded, new Set(target.files.keys()))
    offline = true
    await context.setOffline(true)
    const result = await page.evaluate(data => window.run(data), payload)
    assert.deepEqual(unexpected, [])
    return result
  } finally { await context.close() }
}

export const engines = ["nodeWorker","chromium","webkit"]
export async function withEngine(name, fn) {
  assert.ok(engines.includes(name))
  if (name === "nodeWorker") return fn(process.version, nodeRun)
  const browser = await ({chromium, webkit})[name].launch({headless:true})
  try { return await fn(browser.version(), (target,payload) => browserRun(browser,target,payload)) }
  finally { await browser.close() }
}

export async function checkWorkers(target, records) {
  const results = {}
  for (const name of engines) {
    results[name] = await withEngine(name, async (version, run) => {
      const result = await run(target, {mode:"check", fixtures, records})
      assert.equal(result.negativeChecks, 86)
      assert.equal(result.refused, 27)
      assert.equal(result.mixed, 48)
      assert.equal(result.boundary, 8388608)
      assert.equal(await run(target, {mode:"blocked", fixtures}), "unavailable")
      assert.equal(await run(target, {mode:"fallback", fixtures}), "verified")
      console.log(name, version, "passed conformance, message and restart tests")
      return {version, ...result, ...(name === "nodeWorker" ? {} : {offline:true}),
        restart:true, fallback:true, missingWasm:"unavailable"}
    })
  }
  return results
}
