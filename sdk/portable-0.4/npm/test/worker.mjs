// Test entry point. Imports the installed package in a fresh realm every run.
import { stress, batches } from "./workloads.mjs"

const channel = typeof self === "undefined" ? (await import("node:worker_threads")).parentPort : self
const start = performance.now()
const api = await import("./index.js")
const importMs = performance.now() - start

async function execute({op, fixtures, input, records, count, rotation, mode}) {
  switch (op) {
    case "start": {
      if (api.version !== "0.4.0") throw Error("wrong package")
      // Test-only overrides die with this disposable worker.
      if (mode === "fallback") Object.defineProperty(Uint8Array, "fromBase64", {value: undefined})
      if (mode === "blocked") {
        Object.defineProperty(globalThis, "WebAssembly", {value: undefined})
        try { await api.initialize() } catch (error) {
          if (error instanceof api.Ark30Error && error.code === "Unavailable") return "unavailable"
          throw error
        }
        throw Error("unexpected initialization")
      }
      const t = performance.now()
      await Promise.all([api.initialize(), api.initialize()])
      const initialized = performance.now()
      const receipt = await api.verifyReceipt(input)
      if (receipt.delivery !== "unknown" || receipt.effect !== "job-814") throw Error("first check")
      return {importMs, initMs: initialized - t, firstMs: performance.now() - initialized,
        nativeBase64: typeof Uint8Array.fromBase64 === "function"}
    }
    case "receipt":
      try { return await api.verifyReceipt(input) } catch (e) {
        if (e instanceof api.Ark30Error && e.code === "Rejected") return {kind:"rejected"}
        throw e
      }
    case "check": return stress(api, fixtures, records)
    case "bench": return batches(api, fixtures, count, rotation)
    default: throw Error("unknown worker operation")
  }
}
async function receive(data) {
  try { channel.postMessage({id:data.id, result:await execute(data)}) }
  catch (error) { channel.postMessage({id:data.id, error:String(error), stack:error.stack}) }
}
if (typeof self === "undefined") channel.on("message", receive)
else self.onmessage = event => receive(event.data)
channel.postMessage({id:0, result:"ready"})
