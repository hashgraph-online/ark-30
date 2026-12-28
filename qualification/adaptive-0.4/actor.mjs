// One outstanding message at a time. Record worker execution independently of
// scheduling, cloning, and response delivery as observed by the sending thread.
import { verifyReceipt, initialize } from "./index.js"
const node = typeof self === "undefined"
const port = node ? (await import("node:worker_threads")).parentPort : self
const clock = () => performance.now()
const cpu = node && typeof process.threadCpuUsage === "function"
await initialize()
async function receive({id, input}) {
  try {
    const beginCpu = cpu && process.threadCpuUsage()
    const start = clock()
    const verified = await verifyReceipt(input)
    const elapsed = clock() - start
    const used = cpu && process.threadCpuUsage(beginCpu)
    port.postMessage({id, result:{verified, elapsed, cpu:cpu ? (used.user + used.system)/1000 : null}})
  } catch (e) {
    port.postMessage({id, error:String(e)})
  }
}
if (node) port.on("message", receive)
else port.onmessage = e => receive(e.data)
port.postMessage({id:0, result:"ready"})
