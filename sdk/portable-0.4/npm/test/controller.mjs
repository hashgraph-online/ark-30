// Runs in a Node main thread or directly in the page. Playwright transport
// never enters the worker message latency measurements.
function assert(ok, label) {
  if (!ok) throw Error(label)
}

export async function connect(worker) {
  let nextId = 0
  const pending = new Map()
  function wait(id) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id)
        reject(Error("worker timeout " + id))
      }, 120000)
      pending.set(id, {resolve, reject, timer})
    })
  }
  function failed(error) {
    for (const task of pending.values()) {
      clearTimeout(task.timer)
      task.reject(Error(error.message || "worker exited"))
    }
    pending.clear()
  }
  function receive({id, result, error, stack}) {
    const task = pending.get(id)
    if (!task) return failed(Error("unmatched response"))
    pending.delete(id)
    clearTimeout(task.timer)
    if (error) task.reject(Error(error + "\n" + stack))
    else task.resolve(result)
  }
  const ready = wait(0)
  if (worker.on) {
    worker.on("message", receive)
    worker.on("error", failed)
    worker.on("exit", () => failed(Error("worker exited")))
  } else {
    worker.onmessage = e => receive(e.data)
    worker.onerror = failed
    worker.onmessageerror = failed
  }
  assert(await ready === "ready", "worker failed to start")
  return (data, transfer = []) => {
    const id = ++nextId
    const result = wait(id)
    try { worker.postMessage({...data, id}, transfer) }
    catch (e) { failed(e) }
    return result
  }
}

export async function exercise(send, {mode, fixtures, records, count, rotation}) {
  const input = fixtures.receipt
  const startup = await send({op:"start", mode, input})
  if (mode === "blocked") {
    assert(startup === "unavailable", "missing WebAssembly")
    return startup
  }
  const sample = new TextEncoder().encode(input.evidence)
  async function receipt(transfer, wrong) {
    const evidence = sample.slice()
    const req = {...input, evidence}
    if (wrong) req.genesisPin = "00".repeat(64)
    const response = send({op:"receipt", input:req}, transfer ? [evidence.buffer] : [])
    assert(evidence.byteLength === (transfer ? 0 : sample.length), "unexpected buffer ownership")
    const result = await response
    if (wrong) assert(result.kind === "rejected", "unexpected acceptance")
    else assert(result.kind === "historical" && result.effect === input.expected.effect &&
      result.delivery === "unknown", "corrupted worker response")
  }
  if (mode === "fallback") {
    assert(!startup.nativeBase64, "fallback was not selected")
    await receipt(true, false)
    return "verified"
  }
  if (mode === "check") {
    const jobs = Array.from({length:24}, (_, i) => receipt(i % 2 === 0, i % 3 === 0))
    await Promise.all(jobs)
    const coverage = await send({op:"check", fixtures, records})
    return {...coverage, initializeMs:startup.initMs, firstMs:startup.firstMs,
      nativeBase64:startup.nativeBase64, messages:jobs.length, transferred:jobs.length / 2}
  }
  assert(mode === "bench", "unknown run mode")
  const rows = await send({op:"bench", fixtures, count, rotation})
  for (const [name, transfer] of [["rpcClone",false],["rpcTransfer",true]]) {
    await receipt(transfer, false)
    const calls = 16
    const samples = []
    for (let pass = 0; pass < count; pass++) {
      const start = performance.now()
      for (let i = 0; i < calls; i++) await receipt(transfer, false)
      samples.push((performance.now() - start) / calls)
    }
    rows[name] = {calls, samples}
  }
  return {startup, rows}
}
