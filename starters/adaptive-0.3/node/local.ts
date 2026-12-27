// Disposable local bootstrap and a separate wallet process. The service sees
// the public key only. Do not print its startup pipe or persist bearer tokens.
import { spawn, spawnSync } from "node:child_process"
import { generateKeyPairSync, sign } from "node:crypto"
import { existsSync } from "node:fs"
import { once } from "node:events"
import { fileURLToPath } from "node:url"
import { createInterface } from "node:readline"
import { connect } from "./client.ts"

const packaged = fileURLToPath(new URL("./bin/ark30-app", import.meta.url))
const binary = existsSync(packaged) ? packaged :
  fileURLToPath(new URL("../service/target/release/ark30-app", import.meta.url))

export function local<T>(command: string, input: unknown): T {
  const child = spawnSync(binary, [command], {
    input: JSON.stringify(input), encoding: "utf8", timeout: 15000, maxBuffer: 262144,
  })
  if (child.error) throw child.error
  if (child.status !== 0) throw new Error("Local " + command + " rejected input")
  return JSON.parse(child.stdout)
}

export type Spec = { operation: string, schema_version: number, queued: boolean,
  fields: { name: string, kind: string | { enum: string[] } | { uint: string } }[] }
type Successor = { anchor: object, pin: string }
export type Settings = { database: string, anchor: object, pin: string, specs: Spec[], witness?: unknown, successor: Successor }
export type RecordInput = Parameters<ReturnType<typeof connect>["register"]>[0]

export function enroll(database: string, specs: Spec[]) {
  const key = generateKeyPairSync("ed25519")
  const public_key = key.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex")
  const { anchor, pin, checkpoint, successor } = local<{anchor: object, pin: string, checkpoint: string, successor: Successor}>(
    "provision", { public_key, specs })
  const settings: Settings = { database, anchor, pin, specs, successor }

  function approve(expected: RecordInput, request: string, review: string, trustedState = checkpoint, currentPin = pin) {
    const spec = specs.find(s => s.operation === expected.operation && s.schema_version === expected.schema_version)
    if (!spec) throw new Error("Unregistered operation")
    const inputs = { pin: currentPin, checkpoint: trustedState, spec, expected, request, review }
    // The Rust wallet helper validates the complete review against locally held
    // fields and the enrolled identity before returning the exact signing bytes.
    const checked = local<{message: string, fields: Record<string, string>, expires: string}>("wallet", inputs)
    // A real wallet must present these fields and require explicit confirmation.
    console.log("Review", expected.operation, expected.resource, checked.fields, "expires", checked.expires)
    const signature = sign(null, Buffer.from(checked.message, "hex"), key.privateKey).toString("hex")
    return local<{proof: string}>("wallet", { ...inputs, signature }).proof
  }
  function governance(current: string) {
    const proposal = local<{proof: string, message: string}>("governance", { pin, checkpoint: current, successor })
    const signature = sign(null, Buffer.from(proposal.message, "hex"), key.privateKey).toString("hex")
    return { proof: proposal.proof, signature }
  }
  return { settings, approve, governance }
}

export async function launch(settings: Settings, create = false) {
  type Ready = { origin: string, version: string, tokens: Record<"proposer" | "approver" | "auditor" | "operator" | "governor", string> }
  const proc = spawn(binary, [create ? "create" : "serve"], { stdio: ["pipe","pipe","inherit"] })
  const closed = once(proc, "close")
  const lines = createInterface({ input: proc.stdout })
  const timer = setTimeout(() => proc.kill(), 15000)
  try {
    const ready = once(lines, "line").then(([line]) => JSON.parse(line) as Ready)
    proc.stdin.end(JSON.stringify(settings))
    const { origin, version, tokens } = await Promise.race([ready, closed.then((): never => {
      throw new Error("Service refused startup")
    })])
    if (version !== "0.3.0") throw new Error("Unexpected service version")
    return {
      proposer: connect(origin, tokens.proposer),
      approver: connect(origin, tokens.approver),
      auditor: connect(origin, tokens.auditor),
      operator: connect(origin, tokens.operator),
      governor: connect(origin, tokens.governor),
      async close() {
        if (proc.exitCode === null && proc.signalCode === null) proc.kill()
        await closed
      },
    }
  } catch (error) {
    proc.kill()
    throw error
  } finally {
    clearTimeout(timer)
    lines.close()
  }
}
