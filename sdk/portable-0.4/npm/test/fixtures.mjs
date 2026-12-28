import { readFileSync } from "node:fs"
function read(name) { return readFileSync(new URL(name,import.meta.url),"utf8") }

// Only the frozen generator fixtures use JSON.parse. Never round-trip application documents.
function fixture(name) {
  return JSON.parse(read(name), (_,v) => {
    if (typeof v === "number" && !Number.isSafeInteger(v)) throw new Error("Unsafe fixture number")
    return v
  })
}
const sample = "../../../../starters/adaptive-0.3/sample/"
export const fixtures = {
  proofs: fixture("../../../adaptive-0.3/tests/openssl-v1.json"),
  legacy: ["0.1.0","0.1.1"].map(v=>fixture("../../../adaptive-0.3/tests/compat/cli-"+v+".json")),
  wallets: ["dual","dual-reversed"].map(id => fixture("../../../adaptive-0.4/tests/"+id+".json")),
  receipt: {
    evidence: read(sample+"evidence.json"), receipt: read(sample+"receipt.json"), genesisPin: read(sample+"pin.txt").trim(),
    expected: {tenant:"sandbox",approver:"maintainer",request:"req-814",operation:"preview.queue",schemaVersion:1,
      resource:"814",revision:"1",effect:"job-814",profile:"classical",
      fields:{project:"docs",artifact:"ab".repeat(32),environment:"preview",requestedBy:"agent-7"}}
  }
}
