// Synthetic sample only. Replace both trust inputs with authenticated records in your app.
import { verifyReceipt } from "@hashgraphonline/ark30"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import assert from "node:assert/strict"

const read = name => readFileSync(new URL(name,import.meta.url))
const digest = file => createHash("sha256").update(file).digest("hex")
const file = read("preview.txt")
const inputs = {
  evidence:read("sample/evidence.json"),
  receipt:read("sample/receipt.json"),
  genesisPin:read("sample/pin.txt").toString("ascii").trim()
}
function verifyFile(bytes) {
  return verifyReceipt({...inputs,expected:{
    tenant:"sandbox",approver:"maintainer",operation:"preview.queue",schemaVersion:1,
    request:"req-814",resource:"814",revision:"1",effect:"job-814",profile:"classical",
    fields:{project:"docs",environment:"preview",requestedBy:"agent-7",artifact:digest(bytes)}
  }})
}
const ok = await verifyFile(file)
assert.equal(ok.kind,"historical")
assert.equal(ok.delivery,"unknown")
await assert.rejects(verifyFile(Buffer.concat([file,Buffer.from("changed")])),{code:"Rejected"})
console.log("Verified",ok.effect,"under policy",ok.policy,"for preview.txt. Delivery unknown.")
console.log("Rejected a different file. No job was dispatched.")
