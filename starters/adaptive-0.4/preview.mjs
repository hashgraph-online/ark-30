// Sandbox only. Fixture consent is automatic and all keys live for this run only.
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { mkdtempDisposableSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { pathToFileURL } from "node:url"
import { reviewAction, signReviewed, verifyReceipt, webCryptoSigner } from "@hashgraphonline/ark30"
import { launch, local } from "../adaptive-0.3/node/local.ts"

const sha256 = data => createHash("sha256").update(data).digest("hex")
const file = readFileSync(new URL("preview.txt",import.meta.url))
const preview = {
  operation:"preview.queue",schema_version:1,resource:"814",revision:"1",effect:"job-814",
  fields:{project:"docs",artifact:sha256(file),environment:"preview",requestedBy:"agent-7"}
}
const spec = {
  operation:"report.export",schema_version:1,queued:false,
  fields:[{name:"format",kind:{enum:["csv","json"]}},{name:"limit",kind:{uint:"rows"}}]
}
const report = {
  operation:spec.operation,schema_version:1,resource:"ledger",revision:"2",effect:"export-1",
  fields:{format:"csv",limit:"9007199254740993"}
}
function expected(record,request,definition) {
  const {schema_version:schemaVersion,...rest}=record
  return {...rest,schemaVersion,tenant:"sandbox",approver:"maintainer",profile:"classical",request,spec:definition}
}

export async function exercise() {
  const temp=mkdtempDisposableSync(join(tmpdir(),"ark30-040-"))
  let host
  try {
    const key=await crypto.subtle.generateKey("Ed25519",false,["sign","verify"])
    assert.equal(key.privateKey.extractable,false)
    const public_key=Buffer.from(await crypto.subtle.exportKey("raw",key.publicKey)).toString("hex")
    const specs=[...local("specs",{}),spec]
    const {anchor,checkpoint,pin,successor}=local("provision",{public_key,specs})
    const settings={database:join(temp.path,"demo.sqlite"),anchor,pin,successor,specs}
    const sign=webCryptoSigner(key.privateKey)
    host=await launch(settings,true)
    assert.equal((await host.auditor.capabilities()).mode,"sandbox")
    const request="req-814"
    const {effect}=await host.proposer.register(preview)
    const {review}=await host.approver.prepare({request,effect})
    const first=expected(preview,request)
    const proposal={review,checkpoint,pin,expected:first}
    const otherFile={...first,fields:{...first.fields,artifact:sha256(Buffer.concat([file,Buffer.from("changed")]))}}
    await assert.rejects(reviewAction({...proposal,expected:otherFile}),{code:"Rejected"})
    const wrong=await crypto.subtle.generateKey("Ed25519",false,["sign","verify"])
    await assert.rejects(signReviewed(await reviewAction(proposal),{
      confirm:()=>true,sign:webCryptoSigner(wrong.privateKey)
    }),{code:"Rejected"})
    // A real UI must present the complete display and wait for explicit user approval.
    const proof=await signReviewed(await reviewAction(proposal),{
      confirm:d=>d.fields.artifact===sha256(file) && d.effect===preview.effect,sign
    })
    assert.equal((await host.approver.observe({request,proof})).prior,false)
    assert.equal((await host.auditor.status()).accepted,0)
    await host.approver.accept({request,proof}) // Simulate losing this response.
    await host.close()
    host=undefined
    host=await launch(settings)
    const {receipt}=await host.auditor.lookup({request})
    assert.ok(receipt)
    const retry=await host.approver.accept({request,proof})
    assert.equal(retry.code,"AlreadyAccepted")
    assert.equal(retry.receipt,receipt)
    await assert.rejects(host.approver.prepare({request:"other",effect}),{code:"Conflict"})
    const before=await host.auditor.status()
    assert.deepEqual([before.accepted,before.jobs,before.observed],[1,1,0])

    // Governance stays with the reference host and its separately provisioned successor.
    const preflight=await host.governor.preflight()
    assert.deepEqual(preflight.blockers,[])
    assert.equal(preflight.pin,successor.pin)
    const governance=local("governance",{pin,checkpoint:before.checkpoint,successor})
    const signature=Buffer.from(await crypto.subtle.sign("Ed25519",key.privateKey,Buffer.from(governance.message,"hex"))).toString("hex")
    const upgrade=await host.governor.upgrade({position:preflight.position,proof:governance.proof,signature})
    assert.equal(upgrade.code,"Upgraded")
    const position=await host.auditor.status()
    const {evidence}=await host.auditor.evidence({request})
    const history={evidence,receipt,genesisPin:pin,expected:first}
    const previous=await verifyReceipt(history)
    assert.equal(previous.policy,"1")
    assert.equal(previous.delivery,"unknown")
    await assert.rejects(verifyReceipt({...history,expected:otherFile}),{code:"Rejected"})
    await assert.rejects(reviewAction({...proposal,pin:successor.pin,checkpoint:position.checkpoint}),{code:"Rejected"})

    const second=expected(report,"req-export",spec)
    await host.proposer.register(report)
    const prepared=await host.approver.prepare({request:second.request,effect:report.effect})
    const display=await reviewAction({review:prepared.review,checkpoint:position.checkpoint,pin:successor.pin,expected:second})
    const exportProof=await signReviewed(display,{confirm:d=>d.fields.limit===report.fields.limit,sign})
    const decision=await host.approver.accept({request:second.request,proof:exportProof})
    const bundle=await host.auditor.evidence({request:second.request})
    const current={evidence:bundle.evidence,receipt:decision.receipt,genesisPin:pin,expected:second}
    const verified=await verifyReceipt(current)
    assert.equal(verified.policy,"2")
    assert.equal(verified.identity,previous.identity)
    assert.equal(verified.fields.limit,report.fields.limit)
    await assert.rejects(verifyReceipt({...current,genesisPin:successor.pin}),{code:"Rejected"})
    await assert.rejects(verifyReceipt({...current,expected:{...second,spec:undefined}}),{code:"Rejected"})
    await assert.rejects(verifyReceipt({...current,expected:{...second,spec:{...spec,queued:true}}}),{code:"Rejected"})
    const historyRemoved=JSON.parse(current.evidence)
    assert.equal(historyRemoved.transitions.length,1)
    historyRemoved.transitions=[]
    await assert.rejects(verifyReceipt({...current,evidence:JSON.stringify(historyRemoved)}),{code:"Rejected"})
    const after=await host.auditor.status()
    assert.deepEqual([after.accepted,after.jobs,after.observed],[2,1,0])
    return {history,current,summary:{retry:retry.code,decisions:after.accepted,jobs:after.jobs,
      observed:after.observed,policies:[previous.policy,verified.policy],rows:verified.fields.limit,
      changedFileRejected:true,delivery:previous.delivery}}
  } finally {
    try { if (host) await host.close() } finally { temp.remove() }
  }
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url) {
  console.log((await exercise()).summary)
}
