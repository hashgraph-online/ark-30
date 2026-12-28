// Shared verbatim by Node and browser workers, including the packed-package tests.
const encode = text => new TextEncoder().encode(text)
const unhex = s => Uint8Array.from(s.match(/../g), x => Number.parseInt(x,16))
const hex = data => Array.from(data,x => x.toString(16).padStart(2,"0")).join("")
const changed = s => (s[0]==="0"?"1":"0")+s.slice(1)
const same = (x,y) => x === y || (x && y && typeof x==="object" && typeof y==="object"
  && Object.keys(x).length === Object.keys(y).length && Object.keys(x).every(k=>Object.hasOwn(y,k) && same(x[k],y[k])))
const check = (v,label) => { if(!v) throw new Error(label) }

export function proofInput(row) {
  return {proof:JSON.stringify(row.proof),checkpoint:JSON.stringify(row.before),pin:row.proof.anchor_id,
    now:String(row.proof.issued_at),operation:"fixture.approve",payload:encode("portable approval 1042"),profile:row.profile}
}

export async function conformance(api, data) {
  let negatives = 0
  const deny = async (promise,code="Rejected") => {
    try { await promise } catch (err) {
      check(err instanceof api.Ark30Error && err.code===code, "Expected "+code+" but received "+err)
      ++negatives
      return
    }
    throw new Error("Unexpected acceptance on negative check "+(negatives+1))
  }
  check(api.version==="0.4.0","version")
  check(data.proofs.length===6 && new Set(data.proofs.map(v=>v.profile)).size===6,"profile coverage")
  await Promise.all(data.proofs.map(async row => {
    const req=proofInput(row)
    const ok=await api.verifyProof(req)
    check(!ok.committed && ok.profile===row.profile && same(JSON.parse(ok.candidateCheckpoint),row.after), "native successor")
    await deny(api.verifyProof({...req,checkpoint:ok.candidateCheckpoint}))
    await deny(api.verifyProof({...req,now:String(row.proof.expires_at)}))
    await deny(api.verifyProof({...req,now:String(row.proof.issued_at-1)}))
    await deny(api.verifyProof({...req,profile:req.profile==="classical"?"standard":"classical"}))
    await deny(api.verifyProof({...req,payload:encode("other approval")}))
    await deny(api.verifyProof({...req,pin:changed(req.pin)}))
    const bad=JSON.parse(req.proof)
    if (bad.pq) bad.pq.signatures=changed(bad.pq.signatures)
    else bad.account_signature=changed(bad.account_signature)
    await deny(api.verifyProof({...req,proof:JSON.stringify(bad)}))
  }))
  const first=proofInput(data.proofs[0])
  for (const archived of data.legacy) {
    const req={...proofInput(archived),operation:"invoice.approve",profile:"classical",pin:archived.pin,
      payload:encode("invoice 1042 / EUR 75.00")}
    const result=await api.verifyProof(req)
    check(same(JSON.parse(result.candidateCheckpoint),archived.after),"historical CLI successor")
    await deny(api.verifyProof({...req,payload:encode("invoice 1042 / EUR 75.01")}))
  }
  await deny(api.verifyProof({...first,now:"0"+first.now}))
  await deny(api.verifyProof({...first,payload:new Uint8Array(api.limits.payload+1)}),"TooLarge")
  await deny(api.verifyProof({...first,proof:new Uint8Array(api.limits.document+1)}),"TooLarge")
  await deny(api.verifyProof({...first,proof:'{"sequence":0,'+first.proof.slice(1)}))

  const base=data.receipt
  const verified=await api.verifyReceipt({...base,evidence:encode(base.evidence),receipt:encode(base.receipt)})
  check(verified.kind==="historical" && verified.delivery==="unknown" && verified.sequence==="1" &&
    verified.fields.artifact===base.expected.fields.artifact && Object.isFrozen(verified.fields),"historical")
  await deny(api.verifyReceipt({...base,genesisPin:"00".repeat(64)}))
  await deny(api.verifyReceipt({...base,receipt:base.receipt.replace("job-814","job-815")}))
  await deny(api.verifyReceipt({...base,evidence:base.evidence.replace("job-814","job-815")}))
  await deny(api.verifyReceipt({...base,evidence:base.evidence.replace('"effect":','"eff\\u0065ct":"job-814","effect":')}))
  await deny(api.verifyReceipt({...base,evidence:base.evidence+"{}"}))
  await deny(api.verifyReceipt({...base,evidence:new Uint8Array(api.limits.evidence+1)}),"TooLarge")
  await deny(api.verifyReceipt({...base,receipt:undefined}))
  for (const diff of [
    {tenant:"north"},{approver:"unknown"},{request:"req-815"},{effect:"job-815"},{operation:"report.export"},
    {schemaVersion:2},{revision:"2"},{revision:"01"},{revision:1},{profile:"standard"},{resource:"815"},
    {fields:{...base.expected.fields,artifact:"cd".repeat(32)}},{fields:{...base.expected.fields,extra:"1"}}
  ]) await deny(api.verifyReceipt({...base,expected:{...base.expected,...diff}}))

  check(data.wallets.length===2, "dual fixture count")
  const orders=[]
  for (const row of data.wallets) {
    const input={checkpoint:JSON.stringify(row.checkpoint),pin:row.pin,review:JSON.stringify(row.review),
      expected:{...base.expected,profile:"hybrid-standard"}}
    const clock=()=>String(row.now)
    const start=()=>api.reviewAction(input,clock)
    const display=await start()
    check(display.slots.length===2 && Object.isFrozen(display.slots[0]) &&
      Object.isFrozen(display.definition.fields[0]), "frozen display")
    const called=[]
    const options={
      confirm: d => d.request==="req-814" && d.revision==="1",
      sign: (slot,msg) => {
        check(hex(msg)===row.message,"native transcript")
        called.push(slot.algorithm)
        return unhex(row.signatures[slot.algorithm])
      }
    }
    const signed=await api.signReviewed(display,options)
    const result=await api.verifyProof({proof:signed,checkpoint:input.checkpoint, pin:input.pin,
      operation:"preview.queue",profile:"hybrid-standard",payload:unhex(row.review.proof.payload),now:clock()})
    check(same(JSON.parse(result.candidateCheckpoint),row.after), "native dual successor")
    check(called.length===2,"two signers")
    orders.push(called.join(","))
    await deny(api.signReviewed(display,options))
    await deny(api.signReviewed({...display},options))
    await deny(api.signReviewed(await start(),{...options,confirm:()=>false}),"Refused")
    await deny(api.signReviewed(await start(),{...options,sign:()=>new Uint8Array(64)}))
    await deny(api.signReviewed(await start(),{...options,sign:()=>{throw new Error("sensitive")}}),"SignerFailed")
    check(called.length===2,"refusal prevented signing")
    let now=clock()
    const old=await api.reviewAction(input,()=>now)
    await deny(api.signReviewed(old,{...options,confirm:()=>{now=old.expiresAt;return true}}))
    check(called.length===2,"expired before signing")
    await deny(api.reviewAction({...input,pin:"00".repeat(64)},clock))
    await deny(api.reviewAction({...input,expected:{...input.expected,tenant:"other"}},clock))
    const damaged=JSON.parse(input.review)
    damaged.proof.pq.signatures=changed(damaged.proof.pq.signatures)
    await deny(api.reviewAction({...input,review:JSON.stringify(damaged)},clock))
    // Mutation of the caller's buffers during confirmation cannot change a signing request.
    const copy={...input,review:encode(input.review),checkpoint:encode(input.checkpoint),
      expected:{...input.expected,fields:{...input.expected.fields}}}
    const snapshot=await api.reviewAction(copy,clock)
    const immutableProof=await api.signReviewed(snapshot,{...options,confirm:()=>{
      copy.review.fill(0)
      copy.checkpoint.fill(0)
      copy.expected.fields.artifact="00".repeat(32)
      return true
    }})
    check(immutableProof===signed,"review snapshot integrity")
  }
  check(new Set(orders).size===2, "both wallet orders")
  return {profiles:data.proofs.map(row=>row.profile),legacy:data.legacy.map(v=>v.version),
    walletOrders:orders,negativeChecks:negatives,receipt:verified.kind}
}
