import { conformance, proofInput } from "./conformance.mjs"

const ms = n => Number(n.toFixed(4))
async function measure(fn) {
  const samples=[]
  for(let i=0;i<25;i++) {
    const start=performance.now()
    await fn()
    samples.push(ms(performance.now()-start))
  }
  samples.sort((a,b)=>a-b)
  return {n:samples.length,p50:samples[12],p95:samples[23]}
}

export async function runtime(api, fixtures, history, current) {
  const start=performance.now()
  await api.initialize()
  const initializeMs=ms(performance.now()-start)
  const checks=await conformance(api,fixtures)
  const old=await api.verifyReceipt(history)
  const next=await api.verifyReceipt(current)
  if(old.policy!=="1" || next.policy!=="2" || old.identity!==next.identity ||
      next.fields.limit!=="9007199254740993" || next.delivery!=="unknown") throw new Error("history")
  const keys=await crypto.subtle.generateKey("Ed25519",false,["sign","verify"])
  const message=new TextEncoder().encode("disposable WebCrypto provider check")
  const signature=await api.webCryptoSigner(keys.privateKey)({algorithm:"ed25519",attached:false,keyId:"fixture"},message)
  if(!await crypto.subtle.verify("Ed25519",keys.publicKey,signature,message)) throw new Error("WebCrypto")
  const verificationMs={}
  for (const row of fixtures.proofs) {
    const input=proofInput(row)
    verificationMs[row.profile]=await measure(()=>api.verifyProof(input))
  }
  return {initializeMs,...checks,policies:[old.policy,next.policy],webCrypto:"Ed25519",
    verificationMs,receiptMs:await measure(()=>api.verifyReceipt(fixtures.receipt))}
}
