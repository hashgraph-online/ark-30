import { test } from "node:test"
import assert from "node:assert/strict"
import * as api from "../dist/index.js"
import { fixtures } from "./fixtures.mjs"
import { conformance } from "./conformance.mjs"

test("frozen reference fixtures through the WebAssembly entry point", async () => {
  const result = await conformance(api, fixtures)
  assert.ok(result.negativeChecks >= 80)
  console.log(result)
})

test("a document at the evidence limit works, and one byte more is refused",async()=>{
  const input=fixtures.receipt
  const evidence=input.evidence.padEnd(api.limits.evidence)
  assert.equal((await api.verifyReceipt({...input,evidence})).effect,"job-814")
  await assert.rejects(api.verifyReceipt({...input,evidence:evidence+" "}),{code:"TooLarge"})
  assert.equal((await api.verifyReceipt(input)).delivery,"unknown")
})

test("WebCrypto signer rejects unsupported keys and slots",async()=>{
  const key=await crypto.subtle.generateKey("Ed25519",false,["sign","verify"])
  assert.throws(()=>api.webCryptoSigner(key.publicKey),{code:"Unsupported"})
  await assert.rejects(api.webCryptoSigner(key.privateKey)({algorithm:"ecdsa-secp256k1"},new Uint8Array()),{code:"Unsupported"})
})
