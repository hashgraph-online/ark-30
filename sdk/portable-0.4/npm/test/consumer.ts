import {
  type ExpectedAction, type ProofInput, type ReviewInput, type ReceiptInput,
  type HistoricalApproval, type ReviewedAction, type Signer,
  initialize, verifyReceipt, verifyProof, reviewAction, signReviewed, webCryptoSigner
} from "@hashgraphonline/ark30"
declare const proof: ProofInput
declare const review: ReviewInput
declare const receipt: ReceiptInput
declare const key: CryptoKey
await initialize()
const historical: HistoricalApproval = await verifyReceipt(receipt)
const delivery: "unknown" = historical.delivery
const committed: false = (await verifyProof(proof)).committed
const display: ReviewedAction = await reviewAction(review)
const sign: Signer = webCryptoSigner(key)
const result: string = await signReviewed(display, {confirm: async () => false,sign})
// @ts-expect-error historical verification requires separately trusted inputs
await verifyReceipt({ evidence: new Uint8Array() })
// @ts-expect-error raw evidence cannot be signed as a reviewed action
await signReviewed(historical, {confirm: () => true,sign})
// @ts-expect-error mandatory confirmation
await signReviewed(display, {sign})
// @ts-expect-error revision must remain a canonical decimal string
const terms: ExpectedAction = {...review.expected,revision: 9007199254740993}
// @ts-expect-error a historical approval never confirms delivery
const confirmed: "delivered" = delivery
void [result,committed,terms,confirmed]
