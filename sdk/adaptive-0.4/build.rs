//! Reuse Adaptive/1 without compiling the issuer, CLI or application authority.
//! Whole modules are included by path. Only files mixing public and private
//! operations need selection here.
#[path = "build/source.rs"]
mod source;
use source::{emit, read, section};

fn main() {
    let lib = read("../adaptive-0.3/src/lib.rs");
    // Factor the original PQ check out of authenticated_next. Call the same
    // check when constructing the plan, before a wallet sees a signing prompt.
    // Both call sites have just authenticated the opening via signing_message.
    let pq = "        if let Some(r) = &proof.pq {";
    let advance = "            let head = next";
    let verify = section(&lib, pq, advance).replace("&message,", "message,");
    emit(
        "adaptive.rs",
        &[
            section(&lib, "use anyhow::", pq),
            "verify_pq(proof, &message)?;",
            pq,
            section(&lib, advance, ""),
            "fn verify_pq(proof: &Proof, message: &[u8]) -> Result<()> {",
            &verify,
            "} Ok(()) }",
        ],
    );

    let signing = read("../adaptive-0.3/src/host/signing.rs");
    let slots = "        let anchor = state.anchor();";
    emit(
        "signing.rs",
        &[
            section(&signing, "use super::", slots),
            "crate::verify_pq(&proof, &message).map_err(|_| Error::Rejected)?;",
            section(&signing, slots, ""),
        ],
    );

    let host = read("../adaptive-0.3/src/host/mod.rs");
    emit(
        "errors.rs",
        &[
            section(&host, "/// Machine-actionable", "impl From<StoreError>"),
            section(&host, "/// Host result", ""),
        ],
    );

    let app = read("../adaptive-0.3/src/app/mod.rs");
    emit(
        "codec.rs",
        &[
            section(&app, "/// Fixed-size public", "/// Registered resources"),
            section(&app, "fn encode(", "fn pin("),
        ],
    );

    // Preserve the algorithm IDs, public encodings and Ed25519 validation.
    // The platform-independent ECDSA implementation lives in src/classical.rs.
    let accounts = read("../adaptive-0.3/src/classical.rs");
    emit(
        "accounts.rs",
        &[
            section(&accounts, "use anyhow::", "use secp256k1::"),
            section(&accounts, "use serde::", "    fn ec_key("),
            section(
                &accounts,
                "    /// Validate the exact",
                "    /// Verify the external",
            ),
            "}",
        ],
    );
}
