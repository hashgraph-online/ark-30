//! Compile the original registry, hash and verifier. No custody, signing, key
//! generation or randomness implementation is included in the target crate.
#[path = "../build/source.rs"]
mod source;
use source::{emit, read, section};

fn main() {
    let registry = read("../../../crates/ark30-crypto/src/lib.rs");
    let provider = read("../../../crates/ark30-crypto/src/rustcrypto.rs");
    emit(
        "public.rs",
        &[
            section(&registry, "use sha3::", "/// Non-Debug opaque custody"),
            section(
                &registry,
                "/// Stateless verification",
                "/// Provider boundary",
            ),
            section(&registry, "/// SHA3-512", "/// Fallible direct OS entropy"),
            section(&provider, "const MAX_MESSAGE:", "struct StoredKey"),
            section(
                &provider,
                "impl SignatureVerifier for RustCryptoProvider",
                "// The pinned SLH keygen",
            ),
        ],
    );
}
