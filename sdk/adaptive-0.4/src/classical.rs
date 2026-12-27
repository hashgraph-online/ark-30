//! The reference account types and subgroup checks with portable secp256k1.
use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};

include!(concat!(env!("OUT_DIR"), "/accounts.rs"));

impl Classical {
    fn ec_key(bytes: &[u8]) -> Result<VerifyingKey> {
        ensure!(
            bytes.len() == 33 && matches!(bytes[0], 2 | 3),
            "expected compressed SEC1 secp256k1 key (33 bytes)"
        );
        VerifyingKey::from_sec1_bytes(bytes).map_err(|_| anyhow!("invalid secp256k1 key"))
    }

    /// Verify an exact transcript and 64-byte compact signature with the enrolled key.
    pub fn verify(self, key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
        ensure!(
            signature.len() == 64,
            "expected a 64-byte account signature"
        );
        match self {
            Self::Ed25519 => Self::ed_key(key)?
                .verify_strict(message, &EdSignature::from_bytes(signature.try_into()?))
                .map_err(|_| anyhow!("invalid Ed25519 signature")),
            Self::Secp256k1 => {
                let signature = Signature::from_slice(signature)
                    .map_err(|_| anyhow!("invalid ECDSA signature encoding"))?;
                // Compare to low-S form, then verify the received bytes unchanged.
                ensure!(
                    signature.normalize_s() == signature,
                    "invalid secp256k1 signature"
                );
                Self::ec_key(key)?
                    .verify_prehash(&Keccak256::digest(message), &signature)
                    .map_err(|_| anyhow!("invalid secp256k1 signature"))
            }
        }
    }
}
