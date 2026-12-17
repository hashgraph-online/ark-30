//! Account signature encodings compatible with Hiero's raw message signer.
use anyhow::{Result, anyhow, ensure};
use curve25519_dalek::traits::IsIdentity;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdKey};
use secp256k1::{Message, PublicKey as EcKey, Secp256k1, ecdsa::Signature as EcSignature};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

/// The account algorithm is pinned at enrollment.
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Classical {
    /// Pure Ed25519 over the exact transcript.
    #[serde(rename = "ed25519")]
    #[cfg_attr(feature = "cli", value(name = "ed25519"))]
    Ed25519,
    /// secp256k1 over Keccak-256, compact low-S signatures.
    #[serde(rename = "ecdsa-secp256k1")]
    #[cfg_attr(feature = "cli", value(name = "ecdsa-secp256k1"))]
    Secp256k1,
}

impl Classical {
    /// The other supported classical key type.
    pub fn other(self) -> Self {
        match self {
            Self::Ed25519 => Self::Secp256k1,
            Self::Secp256k1 => Self::Ed25519,
        }
    }
    /// Adaptive-wire identifiers. Both precede the existing PQ identifiers.
    pub fn id(self) -> u16 {
        match self {
            Self::Ed25519 => 1,
            Self::Secp256k1 => 2,
        }
    }

    fn ed_key(bytes: &[u8]) -> Result<EdKey> {
        let key =
            EdKey::from_bytes(bytes.try_into()?).map_err(|_| anyhow!("invalid Ed25519 key"))?;
        let point = key.to_edwards();
        ensure!(
            !point.is_identity() && point.is_torsion_free() && point.compress().as_bytes() == bytes,
            "invalid subgroup or noncanonical Ed25519 key"
        );
        Ok(key)
    }

    fn ec_key(bytes: &[u8]) -> Result<EcKey> {
        ensure!(
            bytes.len() == 33,
            "expected compressed SEC1 secp256k1 key (33 bytes)"
        );
        EcKey::from_byte_array_compressed(bytes.try_into()?)
            .map_err(|_| anyhow!("invalid secp256k1 key"))
    }

    /// Validate the exact public encoding before installing an account pin.
    pub fn validate_key(self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Ed25519 => {
                Self::ed_key(bytes)?;
            }
            Self::Secp256k1 => {
                Self::ec_key(bytes)?;
            }
        }
        Ok(())
    }

    /// Verify the external signature using only its enrolled public key.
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
                let signature = EcSignature::from_compact(signature)
                    .map_err(|_| anyhow!("invalid ECDSA signature encoding"))?;
                // libsecp256k1 verification accepts only low-S compact signatures.
                Secp256k1::verification_only()
                    .verify_ecdsa(
                        Message::from_digest(Keccak256::digest(message).into()),
                        &signature,
                        &Self::ec_key(key)?,
                    )
                    .map_err(|_| anyhow!("invalid secp256k1 signature"))
            }
        }
    }
}
