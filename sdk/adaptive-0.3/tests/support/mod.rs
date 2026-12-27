//! Disposable wallet for protocol tests. Hiero interoperability runs in the compatibility workspace.
use ark30_crypto::random_array;
use ed25519_dalek::Signer;
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use sha3::{Digest, Keccak256};

pub enum Wallet {
    Ed(ed25519_dalek::SigningKey),
    Ec(SecretKey),
}
impl Wallet {
    pub fn generate_ed25519() -> Self {
        Self::Ed(ed25519_dalek::SigningKey::from_bytes(
            &random_array().unwrap(),
        ))
    }

    pub fn generate_ecdsa() -> Self {
        loop {
            if let Ok(key) = SecretKey::from_byte_array(random_array().unwrap()) {
                return Self::Ec(key);
            }
        }
    }

    pub fn public(&self) -> Vec<u8> {
        match self {
            Self::Ed(k) => k.verifying_key().to_bytes().to_vec(),
            Self::Ec(k) => PublicKey::from_secret_key(&Secp256k1::signing_only(), k)
                .serialize()
                .to_vec(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed(k) => k.sign(message).to_bytes().to_vec(),
            Self::Ec(k) => Secp256k1::signing_only()
                .sign_ecdsa(Message::from_digest(Keccak256::digest(message).into()), k)
                .serialize_compact()
                .to_vec(),
        }
    }
}
