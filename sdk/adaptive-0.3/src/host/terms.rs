//! Shared identifiers and original invoice v1 application encoding.
use super::{Error, Result};
use crate::Profile;
use serde::{Deserialize, Serialize};

pub(crate) fn label(s: &str) -> Result<()> {
    if !(1..=64).contains(&s.len())
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return Err(Error::Rejected);
    }
    Ok(())
}

/// Authoritative application fields. Revision and money are positive integers.
/// IDs are case-sensitive ASCII. Currency is three uppercase ASCII letters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invoice {
    /// Authenticated application tenant.
    pub tenant: String,
    /// Invoice ID from the books.
    pub invoice: String,
    /// Immutable version of the invoice.
    pub revision: u64,
    /// Beneficiary from the books.
    pub beneficiary: String,
    /// Application-approved three-letter currency.
    pub currency: String,
    /// Already converted minor units. This implementation never rounds.
    pub amount_minor: u64,
    /// One stable business ID across retries and policy changes.
    pub effect: String,
    /// Exact business floor. The verifier requires this profile.
    pub profile: Profile,
}

impl Invoice {
    /// The bytes shown to a wallet and independently derived by the executor.
    /// The exact profile is separately signed in the Adaptive envelope.
    pub fn action(&self, request: &str) -> Result<Vec<u8>> {
        if self.revision == 0
            || self.amount_minor == 0
            || self.currency.len() != 3
            || !self.currency.bytes().all(|b| b.is_ascii_uppercase())
        {
            return Err(Error::Rejected);
        }
        let mut bytes = b"HOL-ARK-30/INVOICE/v1\0".to_vec();
        fn field(out: &mut Vec<u8>, s: &str) -> Result<()> {
            label(s)?;
            out.push(s.len() as u8);
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        field(&mut bytes, &self.tenant)?;
        field(&mut bytes, &self.invoice)?;
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        field(&mut bytes, &self.beneficiary)?;
        bytes.extend_from_slice(self.currency.as_bytes());
        bytes.extend_from_slice(&self.amount_minor.to_be_bytes());
        field(&mut bytes, &self.effect)?;
        field(&mut bytes, request)?;
        Ok(bytes)
    }
}
