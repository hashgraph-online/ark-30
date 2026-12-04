use crate::{ArkPolicy, Error, blob, text, unsigned};
use ark30_codec::Value;
use std::collections::BTreeSet;

/// One named signer and its exact immutable per-signer ARK policy.
/// The three primitive profiles retain their mandatory algorithm sets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerPolicy {
    /// Unique bounded signer name, sorted lexicographically in the descriptor.
    pub signer_id: String,
    /// Exact policy for this member, with its own identity/root linkage.
    pub policy: ArkPolicy,
}

/// Immutable policy-level multiple-signer representation for the deferred Vault
/// profile. This type describes a threshold but does not execute a quorum, decide
/// governance, or mint VerifiedAuthorization. Trust requires an application-selected
/// descriptor/root process; decoding it never authorizes member registration.
/// Existing single-signer manifest bytes and identifiers are unchanged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultipleSignerPolicy {
    required_signers: u16,
    signers: Vec<SignerPolicy>,
    policy_id: [u8; 64],
}
impl MultipleSignerPolicy {
    /// Validate 2..=16 named distinct policies in one domain/network, a threshold
    /// in 1..=member count, and at least one shared allowed purpose. Caller orders
    /// names explicitly; no silent sorting or duplicate policy votes.
    pub fn new(required_signers: u16, signers: Vec<SignerPolicy>) -> Result<Self, Error> {
        if !(2..=16).contains(&signers.len())
            || required_signers == 0
            || usize::from(required_signers) > signers.len()
        {
            return Err(Error::Limit);
        }
        let first = signers[0].policy.manifest();
        let mut policies = BTreeSet::new();
        for signer in &signers {
            if signer.signer_id.is_empty() || signer.signer_id.len() > 128 {
                return Err(Error::Limit);
            }
            if signer.signer_id.chars().any(char::is_control)
                || signer.policy.manifest().domain != first.domain
                || signer.policy.manifest().network_id != first.network_id
                || !policies.insert(*signer.policy.policy_id())
            {
                return Err(Error::InvalidSchema);
            }
        }
        if signers
            .windows(2)
            .any(|pair| pair[0].signer_id >= pair[1].signer_id)
            || !first.allowed_purposes.iter().any(|purpose| {
                signers
                    .iter()
                    .all(|signer| signer.policy.manifest().allowed_purposes.contains(purpose))
            })
        {
            return Err(Error::InvalidSchema);
        }
        let bytes = encode(required_signers, &signers)?;
        Ok(Self {
            required_signers,
            signers,
            policy_id: ark30_crypto::hash_parts(&[&bytes]),
        })
    }
    /// Metadata threshold; no quorum execution is implied.
    pub fn required_signers(&self) -> u16 {
        self.required_signers
    }
    /// Ordered named immutable member policies.
    pub fn signers(&self) -> &[SignerPolicy] {
        &self.signers
    }
    /// SHA3-512 of this composite descriptor's canonical bytes.
    pub fn policy_id(&self) -> &[u8; 64] {
        &self.policy_id
    }
    /// Canonical descriptor {1:version, 2:threshold, 3:[[name, policy_bytes], ...]}.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(self.required_signers, &self.signers)
    }
    /// Decode untrusted metadata with exact schema and all constructor bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let Value::Map(fields) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidSchema);
        };
        if fields.len() != 3
            || fields
                .iter()
                .enumerate()
                .any(|(index, (key, _))| *key != index as u64 + 1)
            || unsigned(&fields[0].1)? != 1
        {
            return Err(Error::InvalidSchema);
        }
        let required = u16::try_from(unsigned(&fields[1].1)?).map_err(|_| Error::Limit)?;
        let Value::Array(entries) = &fields[2].1 else {
            return Err(Error::InvalidSchema);
        };
        if !(2..=16).contains(&entries.len()) {
            return Err(Error::Limit);
        }
        let signers = entries
            .iter()
            .map(|entry| {
                let Value::Array(pair) = entry else {
                    return Err(Error::InvalidSchema);
                };
                if pair.len() != 2 {
                    return Err(Error::InvalidSchema);
                }
                Ok(SignerPolicy {
                    signer_id: text(&pair[0])?,
                    policy: ArkPolicy::decode(&blob(&pair[1])?)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let policy = Self::new(required, signers)?;
        if policy.encode()?.as_slice() != bytes {
            return Err(Error::Codec(ark30_codec::Error::NonCanonical));
        }
        Ok(policy)
    }
}
fn encode(required: u16, signers: &[SignerPolicy]) -> Result<Vec<u8>, Error> {
    let entries = signers
        .iter()
        .map(|signer| {
            Ok(Value::Array(vec![
                Value::Text(signer.signer_id.clone()),
                Value::Bytes(signer.policy.encode()?),
            ]))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(ark30_codec::encode(&Value::Map(vec![
        (1, Value::Unsigned(1)),
        (2, Value::Unsigned(u64::from(required))),
        (3, Value::Array(entries)),
    ]))?)
}
