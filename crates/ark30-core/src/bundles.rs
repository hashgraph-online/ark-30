use crate::{AlgorithmId, AuthorizationEnvelope, Error, KEY_DOMAIN, blob, fixed, unsigned};
use ark30_codec::Value;
use ark30_crypto::hash_parts;

/// Public component of a single registered signing algorithm.
#[derive(Clone, Eq, PartialEq)]
pub struct PublicKeyEntry {
    /// Explicit algorithm ID.
    pub algorithm: AlgorithmId,
    /// Public, not secret, bytes.
    pub public_key: Vec<u8>,
}

/// Canonical, sorted, duplicate-free revealed public key bundle.
#[derive(Clone, Eq, PartialEq)]
pub struct PublicKeyBundle {
    /// Ordered public components.
    pub entries: Vec<PublicKeyEntry>,
}
impl PublicKeyBundle {
    /// Validate exact primitive lengths and order.
    pub fn validate(&self) -> Result<(), Error> {
        validate_ids(self.entries.iter().map(|e| e.algorithm))?;
        if self
            .entries
            .iter()
            .any(|e| e.public_key.len() != e.algorithm.public_key_len())
        {
            return Err(Error::InvalidSchema);
        }
        Ok(())
    }
    /// Deterministic PublicKeyBundleV1 encoding (assumption A13).
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let entries = self
            .entries
            .iter()
            .map(|e| {
                Value::Array(vec![
                    Value::Unsigned(u64::from(e.algorithm.wire_id())),
                    Value::Bytes(e.public_key.clone()),
                ])
            })
            .collect();
        Ok(ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Array(entries)),
        ]))?)
    }
    /// Bounded strict deterministic decoder.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let entries = decode_entries(bytes)?;
        let result = Self {
            entries: entries
                .into_iter()
                .map(|(algorithm, public_key)| PublicKeyEntry {
                    algorithm,
                    public_key,
                })
                .collect(),
        };
        result.validate()?;
        Ok(result)
    }
}

/// A pure signature for one exact mandatory algorithm.
#[derive(Clone, Eq, PartialEq)]
pub struct SignatureEntry {
    /// Registered algorithm ID.
    pub algorithm: AlgorithmId,
    /// Primitive signature bytes.
    pub signature: Vec<u8>,
}

/// Ordered exact signature bundle without duplicated keys or salts.
#[derive(Clone, Eq, PartialEq)]
pub struct SignatureBundle {
    /// Ordered signature entries.
    pub entries: Vec<SignatureEntry>,
}
impl SignatureBundle {
    /// Validate exact primitive lengths and order.
    pub fn validate(&self) -> Result<(), Error> {
        validate_ids(self.entries.iter().map(|e| e.algorithm))?;
        if self
            .entries
            .iter()
            .any(|e| e.signature.len() != e.algorithm.signature_len())
        {
            return Err(Error::InvalidSchema);
        }
        Ok(())
    }
    /// Deterministic SignatureBundleV1 encoding (assumption A13).
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let entries = self
            .entries
            .iter()
            .map(|e| {
                Value::Array(vec![
                    Value::Unsigned(u64::from(e.algorithm.wire_id())),
                    Value::Bytes(e.signature.clone()),
                ])
            })
            .collect();
        Ok(ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Array(entries)),
        ]))?)
    }
    /// Bounded strict deterministic decoder.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let entries = decode_entries(bytes)?;
        let result = Self {
            entries: entries
                .into_iter()
                .map(|(algorithm, signature)| SignatureEntry {
                    algorithm,
                    signature,
                })
                .collect(),
        };
        result.validate()?;
        Ok(result)
    }
}

/// Untrusted signed authorization; decoding does not make it verified.
#[derive(Clone, Eq, PartialEq)]
pub struct SignedAuthorization {
    /// Original canonical envelope bytes are preserved exactly.
    pub envelope_bytes: Vec<u8>,
    /// Revealed current public key bundle.
    pub public_keys: PublicKeyBundle,
    /// Single common salt opening the whole bundle commitment.
    pub commitment_salt: [u8; 32],
    /// Mandatory signatures in numeric registry order.
    pub signatures: SignatureBundle,
}
impl SignedAuthorization {
    /// Encode the complete deterministic authorization object.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        AuthorizationEnvelope::decode(&self.envelope_bytes)?;
        Ok(ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.envelope_bytes.clone())),
            (3, Value::Bytes(self.public_keys.encode()?)),
            (4, Value::Bytes(self.commitment_salt.to_vec())),
            (5, Value::Bytes(self.signatures.encode()?)),
        ]))?)
    }
    /// Decode an untrusted complete authorization, checking structure only.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let Value::Map(fields) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidSchema);
        };
        if fields.len() != 5
            || fields
                .iter()
                .enumerate()
                .any(|(i, (k, _))| *k != i as u64 + 1)
            || unsigned(&fields[0].1)? != 1
        {
            return Err(Error::InvalidSchema);
        }
        let envelope_bytes = blob(&fields[1].1)?;
        AuthorizationEnvelope::decode(&envelope_bytes)?;
        let result = Self {
            envelope_bytes,
            public_keys: PublicKeyBundle::decode(&blob(&fields[2].1)?)?,
            commitment_salt: fixed(&fields[3].1)?,
            signatures: SignatureBundle::decode(&blob(&fields[4].1)?)?,
        };
        if result.encode()?.as_slice() != bytes {
            return Err(Error::Codec(ark30_codec::Error::NonCanonical));
        }
        Ok(result)
    }
    /// Stable prepared-action ID independent of randomized signature bytes.
    pub fn authorization_id(&self) -> Result<[u8; 64], Error> {
        AuthorizationEnvelope::decode(&self.envelope_bytes)?.authorization_id()
    }
    /// Full content address, including signatures and commitment opening salt.
    pub fn artifact_hash(&self) -> Result<[u8; 64], Error> {
        Ok(hash_parts(&[&self.encode()?]))
    }
}

/// Exact SHA3-512 key commitment preimage required by the PRD.
pub fn commitment_v1(
    bundle: &PublicKeyBundle,
    salt: &[u8; 32],
    epoch: u64,
    policy_id: &[u8; 64],
) -> Result<[u8; 64], Error> {
    Ok(hash_parts(&[
        KEY_DOMAIN,
        &bundle.encode()?,
        salt,
        &epoch.to_be_bytes(),
        policy_id,
    ]))
}

fn validate_ids(ids: impl Iterator<Item = AlgorithmId>) -> Result<(), Error> {
    let ids = ids.collect::<Vec<_>>();
    if ids.is_empty() || ids.len() > 4 || ids.windows(2).any(|p| p[0].wire_id() >= p[1].wire_id()) {
        return Err(Error::AlgorithmSet);
    }
    Ok(())
}
fn decode_entries(bytes: &[u8]) -> Result<Vec<(AlgorithmId, Vec<u8>)>, Error> {
    let Value::Map(fields) = ark30_codec::decode(bytes)? else {
        return Err(Error::InvalidSchema);
    };
    if fields.len() != 2 || fields[0].0 != 1 || fields[1].0 != 2 || unsigned(&fields[0].1)? != 1 {
        return Err(Error::InvalidSchema);
    }
    let Value::Array(entries) = &fields[1].1 else {
        return Err(Error::InvalidSchema);
    };
    if entries.is_empty() || entries.len() > 4 {
        return Err(Error::AlgorithmSet);
    }
    entries
        .iter()
        .map(|entry| {
            let Value::Array(pair) = entry else {
                return Err(Error::InvalidSchema);
            };
            if pair.len() != 2 {
                return Err(Error::InvalidSchema);
            }
            Ok((
                AlgorithmId::from_wire(unsigned(&pair[0])?)?,
                blob(&pair[1])?,
            ))
        })
        .collect()
}
