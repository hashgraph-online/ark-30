use crate::{Error, Profile, fixed, text, unsigned};
use ark30_codec::Value;
use ark30_crypto::hash_parts;

/// Provisional immutable policy manifest (SPEC-ASSUMPTIONS.md, A14).
/// A caller must establish trust through a root registration or an explicit
/// out-of-band bootstrap. Merely decoding a manifest does not establish trust.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyManifest {
    /// One of the three declared algorithm profiles.
    pub profile: Profile,
    /// Exact application domain.
    pub domain: String,
    /// Exact network namespace.
    pub network_id: String,
    /// Exact UTF-8 identity.
    pub identity_id: String,
    /// Nonempty lexicographically sorted unique allowed purposes.
    pub allowed_purposes: Vec<String>,
    /// Pinned root authority commitment; all zero only for root bootstrap.
    pub root_authority: [u8; 64],
    /// Maximum signed validity duration in seconds (1..=86400).
    pub max_lifetime_secs: u64,
}

/// Validated immutable policy with a cached canonical identifier.
/// It is trusted only because the application explicitly supplies it as policy,
/// never because an untrusted authorization claims the same algorithm list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArkPolicy {
    manifest: PolicyManifest,
    policy_id: [u8; 64],
}
impl ArkPolicy {
    /// Validate a manifest and calculate SHA3-512 over its canonical bytes.
    pub fn new(manifest: PolicyManifest) -> Result<Self, Error> {
        validate(&manifest)?;
        let bytes = encode_manifest(&manifest)?;
        Ok(Self {
            manifest,
            policy_id: hash_parts(&[&bytes]),
        })
    }
    /// Immutable policy fields.
    pub fn manifest(&self) -> &PolicyManifest {
        &self.manifest
    }
    /// Canonical-policy SHA3-512 identifier.
    pub fn policy_id(&self) -> &[u8; 64] {
        &self.policy_id
    }
    /// Encode the canonical manifest.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode_manifest(&self.manifest)
    }
    /// Decode a structurally valid manifest; the caller must establish trust.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let Value::Map(fields) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidSchema);
        };
        if fields.len() != 8
            || fields
                .iter()
                .enumerate()
                .any(|(i, (k, _))| *k != i as u64 + 1)
            || unsigned(&fields[0].1)? != 1
        {
            return Err(Error::InvalidSchema);
        }
        let profile = match unsigned(&fields[1].1)? {
            1 => Profile::Standard,
            2 => Profile::Protected,
            3 => Profile::Root,
            _ => return Err(Error::InvalidSchema),
        };
        let Value::Array(purposes) = &fields[5].1 else {
            return Err(Error::InvalidSchema);
        };
        let policy = Self::new(PolicyManifest {
            profile,
            domain: text(&fields[2].1)?,
            network_id: text(&fields[3].1)?,
            identity_id: text(&fields[4].1)?,
            allowed_purposes: purposes.iter().map(text).collect::<Result<Vec<_>, _>>()?,
            root_authority: fixed(&fields[6].1)?,
            max_lifetime_secs: unsigned(&fields[7].1)?,
        })?;
        if policy.encode()?.as_slice() != bytes {
            return Err(Error::Codec(ark30_codec::Error::NonCanonical));
        }
        Ok(policy)
    }
}
fn validate(manifest: &PolicyManifest) -> Result<(), Error> {
    if manifest.domain.is_empty()
        || manifest.network_id.is_empty()
        || manifest.identity_id.is_empty()
        || manifest.allowed_purposes.iter().any(String::is_empty)
    {
        return Err(Error::EmptyBinding);
    }
    if manifest.domain.len() > 128
        || manifest.network_id.len() > 128
        || manifest.identity_id.len() > 256
        || manifest.allowed_purposes.is_empty()
        || manifest.allowed_purposes.len() > 16
        || manifest.allowed_purposes.iter().any(|s| s.len() > 128)
        || !(1..=86400).contains(&manifest.max_lifetime_secs)
    {
        return Err(Error::Limit);
    }
    if manifest.allowed_purposes.windows(2).any(|p| p[0] >= p[1]) {
        return Err(Error::InvalidSchema);
    }
    if manifest.profile != Profile::Root && manifest.root_authority == [0; 64] {
        return Err(Error::InvalidSchema);
    }
    Ok(())
}
fn encode_manifest(manifest: &PolicyManifest) -> Result<Vec<u8>, Error> {
    let profile = match manifest.profile {
        Profile::Standard => 1,
        Profile::Protected => 2,
        Profile::Root => 3,
    };
    Ok(ark30_codec::encode(&Value::Map(vec![
        (1, Value::Unsigned(1)),
        (2, Value::Unsigned(profile)),
        (3, Value::Text(manifest.domain.clone())),
        (4, Value::Text(manifest.network_id.clone())),
        (5, Value::Text(manifest.identity_id.clone())),
        (
            6,
            Value::Array(
                manifest
                    .allowed_purposes
                    .iter()
                    .cloned()
                    .map(Value::Text)
                    .collect(),
            ),
        ),
        (7, Value::Bytes(manifest.root_authority.to_vec())),
        (8, Value::Unsigned(manifest.max_lifetime_secs)),
    ]))?)
}
