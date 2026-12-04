use crate::{
    ArkReceiptV1, Error, bounded_text,
    receipt::{bytes, number},
};
use ark30_codec::Value;
use ark30_core::{ArkPolicy, AuthorizationEnvelope, SignedAuthorization, VerifiedAuthorization};

/// Canonical complete public artifact, including policy and compact receipt.
/// No wallet signing secrets or staged-key salt are present.
#[derive(Clone)]
pub struct AuthorizationArtifact {
    policy: ArkPolicy,
    signed: SignedAuthorization,
    receipt: ArkReceiptV1,
}
impl AuthorizationArtifact {
    /// Bind complete signed bytes and policy to the privately verified token.
    pub fn new(
        policy: ArkPolicy,
        signed: SignedAuthorization,
        verified: &VerifiedAuthorization,
    ) -> Result<Self, Error> {
        if policy.policy_id() != &verified.envelope().policy_id
            || signed.artifact_hash()? != *verified.artifact_hash()
        {
            return Err(Error::BindingMismatch);
        }
        Ok(Self {
            policy,
            signed,
            receipt: ArkReceiptV1::from_verified(verified)?,
        })
    }
    /// Canonical map {version, policy bytes, signed authorization bytes, receipt bytes}.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Ok(ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.policy.encode()?)),
            (3, Value::Bytes(self.signed.encode()?)),
            (4, Value::Bytes(self.receipt.encode()?)),
        ]))?)
    }
    /// Structural untrusted decode; receipt linkage must additionally be checked.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let Value::Map(fields) = ark30_codec::decode(data)? else {
            return Err(Error::InvalidFormat);
        };
        if fields.len() != 4
            || fields
                .iter()
                .enumerate()
                .any(|(i, (key, _))| *key != i as u64 + 1)
            || number(&fields[0].1)? != 1
        {
            return Err(Error::InvalidFormat);
        }
        Ok(Self {
            policy: ArkPolicy::decode(bytes(&fields[1].1)?)?,
            signed: SignedAuthorization::decode(bytes(&fields[2].1)?)?,
            receipt: ArkReceiptV1::decode(bytes(&fields[3].1)?)?,
        })
    }
    /// Structurally decoded policy; trust still comes from the application.
    pub fn policy(&self) -> &ArkPolicy {
        &self.policy
    }
    /// Signed object for full pure verification under the trusted policy.
    pub fn signed(&self) -> &SignedAuthorization {
        &self.signed
    }
    /// Exact compact authorization receipt.
    pub fn receipt(&self) -> &ArkReceiptV1 {
        &self.receipt
    }
    /// Check public policy, algorithm, commitment and receipt links without
    /// checking signatures, freshness or policy trust. This is NOT authorization.
    pub fn validate_links(&self) -> Result<(), Error> {
        let env = AuthorizationEnvelope::decode(&self.signed.envelope_bytes)?;
        let manifest = self.policy.manifest();
        let algorithms = manifest.profile.algorithms();
        if self.policy.policy_id() != &env.policy_id
            || manifest.domain != env.domain
            || manifest.network_id != env.network_id
            || manifest.identity_id != env.identity_id
            || !manifest.allowed_purposes.contains(&env.purpose)
            || i128::from(env.expires_at) - i128::from(env.issued_at)
                > i128::from(manifest.max_lifetime_secs)
            || env.mandatory_algorithms != algorithms
            || !self
                .signed
                .public_keys
                .entries
                .iter()
                .map(|e| e.algorithm)
                .eq(algorithms.iter().copied())
            || !self
                .signed
                .signatures
                .entries
                .iter()
                .map(|e| e.algorithm)
                .eq(algorithms.iter().copied())
            || ark30_core::commitment_v1(
                &self.signed.public_keys,
                &self.signed.commitment_salt,
                env.key_epoch,
                &env.policy_id,
            )? != env.current_key_commitment
            || self.receipt
                != ArkReceiptV1::from_parts(
                    &env,
                    &ark30_crypto::hash_parts(&[&self.signed.signatures.encode()?]),
                )?
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }
    /// Create a verified-only reference with the complete artifact's content hash.
    pub fn reference(
        &self,
        verified: &VerifiedAuthorization,
        locator: &str,
    ) -> Result<ArtifactReference, Error> {
        bounded_text(locator, 512)?;
        self.check(verified)?;
        Ok(ArtifactReference {
            hash: ark30_crypto::hash_parts(&[&self.encode()?]),
            signed_hash: *verified.artifact_hash(),
            locator: locator.into(),
        })
    }
    fn check(&self, verified: &VerifiedAuthorization) -> Result<(), Error> {
        self.validate_links()?;
        if self.policy.policy_id() != &verified.envelope().policy_id
            || self.signed.artifact_hash()? != *verified.artifact_hash()
            || self.receipt != ArkReceiptV1::from_verified(verified)?
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }
}

/// Privately constructed content-addressed reference tied to a verified token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArtifactReference {
    hash: [u8; 64],
    signed_hash: [u8; 64],
    locator: String,
}
impl ArtifactReference {
    /// SHA3-512 of the complete canonical artifact, not just its signed subobject.
    pub fn hash(&self) -> &[u8; 64] {
        &self.hash
    }
    /// Exact signed-subobject hash in the verified token.
    pub fn signed_hash(&self) -> &[u8; 64] {
        &self.signed_hash
    }
    /// Bounded retrieval location; trust comes from hashes, not the location.
    pub fn locator(&self) -> &str {
        &self.locator
    }
    /// Verify independently fetched bytes and every receipt/policy/object linkage.
    pub fn verify_bytes(&self, verified: &VerifiedAuthorization, data: &[u8]) -> Result<(), Error> {
        if data.len() > ark30_codec::MAX_INPUT {
            return Err(Error::Limit);
        }
        if &ark30_crypto::hash_parts(&[data]) != self.hash()
            || verified.artifact_hash() != self.signed_hash()
        {
            return Err(Error::BindingMismatch);
        }
        AuthorizationArtifact::decode(data)?.check(verified)
    }
}
