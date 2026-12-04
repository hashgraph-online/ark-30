use crate::{
    ArkPolicy, Error, IdentityState, Profile, SignedAuthorization, VerificationContext,
    VerificationError, VerifiedAuthorization, blob, fixed, unsigned, verify_authorization,
};
use ark30_codec::Value;
use ark30_crypto::SignatureVerifier;

/// Root-signed registration operation binding an immutable operational policy
/// to its first hidden key commitment (SPEC-ASSUMPTIONS.md, A15).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyRegistration {
    /// Canonical Standard or Protected manifest.
    pub policy: ArkPolicy,
    /// Initial operational commitment, at epoch/sequence/recovery zero.
    pub initial_commitment: [u8; 64],
}
impl PolicyRegistration {
    /// Canonical registration operation bytes to place in a Root envelope.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.policy.manifest().profile == Profile::Root || self.initial_commitment == [0; 64] {
            return Err(Error::InvalidSchema);
        }
        Ok(ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.policy.encode()?)),
            (3, Value::Bytes(self.initial_commitment.to_vec())),
        ]))?)
    }
    /// Decode untrusted operation data; this does not establish root trust.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let Value::Map(fields) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidSchema);
        };
        if fields.len() != 3
            || fields
                .iter()
                .enumerate()
                .any(|(i, (k, _))| *k != i as u64 + 1)
            || unsigned(&fields[0].1)? != 1
        {
            return Err(Error::InvalidSchema);
        }
        let result = Self {
            policy: ArkPolicy::decode(&blob(&fields[1].1)?)?,
            initial_commitment: fixed(&fields[2].1)?,
        };
        if result.encode()?.as_slice() != bytes {
            return Err(Error::Codec(ark30_codec::Error::NonCanonical));
        }
        Ok(result)
    }
}

/// Operational policy and initial state established by a verified Root action.
/// Creation is private to the root registration verifier. Persist/activate only
/// after authoritative confirmation of the attached root authorization.
#[derive(Clone, Debug)]
pub struct RegisteredPolicy {
    policy: ArkPolicy,
    initial_state: IdentityState,
    root_authorization: VerifiedAuthorization,
}
impl RegisteredPolicy {
    /// Validated immutable operational policy.
    pub fn policy(&self) -> &ArkPolicy {
        &self.policy
    }
    /// Verified initial epoch/sequence/recovery and commitment.
    pub fn initial_state(&self) -> &IdentityState {
        &self.initial_state
    }
    /// Root transition that must be anchored before activating this policy.
    pub fn root_authorization(&self) -> &VerifiedAuthorization {
        &self.root_authorization
    }
}

/// Establish operational policy trust by verifying every Root signature,
/// the current pinned root state, and the exact registration semantics.
pub fn verify_policy_registration(
    crypto: &dyn SignatureVerifier,
    root_policy: &ArkPolicy,
    root_state: &IdentityState,
    signed: &SignedAuthorization,
    now: i64,
) -> Result<RegisteredPolicy, VerificationError> {
    if root_policy.manifest().profile != Profile::Root {
        return Err(VerificationError::BindingMismatch);
    }
    let root_authorization = verify_authorization(
        crypto,
        root_policy,
        root_state,
        signed,
        VerificationContext::new(now, "register-policy"),
    )?;
    let operation = PolicyRegistration::decode(&root_authorization.envelope().operation)?;
    let manifest = operation.policy.manifest();
    let root = root_policy.manifest();
    if manifest.root_authority != root_state.current_commitment
        || manifest.identity_id != root.identity_id
        || manifest.domain != root.domain
        || manifest.network_id != root.network_id
    {
        return Err(VerificationError::BindingMismatch);
    }
    let initial_state = IdentityState {
        identity_id: manifest.identity_id.clone(),
        policy_id: *operation.policy.policy_id(),
        current_epoch: 0,
        next_sequence: 0,
        current_commitment: operation.initial_commitment,
        recovery_epoch: 0,
    };
    Ok(RegisteredPolicy {
        policy: operation.policy,
        initial_state,
        root_authorization,
    })
}
