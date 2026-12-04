//! Experimental alpha governance; this wire is not a standardized ARK protocol.
//!
//! An externally pinned Root authenticates genesis. Each later policy update
//! names the exact previous policy and operational checkpoint. Root signatures
//! authorize suite changes and Root rotation; a distinct precommitted recovery
//! authority can replace Root after incrementing the independent recovery epoch.
//! Persistence must atomically record accepted updates/actions and their business
//! effects. Replaying a locally rolled-back journal is not rollback protection.

use crate::{AlgorithmId, Error, PublicKeyBundle, SignatureBundle, blob, fixed, unsigned, v2};
use ark30_codec::Value;
use ark30_crypto::{SignatureVerifier, hash_parts};

/// Explicit experimental wire identifier, distinct from v1 and v2 authorization.
pub const PROTOCOL: &str = "ARK-30/ALPHA-POLICY/1";
/// Pure signature domain for policy transitions, including checkpoint bindings.
pub const POLICY_DOMAIN: &[u8] = b"HOL-ARK-30/ALPHA-POLICY/v1";

/// Operational algorithm state. Retirement is monotonic across accepted policies.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AlgorithmStatus {
    /// May appear in an explicitly required operational suite.
    Allowed,
    /// Still verified when explicitly required, but marked for migration.
    Deprecated,
    /// Cannot appear in an operational suite; cannot later be reenabled.
    Disabled,
}
impl AlgorithmStatus {
    fn wire_id(self) -> u64 {
        match self {
            Self::Allowed => 0,
            Self::Deprecated => 1,
            Self::Disabled => 2,
        }
    }
    fn from_wire(value: u64) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::Allowed),
            1 => Ok(Self::Deprecated),
            2 => Ok(Self::Disabled),
            _ => Err(Error::InvalidSchema),
        }
    }
}

/// Root-governed emergency operating posture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatingMode {
    /// Operational authorizations may execute under the exact policy suite.
    Normal,
    /// Operations require the policy's two-family suite; hosts may add review.
    Guarded,
    /// Operational actions are frozen; Root/recovery governance remains possible.
    Bunker,
    /// Operational actions are frozen while a replacement suite is installed.
    CriticalMigration,
    /// Operational actions are frozen while authority recovery is performed.
    Recovery,
}
impl OperatingMode {
    /// Whether this mode permits operational verification.
    pub const fn permits_authorization(self) -> bool {
        matches!(self, Self::Normal | Self::Guarded)
    }
    /// Stable human-readable mode name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Guarded => "Guarded",
            Self::Bunker => "Bunker",
            Self::CriticalMigration => "CriticalMigration",
            Self::Recovery => "Recovery",
        }
    }
    fn wire_id(self) -> u64 {
        match self {
            Self::Normal => 0,
            Self::Guarded => 1,
            Self::Bunker => 2,
            Self::CriticalMigration => 3,
            Self::Recovery => 4,
        }
    }
    fn from_wire(value: u64) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::Normal),
            1 => Ok(Self::Guarded),
            2 => Ok(Self::Bunker),
            3 => Ok(Self::CriticalMigration),
            4 => Ok(Self::Recovery),
            _ => Err(Error::InvalidSchema),
        }
    }
}

/// Canonical policy configuration. The policy hash excludes the checkpoint so
/// the operational commitment can itself bind that hash without a hash cycle.
#[derive(Clone, Eq, PartialEq)]
pub struct PolicyManifest {
    /// Stable application domain; cannot change during this identity's lifecycle.
    pub domain: String,
    /// Stable network namespace.
    pub network: String,
    /// Stable application purpose.
    pub purpose: String,
    /// Stable opaque identity bytes.
    pub identity: Vec<u8>,
    /// Genesis is one; every accepted update increments by exactly one.
    pub policy_version: u64,
    /// Zero for genesis, otherwise the exact current manifest identifier.
    pub previous_policy_id: [u8; 64],
    /// Named default profile; its standard definition is never reinterpreted.
    pub operational_profile: v2::Profile,
    /// Explicit Root-pinned suite, including a custom suite after retirement.
    /// A difference from the named profile is an explicit governed override.
    pub required_algorithms: Vec<AlgorithmId>,
    /// Complete sorted registry of operational algorithm statuses.
    pub algorithm_status: Vec<(AlgorithmId, AlgorithmStatus)>,
    /// Signed emergency posture.
    pub mode: OperatingMode,
    /// Root signing keys, always the exact v2 Root profile in this alpha wire.
    pub root_public_keys: PublicKeyBundle,
    /// Optional independently generated recovery authority, also exact v2 Root.
    pub recovery_public_keys: Option<PublicKeyBundle>,
    /// Optional exact DeRec metadata pin; helper hints confer no authority.
    pub recovery_binding: Option<v2::RecoveryBinding>,
}

/// Registry order is explicit so omission cannot silently make an algorithm allowed.
pub const ALGORITHMS: &[AlgorithmId] = &[
    AlgorithmId::MlDsa65,
    AlgorithmId::MlDsa87,
    AlgorithmId::SlhDsaShake192s,
    AlgorithmId::SlhDsaShake256s,
    AlgorithmId::SlhDsaSha2192s,
    AlgorithmId::SlhDsaSha2256s,
];

impl PolicyManifest {
    /// Complete initial operational algorithm registry.
    pub fn all_allowed() -> Vec<(AlgorithmId, AlgorithmStatus)> {
        ALGORITHMS
            .iter()
            .map(|algorithm| (*algorithm, AlgorithmStatus::Allowed))
            .collect()
    }

    /// Structural checks alone confer no policy authority.
    pub fn validate(&self) -> Result<(), Error> {
        for text in [&self.domain, &self.network, &self.purpose] {
            if text.is_empty() || text.len() > 128 {
                return Err(Error::EmptyBinding);
            }
        }
        if self.identity.is_empty() || self.identity.len() > 256 || self.policy_version == 0 {
            return Err(Error::InvalidSchema);
        }
        validate_algorithms(&self.required_algorithms)?;
        if self
            .algorithm_status
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>()
            != ALGORITHMS
        {
            return Err(Error::AlgorithmSet);
        }
        if self.required_algorithms.iter().any(|algorithm| {
            self.algorithm_status
                .iter()
                .any(|(id, status)| id == algorithm && *status == AlgorithmStatus::Disabled)
        }) {
            return Err(Error::AlgorithmSet);
        }
        if self.mode == OperatingMode::Guarded {
            let lattice = self
                .required_algorithms
                .iter()
                .any(|id| matches!(id, AlgorithmId::MlDsa65 | AlgorithmId::MlDsa87));
            let hash_based = self
                .required_algorithms
                .iter()
                .any(|id| !matches!(id, AlgorithmId::MlDsa65 | AlgorithmId::MlDsa87));
            if !lattice || !hash_based {
                return Err(Error::AlgorithmSet);
            }
        }
        validate_root(&self.root_public_keys)?;
        if let Some(recovery) = &self.recovery_public_keys {
            validate_root(recovery)?;
            if shares_key(recovery, &self.root_public_keys) {
                return Err(Error::InvalidSchema);
            }
        }
        if let Some(binding) = &self.recovery_binding {
            binding.encode()?;
        }
        Ok(())
    }

    /// Deterministic, separately versioned alpha policy encoding.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        Ok(ark30_codec::encode(&Value::Map(vec![
            (0, Value::Text(PROTOCOL.into())),
            (1, Value::Unsigned(1)),
            (2, Value::Text(self.domain.clone())),
            (3, Value::Text(self.network.clone())),
            (4, Value::Text(self.purpose.clone())),
            (5, Value::Bytes(self.identity.clone())),
            (6, Value::Unsigned(self.policy_version)),
            (7, Value::Bytes(self.previous_policy_id.to_vec())),
            (8, Value::Unsigned(profile_id(self.operational_profile))),
            (9, algorithm_value(&self.required_algorithms)),
            (
                10,
                Value::Array(
                    self.algorithm_status
                        .iter()
                        .map(|(id, status)| {
                            Value::Array(vec![
                                Value::Unsigned(u64::from(id.wire_id())),
                                Value::Unsigned(status.wire_id()),
                            ])
                        })
                        .collect(),
                ),
            ),
            (11, Value::Unsigned(self.mode.wire_id())),
            (12, Value::Bytes(self.root_public_keys.encode()?)),
            (
                13,
                optional_bytes(
                    self.recovery_public_keys
                        .as_ref()
                        .map(PublicKeyBundle::encode)
                        .transpose()?,
                ),
            ),
            (
                14,
                optional_bytes(
                    self.recovery_binding
                        .as_ref()
                        .map(v2::RecoveryBinding::encode)
                        .transpose()?,
                ),
            ),
        ]))?)
    }

    /// Strict bounded decoder; a decoded manifest remains untrusted.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let f = fields(bytes, 15)?;
        if text(&f[0].1)? != PROTOCOL || unsigned(&f[1].1)? != 1 {
            return Err(Error::UnsupportedVersion);
        }
        let Value::Array(statuses) = &f[10].1 else {
            return Err(Error::InvalidSchema);
        };
        let result = Self {
            domain: text(&f[2].1)?,
            network: text(&f[3].1)?,
            purpose: text(&f[4].1)?,
            identity: blob(&f[5].1)?,
            policy_version: unsigned(&f[6].1)?,
            previous_policy_id: fixed(&f[7].1)?,
            operational_profile: profile_from_id(unsigned(&f[8].1)?)?,
            required_algorithms: algorithms(&f[9].1)?,
            algorithm_status: statuses
                .iter()
                .map(|value| {
                    let Value::Array(pair) = value else {
                        return Err(Error::InvalidSchema);
                    };
                    if pair.len() != 2 {
                        return Err(Error::InvalidSchema);
                    }
                    Ok((
                        AlgorithmId::from_wire(unsigned(&pair[0])?)?,
                        AlgorithmStatus::from_wire(unsigned(&pair[1])?)?,
                    ))
                })
                .collect::<Result<_, Error>>()?,
            mode: OperatingMode::from_wire(unsigned(&f[11].1)?)?,
            root_public_keys: PublicKeyBundle::decode(&blob(&f[12].1)?)?,
            recovery_public_keys: decode_optional_bytes(&f[13].1)?
                .map(|bytes| PublicKeyBundle::decode(&bytes))
                .transpose()?,
            recovery_binding: decode_optional_bytes(&f[14].1)?
                .map(|bytes| v2::RecoveryBinding::decode(&bytes))
                .transpose()?,
        };
        if result.encode()? != bytes {
            return Err(Error::InvalidSchema);
        }
        Ok(result)
    }

    /// SHA3-512 identifier over the canonical, domain-bound policy configuration.
    pub fn id(&self) -> Result<[u8; 64], Error> {
        Ok(hash_parts(&[
            b"HOL-ARK-30/ALPHA-POLICY-ID/v1",
            &self.encode()?,
        ]))
    }
}

/// Exact checkpoint transition authorized together with a new policy manifest.
#[derive(Clone, Eq, PartialEq)]
pub struct PolicyUpdate {
    /// New policy; previous identifier is included in the signed manifest.
    pub manifest: PolicyManifest,
    /// None for genesis; exact current checkpoint for every later transition.
    pub previous_state: Option<v2::State>,
    /// Replacement operational checkpoint bound to the new policy identifier.
    pub next_state: v2::State,
}
impl PolicyUpdate {
    /// Encode all policy and checkpoint fields; no signature is implied.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.manifest.validate()?;
        if self.next_state.commitment == [0; 64] {
            return Err(Error::InvalidSchema);
        }
        if let Some(binding) = &self.manifest.recovery_binding {
            if binding.recovery_epoch != self.next_state.recovery_epoch {
                return Err(Error::InvalidSchema);
            }
        }
        Ok(ark30_codec::encode(&Value::Map(vec![
            (0, Value::Text(PROTOCOL.into())),
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.manifest.encode()?)),
            (
                3,
                Value::Array(
                    self.previous_state
                        .as_ref()
                        .map(state_value)
                        .into_iter()
                        .collect(),
                ),
            ),
            (4, state_value(&self.next_state)),
        ]))?)
    }
    /// Decode exact canonical transition bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let f = fields(bytes, 5)?;
        if text(&f[0].1)? != PROTOCOL || unsigned(&f[1].1)? != 1 {
            return Err(Error::UnsupportedVersion);
        }
        let Value::Array(previous) = &f[3].1 else {
            return Err(Error::InvalidSchema);
        };
        if previous.len() > 1 {
            return Err(Error::InvalidSchema);
        }
        let result = Self {
            manifest: PolicyManifest::decode(&blob(&f[2].1)?)?,
            previous_state: previous.first().map(decode_state).transpose()?,
            next_state: decode_state(&f[4].1)?,
        };
        if result.encode()? != bytes {
            return Err(Error::InvalidSchema);
        }
        Ok(result)
    }
    /// Exact direct pure-signature message; no application prehash or fallback.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut message = POLICY_DOMAIN.to_vec();
        message.extend(self.encode()?);
        Ok(message)
    }
}

/// Untrusted signed policy transition. Authority comes from the prior policy.
#[derive(Clone, Eq, PartialEq)]
pub struct SignedPolicy {
    /// Original canonical PolicyUpdate bytes.
    pub update: Vec<u8>,
    /// Exact signatures from prior Root, or prior recovery authority for recovery.
    pub signatures: SignatureBundle,
}
impl SignedPolicy {
    /// Separately versioned public policy artifact.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        PolicyUpdate::decode(&self.update)?;
        Ok(ark30_codec::encode(&Value::Map(vec![
            (0, Value::Text(PROTOCOL.into())),
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.update.clone())),
            (3, Value::Bytes(self.signatures.encode()?)),
        ]))?)
    }
    /// Strict bounded public decoder; decoding never selects the verifying key.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let f = fields(bytes, 4)?;
        if text(&f[0].1)? != PROTOCOL || unsigned(&f[1].1)? != 1 {
            return Err(Error::UnsupportedVersion);
        }
        let result = Self {
            update: blob(&f[2].1)?,
            signatures: SignatureBundle::decode(&blob(&f[3].1)?)?,
        };
        if result.encode()? != bytes {
            return Err(Error::InvalidSchema);
        }
        Ok(result)
    }
}

/// Authenticated identity checkpoint. Private fields prevent in-place policy edits.
#[derive(Clone)]
pub struct GovernedIdentity {
    policy: PolicyManifest,
    policy_id: [u8; 64],
    state: v2::State,
}
impl GovernedIdentity {
    /// Authenticate genesis using an independently pinned exact Root bundle.
    pub fn bootstrap(
        signed: &SignedPolicy,
        pinned_root: &PublicKeyBundle,
        verifier: &dyn SignatureVerifier,
    ) -> Result<Self, Error> {
        let update = PolicyUpdate::decode(&signed.update)?;
        if update.previous_state.is_some()
            || update.manifest.policy_version != 1
            || update.manifest.previous_policy_id != [0; 64]
            || &update.manifest.root_public_keys != pinned_root
        {
            return Err(Error::InvalidSchema);
        }
        verify_policy_signature(signed, &update, pinned_root, verifier)?;
        Ok(Self {
            policy_id: update.manifest.id()?,
            policy: update.manifest,
            state: update.next_state,
        })
    }
    /// Current immutable policy snapshot.
    pub fn policy(&self) -> &PolicyManifest {
        &self.policy
    }
    /// Current content-addressed policy pin.
    pub fn policy_id(&self) -> &[u8; 64] {
        &self.policy_id
    }
    /// Exact current operational checkpoint.
    pub fn state(&self) -> &v2::State {
        &self.state
    }

    /// Atomically validate and install a Root-authorized policy or Root rotation.
    pub fn apply_policy(
        &mut self,
        signed: &SignedPolicy,
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), Error> {
        self.apply_update(signed, false, verifier)
    }
    /// Recover under the independently precommitted credential. The replacement
    /// Root and recovery components must differ from both previous authorities.
    pub fn apply_recovery(
        &mut self,
        signed: &SignedPolicy,
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), Error> {
        self.apply_update(signed, true, verifier)
    }
    fn apply_update(
        &mut self,
        signed: &SignedPolicy,
        recovery: bool,
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), Error> {
        let update = PolicyUpdate::decode(&signed.update)?;
        let next = &update.manifest;
        if update.previous_state.as_ref() != Some(&self.state)
            || next.previous_policy_id != self.policy_id
            || next.policy_version
                != self
                    .policy
                    .policy_version
                    .checked_add(1)
                    .ok_or(Error::Limit)?
            || next.domain != self.policy.domain
            || next.network != self.policy.network
            || next.purpose != self.policy.purpose
            || next.identity != self.policy.identity
            || update.next_state.sequence != self.state.sequence
            || update.next_state.key_epoch <= self.state.key_epoch
            || update.next_state.commitment == self.state.commitment
            || next
                .algorithm_status
                .iter()
                .zip(&self.policy.algorithm_status)
                .any(|((_, new), (_, old))| new < old)
        {
            return Err(Error::InvalidSchema);
        }
        let authority = if recovery {
            let authority = self
                .policy
                .recovery_public_keys
                .as_ref()
                .ok_or(Error::InvalidSchema)?;
            let replacement_recovery = next
                .recovery_public_keys
                .as_ref()
                .ok_or(Error::InvalidSchema)?;
            if update.next_state.recovery_epoch
                != self
                    .state
                    .recovery_epoch
                    .checked_add(1)
                    .ok_or(Error::Limit)?
                || shares_key(&next.root_public_keys, &self.policy.root_public_keys)
                || shares_key(&next.root_public_keys, authority)
                || shares_key(replacement_recovery, &self.policy.root_public_keys)
                || shares_key(replacement_recovery, authority)
            {
                return Err(Error::InvalidSchema);
            }
            authority
        } else {
            if update.next_state.recovery_epoch != self.state.recovery_epoch {
                return Err(Error::InvalidSchema);
            }
            &self.policy.root_public_keys
        };
        verify_policy_signature(signed, &update, authority, verifier)?;
        let policy_id = next.id()?;
        self.policy = update.manifest;
        self.policy_id = policy_id;
        self.state = update.next_state;
        Ok(())
    }

    /// Pure verification under the exact authenticated suite and operating mode.
    /// The host still checks business permissions and durably applies acceptance.
    pub fn verify(
        &self,
        signed: &v2::Signed,
        now_ms: u64,
        verifier: &dyn SignatureVerifier,
    ) -> Result<v2::Verified, Error> {
        if !self.policy.mode.permits_authorization() {
            return Err(Error::InvalidSchema);
        }
        v2::verify_with_algorithms(
            signed,
            &self.trust(),
            &self.state,
            now_ms,
            verifier,
            &self.policy.required_algorithms,
        )
    }

    /// Apply a verified action only to this exact active policy/checkpoint.
    pub fn apply_authorization(&mut self, verified: v2::Verified) -> Result<(), Error> {
        let e = verified.envelope();
        if !self.policy.mode.permits_authorization()
            || e.domain != self.policy.domain
            || e.network != self.policy.network
            || e.purpose != self.policy.purpose
            || e.identity != self.policy.identity
            || e.policy_id != self.policy_id
            || e.algorithms != self.policy.required_algorithms
            || unsigned(&ark30_codec::decode(
                &e.extensions[v2::POLICY_EXTENSION].bytes,
            )?)? != self.policy.policy_version
        {
            return Err(Error::InvalidSchema);
        }
        match (
            &self.policy.recovery_binding,
            e.extensions.get(v2::RECOVERY_EXTENSION),
        ) {
            (None, None) => {}
            (Some(binding), Some(extension))
                if extension.mandatory && extension.bytes == binding.encode()? => {}
            _ => return Err(Error::InvalidSchema),
        }
        verified.apply(&mut self.state)
    }

    /// Immutable v2 application pins. Custom suites require this object's verify
    /// method (or explicit verify_with_algorithms); ordinary v2 verify stays exact.
    pub fn trust(&self) -> v2::Trust {
        v2::Trust {
            domain: self.policy.domain.clone(),
            network: self.policy.network.clone(),
            purpose: self.policy.purpose.clone(),
            identity: self.policy.identity.clone(),
            policy_id: self.policy_id,
            profile: self.policy.operational_profile,
            policy_version: self.policy.policy_version,
            recovery_binding: self.policy.recovery_binding.clone(),
        }
    }
}

fn verify_policy_signature(
    signed: &SignedPolicy,
    update: &PolicyUpdate,
    authority: &PublicKeyBundle,
    verifier: &dyn SignatureVerifier,
) -> Result<(), Error> {
    validate_root(authority)?;
    signed.signatures.validate()?;
    if signed
        .signatures
        .entries
        .iter()
        .map(|entry| entry.algorithm)
        .collect::<Vec<_>>()
        != v2::Profile::Root.algorithms()
    {
        return Err(Error::AlgorithmSet);
    }
    let message = update.signing_bytes()?;
    for (key, signature) in authority.entries.iter().zip(&signed.signatures.entries) {
        verifier.verify(
            key.algorithm,
            &key.public_key,
            &message,
            &signature.signature,
        )?;
    }
    Ok(())
}
fn validate_root(bundle: &PublicKeyBundle) -> Result<(), Error> {
    bundle.validate()?;
    if bundle
        .entries
        .iter()
        .map(|entry| entry.algorithm)
        .collect::<Vec<_>>()
        != v2::Profile::Root.algorithms()
    {
        return Err(Error::AlgorithmSet);
    }
    Ok(())
}
fn shares_key(left: &PublicKeyBundle, right: &PublicKeyBundle) -> bool {
    left.entries.iter().any(|left| {
        right
            .entries
            .iter()
            .any(|right| left.algorithm == right.algorithm && left.public_key == right.public_key)
    })
}
fn validate_algorithms(ids: &[AlgorithmId]) -> Result<(), Error> {
    if ids.is_empty()
        || ids.len() > 4
        || ids
            .windows(2)
            .any(|pair| pair[0].wire_id() >= pair[1].wire_id())
    {
        return Err(Error::AlgorithmSet);
    }
    Ok(())
}
fn fields(bytes: &[u8], count: usize) -> Result<Vec<(u64, Value)>, Error> {
    let Value::Map(fields) = ark30_codec::decode(bytes)? else {
        return Err(Error::InvalidSchema);
    };
    if fields.len() != count
        || fields
            .iter()
            .enumerate()
            .any(|(i, (key, _))| *key != i as u64)
    {
        return Err(Error::InvalidSchema);
    }
    Ok(fields)
}
fn text(value: &Value) -> Result<String, Error> {
    if let Value::Text(text) = value {
        Ok(text.clone())
    } else {
        Err(Error::InvalidSchema)
    }
}
fn optional_bytes(value: Option<Vec<u8>>) -> Value {
    Value::Array(value.into_iter().map(Value::Bytes).collect())
}
fn decode_optional_bytes(value: &Value) -> Result<Option<Vec<u8>>, Error> {
    let Value::Array(values) = value else {
        return Err(Error::InvalidSchema);
    };
    if values.len() > 1 {
        return Err(Error::InvalidSchema);
    }
    values.first().map(blob).transpose()
}
fn algorithm_value(algorithms: &[AlgorithmId]) -> Value {
    Value::Array(
        algorithms
            .iter()
            .map(|id| Value::Unsigned(u64::from(id.wire_id())))
            .collect(),
    )
}
fn algorithms(value: &Value) -> Result<Vec<AlgorithmId>, Error> {
    let Value::Array(values) = value else {
        return Err(Error::AlgorithmSet);
    };
    let result = values
        .iter()
        .map(|id| Ok(AlgorithmId::from_wire(unsigned(id)?)?))
        .collect::<Result<Vec<_>, Error>>()?;
    validate_algorithms(&result)?;
    Ok(result)
}
fn profile_id(profile: v2::Profile) -> u64 {
    match profile {
        v2::Profile::Standard => 0,
        v2::Profile::Protected => 1,
        v2::Profile::Root => 2,
    }
}
fn profile_from_id(id: u64) -> Result<v2::Profile, Error> {
    match id {
        0 => Ok(v2::Profile::Standard),
        1 => Ok(v2::Profile::Protected),
        2 => Ok(v2::Profile::Root),
        _ => Err(Error::InvalidSchema),
    }
}
fn state_value(state: &v2::State) -> Value {
    Value::Array(vec![
        Value::Unsigned(state.key_epoch),
        Value::Unsigned(state.sequence),
        Value::Unsigned(state.recovery_epoch),
        Value::Bytes(state.commitment.to_vec()),
    ])
}
fn decode_state(value: &Value) -> Result<v2::State, Error> {
    let Value::Array(values) = value else {
        return Err(Error::InvalidSchema);
    };
    if values.len() != 4 {
        return Err(Error::InvalidSchema);
    }
    Ok(v2::State {
        key_epoch: unsigned(&values[0])?,
        sequence: unsigned(&values[1])?,
        recovery_epoch: unsigned(&values[2])?,
        commitment: fixed(&values[3])?,
    })
}
