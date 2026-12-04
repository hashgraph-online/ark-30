//! Provisional working-group v2 grammar. V1 is deliberately not reinterpreted.
use crate::{AlgorithmId, Error, PublicKeyBundle, SignatureBundle, blob, fixed, unsigned};
use ark30_codec::Value;
use ark30_crypto::{SignatureVerifier, hash_parts};
use sha2_native::{Digest, Sha256};
use std::collections::BTreeMap;

/// Exact new signed protocol identifier.
pub const PROTOCOL: &str = "ARK-30/2.0";
/// Direct pure-signature domain, followed by canonical envelope bytes.
pub const AUTH_DOMAIN: &[u8] = b"HOL-ARK-30/AUTH/v2";
/// Understood extension; its contents are validated by the DeRec adapter.
pub const RECOVERY_EXTENSION: &str = "org.derec.recovery.v1";
/// Mandatory signed monotonic policy version.
pub const POLICY_EXTENSION: &str = "org.ark.policy-version.v1";

/// Working-group SHA2 profile selection, separate from archived v1 profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// ML-DSA-65 operational authorization.
    Standard,
    /// Two families on each authorization, using SHA2 level 3 SLH.
    Protected,
    /// Offline root: ML-DSA-87 AND SHA2 level 5 SLH.
    Root,
}
impl Profile {
    /// Exact ordered mandatory set; input cannot select a weaker set.
    pub const fn algorithms(self) -> &'static [AlgorithmId] {
        match self {
            Self::Standard => &[AlgorithmId::MlDsa65],
            Self::Protected => &[AlgorithmId::MlDsa87, AlgorithmId::SlhDsaSha2192s],
            Self::Root => &[AlgorithmId::MlDsa87, AlgorithmId::SlhDsaSha2256s],
        }
    }
    /// Public human-readable profile name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Protected => "Protected",
            Self::Root => "Root",
        }
    }
}

/// SHA-256 action digest with an explicit algorithm identifier (1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionBinding(pub [u8; 32]);
impl ActionBinding {
    /// Bind exact canonical action bytes with u64-BE lengths and a fixed domain.
    pub fn for_action(action: &[u8]) -> Self {
        let domain = b"ARK-30/ZKBC/ACTION/v1";
        let mut hash = Sha256::new();
        hash.update((domain.len() as u64).to_be_bytes());
        hash.update(domain);
        hash.update((action.len() as u64).to_be_bytes());
        hash.update(action);
        Self(hash.finalize().into())
    }
}

/// Criticality is signed with the opaque canonical payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Extension {
    /// Unknown critical extensions must reject.
    pub mandatory: bool,
    /// Bounded deterministic v2 CBOR payload, retained without reinterpretation.
    pub bytes: Vec<u8>,
}

/// Fully signed authorization fields; integer keys 0–19 from the v2 proposal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authorization {
    /// Application domain.
    pub domain: String,
    /// Network namespace.
    pub network: String,
    /// Expected application purpose.
    pub purpose: String,
    /// Stable opaque identity.
    pub identity: Vec<u8>,
    /// Trusted canonical policy hash.
    pub policy_id: [u8; 64],
    /// Current key epoch.
    pub key_epoch: u64,
    /// Next expected sequence.
    pub sequence: u64,
    /// Fresh 32-byte nonce.
    pub nonce: [u8; 32],
    /// Issuance Unix milliseconds.
    pub issued_at_ms: u64,
    /// Expiration Unix milliseconds.
    pub expires_at_ms: u64,
    /// Operation identifier.
    pub operation: String,
    /// Exact canonical business action bytes.
    pub operation_context: Vec<u8>,
    /// SHA-256 action binding.
    pub action_binding: ActionBinding,
    /// Current structured commitment.
    pub current_commitment: [u8; 64],
    /// Already staged next commitment.
    pub next_commitment: [u8; 64],
    /// Exact required algorithms in stable numeric order.
    pub algorithms: Vec<AlgorithmId>,
    /// Trusted independent recovery epoch.
    pub recovery_epoch: u64,
    /// Namespaced, explicitly critical extensions.
    pub extensions: BTreeMap<String, Extension>,
}
impl Authorization {
    /// Validate bounds, action linkage, extension criticality and ordering.
    pub fn validate(&self) -> Result<(), Error> {
        for text in [&self.domain, &self.network, &self.purpose, &self.operation] {
            if text.is_empty() || text.len() > 128 {
                return Err(Error::EmptyBinding);
            }
        }
        if self.identity.is_empty()
            || self.identity.len() > 256
            || self.operation_context.len() > 16 * 1024
            || self.extensions.len() > 16
        {
            return Err(Error::Limit);
        }
        if self.expires_at_ms <= self.issued_at_ms
            || self.expires_at_ms - self.issued_at_ms > 600_000
        {
            return Err(Error::InvalidInterval);
        }
        if self.next_commitment == [0; 64]
            || self.next_commitment == self.current_commitment
            || self.nonce == [0; 32]
        {
            return Err(Error::InvalidSchema);
        }
        if self.action_binding != ActionBinding::for_action(&self.operation_context) {
            return Err(Error::InvalidSchema);
        }
        if self.algorithms.is_empty()
            || self.algorithms.len() > 4
            || self
                .algorithms
                .windows(2)
                .any(|a| a[0].wire_id() >= a[1].wire_id())
        {
            return Err(Error::AlgorithmSet);
        }
        for (name, extension) in &self.extensions {
            if name.is_empty() || name.len() > 128 || extension.bytes.len() > 4096 {
                return Err(Error::Limit);
            }
            // Even an extension whose semantics are unknown must contain one
            // deterministic v2 value. Its opaque bytes remain signed unchanged.
            ark30_codec::decode_v2(&extension.bytes)?;
            if extension.mandatory
                && ![RECOVERY_EXTENSION, POLICY_EXTENSION].contains(&name.as_str())
            {
                return Err(Error::UnsupportedVersion);
            }
            if name == RECOVERY_EXTENSION
                && RecoveryBinding::decode(&extension.bytes)?.recovery_epoch != self.recovery_epoch
            {
                return Err(Error::InvalidSchema);
            }
        }
        let policy_version = self
            .extensions
            .get(POLICY_EXTENSION)
            .ok_or(Error::InvalidSchema)?;
        if !policy_version.mandatory
            || !matches!(
                ark30_codec::decode(&policy_version.bytes)?,
                Value::Unsigned(_)
            )
        {
            return Err(Error::InvalidSchema);
        }
        Ok(())
    }
    /// Encode every signed field as deterministic CBOR, text-map extensions.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut extensions = self
            .extensions
            .iter()
            .map(|(name, e)| {
                (
                    name.clone(),
                    Value::Array(vec![
                        Value::Unsigned(u64::from(e.mandatory)),
                        Value::Bytes(e.bytes.clone()),
                    ]),
                )
            })
            .collect::<Vec<_>>();
        extensions.sort_by_key(|(key, _)| {
            ark30_codec::encode_v2(&Value::Text(key.clone())).expect("bounded extension name")
        });
        Ok(ark30_codec::encode_v2(&Value::Map(vec![
            (0, Value::Text(PROTOCOL.into())),
            (1, Value::Unsigned(2)),
            (2, Value::Text(self.domain.clone())),
            (3, Value::Text(self.network.clone())),
            (4, Value::Text(self.purpose.clone())),
            (5, Value::Bytes(self.identity.clone())),
            (6, Value::Bytes(self.policy_id.to_vec())),
            (7, Value::Unsigned(self.key_epoch)),
            (8, Value::Unsigned(self.sequence)),
            (9, Value::Bytes(self.nonce.to_vec())),
            (10, Value::Unsigned(self.issued_at_ms)),
            (11, Value::Unsigned(self.expires_at_ms)),
            (12, Value::Text(self.operation.clone())),
            (13, Value::Bytes(self.operation_context.clone())),
            (
                14,
                Value::Array(vec![
                    Value::Unsigned(1),
                    Value::Bytes(self.action_binding.0.to_vec()),
                ]),
            ),
            (15, Value::Bytes(self.current_commitment.to_vec())),
            (16, Value::Bytes(self.next_commitment.to_vec())),
            (17, algorithm_value(&self.algorithms)),
            (18, Value::Unsigned(self.recovery_epoch)),
            (19, Value::TextMap(extensions)),
        ]))?)
    }
    /// Strict v2 decoder; cannot accept archived v1 grammar.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let Value::Map(fields) = ark30_codec::decode_v2(bytes)? else {
            return Err(Error::InvalidSchema);
        };
        if fields.len() != 20 || fields.iter().enumerate().any(|(i, (k, _))| *k != i as u64) {
            return Err(Error::InvalidSchema);
        }
        let v = |i: usize| &fields[i].1;
        if text(v(0))? != PROTOCOL || unsigned(v(1))? != 2 {
            return Err(Error::UnsupportedVersion);
        }
        let Value::Array(digest) = v(14) else {
            return Err(Error::InvalidSchema);
        };
        if digest.len() != 2 || unsigned(&digest[0])? != 1 {
            return Err(Error::UnsupportedAlgorithm);
        }
        let Value::Array(ids) = v(17) else {
            return Err(Error::AlgorithmSet);
        };
        let extensions = match v(19) {
            Value::TextMap(entries) => entries
                .iter()
                .map(|(name, value)| {
                    let Value::Array(pair) = value else {
                        return Err(Error::InvalidSchema);
                    };
                    if pair.len() != 2 || unsigned(&pair[0])? > 1 {
                        return Err(Error::InvalidSchema);
                    }
                    Ok((
                        name.clone(),
                        Extension {
                            mandatory: unsigned(&pair[0])? == 1,
                            bytes: blob(&pair[1])?,
                        },
                    ))
                })
                .collect::<Result<BTreeMap<_, _>, Error>>()?,
            _ => return Err(Error::InvalidSchema),
        };
        let result = Self {
            domain: text(v(2))?,
            network: text(v(3))?,
            purpose: text(v(4))?,
            identity: blob(v(5))?,
            policy_id: fixed(v(6))?,
            key_epoch: unsigned(v(7))?,
            sequence: unsigned(v(8))?,
            nonce: fixed(v(9))?,
            issued_at_ms: unsigned(v(10))?,
            expires_at_ms: unsigned(v(11))?,
            operation: text(v(12))?,
            operation_context: blob(v(13))?,
            action_binding: ActionBinding(fixed(&digest[1])?),
            current_commitment: fixed(v(15))?,
            next_commitment: fixed(v(16))?,
            algorithms: ids
                .iter()
                .map(|id| Ok(AlgorithmId::from_wire(unsigned(id)?)?))
                .collect::<Result<_, Error>>()?,
            recovery_epoch: unsigned(v(18))?,
            extensions,
        };
        result.validate()?;
        if result.encode()? != bytes {
            return Err(Error::InvalidSchema);
        }
        Ok(result)
    }
    /// Canonical directly signed bytes, without extra application prehash.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = AUTH_DOMAIN.to_vec();
        bytes.extend(self.encode()?);
        Ok(bytes)
    }
    /// Stable domain-bound public action identifier.
    pub fn id(&self) -> Result<[u8; 64], Error> {
        Ok(hash_parts(&[b"HOL-ARK-30/ACTION-ID/v2", &self.encode()?]))
    }
}

/// Canonical recovery metadata. Threshold/helper hints describe UX only;
/// the pinned DeRec profile remains authoritative for reconstruction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryBinding {
    /// Pinned upstream profile identifier.
    pub profile: String,
    /// Opaque recovery object ID, not a helper identity.
    pub secret_id: Vec<u8>,
    /// Independent ARK recovery epoch.
    pub recovery_epoch: u64,
    /// Kind 4: independent recovery credential in this POC.
    pub object_kind: u16,
    /// Canonical capsule SHA3-512 (digest algorithm 2).
    pub capsule_digest: [u8; 64],
    /// UX hint; never authorization or reconstruction authority.
    pub threshold_hint: u16,
    /// UX hint, independent of ledger authority.
    pub helper_count_hint: u16,
}
impl RecoveryBinding {
    /// Validate and encode the exact typed extension payload.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.profile.is_empty()
            || self.profile.len() > 128
            || self.secret_id.is_empty()
            || self.secret_id.len() > 64
            || !(1..=5).contains(&self.object_kind)
            || self.threshold_hint < 2
            || self.helper_count_hint < self.threshold_hint
        {
            return Err(Error::InvalidSchema);
        }
        Ok(ark30_codec::encode(&Value::Map(vec![
            (0, Value::Unsigned(1)),
            (1, Value::Text(self.profile.clone())),
            (2, Value::Bytes(self.secret_id.clone())),
            (3, Value::Unsigned(self.recovery_epoch)),
            (4, Value::Unsigned(self.object_kind.into())),
            (
                5,
                Value::Array(vec![
                    Value::Unsigned(2),
                    Value::Bytes(self.capsule_digest.to_vec()),
                ]),
            ),
            (6, Value::Unsigned(self.threshold_hint.into())),
            (7, Value::Unsigned(self.helper_count_hint.into())),
        ]))?)
    }
    /// Fail closed on version, digest, kind, lengths, grammar or integer overflow.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let Value::Map(f) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidSchema);
        };
        if f.len() != 8
            || f.iter().enumerate().any(|(i, (k, _))| *k != i as u64)
            || unsigned(&f[0].1)? != 1
        {
            return Err(Error::InvalidSchema);
        }
        let Value::Array(d) = &f[5].1 else {
            return Err(Error::InvalidSchema);
        };
        if d.len() != 2 || unsigned(&d[0])? != 2 {
            return Err(Error::UnsupportedAlgorithm);
        }
        let result = Self {
            profile: text(&f[1].1)?,
            secret_id: blob(&f[2].1)?,
            recovery_epoch: unsigned(&f[3].1)?,
            object_kind: u16::try_from(unsigned(&f[4].1)?).map_err(|_| Error::Limit)?,
            capsule_digest: fixed(&d[1])?,
            threshold_hint: u16::try_from(unsigned(&f[6].1)?).map_err(|_| Error::Limit)?,
            helper_count_hint: u16::try_from(unsigned(&f[7].1)?).map_err(|_| Error::Limit)?,
        };
        result.encode()?;
        Ok(result)
    }
}
fn text(value: &Value) -> Result<String, Error> {
    if let Value::Text(text) = value {
        Ok(text.clone())
    } else {
        Err(Error::InvalidSchema)
    }
}
fn algorithm_value(algorithms: &[AlgorithmId]) -> Value {
    Value::Array(
        algorithms
            .iter()
            .map(|id| Value::Unsigned(u64::from(id.wire_id())))
            .collect(),
    )
}

/// Typed commitment preimage: canonical map, not variable-length concatenation.
pub fn commitment(
    bundle: &PublicKeyBundle,
    salt: &[u8; 32],
    epoch: u64,
    policy_id: &[u8; 64],
) -> Result<[u8; 64], Error> {
    bundle.validate()?;
    let suites = bundle
        .entries
        .iter()
        .map(|e| e.algorithm)
        .collect::<Vec<_>>();
    let bytes = ark30_codec::encode(&Value::Map(vec![
        (0, Value::Unsigned(2)),
        (1, Value::Text("HOL-ARK-30/KEY/v2".into())),
        (2, Value::Bytes(policy_id.to_vec())),
        (3, Value::Unsigned(epoch)),
        (4, algorithm_value(&suites)),
        (5, Value::Bytes(bundle.encode()?)),
        (6, Value::Bytes(salt.to_vec())),
    ]))?;
    Ok(hash_parts(&[&bytes]))
}

/// Explicit immutable application policy pins. Recovery authorities are
/// included in policy_id by the embedding adapter's canonical policy manifest.
#[derive(Clone)]
pub struct Trust {
    /// Application domain.
    pub domain: String,
    /// Exact network.
    pub network: String,
    /// Exact purpose.
    pub purpose: String,
    /// Stable identity bytes.
    pub identity: Vec<u8>,
    /// Pinned policy content hash.
    pub policy_id: [u8; 64],
    /// Required immutable profile.
    pub profile: Profile,
    /// Monotonic policy version.
    pub policy_version: u64,
    /// Exact expected recovery metadata at this checkpoint. `None` forbids a
    /// recovery extension; `Some` requires a mandatory exact match.
    pub recovery_binding: Option<RecoveryBinding>,
}
/// Replay and key authority checkpoint. Apply only independently observed data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    /// Current key epoch.
    pub key_epoch: u64,
    /// Next sequence.
    pub sequence: u64,
    /// Independent recovery epoch.
    pub recovery_epoch: u64,
    /// Current structured commitment.
    pub commitment: [u8; 64],
}
/// Untrusted signed v2 object. No decode confers authority.
#[derive(Clone)]
pub struct Signed {
    /// Original canonical envelope bytes.
    pub envelope: Vec<u8>,
    /// Exact revealed public bundle.
    pub public_keys: PublicKeyBundle,
    /// Current commitment opening.
    pub salt: [u8; 32],
    /// Exact mandatory signatures.
    pub signatures: SignatureBundle,
}
impl Signed {
    /// Versioned public artifact encoding; reveals only ordinary public keys,
    /// signatures and the commitment salt, never any recovery material.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Authorization::decode(&self.envelope)?;
        Ok(ark30_codec::encode(&Value::Map(vec![
            (0, Value::Unsigned(2)),
            (1, Value::Bytes(self.envelope.clone())),
            (2, Value::Bytes(self.public_keys.encode()?)),
            (3, Value::Bytes(self.salt.to_vec())),
            (4, Value::Bytes(self.signatures.encode()?)),
        ]))?)
    }
    /// Strict bounded public decoder, separate from the archived v1 artifact.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let Value::Map(f) = ark30_codec::decode(bytes)? else {
            return Err(Error::InvalidSchema);
        };
        if f.len() != 5
            || f.iter().enumerate().any(|(i, (k, _))| *k != i as u64)
            || unsigned(&f[0].1)? != 2
        {
            return Err(Error::UnsupportedVersion);
        }
        let result = Self {
            envelope: blob(&f[1].1)?,
            public_keys: PublicKeyBundle::decode(&blob(&f[2].1)?)?,
            salt: fixed(&f[3].1)?,
            signatures: SignatureBundle::decode(&blob(&f[4].1)?)?,
        };
        if result.encode()? != bytes {
            return Err(Error::InvalidSchema);
        }
        Ok(result)
    }
}
/// Verified transition capability tied to an exact previous checkpoint.
pub struct Verified {
    before: State,
    after: State,
    id: [u8; 64],
    envelope: Authorization,
}
impl Verified {
    /// Immutable snapshot of the exact verified operation and binding fields.
    /// Hosts validate their business semantics using this snapshot before
    /// atomically accepting the action and applying the checkpoint transition.
    pub fn envelope(&self) -> &Authorization {
        &self.envelope
    }
    /// Public verified action identifier.
    pub fn id(&self) -> &[u8; 64] {
        &self.id
    }
    /// CAS transition after host application acceptance or observer evidence.
    /// An arbitrary transport acknowledgment is not evidence of acceptance.
    pub fn apply(self, state: &mut State) -> Result<(), Error> {
        if *state != self.before {
            return Err(Error::InvalidSchema);
        }
        *state = self.after;
        Ok(())
    }
}
/// Pure verification; the embedding host must authorize and atomically apply
/// the protected business action before consuming this transition capability.
pub fn verify(
    signed: &Signed,
    trust: &Trust,
    state: &State,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> Result<Verified, Error> {
    verify_with_algorithms(
        signed,
        trust,
        state,
        now_ms,
        verifier,
        trust.profile.algorithms(),
    )
}

/// Verify an exact algorithm set supplied by independently trusted governance.
/// The caller must pin this set from authenticated policy, never derive it from
/// the untrusted envelope. No subset, alternate suite or fallback is accepted.
/// Ordinary callers should use [`verify`], which preserves exact profile sets.
pub fn verify_with_algorithms(
    signed: &Signed,
    trust: &Trust,
    state: &State,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
    required_algorithms: &[AlgorithmId],
) -> Result<Verified, Error> {
    if required_algorithms.is_empty()
        || required_algorithms.len() > 4
        || required_algorithms
            .windows(2)
            .any(|a| a[0].wire_id() >= a[1].wire_id())
    {
        return Err(Error::AlgorithmSet);
    }
    let e = Authorization::decode(&signed.envelope)?;
    if e.domain != trust.domain
        || e.network != trust.network
        || e.purpose != trust.purpose
        || e.identity != trust.identity
        || e.policy_id != trust.policy_id
        || e.key_epoch != state.key_epoch
        || e.sequence != state.sequence
        || e.recovery_epoch != state.recovery_epoch
        || e.current_commitment != state.commitment
        || e.algorithms != required_algorithms
    {
        return Err(Error::InvalidSchema);
    }
    if now_ms < e.issued_at_ms || now_ms >= e.expires_at_ms {
        return Err(Error::InvalidInterval);
    }
    if unsigned(&ark30_codec::decode(&e.extensions[POLICY_EXTENSION].bytes)?)?
        != trust.policy_version
    {
        return Err(Error::InvalidSchema);
    }
    match (
        &trust.recovery_binding,
        e.extensions.get(RECOVERY_EXTENSION),
    ) {
        (None, None) => {}
        (Some(binding), Some(extension)) => {
            if !extension.mandatory || extension.bytes != binding.encode()? {
                return Err(Error::InvalidSchema);
            }
        }
        _ => {
            return Err(Error::InvalidSchema);
        }
    }
    signed.public_keys.validate()?;
    signed.signatures.validate()?;
    if signed
        .public_keys
        .entries
        .iter()
        .map(|e| e.algorithm)
        .collect::<Vec<_>>()
        != e.algorithms
        || signed
            .signatures
            .entries
            .iter()
            .map(|e| e.algorithm)
            .collect::<Vec<_>>()
            != e.algorithms
    {
        return Err(Error::AlgorithmSet);
    }
    if commitment(&signed.public_keys, &signed.salt, e.key_epoch, &e.policy_id)? != state.commitment
    {
        return Err(Error::InvalidSchema);
    }
    let message = e.signing_bytes()?;
    for (key, signature) in signed
        .public_keys
        .entries
        .iter()
        .zip(&signed.signatures.entries)
    {
        verifier.verify(
            key.algorithm,
            &key.public_key,
            &message,
            &signature.signature,
        )?;
    }
    Ok(Verified {
        before: state.clone(),
        after: State {
            key_epoch: state.key_epoch.checked_add(1).ok_or(Error::Limit)?,
            sequence: state.sequence.checked_add(1).ok_or(Error::Limit)?,
            recovery_epoch: state.recovery_epoch,
            commitment: e.next_commitment,
        },
        id: e.id()?,
        envelope: e,
    })
}
