use crate::{Checkpoint, Error, WalletBinding};
use ark30_chain::{
    ArtifactReference, AuthorizationArtifact, ExecutionMode, ExecutionReceipt, SubmissionPlan,
    TransferIntent, ValidatedAnchor,
};
use ark30_codec::{Value, integer};
use ark30_core::{
    AuthorizationEnvelope, IdentityState, SignedAuthorization, VerificationContext,
    VerifiedAuthorization, verify_authorization,
};
use ark30_crypto::SignatureVerifier;

/// Durable native execution phase, separate from Prepared/Signed/Submitted rotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionPhase {
    /// ARK transition committed; no native plan/send exists in this snapshot.
    AwaitingPlan,
    /// Exact native plan persisted BEFORE send; outcome may be unknown.
    Submitted,
    /// Independently validated native outcome persisted; needs linked result anchor.
    Observed,
    /// Exact linked result HCS plan persisted BEFORE send; inclusion may be unknown.
    ResultSubmitted,
}
/// Exactly-once native result bookkeeping, separate from key promotion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionFinalizeOutcome {
    /// Queried result recorded and native journal cleared durably.
    Recorded,
    /// Same recent result was already recorded; no new write or rotation.
    AlreadyRecorded,
}
/// Public authenticated native journal status, without full raw signatures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionStatus {
    /// Stable original ARK action ID.
    pub authorization_id: [u8; 64],
    /// Current durable native phase.
    pub phase: ExecutionPhase,
    /// Original authoritative ARK authorization checkpoint.
    pub authorization: Checkpoint,
    /// Exact pre-send native transfer ID, when prepared.
    pub native_transaction_id: Option<String>,
    /// Queried outcome receipt, when independently verified.
    pub observed: Option<ExecutionReceipt>,
    /// Exact pre-send linked-result HCS ID, when prepared.
    pub result_transaction_id: Option<String>,
}
/// Compact final independently validated native result, separate from key rotation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionSummary {
    /// Exact queried native receipt.
    pub receipt: ExecutionReceipt,
    /// Actual linked-result HCS transaction identity.
    pub result_transaction_id: String,
    /// Actual linked-result topic sequence.
    pub result_topic_sequence: u64,
    /// Actual linked-result consensus timestamp.
    pub result_consensus_time: ark30_chain::ConsensusTime,
}
/// Historical query/retry context from an authenticated native journal. It does
/// not itself establish canonical anchoring or authorize a fresh native plan.
/// Callers must query confirm_anchor and use the exact saved/derived identities.
pub struct ExecutionContext {
    /// Pure historically verified authorization, not live reauthorization.
    pub authorization: VerifiedAuthorization,
    /// Full public artifact reference.
    pub artifact: ArtifactReference,
    /// Exact original accepted HCS plan.
    pub authorization_plan: SubmissionPlan,
    /// Durable native phase.
    pub phase: ExecutionPhase,
    /// Exact saved native plan, when present.
    pub native_plan: Option<SubmissionPlan>,
    /// Exact independently observed receipt, when present; no private proof capability.
    pub receipt: Option<ExecutionReceipt>,
    /// Exact saved result HCS plan, when present.
    pub result_plan: Option<SubmissionPlan>,
}
pub(crate) struct Journal {
    pub prior: IdentityState,
    pub signed: Vec<u8>,
    pub checkpoint: Checkpoint,
    pub phase: ExecutionPhase,
    pub native_plan: Option<SubmissionPlan>,
    pub receipt: Option<ExecutionReceipt>,
    pub result_plan: Option<SubmissionPlan>,
}
impl Journal {
    pub fn from_anchor(
        prior: IdentityState,
        signed: Vec<u8>,
        checkpoint: Checkpoint,
    ) -> Result<Option<Self>, Error> {
        let object = SignedAuthorization::decode(&signed)?;
        let env = AuthorizationEnvelope::decode(&object.envelope_bytes)?;
        // Generic ARK actions still rotate. Unsupported native semantics never
        // authorize execution and cannot prevent a canonical rotation from applying.
        if env.purpose != "transfer" || !env.operation_context.is_empty() {
            return Ok(None);
        }
        let Ok(intent) = TransferIntent::decode(&env.operation) else {
            return Ok(None);
        };
        if intent.mode() != ExecutionMode::Execute || intent.network() != env.network_id {
            return Ok(None);
        }
        Ok(Some(Self {
            prior,
            signed,
            checkpoint,
            phase: ExecutionPhase::AwaitingPlan,
            native_plan: None,
            receipt: None,
            result_plan: None,
        }))
    }
    pub fn status(&self) -> ExecutionStatus {
        ExecutionStatus {
            authorization_id: self.checkpoint.authorization_id,
            phase: self.phase,
            authorization: self.checkpoint.clone(),
            native_transaction_id: self
                .native_plan
                .as_ref()
                .map(|plan| plan.transaction_id().into()),
            observed: self.receipt.clone(),
            result_transaction_id: self
                .result_plan
                .as_ref()
                .map(|plan| plan.transaction_id().into()),
        }
    }
    pub fn context(
        &self,
        binding: &WalletBinding,
        verifier: &dyn SignatureVerifier,
    ) -> Result<ExecutionContext, Error> {
        let signed = SignedAuthorization::decode(&self.signed)?;
        let env = AuthorizationEnvelope::decode(&signed.envelope_bytes)?;
        let authorization = verify_authorization(
            verifier,
            &binding.policy,
            &self.prior,
            &signed,
            VerificationContext::new(env.issued_at, &env.purpose),
        )?;
        let artifact = AuthorizationArtifact::new(binding.policy.clone(), signed, &authorization)?
            .reference(&authorization, &self.checkpoint.artifact_locator)?;
        if artifact.hash() != &self.checkpoint.artifact_hash
            || artifact.signed_hash() != &self.checkpoint.signed_hash
            || authorization.authorization_id() != &self.checkpoint.authorization_id
        {
            return Err(Error::InvalidSnapshot);
        }
        Ok(ExecutionContext {
            authorization,
            artifact,
            authorization_plan: SubmissionPlan::new(
                binding.chain_scope.clone(),
                &self.checkpoint.transaction_id,
            )?,
            phase: self.phase,
            native_plan: self.native_plan.clone(),
            receipt: self.receipt.clone(),
            result_plan: self.result_plan.clone(),
        })
    }
    pub fn matches_anchor(&self, anchor: &ValidatedAnchor, binding: &WalletBinding) -> bool {
        anchor.scope() == &binding.chain_scope
            && anchor.authorization().authorization_id() == &self.checkpoint.authorization_id
            && anchor.authorization().artifact_hash() == &self.checkpoint.signed_hash
            && anchor.artifact().hash() == &self.checkpoint.artifact_hash
            && anchor.transaction_id() == self.checkpoint.transaction_id
            && anchor.topic_sequence() == self.checkpoint.topic_sequence
            && anchor.consensus_time() == self.checkpoint.consensus_time
    }
    pub fn validate(
        &self,
        binding: &WalletBinding,
        current: &IdentityState,
        checkpoints: &[Checkpoint],
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), Error> {
        let context = self.context(binding, verifier)?;
        let env = context.authorization.envelope();
        let intent = TransferIntent::decode(&env.operation)?;
        let next = context.authorization.next_state(&self.prior)?;
        if current != &next
            || !checkpoints.contains(&self.checkpoint)
            || env.purpose != "transfer"
            || !env.operation_context.is_empty()
            || intent.mode() != ExecutionMode::Execute
            || intent.network() != binding.chain_scope.network()
        {
            return Err(Error::InvalidSnapshot);
        }
        let expected = match self.phase {
            ExecutionPhase::AwaitingPlan => (false, false, false),
            ExecutionPhase::Submitted => (true, false, false),
            ExecutionPhase::Observed => (true, true, false),
            ExecutionPhase::ResultSubmitted => (true, true, true),
        };
        if (
            self.native_plan.is_some(),
            self.receipt.is_some(),
            self.result_plan.is_some(),
        ) != expected
        {
            return Err(Error::InvalidSnapshot);
        }
        for plan in [&self.native_plan, &self.result_plan].into_iter().flatten() {
            if plan.scope() != &binding.chain_scope
                || plan.transaction_id() == self.checkpoint.transaction_id
            {
                return Err(Error::InvalidSnapshot);
            }
        }
        if self
            .native_plan
            .as_ref()
            .zip(self.result_plan.as_ref())
            .is_some_and(|(native, result)| native == result)
        {
            return Err(Error::InvalidSnapshot);
        }
        if let Some(receipt) = &self.receipt {
            if receipt.authorization_id() != context.authorization.authorization_id()
                || receipt.artifact_hash() != context.artifact.hash()
                || receipt.operation_hash() != &ark30_crypto::hash_parts(&[&env.operation])
                || receipt.authorization_transaction() != self.checkpoint.transaction_id
                || receipt.authorization_topic_sequence() != self.checkpoint.topic_sequence
                || Some(receipt.native_transaction())
                    != self.native_plan.as_ref().map(|plan| plan.transaction_id())
                || receipt.fee_tinybars() > intent.maximum_fee().value()
                || receipt.consensus_time().seconds > env.expires_at
                || (
                    receipt.consensus_time().seconds,
                    receipt.consensus_time().nanos,
                ) <= (
                    self.checkpoint.consensus_time.seconds,
                    self.checkpoint.consensus_time.nanos,
                )
            {
                return Err(Error::InvalidSnapshot);
            }
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut fields = vec![
            (1, Value::Unsigned(1)),
            (
                2,
                Value::Map(vec![
                    (1, Value::Unsigned(self.prior.current_epoch)),
                    (2, Value::Unsigned(self.prior.next_sequence)),
                    (3, Value::Unsigned(self.prior.recovery_epoch)),
                    (4, Value::Bytes(self.prior.current_commitment.to_vec())),
                ]),
            ),
            (3, Value::Bytes(self.signed.clone())),
            (4, checkpoint_value(&self.checkpoint)),
            (
                5,
                Value::Unsigned(match self.phase {
                    ExecutionPhase::AwaitingPlan => 1,
                    ExecutionPhase::Submitted => 2,
                    ExecutionPhase::Observed => 3,
                    ExecutionPhase::ResultSubmitted => 4,
                }),
            ),
        ];
        if let Some(plan) = &self.native_plan {
            fields.push((6, Value::Text(plan.transaction_id().into())));
        }
        if let Some(receipt) = &self.receipt {
            fields.push((7, Value::Bytes(receipt.encode()?)));
        }
        if let Some(plan) = &self.result_plan {
            fields.push((8, Value::Text(plan.transaction_id().into())));
        }
        Ok(ark30_codec::encode(&Value::Map(fields))?)
    }
    pub fn decode(bytes: &[u8], binding: &WalletBinding) -> Result<Self, Error> {
        let fields = map(ark30_codec::decode(bytes)?, 5..=8)?;
        if number(&fields[0].1)? != 1 {
            return Err(Error::InvalidSnapshot);
        }
        let prior = map(fields[1].1.clone(), 4..=4)?;
        let phase = match number(&fields[4].1)? {
            1 => ExecutionPhase::AwaitingPlan,
            2 => ExecutionPhase::Submitted,
            3 => ExecutionPhase::Observed,
            4 => ExecutionPhase::ResultSubmitted,
            _ => return Err(Error::InvalidSnapshot),
        };
        let result = Self {
            prior: IdentityState {
                identity_id: binding.metadata.identity.clone(),
                policy_id: binding.metadata.policy_id,
                current_epoch: number(&prior[0].1)?,
                next_sequence: number(&prior[1].1)?,
                recovery_epoch: number(&prior[2].1)?,
                current_commitment: fixed(&prior[3].1)?,
            },
            signed: blob(&fields[2].1)?.to_vec(),
            checkpoint: decode_checkpoint(fields[3].1.clone())?,
            phase,
            native_plan: fields
                .get(5)
                .map(|(_, value)| {
                    Ok::<_, Error>(SubmissionPlan::new(
                        binding.chain_scope.clone(),
                        text(value)?,
                    )?)
                })
                .transpose()?,
            receipt: fields
                .get(6)
                .map(|(_, value)| Ok::<_, Error>(ExecutionReceipt::decode(blob(value)?)?))
                .transpose()?,
            result_plan: fields
                .get(7)
                .map(|(_, value)| {
                    Ok::<_, Error>(SubmissionPlan::new(
                        binding.chain_scope.clone(),
                        text(value)?,
                    )?)
                })
                .transpose()?,
        };
        if result.encode()?.as_slice() != bytes {
            return Err(Error::InvalidSnapshot);
        }
        Ok(result)
    }
}
pub(crate) fn encode_summary(summary: &ExecutionSummary) -> Result<Vec<u8>, Error> {
    Ok(ark30_codec::encode(&Value::Map(vec![
        (1, Value::Unsigned(1)),
        (2, Value::Bytes(summary.receipt.encode()?)),
        (3, Value::Text(summary.result_transaction_id.clone())),
        (4, Value::Unsigned(summary.result_topic_sequence)),
        (5, integer(summary.result_consensus_time.seconds)),
        (
            6,
            Value::Unsigned(summary.result_consensus_time.nanos.into()),
        ),
    ]))?)
}
pub(crate) fn decode_summary(bytes: &[u8]) -> Result<ExecutionSummary, Error> {
    let fields = map(ark30_codec::decode(bytes)?, 6..=6)?;
    if number(&fields[0].1)? != 1 {
        return Err(Error::InvalidSnapshot);
    }
    let summary = ExecutionSummary {
        receipt: ExecutionReceipt::decode(blob(&fields[1].1)?)?,
        result_transaction_id: text(&fields[2].1)?.into(),
        result_topic_sequence: number(&fields[3].1)?,
        result_consensus_time: ark30_chain::ConsensusTime {
            seconds: seconds(&fields[4].1)?,
            nanos: u32::try_from(number(&fields[5].1)?).map_err(|_| Error::InvalidSnapshot)?,
        },
    };
    validate_summary(&summary)?;
    if encode_summary(&summary)?.as_slice() != bytes {
        return Err(Error::InvalidSnapshot);
    }
    Ok(summary)
}
pub(crate) fn validate_summary(summary: &ExecutionSummary) -> Result<(), Error> {
    if summary.result_transaction_id.is_empty()
        || summary.result_transaction_id.len() > 256
        || summary.result_transaction_id.chars().any(char::is_control)
        || summary.result_transaction_id == summary.receipt.native_transaction()
        || summary.result_transaction_id == summary.receipt.authorization_transaction()
        || summary.result_topic_sequence <= summary.receipt.authorization_topic_sequence()
        || summary.result_consensus_time.nanos >= 1_000_000_000
        || (
            summary.result_consensus_time.seconds,
            summary.result_consensus_time.nanos,
        ) <= (
            summary.receipt.consensus_time().seconds,
            summary.receipt.consensus_time().nanos,
        )
    {
        return Err(Error::InvalidSnapshot);
    }
    Ok(())
}
fn checkpoint_value(c: &Checkpoint) -> Value {
    Value::Array(vec![
        Value::Bytes(c.authorization_id.to_vec()),
        Value::Bytes(c.signed_hash.to_vec()),
        Value::Bytes(c.artifact_hash.to_vec()),
        Value::Text(c.artifact_locator.clone()),
        Value::Text(c.transaction_id.clone()),
        Value::Unsigned(c.topic_sequence),
        integer(c.consensus_time.seconds),
        Value::Unsigned(c.consensus_time.nanos.into()),
    ])
}
fn decode_checkpoint(value: Value) -> Result<Checkpoint, Error> {
    let Value::Array(fields) = value else {
        return Err(Error::InvalidSnapshot);
    };
    if fields.len() != 8 {
        return Err(Error::InvalidSnapshot);
    }
    let result = Checkpoint {
        authorization_id: fixed(&fields[0])?,
        signed_hash: fixed(&fields[1])?,
        artifact_hash: fixed(&fields[2])?,
        artifact_locator: text(&fields[3])?.into(),
        transaction_id: text(&fields[4])?.into(),
        topic_sequence: number(&fields[5])?,
        consensus_time: ark30_chain::ConsensusTime {
            seconds: seconds(&fields[6])?,
            nanos: u32::try_from(number(&fields[7])?).map_err(|_| Error::InvalidSnapshot)?,
        },
    };
    if result.artifact_locator.len() > 512
        || result.transaction_id.len() > 256
        || result.topic_sequence == 0
        || result.consensus_time.nanos >= 1_000_000_000
    {
        return Err(Error::InvalidSnapshot);
    }
    Ok(result)
}
fn map(value: Value, count: std::ops::RangeInclusive<usize>) -> Result<Vec<(u64, Value)>, Error> {
    let Value::Map(fields) = value else {
        return Err(Error::InvalidSnapshot);
    };
    if !count.contains(&fields.len())
        || fields
            .iter()
            .enumerate()
            .any(|(i, (key, _))| *key != i as u64 + 1)
    {
        return Err(Error::InvalidSnapshot);
    }
    Ok(fields)
}
fn number(value: &Value) -> Result<u64, Error> {
    if let Value::Unsigned(n) = value {
        Ok(*n)
    } else {
        Err(Error::InvalidSnapshot)
    }
}
fn seconds(value: &Value) -> Result<i64, Error> {
    match value {
        Value::Unsigned(n) => i64::try_from(*n).map_err(|_| Error::InvalidSnapshot),
        Value::Negative(n) => Ok(*n),
        _ => Err(Error::InvalidSnapshot),
    }
}
fn blob(value: &Value) -> Result<&[u8], Error> {
    if let Value::Bytes(b) = value {
        Ok(b)
    } else {
        Err(Error::InvalidSnapshot)
    }
}
fn text(value: &Value) -> Result<&str, Error> {
    if let Value::Text(t) = value {
        if t.is_empty() || t.chars().any(char::is_control) {
            return Err(Error::InvalidSnapshot);
        }
        Ok(t)
    } else {
        Err(Error::InvalidSnapshot)
    }
}
fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], Error> {
    blob(value)?.try_into().map_err(|_| Error::InvalidSnapshot)
}
