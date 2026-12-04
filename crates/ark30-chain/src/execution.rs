use crate::{
    ChainAdapter, ChainScope, ConsensusTime, Error, ExecutionMode, SubmissionPlan, TransferIntent,
    ValidatedAnchor, bounded_text,
    receipt::{bytes, number},
};
use ark30_codec::{Value, integer};
use ark30_core::VerifiedAuthorization;

/// Authoritative native consensus outcome, distinct from transport acknowledgment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecutionStatus {
    /// Observed native transaction succeeded.
    Succeeded,
    /// Observed native transaction failed; ARK rotation remains authoritative.
    Failed(String),
}
impl ExecutionStatus {
    /// Stable native status code, bounded and free of control characters.
    pub fn code(&self) -> &str {
        match self {
            Self::Succeeded => "SUCCESS",
            Self::Failed(code) => code,
        }
    }
    fn validate(&self) -> Result<(), Error> {
        bounded_text(self.code(), 64)?;
        if !self
            .code()
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            || matches!(self, Self::Failed(code) if code == "SUCCESS")
        {
            return Err(Error::InvalidFormat);
        }
        Ok(())
    }
}
/// Raw independent native observation, not a validated token. Concrete adapters
/// reconstruct the exact canonical operation from fetched native transaction body
/// and reject extra debits/credits/token/allowance/schedule fields rather than omit
/// them. They bind payer/ID/network, signed fee, memo and consensus record.
#[derive(Clone)]
pub struct ExecutionObservation {
    /// Independently selected observer network and authorization topic.
    pub scope: ChainScope,
    /// Actual native transfer transaction ID.
    pub transaction_id: String,
    /// Actual native consensus timestamp, not a local wall-clock label.
    pub consensus_time: ConsensusTime,
    /// Exact reconstructed TransferIntent bytes including signed native fields.
    pub operation_bytes: Vec<u8>,
    /// Actual native consensus status.
    pub status: ExecutionStatus,
    /// Actual charged fee in tinybars, including failure fees.
    pub fee_tinybars: u64,
}
/// Compact public execution result, structurally decoded only. Mutating adapters
/// accept ValidatedExecution instead; a decoded receipt cannot claim success.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionReceipt {
    authorization_id: [u8; 64],
    artifact_hash: [u8; 64],
    operation_hash: [u8; 64],
    authorization_transaction: String,
    authorization_topic_sequence: u64,
    native_transaction: String,
    status: ExecutionStatus,
    fee_tinybars: u64,
    consensus_time: ConsensusTime,
}
impl ExecutionReceipt {
    /// Stable anchored ARK action ID.
    pub fn authorization_id(&self) -> &[u8; 64] {
        &self.authorization_id
    }
    /// Full public wrapper content address.
    pub fn artifact_hash(&self) -> &[u8; 64] {
        &self.artifact_hash
    }
    /// Exact signed operation hash.
    pub fn operation_hash(&self) -> &[u8; 64] {
        &self.operation_hash
    }
    /// Actual original authorization HCS transaction ID.
    pub fn authorization_transaction(&self) -> &str {
        &self.authorization_transaction
    }
    /// Actual original authorization topic sequence.
    pub fn authorization_topic_sequence(&self) -> u64 {
        self.authorization_topic_sequence
    }
    /// Actual native transfer transaction ID.
    pub fn native_transaction(&self) -> &str {
        &self.native_transaction
    }
    /// Observed native consensus outcome; failure never undoes rotation.
    pub fn status(&self) -> &ExecutionStatus {
        &self.status
    }
    /// Actual native charged fee.
    pub fn fee_tinybars(&self) -> u64 {
        self.fee_tinybars
    }
    /// Actual native consensus timestamp.
    pub fn consensus_time(&self) -> ConsensusTime {
        self.consensus_time
    }
    /// Exact canonical linked result <=1024 bytes, distinct from ArkReceiptV1.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let bytes = ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Text("ark30:execution-result".into())),
            (3, Value::Bytes(self.authorization_id.to_vec())),
            (4, Value::Bytes(self.artifact_hash.to_vec())),
            (5, Value::Bytes(self.operation_hash.to_vec())),
            (6, Value::Text(self.authorization_transaction.clone())),
            (7, Value::Unsigned(self.authorization_topic_sequence)),
            (8, Value::Text(self.native_transaction.clone())),
            (
                9,
                Value::Unsigned(if self.status == ExecutionStatus::Succeeded {
                    1
                } else {
                    2
                }),
            ),
            (10, Value::Text(self.status.code().into())),
            (11, Value::Unsigned(self.fee_tinybars)),
            (12, integer(self.consensus_time.seconds)),
            (13, Value::Unsigned(self.consensus_time.nanos.into())),
        ]))?;
        if bytes.len() > crate::MAX_RECEIPT {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    /// Untrusted structural decode; no public validated-result constructor.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        if data.len() > crate::MAX_RECEIPT {
            return Err(Error::Limit);
        }
        let Value::Map(fields) = ark30_codec::decode(data)? else {
            return Err(Error::InvalidFormat);
        };
        if fields.len() != 13
            || fields
                .iter()
                .enumerate()
                .any(|(i, (key, _))| *key != i as u64 + 1)
            || number(&fields[0].1)? != 1
            || text(&fields[1].1)? != "ark30:execution-result"
        {
            return Err(Error::InvalidFormat);
        }
        let status = match number(&fields[8].1)? {
            1 if text(&fields[9].1)? == "SUCCESS" => ExecutionStatus::Succeeded,
            2 => ExecutionStatus::Failed(text(&fields[9].1)?.into()),
            _ => return Err(Error::InvalidFormat),
        };
        let seconds = match &fields[11].1 {
            Value::Unsigned(n) => i64::try_from(*n).map_err(|_| Error::InvalidFormat)?,
            Value::Negative(n) => *n,
            _ => return Err(Error::InvalidFormat),
        };
        let result = Self {
            authorization_id: fixed(&fields[2].1)?,
            artifact_hash: fixed(&fields[3].1)?,
            operation_hash: fixed(&fields[4].1)?,
            authorization_transaction: text(&fields[5].1)?.into(),
            authorization_topic_sequence: number(&fields[6].1)?,
            native_transaction: text(&fields[7].1)?.into(),
            status,
            fee_tinybars: number(&fields[10].1)?,
            consensus_time: ConsensusTime {
                seconds,
                nanos: u32::try_from(number(&fields[12].1)?).map_err(|_| Error::InvalidFormat)?,
            },
        };
        result.validate()?;
        if result.encode()?.as_slice() != data {
            return Err(Error::InvalidFormat);
        }
        Ok(result)
    }
    fn validate(&self) -> Result<(), Error> {
        bounded_text(&self.authorization_transaction, 256)?;
        bounded_text(&self.native_transaction, 256)?;
        self.status.validate()?;
        if self.authorization_topic_sequence == 0
            || self.native_transaction == self.authorization_transaction
            || self.consensus_time.nanos >= 1_000_000_000
            || self.fee_tinybars > i64::MAX as u64
        {
            return Err(Error::InvalidFormat);
        }
        Ok(())
    }
}
fn text(value: &Value) -> Result<&str, Error> {
    if let Value::Text(text) = value {
        Ok(text)
    } else {
        Err(Error::InvalidFormat)
    }
}
fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], Error> {
    bytes(value)?.try_into().map_err(|_| Error::InvalidFormat)
}

/// Independently queried and validated native execution. No public constructor.
///
/// ```compile_fail
/// use ark30_chain::ValidatedExecution;
/// let forged = ValidatedExecution {};
/// ```
#[derive(Clone, Debug)]
pub struct ValidatedExecution {
    receipt: ExecutionReceipt,
    scope: ChainScope,
}
impl ValidatedExecution {
    /// Exact linked execution record for anchoring/reporting.
    pub fn receipt(&self) -> &ExecutionReceipt {
        &self.receipt
    }
    /// Independently queried scope.
    pub fn scope(&self) -> &ChainScope {
        &self.scope
    }
}
/// Raw independently retrieved result HCS observation, not a rotation proof.
#[derive(Clone)]
pub struct ExecutionResultObservation {
    /// Independently configured observer scope.
    pub scope: ChainScope,
    /// Actual linked-result HCS transaction ID.
    pub transaction_id: String,
    /// Actual linked-result topic sequence, after authorization's sequence.
    pub topic_sequence: u64,
    /// Actual result HCS consensus time, after native execution.
    pub consensus_time: ConsensusTime,
    /// Exact compact linked-result bytes.
    pub receipt_bytes: Vec<u8>,
}
/// Exact execution result proven included through independent adapter lookup.
#[derive(Clone, Debug)]
pub struct ValidatedExecutionResult {
    execution: ValidatedExecution,
    transaction_id: String,
    topic_sequence: u64,
    consensus_time: ConsensusTime,
}
impl ValidatedExecutionResult {
    /// Independently validated native outcome.
    pub fn execution(&self) -> &ValidatedExecution {
        &self.execution
    }
    /// Actual result HCS identity.
    pub fn transaction_id(&self) -> &str {
        &self.transaction_id
    }
    /// Actual result HCS topic sequence.
    pub fn topic_sequence(&self) -> u64 {
        self.topic_sequence
    }
    /// Actual result HCS consensus timestamp.
    pub fn consensus_time(&self) -> ConsensusTime {
        self.consensus_time
    }
}
/// Validate queried exact native execution against signed intent and canonical
/// authorization anchor. Historical lookup is permitted; native execution itself
/// must have occurred within signed validity and after the authorization anchor.
pub async fn confirm_execution(
    adapter: &dyn ChainAdapter,
    authorization: &VerifiedAuthorization,
    anchor: &ValidatedAnchor,
    plan: &SubmissionPlan,
) -> Result<Option<ValidatedExecution>, Error> {
    query_execution(adapter, authorization, anchor, plan)
        .await?
        .map(validate_queried_execution)
        .transpose()
}
/// Opaque independently queried native body/outcome, without proof of validity.
/// Call validate_queried_execution on a bounded CPU worker; no public constructor.
pub struct QueriedExecution {
    scope: ChainScope,
    authorization: VerifiedAuthorization,
    anchor: ValidatedAnchor,
    plan: SubmissionPlan,
    observed: ExecutionObservation,
}
/// Query exact native identity from a trusted adapter, without parsing/hashing.
pub async fn query_execution(
    adapter: &dyn ChainAdapter,
    authorization: &VerifiedAuthorization,
    anchor: &ValidatedAnchor,
    plan: &SubmissionPlan,
) -> Result<Option<QueriedExecution>, Error> {
    if plan.scope() != adapter.scope() || anchor.scope() != adapter.scope() {
        return Err(Error::BindingMismatch);
    }
    let Some(observed) = adapter
        .lookup_execution(authorization, anchor, plan)
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(QueriedExecution {
        scope: adapter.scope().clone(),
        authorization: authorization.clone(),
        anchor: anchor.clone(),
        plan: plan.clone(),
        observed,
    }))
}
/// Validate queried exact native body/status/fee/time against its canonical ARK
/// anchor and signed intent. No native body fields may be omitted by the adapter.
pub fn validate_queried_execution(queried: QueriedExecution) -> Result<ValidatedExecution, Error> {
    let QueriedExecution {
        scope,
        authorization,
        anchor,
        plan,
        observed,
    } = queried;
    let env = authorization.envelope();
    let intent = TransferIntent::decode(&env.operation)?;
    if plan.scope() != &scope
        || anchor.scope() != &scope
        || env.network_id != scope.network()
        || intent.network() != scope.network()
        || env.purpose != "transfer"
        || !env.operation_context.is_empty()
        || intent.mode() != ExecutionMode::Execute
        || authorization.authorization_id() != anchor.authorization().authorization_id()
        || authorization.artifact_hash() != anchor.authorization().artifact_hash()
        || plan.transaction_id() == anchor.transaction_id()
    {
        return Err(Error::BindingMismatch);
    }
    if observed.scope != scope
        || observed.transaction_id != plan.transaction_id()
        || observed.operation_bytes != env.operation
        || observed.fee_tinybars > intent.maximum_fee().value()
        || observed.consensus_time.nanos >= 1_000_000_000
    {
        return Err(Error::BindingMismatch);
    }
    if (
        observed.consensus_time.seconds,
        observed.consensus_time.nanos,
    ) <= (
        anchor.consensus_time().seconds,
        anchor.consensus_time().nanos,
    ) || observed.consensus_time.seconds > env.expires_at
        || i128::from(env.issued_at) > i128::from(observed.consensus_time.seconds) + 120
    {
        return Err(Error::InvalidConsensusTime);
    }
    let receipt = ExecutionReceipt {
        authorization_id: *authorization.authorization_id(),
        artifact_hash: *anchor.artifact().hash(),
        operation_hash: ark30_crypto::hash_parts(&[&env.operation]),
        authorization_transaction: anchor.transaction_id().into(),
        authorization_topic_sequence: anchor.topic_sequence(),
        native_transaction: observed.transaction_id,
        status: observed.status,
        fee_tinybars: observed.fee_tinybars,
        consensus_time: observed.consensus_time,
    };
    receipt.validate()?;
    Ok(ValidatedExecution {
        receipt,
        scope: observed.scope,
    })
}
/// Independently validate result HCS inclusion. It cannot authorize another key
/// rotation or replace original authorization/native IDs. Result publication may
/// happen after signed expiry because it reports a previously valid execution.
pub async fn confirm_execution_result(
    adapter: &dyn ChainAdapter,
    execution: &ValidatedExecution,
    plan: &SubmissionPlan,
) -> Result<Option<ValidatedExecutionResult>, Error> {
    query_execution_result(adapter, execution, plan)
        .await?
        .map(validate_queried_execution_result)
        .transpose()
}
/// Opaque independently queried linked-result HCS record, without proof of
/// validity. Validation may execute on a worker; no public constructor exists.
pub struct QueriedExecutionResult {
    scope: ChainScope,
    execution: ValidatedExecution,
    plan: SubmissionPlan,
    observed: ExecutionResultObservation,
}
/// Query exact linked-result identity from the explicitly trusted adapter.
pub async fn query_execution_result(
    adapter: &dyn ChainAdapter,
    execution: &ValidatedExecution,
    plan: &SubmissionPlan,
) -> Result<Option<QueriedExecutionResult>, Error> {
    if execution.scope() != adapter.scope() || plan.scope() != adapter.scope() {
        return Err(Error::BindingMismatch);
    }
    let Some(observed) = adapter.lookup_execution_result(execution, plan).await? else {
        return Ok(None);
    };
    Ok(Some(QueriedExecutionResult {
        scope: adapter.scope().clone(),
        execution: execution.clone(),
        plan: plan.clone(),
        observed,
    }))
}
/// Validate exact queried result bytes, original transaction links and actual
/// topic/time ordering. This cannot promote keys or grant new native execution.
pub fn validate_queried_execution_result(
    queried: QueriedExecutionResult,
) -> Result<ValidatedExecutionResult, Error> {
    let QueriedExecutionResult {
        scope,
        execution,
        plan,
        observed,
    } = queried;
    let receipt = execution.receipt();
    if execution.scope() != &scope
        || plan.scope() != &scope
        || plan.transaction_id() == receipt.native_transaction()
        || plan.transaction_id() == receipt.authorization_transaction()
    {
        return Err(Error::BindingMismatch);
    }
    if observed.scope != scope
        || observed.transaction_id != plan.transaction_id()
        || observed.topic_sequence <= receipt.authorization_topic_sequence()
        || observed.consensus_time.nanos >= 1_000_000_000
        || observed.receipt_bytes != receipt.encode()?
    {
        return Err(Error::BindingMismatch);
    }
    if (
        observed.consensus_time.seconds,
        observed.consensus_time.nanos,
    ) <= (
        receipt.consensus_time().seconds,
        receipt.consensus_time().nanos,
    ) {
        return Err(Error::InvalidConsensusTime);
    }
    Ok(ValidatedExecutionResult {
        execution,
        transaction_id: observed.transaction_id,
        topic_sequence: observed.topic_sequence,
        consensus_time: observed.consensus_time,
    })
}
