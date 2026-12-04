use crate::{Error, ValidatedAnchor, bounded_text, receipt::number};
use ark30_codec::Value;
use ark30_core::VerifiedAuthorization;
use std::{fmt, str::FromStr};

/// Exact nonzero HBAR quantity, with no floating point or signed overflow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tinybars(u64);
impl Tinybars {
    /// Accept 1..=i64::MAX tinybars, suitable for exact debit/credit construction.
    pub fn new(value: u64) -> Result<Self, Error> {
        if value == 0 || value > i64::MAX as u64 {
            return Err(Error::Limit);
        }
        Ok(Self(value))
    }
    /// Exact integer tinybars.
    pub fn value(self) -> u64 {
        self.0
    }
    /// Parse canonical nonnegative decimal HBAR with at most eight fractional
    /// digits. Reject signs, exponents, whitespace, leading zeros and rounding.
    pub fn parse_hbar(text: &str) -> Result<Self, Error> {
        if text.is_empty() || text.len() > 32 {
            return Err(Error::Limit);
        }
        let mut parts = text.split('.');
        let whole = decimal(parts.next().ok_or(Error::InvalidFormat)?)?;
        let fraction = if let Some(fraction) = parts.next() {
            if fraction.is_empty()
                || fraction.len() > 8
                || !fraction.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Error::InvalidFormat);
            }
            fraction.parse::<u64>().map_err(|_| Error::Limit)?
                * 10u64.pow(8 - fraction.len() as u32)
        } else {
            0
        };
        if parts.next().is_some() {
            return Err(Error::InvalidFormat);
        }
        Self::new(
            whole
                .checked_mul(100_000_000)
                .and_then(|whole| whole.checked_add(fraction))
                .ok_or(Error::Limit)?,
        )
    }
    /// Canonical semantic HBAR display with exactly eight fractional digits.
    pub fn hbar_decimal(self) -> String {
        format!("{}.{:08}", self.0 / 100_000_000, self.0 % 100_000_000)
    }
}
/// Numeric Hedera account identity. Alias/checksum forms require a future explicit
/// operation version; v1 never silently normalizes an unbound destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NumericAccountId {
    shard: u64,
    realm: u64,
    number: u64,
}
impl NumericAccountId {
    /// Construct bounded nonnegative shard/realm and a nonzero account number.
    pub fn new(shard: u64, realm: u64, number: u64) -> Result<Self, Error> {
        if shard > i64::MAX as u64
            || realm > i64::MAX as u64
            || number == 0
            || number > i64::MAX as u64
        {
            return Err(Error::Limit);
        }
        Ok(Self {
            shard,
            realm,
            number,
        })
    }
    /// Numeric shard.
    pub fn shard(self) -> u64 {
        self.shard
    }
    /// Numeric realm.
    pub fn realm(self) -> u64 {
        self.realm
    }
    /// Numeric account number.
    pub fn number(self) -> u64 {
        self.number
    }
}
impl fmt::Display for NumericAccountId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.shard, self.realm, self.number)
    }
}
impl FromStr for NumericAccountId {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self, Error> {
        if text.len() > 59 {
            return Err(Error::Limit);
        }
        let parts: Vec<_> = text.split('.').collect();
        if parts.len() != 3 {
            return Err(Error::InvalidFormat);
        }
        Self::new(decimal(parts[0])?, decimal(parts[1])?, decimal(parts[2])?)
    }
}
fn decimal(text: &str) -> Result<u64, Error> {
    if text.is_empty()
        || text.len() > 19
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(Error::InvalidFormat);
    }
    text.parse().map_err(|_| Error::Limit)
}

/// Signed native-execution choice. Audit-only cannot later become a transfer.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ExecutionMode {
    /// Anchor/rotate only; the native transfer gate always rejects this mode.
    #[default]
    AuditOnly,
    /// Exact intent may execute after canonical anchoring and live fee/scope gates.
    Execute,
}
/// Immutable canonical HBAR transfer intent, structurally validated only.
/// Every native field and the execution mode is included in signed operation bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferIntent {
    network: String,
    source: NumericAccountId,
    destination: NumericAccountId,
    amount: Tinybars,
    maximum_fee: Tinybars,
    memo: String,
    mode: ExecutionMode,
}
impl TransferIntent {
    /// Bind exact native values before wallet preparation/semantic approval.
    pub fn new(
        network: &str,
        source: NumericAccountId,
        destination: NumericAccountId,
        amount: Tinybars,
        maximum_fee: Tinybars,
        memo: &str,
        mode: ExecutionMode,
    ) -> Result<Self, Error> {
        bounded_text(network, 128)?;
        if !matches!(
            network,
            "hedera:local" | "hedera:testnet" | "hedera:mainnet"
        ) || source == destination
        {
            return Err(Error::OperationRejected);
        }
        if memo.len() > 100 {
            return Err(Error::Limit);
        }
        if memo.chars().any(char::is_control) {
            return Err(Error::InvalidFormat);
        }
        Ok(Self {
            network: network.into(),
            source,
            destination,
            amount,
            maximum_fee,
            memo: memo.into(),
            mode,
        })
    }
    /// Exact signed network namespace.
    pub fn network(&self) -> &str {
        &self.network
    }
    /// Exact debited account; must match independently configured native operator.
    pub fn source(&self) -> NumericAccountId {
        self.source
    }
    /// Exact credited account.
    pub fn destination(&self) -> NumericAccountId {
        self.destination
    }
    /// Exact debit/credit quantity.
    pub fn amount(&self) -> Tinybars {
        self.amount
    }
    /// Maximum signed native transfer fee (separate from consensus anchoring fee).
    pub fn maximum_fee(&self) -> Tinybars {
        self.maximum_fee
    }
    /// Exact signed native transaction memo.
    pub fn memo(&self) -> &str {
        &self.memo
    }
    /// Signed audit/execution choice.
    pub fn mode(&self) -> ExecutionMode {
        self.mode
    }
    /// Canonical v1 map with kind, network, source/destination, amount, fee, memo, mode.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Ok(ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Text("hedera:hbar-transfer".into())),
            (3, Value::Text(self.network.clone())),
            (4, Value::Text(self.source.to_string())),
            (5, Value::Text(self.destination.to_string())),
            (6, Value::Unsigned(self.amount.value())),
            (7, Value::Unsigned(self.maximum_fee.value())),
            (8, Value::Text(self.memo.clone())),
            (
                9,
                Value::Unsigned(if self.mode == ExecutionMode::AuditOnly {
                    1
                } else {
                    2
                }),
            ),
        ]))?)
    }
    /// Strict structural decode. No signing, policy trust or execution is implied.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        if data.len() > 512 {
            return Err(Error::Limit);
        }
        let Value::Map(fields) = ark30_codec::decode(data)? else {
            return Err(Error::InvalidFormat);
        };
        if fields.len() != 9
            || fields
                .iter()
                .enumerate()
                .any(|(i, (key, _))| *key != i as u64 + 1)
            || number(&fields[0].1)? != 1
            || text(&fields[1].1)? != "hedera:hbar-transfer"
        {
            return Err(Error::InvalidFormat);
        }
        let mode = match number(&fields[8].1)? {
            1 => ExecutionMode::AuditOnly,
            2 => ExecutionMode::Execute,
            _ => return Err(Error::OperationRejected),
        };
        let result = Self::new(
            text(&fields[2].1)?,
            text(&fields[3].1)?.parse()?,
            text(&fields[4].1)?.parse()?,
            Tinybars::new(number(&fields[5].1)?)?,
            Tinybars::new(number(&fields[6].1)?)?,
            text(&fields[7].1)?,
            mode,
        )?;
        if result.encode()?.as_slice() != data {
            return Err(Error::InvalidFormat);
        }
        Ok(result)
    }
}
fn text(value: &Value) -> Result<&str, Error> {
    if let Value::Text(text) = value {
        Ok(text)
    } else {
        Err(Error::InvalidFormat)
    }
}

/// Privately constructed native transfer gate; no public constructor. A verified
/// signature alone cannot mint it without queried canonical anchor and live checks.
#[derive(Clone, Debug)]
pub struct AuthorizedTransfer {
    intent: TransferIntent,
    authorization_id: [u8; 64],
}
impl AuthorizedTransfer {
    /// Exact signed intent, immutable; native adapters must build only these fields.
    pub fn intent(&self) -> &TransferIntent {
        &self.intent
    }
    /// Exact anchored ARK action ID.
    pub fn authorization_id(&self) -> &[u8; 64] {
        &self.authorization_id
    }
}
/// Validate a native execution gate using independent operator/network/fee config
/// and trusted live time. Mainnet requires this crate's explicit feature; runtime
/// permission is additionally the client's/concrete adapter's responsibility.
/// v1 requires purpose transfer and empty
/// context, so unknown contextual conditions cannot be silently ignored.
pub fn authorize_transfer(
    authorization: &VerifiedAuthorization,
    anchor: &ValidatedAnchor,
    configured_network: &str,
    configured_operator: NumericAccountId,
    fee_ceiling: Tinybars,
    now: i64,
) -> Result<AuthorizedTransfer, Error> {
    if configured_network == "hedera:mainnet" && !cfg!(feature = "mainnet") {
        return Err(Error::OperationRejected);
    }
    let env = authorization.envelope();
    let intent = TransferIntent::decode(&env.operation)?;
    if env.purpose != "transfer"
        || !env.operation_context.is_empty()
        || intent.mode != ExecutionMode::Execute
        || env.network_id != configured_network
        || intent.network != configured_network
        || anchor.scope().network() != configured_network
        || intent.source != configured_operator
        || intent.maximum_fee.value() > fee_ceiling.value()
        || authorization.authorization_id() != anchor.authorization().authorization_id()
        || authorization.artifact_hash() != anchor.authorization().artifact_hash()
    {
        return Err(Error::OperationRejected);
    }
    if now > env.expires_at || i128::from(env.issued_at) > i128::from(now) + 120 {
        return Err(Error::InvalidConsensusTime);
    }
    Ok(AuthorizedTransfer {
        intent,
        authorization_id: *authorization.authorization_id(),
    })
}
