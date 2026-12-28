//! Versioned application bytes. This module never chooses a key, principal or policy.
use super::{Digest, Error, Result, SigningPlan, UnixSeconds, hash};
use crate::{
    Checkpoint, MAX_PAYLOAD, Profile, Proof, UPGRADE,
    host::{Invoice, label},
};
use ark30_crypto::hash_parts;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Immutable field definition in wire and review order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    /// Unique case-sensitive label.
    pub name: String,
    /// Encoding and constraints for the value.
    pub kind: Kind,
}

/// Allowed types. Field values cross the application boundary as strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Case-sensitive identifier of 1–64 ASCII letters, digits or . _ -
    Id,
    /// Exactly 64 lowercase hexadecimal digits.
    Digest32,
    /// One member of a strictly increasing, nonempty list of IDs.
    Enum(Vec<String>),
    /// Canonical decimal u64. The label declares the unit included in the schema digest.
    Uint(String),
}

/// Declarative, trusted application definition. Pin at startup. Never accept a
/// caller-supplied definition as the authority for parsing or signing an action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSpec {
    /// Must be separately authorized by the policy.
    pub operation: String,
    /// Nonzero, increased for an encoding or meaning change.
    pub schema_version: u32,
    /// One through 32 fields, in the order shown to the reviewer.
    pub fields: Vec<Field>,
    /// A commit creates a synthetic delivery job in addition to the decision.
    pub queued: bool,
}

/// Authoritative application record, supplied by an authenticated integration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    /// Operation approved by local policy.
    pub operation: String,
    /// Explicit definition version.
    pub schema_version: u32,
    /// Stable resource within this tenant and operation.
    pub resource: String,
    /// Positive revision in the authoritative store.
    pub revision: u64,
    /// Stable business key across all operations in the authority.
    pub effect: String,
    /// Exact profile required for this record, checked against local policy.
    pub profile: Profile,
    /// Exact set of values. Use checked::decode at every raw JSON boundary.
    pub fields: BTreeMap<String, String>,
}

impl From<&Invoice> for Terms {
    fn from(i: &Invoice) -> Self {
        Self {
            operation: "invoice.approve".into(),
            schema_version: 1,
            resource: i.invoice.clone(),
            revision: i.revision,
            effect: i.effect.clone(),
            profile: i.profile,
            fields: BTreeMap::from([
                ("beneficiary".into(), i.beneficiary.clone()),
                ("currency".into(), i.currency.clone()),
                ("amountMinor".into(), i.amount_minor.to_string()),
            ]),
        }
    }
}

fn text(out: &mut Vec<u8>, value: &str) -> Result<()> {
    label(value)?;
    out.push(value.len() as u8);
    out.extend_from_slice(value.as_bytes());
    Ok(())
}
fn number(s: &str) -> Result<u64> {
    if s.len() > 20 || (s.starts_with('0') && s.len() > 1) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Rejected);
    }
    s.parse().map_err(|_| Error::Rejected)
}

impl ActionSpec {
    fn builtin(op: &str, queued: bool, fields: Vec<(&str, Kind)>) -> Self {
        Self {
            operation: op.into(),
            schema_version: 1,
            queued,
            fields: fields
                .into_iter()
                .map(|(name, kind)| Field {
                    name: name.into(),
                    kind,
                })
                .collect(),
        }
    }
    /// Legacy v1 invoice bytes, including currency and positive minor-unit checks.
    pub fn invoice() -> Self {
        Self::builtin(
            "invoice.approve",
            false,
            vec![
                ("beneficiary", Kind::Id),
                ("currency", Kind::Id),
                ("amountMinor", Kind::Uint("minor".into())),
            ],
        )
    }
    /// Preview jobs are restricted to the preview destination.
    pub fn preview() -> Self {
        Self::builtin(
            "preview.queue",
            true,
            vec![
                ("project", Kind::Id),
                ("artifact", Kind::Digest32),
                ("environment", Kind::Enum(vec!["preview".into()])),
                ("requestedBy", Kind::Id),
            ],
        )
    }
    /// Validate a schema and hash its binary representation. Integer lengths
    /// and tags are one byte, except the big-endian u32 version. Text is ASCII
    /// with a byte-length prefix. Encoded order is operation, version, queue flag,
    /// count, then each name, type and any enum list or integer unit.
    pub fn digest(&self) -> Result<Digest> {
        if self.operation == UPGRADE
            || self.schema_version == 0
            || !(1..=32).contains(&self.fields.len())
            || (self.schema_version == 1
                && ((self.operation == "invoice.approve" && *self != Self::invoice())
                    || (self.operation == "preview.queue" && *self != Self::preview())))
        {
            return Err(Error::Rejected);
        }
        let mut bytes = b"HOL-ARK-30/SCHEMA/v1\0".to_vec();
        text(&mut bytes, &self.operation)?;
        bytes.extend(self.schema_version.to_be_bytes());
        bytes.push(u8::from(self.queued));
        bytes.push(self.fields.len() as u8);
        let mut names = BTreeSet::new();
        for field in &self.fields {
            if !names.insert(&field.name) {
                return Err(Error::Rejected);
            }
            text(&mut bytes, &field.name)?;
            match &field.kind {
                Kind::Id => bytes.push(1),
                Kind::Digest32 => bytes.push(2),
                Kind::Enum(choices) => {
                    if !(1..=32).contains(&choices.len())
                        || choices.windows(2).any(|pair| pair[0] >= pair[1])
                    {
                        return Err(Error::Rejected);
                    }
                    bytes.extend([3, choices.len() as u8]);
                    for choice in choices {
                        text(&mut bytes, choice)?;
                    }
                }
                Kind::Uint(unit) => {
                    bytes.push(4);
                    text(&mut bytes, unit)?;
                }
            }
        }
        if bytes.len() > MAX_PAYLOAD {
            return Err(Error::Capacity);
        }
        Ok(hash_parts(&[&bytes]))
    }
    /// Canonical payload. Versioned new actions bind the definition, tenant,
    /// resource, revision, effect, request and ordered typed values. The existing
    /// Adaptive/1 envelope separately signs the profile, identity and validity.
    pub fn payload(&self, tenant: &str, terms: &Terms, request: &str) -> Result<Vec<u8>> {
        let digest = self.digest()?;
        if terms.operation != self.operation
            || terms.schema_version != self.schema_version
            || terms.revision == 0
            || terms.fields.len() != self.fields.len()
        {
            return Err(Error::Rejected);
        }
        let mut bytes = b"HOL-ARK-30/ACTION/v1\0".to_vec();
        text(&mut bytes, &self.operation)?;
        bytes.extend(self.schema_version.to_be_bytes());
        bytes.extend(digest);
        text(&mut bytes, tenant)?;
        text(&mut bytes, &terms.resource)?;
        bytes.extend(terms.revision.to_be_bytes());
        text(&mut bytes, &terms.effect)?;
        text(&mut bytes, request)?;
        for field in &self.fields {
            let value = terms.fields.get(&field.name).ok_or(Error::Rejected)?;
            match &field.kind {
                Kind::Id => text(&mut bytes, value)?,
                Kind::Enum(choices) if choices.contains(value) => text(&mut bytes, value)?,
                Kind::Enum(_) => return Err(Error::Rejected),
                Kind::Digest32 => {
                    if value.len() != 64 || value.bytes().any(|b| b.is_ascii_uppercase()) {
                        return Err(Error::Rejected);
                    }
                    bytes.extend(hex::decode(value).map_err(|_| Error::Rejected)?);
                }
                Kind::Uint(_) => bytes.extend(number(value)?.to_be_bytes()),
            }
        }
        if self.operation == "invoice.approve" && self.schema_version == 1 {
            return Invoice {
                tenant: tenant.into(),
                invoice: terms.resource.clone(),
                revision: terms.revision,
                effect: terms.effect.clone(),
                profile: terms.profile,
                beneficiary: terms.fields["beneficiary"].clone(),
                currency: terms.fields["currency"].clone(),
                amount_minor: number(&terms.fields["amountMinor"])?,
            }
            .action(request);
        }
        if bytes.len() > MAX_PAYLOAD {
            return Err(Error::Capacity);
        }
        Ok(bytes)
    }
}

/// Prepared request. Verify tenant, principal and request against the authenticated
/// session and persisted request ID, then use [Review::plan] before signing.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    /// Tenant bound into the payload.
    pub tenant: String,
    /// Principal bound by the host to this preparation.
    pub approver: String,
    /// One persistent request ID.
    pub request: String,
    /// Definition in review order.
    pub spec: ActionSpec,
    /// Exact business record.
    pub terms: Terms,
    /// Public state used by the host to prepare this action.
    pub predecessor: Checkpoint,
    /// Prepared proof, with any mandatory issuer signatures.
    pub proof: Proof,
}

impl Review {
    /// Compare with a separately trusted checkpoint, definition and record,
    /// reconstruct the envelope and derive the required account slots.
    pub fn plan(
        &self,
        expected: &Checkpoint,
        spec: &ActionSpec,
        terms: &Terms,
        now: UnixSeconds,
    ) -> Result<SigningPlan> {
        label(&self.approver)?;
        if &self.terms != terms || &self.spec != spec || hash(&self.predecessor)? != hash(expected)?
        {
            return Err(Error::Rejected);
        }
        SigningPlan::new(
            expected,
            self.proof.clone(),
            &terms.operation,
            &spec.payload(&self.tenant, terms, &self.request)?,
            terms.profile,
            now,
        )
    }
}
