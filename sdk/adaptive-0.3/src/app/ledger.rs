//! Persisted state and recovery invariants shared by both stores.
use super::{
    ActionSpec, Cancellation, DecisionStore, Delivery, Digest, Error, Host, MAX_ACTIONS,
    MAX_ATTEMPTS, MAX_QUEUE, MAX_STATE, Position, Receipt, Result, Review, Stats, Terms,
    Transition, checked_proof, encode,
    evidence::{MAX_TRANSITIONS, verify_decision},
    hash, pin,
};
use crate::{Anchor, Checkpoint, Profile, host::label};
use ark30_crypto::hash_parts;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const FORMAT: &str = "ARK-30/APPLICATION-STATE/1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub proposer: String,
    pub terms: Terms,
    pub approved: Option<String>,
    pub cancellation: Option<Cancellation>,
    pub delivery: Option<Delivery>,
}
impl Record {
    pub fn pending(&self) -> Result<()> {
        if self.cancellation.is_some() {
            return Err(Error::Cancelled);
        }
        if self.approved.is_some() {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub fn check_proposer(&self) -> Result<()> {
        label(&self.proposer)?;
        if self.terms.operation == "preview.queue"
            && self.terms.schema_version == 1
            && self.terms.fields.get("requestedBy") != Some(&self.proposer)
        {
            return Err(Error::Rejected);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    pub review: Review,
    pub receipt: Option<Receipt>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ledger {
    format: String,
    pub tenant: String,
    pub origin: Anchor,
    pub checkpoint: Checkpoint,
    pub generation: u64,
    pub suspended: bool,
    pub last_time: u64,
    pub specs: Vec<ActionSpec>,
    pub active: BTreeMap<String, u32>,
    pub records: BTreeMap<String, Record>,
    pub attempts: BTreeMap<String, Attempt>,
    pub transitions: Vec<Transition>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_digest"
    )]
    pub imported_from: Option<Digest>,
}

mod optional_digest {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        d: &Option<Digest>,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        d.as_ref().map(hex::encode).serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<Digest>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| hex::FromHex::from_hex(s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

impl Ledger {
    pub fn new<S: DecisionStore>(host: &Host<S>, origin: Anchor) -> Result<Self> {
        let checkpoint =
            Checkpoint::install(origin.clone(), &host.genesis).map_err(|_| Error::Rejected)?;
        let mut active = BTreeMap::new();
        for spec in &host.specs {
            origin
                .config
                .select(&spec.operation, None)
                .map_err(|_| Error::Rejected)?;
            if active
                .insert(spec.operation.clone(), spec.schema_version)
                .is_some()
            {
                return Err(Error::Conflict);
            }
        }
        Ok(Self {
            format: FORMAT.into(),
            tenant: host.tenant.clone(),
            origin,
            checkpoint,
            generation: 0,
            suspended: false,
            last_time: 0,
            specs: host.specs.clone(),
            active,
            records: BTreeMap::new(),
            attempts: BTreeMap::new(),
            transitions: vec![],
            imported_from: None,
        })
    }

    pub fn pack(&self) -> Result<Vec<u8>> {
        let body = encode(self)?;
        if body.len() > MAX_STATE - 64 {
            return Err(Error::Capacity);
        }
        let mut bytes = Vec::with_capacity(64 + body.len());
        bytes.extend(hash_parts(&[FORMAT.as_bytes(), &body]));
        bytes.extend(body);
        Ok(bytes)
    }

    pub fn unpack<S: DecisionStore>(bytes: &[u8], host: &Host<S>) -> Result<(Self, Position)> {
        if !(65..=MAX_STATE).contains(&bytes.len()) {
            return Err(Error::RecoveryRequired);
        }
        let (prefix, body) = bytes.split_at(64);
        let digest = hash_parts(&[FORMAT.as_bytes(), body]);
        if digest != prefix {
            return Err(Error::RecoveryRequired);
        }
        // Bytes are private storage, encoded only by pack(). The checksum detects
        // accidental corruption. It is not a substitute for an external witness.
        let state: Self = serde_json::from_slice(body).map_err(|_| Error::RecoveryRequired)?;
        if state.format != FORMAT
            || state.tenant != host.tenant
            || pin(&state.origin).ok() != Some(host.genesis)
            || state.records.len() > MAX_ACTIONS
            || state.attempts.len() > MAX_ATTEMPTS
            || state.transitions.len() > MAX_TRANSITIONS
            || state.specs.len() > MAX_ACTIONS
        {
            return Err(Error::RecoveryRequired);
        }
        for spec in &state.specs {
            let active = state.active.get(&spec.operation) == Some(&spec.schema_version);
            let pinned = host
                .specs
                .iter()
                .find(|s| s.operation == spec.operation && s.schema_version == spec.schema_version);
            if pinned.is_some_and(|s| s != spec) {
                return Err(Error::Rejected);
            }
            if pinned.is_none()
                && (active
                    || state.records.values().any(|r| {
                        r.pending().is_ok()
                            && r.terms.operation == spec.operation
                            && r.terms.schema_version == spec.schema_version
                    }))
            {
                return Err(Error::UpgradeBlocked);
            }
        }
        let generation = state.generation;
        Ok((state, Position { generation, digest }))
    }

    pub fn live(&self) -> Result<()> {
        if self.suspended {
            return Err(Error::Suspended);
        }
        Ok(())
    }
    pub fn definition(&self, t: &Terms) -> Result<&ActionSpec> {
        self.specs
            .iter()
            .find(|s| s.operation == t.operation && s.schema_version == t.schema_version)
            .ok_or(Error::Rejected)
    }
    pub fn check_record(&self, record: &Record) -> Result<()> {
        record.check_proposer()?;
        let t = &record.terms;
        if t.profile == Profile::Root {
            return Err(Error::Rejected);
        }
        self.definition(t)?.payload(&self.tenant, t, "validation")?;
        if record.pending().is_ok() {
            self.checkpoint
                .anchor()
                .config
                .select(&t.operation, Some(t.profile))
                .map_err(|_| Error::Rejected)?;
        }
        Ok(())
    }

    pub fn stats(&self, bytes: usize) -> Stats {
        let mut stats = Stats {
            pending: 0,
            accepted: 0,
            cancelled: 0,
            jobs: 0,
            observed: 0,
            uncertain: 0,
            suspended: self.suspended,
            remaining_actions: MAX_ACTIONS - self.records.len(),
            remaining_attempts: MAX_ATTEMPTS - self.attempts.len(),
            remaining_queue: MAX_QUEUE,
            oldest_pending_at: None,
            bytes_used: bytes,
            bytes_remaining: MAX_STATE - bytes,
        };
        for row in self.records.values() {
            if let Some(id) = &row.approved {
                stats.accepted += 1;
                if let Some(status) = row.delivery {
                    stats.jobs += 1;
                    if status == Delivery::Observed {
                        stats.observed += 1;
                    } else {
                        if status == Delivery::Uncertain {
                            stats.uncertain += 1;
                        }
                        stats.remaining_queue = stats.remaining_queue.saturating_sub(1);
                        if let Some(r) = self.attempts.get(id).and_then(|a| a.receipt.as_ref()) {
                            stats.oldest_pending_at = Some(
                                stats
                                    .oldest_pending_at
                                    .map_or(r.accepted_at, |at| at.min(r.accepted_at)),
                            );
                        }
                    }
                }
            } else if row.cancellation.is_some() {
                stats.cancelled += 1;
            } else {
                stats.pending += 1;
            }
        }
        stats
    }

    /// Full verification on startup or recovery. At each sequence there must
    /// be exactly one decision or one authenticated governance transition.
    pub fn validate(&self) -> Result<()> {
        let genesis = pin(&self.origin)?;
        let mut cp = Checkpoint::install(self.origin.clone(), &genesis)
            .map_err(|_| Error::RecoveryRequired)?;
        let mut schemas = BTreeSet::new();
        for spec in &self.specs {
            spec.digest()?;
            if !schemas.insert((&spec.operation, spec.schema_version)) {
                return Err(Error::RecoveryRequired);
            }
        }
        for (name, &version) in &self.active {
            if !schemas.contains(&(name, version)) {
                return Err(Error::RecoveryRequired);
            }
            self.checkpoint
                .anchor()
                .config
                .select(name, None)
                .map_err(|_| Error::RecoveryRequired)?;
        }
        let mut resources = BTreeSet::new();
        for (effect, row) in &self.records {
            self.check_record(row)?;
            if effect != &row.terms.effect
                || !resources.insert((&row.terms.operation, &row.terms.resource))
            {
                return Err(Error::RecoveryRequired);
            }
            if let Some(cancel) = &row.cancellation {
                label(&cancel.operator)?;
                label(&cancel.reference)?;
                if row.approved.is_some() || cancel.previous.generation >= self.generation {
                    return Err(Error::RecoveryRequired);
                }
            }
            if let Some(id) = &row.approved {
                let decision = self.attempts.get(id).ok_or(Error::RecoveryRequired)?;
                if decision.receipt.is_none() || decision.review.terms != row.terms {
                    return Err(Error::RecoveryRequired);
                }
            }
            if row.delivery.is_some()
                != (self.definition(&row.terms)?.queued && row.approved.is_some())
            {
                return Err(Error::RecoveryRequired);
            }
        }
        let stats = self.stats(0);
        if stats.jobs - stats.observed > MAX_QUEUE
            || self.checkpoint.sequence() != (stats.accepted + self.transitions.len()) as u64
            || self.generation < self.checkpoint.sequence()
        {
            return Err(Error::RecoveryRequired);
        }
        let mut committed = BTreeMap::new();
        for (id, attempt) in &self.attempts {
            let review = &attempt.review;
            let row = self
                .records
                .get(&review.terms.effect)
                .ok_or(Error::RecoveryRequired)?;
            label(&review.approver)?;
            if id != &review.request
                || review.tenant != self.tenant
                || review.approver == row.proposer
                || self.definition(&review.terms)? != &review.spec
                || review.terms.operation != row.terms.operation
                || review.terms.resource != row.terms.resource
                || review.terms.revision > row.terms.revision
                || (review.terms.revision == row.terms.revision && review.terms != row.terms)
            {
                return Err(Error::RecoveryRequired);
            }
            if let Some(r) = &attempt.receipt {
                if row.approved.as_ref() != Some(id)
                    || committed.insert(r.sequence, (review, r)).is_some()
                {
                    return Err(Error::RecoveryRequired);
                }
            } else {
                checked_proof(&review.proof)?;
                review.plan(
                    &review.predecessor,
                    &review.spec,
                    &review.terms,
                    super::UnixSeconds(review.proof.issued_at),
                )?;
                if review.proof.issued_at > self.last_time {
                    return Err(Error::RecoveryRequired);
                }
            }
        }
        let mut time = 0;
        let mut history = 0;
        let mut heads = vec![hash(&cp)?];
        for sequence in 1..=self.checkpoint.sequence() {
            let (next, at) = if let Some((review, r)) = committed.remove(&sequence) {
                if hash(&cp)? != r.predecessor {
                    return Err(Error::RecoveryRequired);
                }
                (
                    verify_decision(review, r, genesis, &self.transitions[..history])?,
                    r.accepted_at,
                )
            } else {
                let t = self
                    .transitions
                    .get(history)
                    .ok_or(Error::RecoveryRequired)?;
                if hash(&cp)? != hash(&t.predecessor)? {
                    return Err(Error::RecoveryRequired);
                }
                history += 1;
                (t.verify()?, t.accepted_at)
            };
            if at < time || next.sequence() != sequence {
                return Err(Error::RecoveryRequired);
            }
            time = at;
            cp = next;
            heads.push(hash(&cp)?);
        }
        if !committed.is_empty()
            || history != self.transitions.len()
            || time > self.last_time
            || hash(&cp)? != hash(&self.checkpoint)?
        {
            return Err(Error::RecoveryRequired);
        }
        for attempt in self.attempts.values() {
            let cp = &attempt.review.predecessor;
            let index = usize::try_from(cp.sequence()).map_err(|_| Error::RecoveryRequired)?;
            if heads.get(index) != Some(&hash(cp)?) {
                return Err(Error::RecoveryRequired);
            }
        }
        Ok(())
    }
}
