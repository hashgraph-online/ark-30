//! Shared application lifecycle. The sole acceptance path rechecks the current
//! record and checkpoint, then commits all decision inputs and effects together.
use super::{
    Actor, DecisionStore, Delivery, DurableIssuer, Error, Evidence, Host, MAX_ACTIONS,
    MAX_ATTEMPTS, Outcome, Position, Receipt, Result, Review, Role, Terms, UnixSeconds,
    checked_proof, hash,
    ledger::{Attempt, Ledger, Record},
};
use crate::{
    Checkpoint, Proof,
    host::{SnapshotStore, label},
};
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    time::Instant,
};

/// Wall-clock timings for a single application transaction. Verification
/// includes reconstructing the payload and checking all mandatory slots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metrics {
    /// Microseconds from request to acquisition of a consistent writer snapshot.
    pub queue_us: u64,
    /// Microseconds spent on proof and terms verification.
    pub verify_us: u64,
    /// Microseconds to serialize, stage, check time and commit.
    pub commit_us: u64,
}
fn elapsed(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

pub(super) fn time(proof: &Proof, now: UnixSeconds, last: u64) -> Result<()> {
    if now.0 >= proof.expires_at {
        return Err(Error::Expired);
    }
    if now.0 < last || now.0 < proof.issued_at {
        return Err(Error::Rejected);
    }
    Ok(())
}

impl<S: DecisionStore> Host<S> {
    /// Bind the authoritative proposal. An identical pending retry returns the
    /// same stable effect handle. Cancelled and consumed IDs remain reserved.
    pub fn register(&self, actor: &Actor, terms: Terms) -> Result<String> {
        self.authorize(actor, &[Role::Proposer])?;
        self.update(
            |state, _| {
                state.live()?;
                if let Some(old) = state.records.get(&terms.effect) {
                    old.pending()?;
                    if old.terms == terms && old.proposer == actor.principal {
                        return Ok((terms.effect, false));
                    }
                    return Err(Error::Conflict);
                }
                if state.records.values().any(|r| {
                    r.terms.operation == terms.operation && r.terms.resource == terms.resource
                }) {
                    return Err(Error::Conflict);
                }
                if state.records.len() >= MAX_ACTIONS {
                    return Err(Error::Capacity);
                }
                if state.active.get(&terms.operation) != Some(&terms.schema_version) {
                    return Err(Error::Rejected);
                }
                let effect = terms.effect.clone();
                let record = Record {
                    proposer: actor.principal.clone(),
                    terms,
                    approved: None,
                    cancellation: None,
                    delivery: None,
                };
                state.check_record(&record)?;
                state.records.insert(effect.clone(), record);
                Ok((effect, true))
            },
            || Ok(()),
        )
    }

    /// Advance an unapproved resource by one revision. Its effect, operation,
    /// definition and required profile cannot change. Old request IDs stay spent.
    pub fn revise(&self, actor: &Actor, expected_revision: u64, terms: Terms) -> Result<()> {
        self.authorize(actor, &[Role::Proposer])?;
        self.update(
            |state, _| {
                state.live()?;
                let row = state.records.get(&terms.effect).ok_or(Error::Rejected)?;
                row.pending()?;
                if row.proposer != actor.principal {
                    return Err(Error::Rejected);
                }
                if row.terms.resource != terms.resource
                    || row.terms.operation != terms.operation
                    || row.terms.schema_version != terms.schema_version
                    || row.terms.profile != terms.profile
                    || row.terms.revision != expected_revision
                    || expected_revision.checked_add(1) != Some(terms.revision)
                {
                    return Err(Error::Conflict);
                }
                let record = Record {
                    proposer: actor.principal.clone(),
                    terms,
                    approved: None,
                    cancellation: None,
                    delivery: None,
                };
                state.check_record(&record)?;
                state.records.insert(record.terms.effect.clone(), record);
                Ok(((), true))
            },
            || Ok(()),
        )
    }

    /// Prepare or recover an exact classical request. No decision is made here.
    pub fn prepare(
        &self,
        actor: &Actor,
        effect: &str,
        request: &str,
        now: UnixSeconds,
    ) -> Result<Review> {
        self.prepare_using(actor, effect, request, now, |cp, terms, payload| {
            cp.prepare(&terms.operation, payload, Some(terms.profile), now.0, None)
                .map(|p| p.0)
                .map_err(|_| Error::Rejected)
        })
    }

    /// Use an independently persisted operational issuer for a PQ or hybrid
    /// request. Its one outstanding live proof is shared across all operations.
    pub fn prepare_with_issuer<W: SnapshotStore>(
        &self,
        actor: &Actor,
        effect: &str,
        request: &str,
        now: UnixSeconds,
        issuer: &mut DurableIssuer<W>,
    ) -> Result<Review> {
        self.prepare_using(actor, effect, request, now, |cp, terms, payload| {
            issuer.prepare(cp, request, &terms.operation, payload, terms.profile, now)
        })
    }

    fn prepare_using(
        &self,
        actor: &Actor,
        effect: &str,
        request: &str,
        now: UnixSeconds,
        prepare: impl FnOnce(&Checkpoint, &Terms, &[u8]) -> Result<Proof>,
    ) -> Result<Review> {
        self.authorize(actor, &[Role::Approver])?;
        label(request)?;
        label(effect)?;
        self.update(
            |state, _| {
                state.live()?;
                let row = state.records.get(effect).ok_or(Error::Rejected)?;
                row.pending()?;
                if row.proposer == actor.principal || now.0 < state.last_time {
                    return Err(Error::Rejected);
                }
                let terms = &row.terms;
                let cp = &state.checkpoint;
                if let Some(attempt) = state.attempts.get(request) {
                    let review = &attempt.review;
                    if review.approver != actor.principal || &review.terms != terms {
                        return Err(Error::Conflict);
                    }
                    if hash(cp)? != hash(&review.predecessor)? {
                        return Err(Error::StaleCheckpoint);
                    }
                    time(&review.proof, now, state.last_time)?;
                    return Ok((review.clone(), false));
                }
                if state.attempts.len() >= MAX_ATTEMPTS {
                    return Err(Error::Capacity);
                }
                let spec = state.definition(terms)?;
                let payload = spec.payload(&state.tenant, terms, request)?;
                let proof = prepare(cp, terms, &payload)?;
                let review = Review {
                    tenant: state.tenant.clone(),
                    approver: actor.principal.clone(),
                    request: request.into(),
                    spec: spec.clone(),
                    terms: terms.clone(),
                    predecessor: cp.clone(),
                    proof,
                };
                review.plan(cp, spec, terms, now)?;
                state.last_time = now.0;
                state.attempts.insert(
                    request.into(),
                    Attempt {
                        review: review.clone(),
                        receipt: None,
                    },
                );
                Ok((review, true))
            },
            || Ok(()),
        )
    }

    /// Verify and commit a signed review, or recover the original receipt on an
    /// exact retry. The trusted clock is checked before and after verification
    /// and once more after staging the write, immediately before durable commit.
    pub fn accept(
        &self,
        actor: &Actor,
        request: &str,
        proof: &Proof,
        clock: impl FnMut() -> UnixSeconds,
    ) -> Result<Outcome> {
        self.accept_measured(actor, request, proof, clock)
            .map(|p| p.0)
    }

    /// Run the same checks against a read-only snapshot. Returns whether an
    /// existing decision matched. A successful new simulation produces no
    /// receipt, authorized effect, persisted update, or issued signature.
    pub fn observe(
        &self,
        actor: &Actor,
        request: &str,
        proof: &Proof,
        mut clock: impl FnMut() -> UnixSeconds,
    ) -> Result<bool> {
        self.authorize(actor, &[Role::Approver])?;
        label(request)?;
        let (mut state, _, _) = self.read()?;
        let mut metrics = Metrics::default();
        let outcome = self.evaluate(&mut state, actor, request, proof, &mut clock, &mut metrics)?;
        if matches!(outcome, Outcome::Accepted(_)) {
            state.generation = state.generation.checked_add(1).ok_or(Error::Capacity)?;
            state.pack()?;
            time(proof, clock(), state.last_time)?;
        }
        Ok(matches!(outcome, Outcome::AlreadyAccepted(_)))
    }

    /// The regular decision path with phase timings for qualification.
    pub fn accept_measured(
        &self,
        actor: &Actor,
        request: &str,
        proof: &Proof,
        clock: impl FnMut() -> UnixSeconds,
    ) -> Result<(Outcome, Metrics)> {
        self.authorize(actor, &[Role::Approver])?;
        label(request)?;
        let clock = RefCell::new(clock);
        let decision = Cell::new(0);
        let started = Instant::now();
        let mut writing = None;
        let mut metrics = Metrics::default();
        let outcome = self.update(
            |state, _| {
                metrics.queue_us = elapsed(started);
                let outcome = self.evaluate(
                    state,
                    actor,
                    request,
                    proof,
                    &mut *clock.borrow_mut(),
                    &mut metrics,
                )?;
                let commit = matches!(outcome, Outcome::Accepted(_));
                if commit {
                    decision.set(state.last_time);
                    writing = Some(Instant::now());
                }
                Ok((outcome, commit))
            },
            || time(proof, clock.borrow_mut()(), decision.get()),
        )?;
        metrics.commit_us = writing.map_or(0, elapsed);
        Ok((outcome, metrics))
    }

    fn evaluate(
        &self,
        state: &mut Ledger,
        actor: &Actor,
        request: &str,
        proof: &Proof,
        clock: &mut impl FnMut() -> UnixSeconds,
        metrics: &mut Metrics,
    ) -> Result<Outcome> {
        let attempt = state.attempts.get(request).ok_or(Error::Rejected)?;
        let review = &attempt.review;
        if review.approver != actor.principal {
            return Err(Error::Rejected);
        }
        if let Some(receipt) = &attempt.receipt {
            if receipt.proof != hash(proof)? {
                return Err(Error::Conflict);
            }
            return Ok(Outcome::AlreadyAccepted(receipt.clone()));
        }
        state.live()?;
        let effect = &review.terms.effect;
        let row = state.records.get(effect).ok_or(Error::RecoveryRequired)?;
        row.pending()?;
        if review.terms != row.terms || review.spec != *state.definition(&row.terms)? {
            return Err(Error::Conflict);
        }
        if actor.principal == row.proposer {
            return Err(Error::Rejected);
        }
        if proof.sequence != state.checkpoint.sequence()
            || hash(&state.checkpoint)? != hash(&review.predecessor)?
        {
            return Err(Error::StaleCheckpoint);
        }
        if review.spec.queued && state.stats(0).remaining_queue == 0 {
            return Err(Error::Capacity);
        }
        let start = clock();
        time(proof, start, state.last_time)?;
        let verifying = Instant::now();
        checked_proof(proof)?;
        // Only signatures for policy-derived detached slots may be supplied.
        let mut prepared = proof.clone();
        prepared.account_signature.clear();
        prepared.additional_signature.clear();
        if hash(&prepared)? != hash(&review.proof)? {
            return Err(Error::Rejected);
        }
        let mut signed = review.clone();
        signed.proof = proof.clone();
        let plan = signed.plan(&state.checkpoint, &review.spec, &row.terms, start)?;
        if plan.slots().iter().any(|s| !s.attached) {
            return Err(Error::AwaitingSignature);
        }
        let payload = review.spec.payload(&state.tenant, &row.terms, request)?;
        let next = state
            .checkpoint
            .verify_as(
                proof,
                &row.terms.operation,
                &payload,
                row.terms.profile,
                start.0,
            )
            .map_err(|_| Error::Rejected)?;
        metrics.verify_us = elapsed(verifying);
        let at = clock();
        time(proof, at, start.0)?;
        let receipt = Receipt::new(&signed, &next, at.0, self.genesis, &state.transitions)?;
        Evidence::from_decision(&signed, &receipt, &state.transitions).bytes()?;
        let row = state
            .records
            .get_mut(effect)
            .ok_or(Error::RecoveryRequired)?;
        row.approved = Some(request.into());
        row.delivery = signed.spec.queued.then_some(Delivery::Pending);
        state.attempts.insert(
            request.into(),
            Attempt {
                review: signed,
                receipt: Some(receipt.clone()),
            },
        );
        state.checkpoint = next;
        state.last_time = at.0;
        Ok(Outcome::Accepted(receipt))
    }

    /// Inspect exact current terms and the position to use for cancellation.
    pub fn inspect(&self, actor: &Actor, effect: &str) -> Result<(Terms, Position)> {
        self.authorize(actor, super::OBSERVERS)?;
        label(effect)?;
        let (state, position, _) = self.read()?;
        Ok((
            state
                .records
                .get(effect)
                .ok_or(Error::Rejected)?
                .terms
                .clone(),
            position,
        ))
    }
}
