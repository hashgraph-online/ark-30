//! Application-owned Adaptive/1 decisions for one authenticated authority.
//!
//! The application authenticates each [Actor] and supplies the trusted clock,
//! approved definitions and independently obtained genesis pin. A [Host] owns
//! the only writable checkpoint for its scope. Mixing raw proof acceptance or a
//! second writable copy with this store breaks that guarantee. [Memory] is for
//! tests. The optional SQLite adapter targets a bounded local sandbox.
//!
//! Keep [Position] outside the restore domain and use [Host::open_at] before
//! resuming a backup. Keep the receipt and pin separately from [Evidence].
//! A queued job is a synthetic application record and proves no external effect.
mod action;
mod decision;
mod delivery;
mod evidence;
mod governance;
mod ledger;
#[cfg(all(feature = "sqlite", feature = "invoice"))]
mod migration;
mod store;

pub use crate::host::{Error, Result, UnixSeconds, issuer::DurableIssuer, signing::SigningPlan};
pub use action::{ActionSpec, Field, Kind, Review, Terms};
pub use decision::Metrics;
pub use delivery::{CommittedJob, Delivery, Job, Receiver, Synthetic};
pub use evidence::{Evidence, MAX_EVIDENCE, Outcome, Receipt, Transition};
pub use governance::{Cancellation, Preflight};
#[cfg(all(feature = "sqlite", feature = "invoice"))]
pub use migration::Migration;
#[cfg(feature = "sqlite")]
pub use store::Sqlite;
pub use store::{DecisionStore, MAX_STATE, Memory};

use crate::{Anchor, Checkpoint, Proof, checked, host::label};
use ark30_crypto::hash_parts;
use ledger::Ledger;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicBool, Ordering},
};

/// Fixed-size public fingerprint. Serialized in lowercase hexadecimal in artifacts.
pub type Digest = [u8; 64];
/// Registered resources, including approved and cancelled records.
pub const MAX_ACTIONS: usize = 256;
/// Permanent request reservations, including stale and expired attempts.
pub const MAX_ATTEMPTS: usize = 1024;
/// Upper bound on unobserved jobs, including uncertain deliveries.
pub const MAX_QUEUE: usize = 32;

/// Trusted session role. Applications issue separate grants for separate duties.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    /// Submit and revise one's records.
    Proposer,
    /// Prepare, sign and recover one's decisions.
    Approver,
    /// Read historical decisions, positions and diagnostics.
    Auditor,
    /// Pause, resume and permanently cancel pending work.
    Operator,
    /// Preflight or install signed successors and activate registered definitions.
    Governor,
    /// Reconcile synthetic deliveries.
    Worker,
}

/// Created from an authenticated application binding, never from a caller's body.
/// Do not expose this as a client-controlled authorization token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Actor {
    /// Authenticated tenant.
    pub tenant: String,
    /// Principal in this tenant.
    pub principal: String,
    /// Current application grant.
    pub role: Role,
}

/// Recovery witness covering the entire transaction, including pending work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    /// Monotone count of persisted writes after enrollment.
    pub generation: u64,
    /// Digest of the complete authority data.
    #[serde(with = "hex::serde")]
    pub digest: Digest,
}

/// Consistent local diagnostics with no business fields or proof material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    /// Awaiting a decision.
    pub pending: usize,
    /// Unique decisions.
    pub accepted: usize,
    /// Permanently closed resources.
    pub cancelled: usize,
    /// Total committed jobs including observed ones.
    pub jobs: usize,
    /// Jobs acknowledged by the receiver.
    pub observed: usize,
    /// Jobs whose acknowledgment may have been lost.
    pub uncertain: usize,
    /// Whether new work is paused.
    pub suspended: bool,
    /// Seconds since Unix epoch of the oldest unobserved job.
    pub oldest_pending_at: Option<u64>,
    /// Remaining resource slots.
    pub remaining_actions: usize,
    /// Remaining request IDs.
    pub remaining_attempts: usize,
    /// Remaining unobserved job slots.
    pub remaining_queue: usize,
    /// Authority snapshot size including checksum.
    pub bytes_used: usize,
    /// Snapshot headroom, independent of physical disk space.
    pub bytes_remaining: usize,
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::Rejected)
}
fn hash(value: &impl Serialize) -> Result<Digest> {
    Ok(hash_parts(&[&encode(value)?]))
}
fn checked_proof(proof: &Proof) -> Result<()> {
    checked::proof(&encode(proof)?)
        .map(|_| ())
        .map_err(|_| Error::Rejected)
}
fn pin(anchor: &Anchor) -> Result<Digest> {
    anchor.fingerprint().map_err(|_| Error::Rejected)
}

const OBSERVERS: &[Role] = &[Role::Operator, Role::Auditor, Role::Governor];

/// The sole decision authority for one tenant, domain, network and identity.
pub struct Host<S> {
    store: S,
    tenant: String,
    genesis: Digest,
    specs: Vec<ActionSpec>,
    fenced: AtomicBool,
}

impl<S: DecisionStore> Host<S> {
    fn bind(store: S, tenant: &str, genesis: Digest, specs: Vec<ActionSpec>) -> Result<Self> {
        label(tenant)?;
        if specs.is_empty() || specs.len() > MAX_ACTIONS {
            return Err(Error::Rejected);
        }
        let mut keys = BTreeSet::new();
        for spec in &specs {
            spec.digest()?;
            if !keys.insert((&spec.operation, spec.schema_version)) {
                return Err(Error::Conflict);
            }
        }
        Ok(Self {
            store,
            tenant: tenant.into(),
            genesis,
            specs,
            fenced: AtomicBool::new(false),
        })
    }

    /// Register one active definition per operation in an empty authority.
    /// Enrollment never overwrites an existing record.
    pub fn install(
        store: S,
        tenant: &str,
        anchor: Anchor,
        genesis: Digest,
        specs: Vec<ActionSpec>,
    ) -> Result<Self> {
        let host = Self::bind(store, tenant, genesis, specs)?;
        let state = Ledger::new(&host, anchor)?;
        let bytes = state.pack()?;
        host.store.transaction(
            |old| {
                if old.is_some() {
                    return Err(Error::Conflict);
                }
                Ok(((), Some(bytes)))
            },
            || Ok(()),
        )?;
        Ok(host)
    }

    /// Reopen existing state with a trusted genesis pin. Replay every decision
    /// and policy transition. A complete rollback additionally requires open_at.
    pub fn open(store: S, tenant: &str, genesis: Digest, specs: Vec<ActionSpec>) -> Result<Self> {
        let host = Self::bind(store, tenant, genesis, specs)?;
        host.read()?
            .0
            .validate()
            .map_err(|_| Error::RecoveryRequired)?;
        Ok(host)
    }

    /// With writers stopped, require an independent latest position before reuse.
    pub fn open_at(
        store: S,
        tenant: &str,
        genesis: Digest,
        specs: Vec<ActionSpec>,
        expected: &Position,
    ) -> Result<Self> {
        let host = Self::open(store, tenant, genesis, specs)?;
        if host.read()?.1 != *expected {
            return Err(Error::RecoveryRequired);
        }
        Ok(host)
    }

    fn authorize(&self, actor: &Actor, roles: &[Role]) -> Result<()> {
        label(&actor.principal)?;
        if actor.tenant != self.tenant || !roles.contains(&actor.role) {
            return Err(Error::Rejected);
        }
        Ok(())
    }

    fn read(&self) -> Result<(Ledger, Position, usize)> {
        let bytes = self.store.read()?.ok_or(Error::RecoveryRequired)?;
        let (state, pos) = Ledger::unpack(&bytes, self)?;
        Ok((state, pos, bytes.len()))
    }

    fn update<T>(
        &self,
        change: impl FnOnce(&mut Ledger, &Position) -> Result<(T, bool)>,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<T> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(Error::RecoveryRequired);
        }
        let result = self.store.transaction(
            |data| {
                let (mut state, pos) = Ledger::unpack(data.ok_or(Error::RecoveryRequired)?, self)?;
                if self.fenced.load(Ordering::Acquire) {
                    return Err(Error::RecoveryRequired);
                }
                let (value, write) = change(&mut state, &pos)?;
                let replacement = if write {
                    state.generation = state.generation.checked_add(1).ok_or(Error::Capacity)?;
                    Some(state.pack()?)
                } else {
                    None
                };
                Ok((value, replacement))
            },
            check,
        );
        if matches!(result, Err(Error::CommitUncertain)) {
            self.fenced.store(true, Ordering::Release);
        }
        result
    }

    /// Read a copy of public state. Modifying this copy never advances the host.
    pub fn checkpoint(&self, actor: &Actor) -> Result<Checkpoint> {
        self.authorize(
            actor,
            &[
                Role::Approver,
                Role::Proposer,
                Role::Operator,
                Role::Governor,
                Role::Auditor,
                Role::Worker,
            ],
        )?;
        Ok(self.read()?.0.checkpoint)
    }
    /// Retain outside the authority's backup and restore domain.
    pub fn position(&self, actor: &Actor) -> Result<Position> {
        self.authorize(actor, OBSERVERS)?;
        Ok(self.read()?.1)
    }
    /// Operational counts, oldest queued decision time and capacity headroom.
    pub fn stats(&self, actor: &Actor) -> Result<Stats> {
        self.authorize(actor, OBSERVERS)?;
        let (state, _, bytes) = self.read()?;
        Ok(state.stats(bytes))
    }
    fn decision(&self, actor: &Actor, request: &str) -> Result<Option<Evidence>> {
        self.authorize(actor, &[Role::Approver, Role::Auditor, Role::Operator])?;
        label(request)?;
        let (state, _, _) = self.read()?;
        if let Some(attempt) = state.attempts.get(request) {
            if actor.role == Role::Approver && attempt.review.approver != actor.principal {
                return Err(Error::Rejected);
            }
            if let Some(receipt) = &attempt.receipt {
                return Ok(Some(Evidence::from_decision(
                    &attempt.review,
                    receipt,
                    &state.transitions,
                )));
            }
        }
        Ok(None)
    }
    /// Look up the committed decision. Authorization remains mandatory for reads.
    pub fn lookup(&self, actor: &Actor, request: &str) -> Result<Option<Receipt>> {
        Ok(self.decision(actor, request)?.map(|e| e.receipt))
    }
    /// Export an already committed decision without dispatching or signing.
    pub fn evidence(&self, actor: &Actor, request: &str) -> Result<Evidence> {
        self.decision(actor, request)?.ok_or(Error::Rejected)
    }
}
