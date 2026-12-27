//! Administrative decisions use separately authenticated authority and a
//! reviewed, exact position. Governance always verifies Adaptive/1 signatures.
use super::{
    Actor, DecisionStore, Digest, Error, Host, MAX_ACTIONS, Position, Result, Role, Transition,
    UnixSeconds, checked_proof, decision::time, evidence::MAX_TRANSITIONS, ledger::Ledger,
};
use crate::{Anchor, Classical, Profile, Proof, UPGRADE, host::label};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};

/// Permanent closure of a resource with all its original reservations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cancellation {
    /// External reference for the authorized decision.
    pub reference: String,
    /// Operator who issued the closure.
    pub operator: String,
    /// Original position reviewed before cancellation.
    pub previous: Position,
}

/// Read-only compatibility report. Request a fresh report after any change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preflight {
    /// Full decision-store position checked again at commit.
    pub position: Position,
    /// Independently pinned replacement enrollment.
    #[serde(with = "hex::serde")]
    pub pin: Digest,
    /// Current authority's mandatory governance profile.
    pub profile: Profile,
    /// Mandatory current governance account slots.
    pub accounts: Vec<Classical>,
    /// Number of pending actions assessed.
    pub pending: usize,
    /// Pending effect IDs whose profile or required signers would be lost.
    pub blockers: Vec<String>,
}

impl Ledger {
    fn preflight(&self, position: &Position, next: &Anchor, pin: Digest) -> Result<Preflight> {
        self.live()?;
        if self.transitions.len() >= MAX_TRANSITIONS {
            return Err(Error::Capacity);
        }
        let policy = &self.checkpoint.anchor().config;
        let profile = policy.select(UPGRADE, None).map_err(|_| Error::Rejected)?;
        self.checkpoint
            .pinned_successor(next.clone(), &pin)
            .map_err(|_| Error::Rejected)?;
        let mut blockers = vec![];
        let mut pending = 0;
        for row in self.records.values().filter(|row| row.pending().is_ok()) {
            pending += 1;
            let t = &row.terms;
            let required = policy.accounts_for(&t.operation, t.profile);
            let proposed = next.config.accounts_for(&t.operation, t.profile);
            if next.config.select(&t.operation, Some(t.profile)).is_err()
                || required.iter().any(|key| !proposed.contains(key))
            {
                blockers.push(t.effect.clone());
            }
        }
        Ok(Preflight {
            position: position.clone(),
            pin,
            profile,
            accounts: policy.accounts_for(UPGRADE, profile),
            pending,
            blockers,
        })
    }
}

impl<S: DecisionStore> Host<S> {
    /// Pause or resume writes using a current independently reviewed position.
    /// Reads and exact committed retries remain available while paused.
    pub fn suspend(&self, actor: &Actor, paused: bool, expected: &Position) -> Result<()> {
        self.authorize(actor, &[Role::Operator])?;
        self.update(
            |state, pos| {
                if pos != expected {
                    return Err(Error::StaleCheckpoint);
                }
                let changed = state.suspended != paused;
                state.suspended = paused;
                Ok(((), changed))
            },
            || Ok(()),
        )
    }

    /// Close a pending action without consuming the sequence or freeing its IDs.
    /// Retrieve the exact terms and witness together using Host::inspect.
    pub fn cancel(
        &self,
        actor: &Actor,
        effect: &str,
        reference: &str,
        expected: &Position,
    ) -> Result<()> {
        self.authorize(actor, &[Role::Operator])?;
        label(effect)?;
        label(reference)?;
        self.update(
            |state, pos| {
                let closure = Cancellation {
                    reference: reference.into(),
                    operator: actor.principal.clone(),
                    previous: expected.clone(),
                };
                if let Some(old) = state
                    .records
                    .get(effect)
                    .and_then(|r| r.cancellation.as_ref())
                {
                    return if *old == closure {
                        Ok(((), false))
                    } else {
                        Err(Error::Conflict)
                    };
                }
                state.live()?;
                if pos != expected {
                    return Err(Error::StaleCheckpoint);
                }
                let row = state.records.get_mut(effect).ok_or(Error::Rejected)?;
                row.pending()?;
                row.cancellation = Some(closure);
                Ok(((), true))
            },
            || Ok(()),
        )
    }

    /// Read a permanent closure and its original reference.
    pub fn cancellation(&self, actor: &Actor, effect: &str) -> Result<Option<Cancellation>> {
        self.authorize(actor, super::OBSERVERS)?;
        label(effect)?;
        let (state, _, _) = self.read()?;
        Ok(state
            .records
            .get(effect)
            .and_then(|r| r.cancellation.clone()))
    }

    /// Explicitly enable a new version from the trusted startup catalog.
    /// Older pending and approved definitions remain pinned and readable.
    pub fn activate(
        &self,
        actor: &Actor,
        operation: &str,
        version: u32,
        expected: &Position,
    ) -> Result<()> {
        self.authorize(actor, &[Role::Governor])?;
        let spec = self
            .specs
            .iter()
            .find(|s| s.operation == operation && s.schema_version == version)
            .ok_or(Error::Rejected)?;
        self.update(
            |state, pos| {
                state.live()?;
                if expected != pos {
                    return Err(Error::StaleCheckpoint);
                }
                if state.specs.len() >= MAX_ACTIONS {
                    return Err(Error::Capacity);
                }
                if state
                    .active
                    .get(operation)
                    .is_some_and(|old| *old >= version)
                {
                    return Err(Error::Conflict);
                }
                state
                    .checkpoint
                    .anchor()
                    .config
                    .select(operation, None)
                    .map_err(|_| Error::Rejected)?;
                state.specs.push(spec.clone());
                state.active.insert(operation.into(), version);
                Ok(((), true))
            },
            || Ok(()),
        )
    }

    /// Validate a pinned successor and inspect blockers without issuing proofs.
    pub fn preflight(&self, actor: &Actor, successor: &Anchor, pin: Digest) -> Result<Preflight> {
        self.authorize(actor, &[Role::Governor])?;
        let (state, position, _) = self.read()?;
        state.preflight(&position, successor, pin)
    }

    /// Install the signed successor over the exact preflight position. No
    /// pending record is implicitly cancelled or weakened by an upgrade.
    pub fn upgrade(
        &self,
        actor: &Actor,
        successor: Anchor,
        pin: Digest,
        proof: &Proof,
        expected: &Position,
        clock: impl FnMut() -> UnixSeconds,
    ) -> Result<()> {
        self.authorize(actor, &[Role::Governor])?;
        checked_proof(proof)?;
        let clock = RefCell::new(clock);
        let decision = Cell::new(0);
        self.update(
            |state, pos| {
                if expected != pos {
                    return Err(Error::StaleCheckpoint);
                }
                if !state.preflight(pos, &successor, pin)?.blockers.is_empty() {
                    return Err(Error::UpgradeBlocked);
                }
                let start = clock.borrow_mut()();
                time(proof, start, state.last_time)?;
                let next = state
                    .checkpoint
                    .upgrade(proof, successor.clone(), &pin, start.0)
                    .map_err(|_| Error::Rejected)?;
                let at = clock.borrow_mut()();
                time(proof, at, start.0)?;
                decision.set(at.0);
                state.transitions.push(Transition {
                    predecessor: state.checkpoint.clone(),
                    proof: proof.clone(),
                    successor,
                    pin,
                    accepted_at: at.0,
                });
                state.checkpoint = next;
                state.last_time = at.0;
                Ok(((), true))
            },
            || time(proof, clock.borrow_mut()(), decision.get()),
        )
    }
}
