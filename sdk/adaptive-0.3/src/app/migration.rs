//! Frozen v1/v2 invoice book conversion. Refuse incomplete archives. A legacy
//! book alone cannot supply historical signing evidence or authenticate users.
use super::{
    ActionSpec, Cancellation, DecisionStore, Digest, Error, Host, Memory, Position, Receipt,
    Result, Review, Sqlite, Terms, Transition, hash,
    ledger::{Attempt, Ledger, Record},
};
use crate::{
    Anchor,
    host::{SnapshotStore, invoice, label},
};
use std::collections::BTreeMap;

/// Complete externally authenticated input for the stopped legacy authority.
/// Take the issuer journal and identity mappings from independent records.
/// The application must attest completeness, including all uncommitted IDs.
/// No secret inventory or private signer material enters this data structure.
pub struct Migration {
    /// Original anchor matching the independently supplied genesis pin.
    pub origin: Anchor,
    /// Original proposing principals, keyed by every registered effect.
    pub proposers: BTreeMap<String, String>,
    /// Original approving principals, keyed by committed request.
    pub approvers: BTreeMap<String, String>,
    /// Closure operators, keyed by cancelled effect.
    pub operators: BTreeMap<String, String>,
    /// Reference to the authenticated inventory taken with writers stopped.
    pub signer_inventory: String,
    /// Original v1 evidence for every approved request.
    pub evidence: BTreeMap<String, Vec<u8>>,
    /// Complete ordered policy transitions, including independent successor pins.
    pub transitions: Vec<Transition>,
    /// Uncommitted, expired and superseded request reservations from the
    /// application's authenticated history, each with its original preparation.
    pub preparations: Vec<Review>,
}

fn convert<W: SnapshotStore, V: SnapshotStore>(
    source: &invoice::Host<W, V>,
    prior: &invoice::Position,
    genesis: Digest,
    inventory: &Migration,
) -> Result<(Ledger, Vec<u8>)> {
    label(&inventory.signer_inventory)?;
    let book = source.archive(prior, genesis)?;
    let spec = ActionSpec::invoice();
    let context = Host::bind(Memory::default(), &book.tenant, genesis, vec![spec.clone()])?;
    let mut state = Ledger::new(&context, inventory.origin.clone())?;
    state.imported_from = Some(hash(&(
        "ARK-30/INVOICE-IMPORT/1",
        prior,
        &inventory.signer_inventory,
    ))?);
    state.checkpoint = book.checkpoint;
    state.suspended = book.suspended;
    state.generation = book.generation;
    state.last_time = book.last_accepted.unwrap_or_default();
    state.transitions = inventory.transitions.clone();
    if inventory.proposers.len() != book.entries.len()
        || inventory.preparations.len() > super::MAX_ATTEMPTS
        || inventory.transitions.len() > super::evidence::MAX_TRANSITIONS
    {
        return Err(Error::RecoveryRequired);
    }
    let mut closures = 0;
    for item in book.entries {
        let terms = Terms::from(&item.invoice);
        let effect = terms.effect.clone();
        let proposer = inventory
            .proposers
            .get(&effect)
            .ok_or(Error::RecoveryRequired)?
            .clone();
        let mut record = Record {
            proposer,
            terms: terms.clone(),
            cancellation: None,
            approved: None,
            delivery: None,
        };
        if let Some(closed) = item.cancellation {
            closures += 1;
            record.cancellation = Some(Cancellation {
                operator: inventory
                    .operators
                    .get(&effect)
                    .ok_or(Error::RecoveryRequired)?
                    .clone(),
                reference: closed.reference,
                previous: Position {
                    generation: closed.previous.generation,
                    digest: closed.previous.digest,
                },
            });
        }
        if let Some(old) = item.approval {
            let bytes = inventory
                .evidence
                .get(&old.request)
                .ok_or(Error::RecoveryRequired)?;
            let (predecessor, proof) = invoice::Evidence::archive(bytes, &old, &item.invoice)?;
            let review = Review {
                tenant: book.tenant.clone(),
                approver: inventory
                    .approvers
                    .get(&old.request)
                    .ok_or(Error::RecoveryRequired)?
                    .clone(),
                request: old.request.clone(),
                spec: spec.clone(),
                terms,
                predecessor,
                proof,
            };
            let prior_transitions = state
                .transitions
                .partition_point(|t| t.predecessor.sequence() < review.predecessor.sequence());
            let receipt = Receipt {
                tenant: book.tenant.clone(),
                approver: review.approver.clone(),
                request: old.request.clone(),
                effect: old.effect,
                operation: invoice::OPERATION.into(),
                accepted_at: old.accepted_at,
                sequence: old.sequence,
                policy: old.policy,
                proof: old.proof,
                predecessor: old.predecessor,
                checkpoint: old.checkpoint,
                genesis,
                schema: spec.digest()?,
                history: hash(&&state.transitions[..prior_transitions])?,
            };
            state.last_time = state.last_time.max(old.accepted_at);
            record.approved = Some(old.request.clone());
            state.attempts.insert(
                old.request,
                Attempt {
                    review,
                    receipt: Some(receipt),
                },
            );
        }
        state.records.insert(effect, record);
    }
    if inventory.operators.len() != closures
        || inventory.evidence.len() != state.attempts.len()
        || inventory.approvers.len() != state.attempts.len()
        || state.attempts.len() + inventory.preparations.len() > super::MAX_ATTEMPTS
    {
        return Err(Error::RecoveryRequired);
    }
    for review in &inventory.preparations {
        if review.spec != spec
            || !review.proof.account_signature.is_empty()
            || !review.proof.additional_signature.is_empty()
        {
            return Err(Error::Rejected);
        }
        state.last_time = state.last_time.max(review.proof.issued_at);
        if state
            .attempts
            .insert(
                review.request.clone(),
                Attempt {
                    review: review.clone(),
                    receipt: None,
                },
            )
            .is_some()
        {
            return Err(Error::Conflict);
        }
    }
    state.validate().map_err(|_| Error::RecoveryRequired)?;
    let bytes = state.pack()?;
    if source.position()? != *prior {
        return Err(Error::RecoveryRequired);
    }
    Ok((state, bytes))
}

impl Host<Sqlite> {
    /// Read-only conversion rehearsal. Retain the returned position outside
    /// the destination and compare it with the actual imported authority.
    pub fn audit_invoice<W: SnapshotStore, V: SnapshotStore>(
        source: &invoice::Host<W, V>,
        prior: &invoice::Position,
        genesis: Digest,
        inventory: &Migration,
    ) -> Result<Position> {
        let (state, bytes) = convert(source, prior, genesis, inventory)?;
        Ok(Position {
            generation: state.generation,
            digest: bytes[..64]
                .try_into()
                .map_err(|_| Error::RecoveryRequired)?,
        })
    }

    /// Reverify and copy the complete frozen history in one SQLite transaction.
    /// An exact retry before the first new write is safe. No approval is enqueued.
    /// Keep the old source read-only and reconcile the new position before use.
    pub fn import_invoice<W: SnapshotStore, V: SnapshotStore>(
        store: Sqlite,
        source: &invoice::Host<W, V>,
        prior: &invoice::Position,
        genesis: Digest,
        inventory: &Migration,
    ) -> Result<Self> {
        let (state, bytes) = convert(source, prior, genesis, inventory)?;
        store.transaction(
            |old| match old {
                None => Ok(((), Some(bytes))),
                Some(current) if current == bytes => Ok(((), None)),
                Some(_) => Err(Error::Conflict),
            },
            || {
                if source.position()? != *prior {
                    return Err(Error::RecoveryRequired);
                }
                Ok(())
            },
        )?;
        Self::open(store, &state.tenant, genesis, vec![ActionSpec::invoice()])
    }
}
