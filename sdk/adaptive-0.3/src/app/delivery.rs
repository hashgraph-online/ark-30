//! Synthetic receiver with durable, content-checked deduplication. Keep its
//! store independent of the authority. Never implement real deployment here.
use super::{
    Actor, DecisionStore, Digest, Error, Evidence, Host, Receipt, Result, Role, Terms, encode,
    ledger::Ledger,
};
use crate::host::label;
use serde::{Deserialize, Serialize};

/// Delivery is separate from approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Delivery {
    /// Awaiting first handoff.
    Pending,
    /// A handoff may have succeeded. Reconcile by the original effect ID.
    Uncertain,
    /// The synthetic receiver confirmed identical content.
    Observed,
}

/// A committed synthetic job. The receiver checks its tenant and effect against
/// every field, including the receipt, before acknowledging a duplicate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// Exact approved terms.
    pub terms: Terms,
    /// Committed receipt containing tenant and original business ID.
    pub receipt: Receipt,
}

/// Issued only by [Host::deliver] after rechecking the committed decision.
/// A deserialized job or historical receipt cannot construct a handoff.
pub struct CommittedJob<'a>(&'a Job);

impl CommittedJob<'_> {
    /// Inspect the exact content for this handoff.
    pub fn job(&self) -> &Job {
        self.0
    }
}

/// A trusted transport to a receiver. Returning Ok requires confirmation of
/// the identical, durably persisted job. Reject changed content on any retry.
pub trait Receiver {
    /// Apply or reconcile by tenant and stable effect ID.
    fn receive(&self, committed: CommittedJob<'_>) -> Result<()>;
}

/// Reference durable duplicate check. Give it a dedicated store accessible
/// only through the trusted worker path. It performs no external operations.
pub struct Synthetic<S> {
    store: S,
    tenant: String,
    genesis: Digest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inbox {
    jobs: Vec<Job>,
}

impl Inbox {
    fn get(&self, tenant: &str, effect: &str) -> Option<&Job> {
        self.jobs
            .iter()
            .find(|j| j.receipt.tenant == tenant && j.receipt.effect == effect)
    }
}

impl<S: DecisionStore> Synthetic<S> {
    /// Open a separate receiver store with an independently trusted tenant and pin.
    pub fn open(store: S, tenant: &str, genesis: Digest) -> Result<Self> {
        label(tenant)?;
        let receiver = Self {
            store,
            tenant: tenant.into(),
            genesis,
        };
        receiver.inbox(receiver.store.read()?.as_deref())?;
        Ok(receiver)
    }

    fn inbox(&self, data: Option<&[u8]>) -> Result<Inbox> {
        let Some(bytes) = data else {
            return Ok(Inbox { jobs: vec![] });
        };
        let inbox: Inbox = serde_json::from_slice(bytes).map_err(|_| Error::RecoveryRequired)?;
        let mut effects = std::collections::BTreeSet::new();
        for job in &inbox.jobs {
            if job.receipt.tenant != self.tenant
                || job.receipt.genesis != self.genesis
                || job.terms.effect != job.receipt.effect
                || job.terms.operation != job.receipt.operation
                || !effects.insert(&job.receipt.effect)
            {
                return Err(Error::RecoveryRequired);
            }
        }
        Ok(inbox)
    }
    /// Reconcile the outcome on the trusted receiver side.
    pub fn lookup(&self, tenant: &str, effect: &str) -> Result<Option<Job>> {
        if tenant != self.tenant {
            return Err(Error::Rejected);
        }
        label(effect)?;
        Ok(self
            .inbox(self.store.read()?.as_deref())?
            .get(tenant, effect)
            .cloned())
    }
    /// Count durable receiver records.
    pub fn count(&self) -> Result<usize> {
        Ok(self.inbox(self.store.read()?.as_deref())?.jobs.len())
    }
}
impl<S: DecisionStore> Receiver for Synthetic<S> {
    fn receive(&self, committed: CommittedJob<'_>) -> Result<()> {
        let job = committed.job();
        if job.receipt.tenant != self.tenant || job.receipt.genesis != self.genesis {
            return Err(Error::Rejected);
        }
        self.store.transaction(
            |data| {
                let mut inbox = self.inbox(data)?;
                if let Some(old) = inbox.get(&job.receipt.tenant, &job.receipt.effect) {
                    return if old == job {
                        Ok(((), None))
                    } else {
                        Err(Error::Conflict)
                    };
                }
                inbox.jobs.push(job.clone());
                Ok(((), Some(encode(&inbox)?)))
            },
            || Ok(()),
        )
    }
}

impl Ledger {
    fn job(&self, effect: &str) -> Result<Option<Job>> {
        let Some(row) = self
            .records
            .get(effect)
            .filter(|row| row.delivery.is_some())
        else {
            return Ok(None);
        };
        let attempt = row
            .approved
            .as_ref()
            .and_then(|id| self.attempts.get(id))
            .ok_or(Error::RecoveryRequired)?;
        let receipt = attempt.receipt.as_ref().ok_or(Error::RecoveryRequired)?;
        Ok(Some(Job {
            terms: row.terms.clone(),
            receipt: receipt.clone(),
        }))
    }
}

impl<S: DecisionStore> Host<S> {
    /// Look up one committed job. An invoice approval is never a preview job.
    pub fn job(&self, actor: &Actor, effect: &str) -> Result<Option<Job>> {
        self.authorize(actor, &[Role::Worker, Role::Auditor, Role::Operator])?;
        label(effect)?;
        self.read()?.0.job(effect)
    }
    /// Query delivery independently of historical receipt validity.
    pub fn delivery(&self, actor: &Actor, effect: &str) -> Result<Option<Delivery>> {
        self.authorize(actor, &[Role::Worker, Role::Auditor, Role::Operator])?;
        label(effect)?;
        Ok(self.read()?.0.records.get(effect).and_then(|r| r.delivery))
    }

    /// Mark the job uncertain before contacting the receiver. Confirm only
    /// after durable acknowledgement. A crash at either boundary can be
    /// reconciled by calling this method again with the same receiver.
    pub fn deliver(
        &self,
        actor: &Actor,
        effect: &str,
        receiver: &impl Receiver,
    ) -> Result<Delivery> {
        self.authorize(actor, &[Role::Worker])?;
        label(effect)?;
        let observed = self.update(
            |state, _| {
                state.live()?;
                let row = state.records.get_mut(effect).ok_or(Error::Rejected)?;
                match row.delivery.ok_or(Error::Rejected)? {
                    Delivery::Observed => Ok((true, false)),
                    Delivery::Uncertain => Ok((false, false)),
                    Delivery::Pending => {
                        row.delivery = Some(Delivery::Uncertain);
                        Ok((false, true))
                    }
                }
            },
            || Ok(()),
        )?;
        if observed {
            return Ok(Delivery::Observed);
        }
        self.update(
            |state, _| {
                state.live()?;
                let job = state.job(effect)?.ok_or(Error::Rejected)?;
                let attempt = state
                    .attempts
                    .get(&job.receipt.request)
                    .ok_or(Error::RecoveryRequired)?;
                let evidence =
                    Evidence::from_decision(&attempt.review, &job.receipt, &state.transitions);
                if evidence.verify(&job.receipt, self.genesis)? != job.terms {
                    return Err(Error::RecoveryRequired);
                }
                let row = state
                    .records
                    .get_mut(effect)
                    .ok_or(Error::RecoveryRequired)?;
                if row.delivery == Some(Delivery::Observed) {
                    return Ok((Delivery::Observed, false));
                }
                receiver.receive(CommittedJob(&job))?;
                row.delivery = Some(Delivery::Observed);
                Ok((Delivery::Observed, true))
            },
            || Ok(()),
        )
    }
}
