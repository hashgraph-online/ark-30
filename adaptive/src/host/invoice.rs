//! One authority per (tenant, domain, network, identity). The witness is the
//! authoritative durable CAS database. The second store is a restoreable view.
//! Never roll the witness back together with the view.
use super::{Error, Result, UnixSeconds, checked};
use crate::{Anchor, Checkpoint, Classical, Profile, Proof, UPGRADE};
use ark30_crypto::hash_parts;
use ark30_keystore::{FileStore, SnapshotStore};
use serde::{Deserialize, Serialize};

/// Fixed operation name used for all business effects in this host.
pub const OPERATION: &str = "invoice.approve";
/// Maximum number of registered invoices, including closed entries.
pub const MAX_INVOICES: usize = 64;
/// Maximum serialized witness record in bytes.
pub const MAX_BOOK_BYTES: usize = 128 * 1024;
const FORMAT: &str = "ARK-30/INVOICE-BOOK/1";
const WITH_CANCELLATIONS: &str = "ARK-30/INVOICE-BOOK/2";

pub(crate) fn label(s: &str) -> Result<()> {
    if !(1..=64).contains(&s.len())
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return Err(Error::Rejected);
    }
    Ok(())
}

/// Authoritative application fields. Revision and money are positive integers.
/// IDs are case-sensitive ASCII. Currency is three uppercase ASCII letters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invoice {
    /// Authenticated application tenant.
    pub tenant: String,
    /// Invoice ID from the books.
    pub invoice: String,
    /// Immutable version of the invoice.
    pub revision: u64,
    /// Beneficiary from the books.
    pub beneficiary: String,
    /// Application-approved three-letter currency.
    pub currency: String,
    /// Already converted minor units. This implementation never rounds.
    pub amount_minor: u64,
    /// One stable business ID across retries and policy changes.
    pub effect: String,
    /// Exact business floor. The verifier requires this profile.
    pub profile: Profile,
}

impl Invoice {
    /// The bytes shown to a wallet and independently derived by the executor.
    /// The exact profile is separately signed in the Adaptive envelope.
    pub fn action(&self, request: &str) -> Result<Vec<u8>> {
        if self.revision == 0
            || self.amount_minor == 0
            || self.currency.len() != 3
            || !self.currency.bytes().all(|b| b.is_ascii_uppercase())
        {
            return Err(Error::Rejected);
        }
        let mut bytes = b"HOL-ARK-30/INVOICE/v1\0".to_vec();
        fn field(out: &mut Vec<u8>, s: &str) -> Result<()> {
            label(s)?;
            out.push(s.len() as u8);
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        field(&mut bytes, &self.tenant)?;
        field(&mut bytes, &self.invoice)?;
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        field(&mut bytes, &self.beneficiary)?;
        bytes.extend_from_slice(self.currency.as_bytes());
        bytes.extend_from_slice(&self.amount_minor.to_be_bytes());
        field(&mut bytes, &self.effect)?;
        field(&mut bytes, request)?;
        Ok(bytes)
    }
}

/// Durable business decision. Sequence is the successor's next sequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// Unique original request in the scope.
    pub request: String,
    /// Unique approved effect.
    pub effect: String,
    /// Decision time in Unix seconds.
    pub accepted_at: u64,
    /// New global sequence.
    pub sequence: u64,
    /// Active policy revision at decision time.
    pub policy: u64,
    /// Digest of the exact typed proof (including payload).
    #[serde(with = "hex::serde")]
    pub proof: [u8; 64],
    /// Digest of the authoritative pre-decision checkpoint.
    #[serde(with = "hex::serde")]
    pub predecessor: [u8; 64],
    /// Digest of the verified successor checkpoint.
    #[serde(with = "hex::serde")]
    pub checkpoint: [u8; 64],
}

/// Caller can distinguish a committed effect from a read of a prior result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// This call committed an approval.
    Accepted(Receipt),
    /// Identical request and proof were already committed.
    AlreadyAccepted(Receipt),
}

/// Exact external position covering terms, decisions and all live commitments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    /// Monotonic across all writes, including suspensions.
    pub generation: u64,
    /// Digest of the full durable record.
    #[serde(with = "hex::serde")]
    pub digest: [u8; 64],
}

/// Permanent closure by an authenticated accounting operator. The original
/// invoice and effect remain reserved. No technology here authenticates the operator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cancellation {
    /// Reference to the operator's authorization in the application's audit trail.
    pub reference: String,
    /// Exact reviewed position immediately before the cancellation.
    pub previous: Position,
}

/// Distinguish a new closure from a read after a lost response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancellationOutcome {
    /// Committed by this call.
    Cancelled,
    /// Same invoice, operator reference and reviewed position as before.
    AlreadyCancelled,
}

/// A registered requirement the proposed policy would no longer satisfy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blocker {
    /// Exact terms retained by the host, including effect, revision and profile.
    pub invoice: Invoice,
    /// Wallet slots required now.
    pub required: Vec<Classical>,
    /// Proposed slots for that profile, or None if the profile is unavailable.
    pub proposed: Option<Vec<Classical>>,
}

/// Read-only assessment. A concurrent write can invalidate this result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preflight {
    /// Position reviewed by the accounting operator.
    pub position: Position,
    /// New default for future invoices. Existing registrations are never rewritten.
    pub successor_profile: Profile,
    /// Wallets for that default. Step-ups can require other slots.
    pub successor_accounts: Vec<Classical>,
    /// All incompatible pending registrations, in registration order.
    pub blockers: Vec<Blocker>,
}

/// Current usage of a bounded book. Headroom is advisory until the commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capacity {
    /// Entries still open to approval.
    pub pending: usize,
    /// Committed approvals.
    pub approved: usize,
    /// Permanent closures.
    pub cancelled: usize,
    /// Remaining registrations under the entry limit.
    pub remaining: usize,
    /// Bytes in the actual witness snapshot.
    pub bytes_used: usize,
    /// Remaining space under the independent byte limit.
    pub bytes_remaining: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    invoice: Invoice,
    approval: Option<Receipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cancellation: Option<Cancellation>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    format: String,
    tenant: String,
    #[serde(with = "hex::serde")]
    genesis: [u8; 64],
    generation: u64,
    suspended: bool,
    #[serde(default)]
    last_accepted: Option<u64>,
    checkpoint: Checkpoint,
    entries: Vec<Entry>,
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::Rejected)
}

fn fingerprint(value: &impl Serialize) -> Result<[u8; 64]> {
    Ok(hash_parts(&[&encode(value)?]))
}

fn verify_time(proof: &Proof, now: UnixSeconds) -> Result<()> {
    if now.0 >= proof.expires_at {
        Err(Error::Expired)
    } else if now.0 < proof.issued_at {
        Err(Error::Rejected)
    } else {
        Ok(())
    }
}

impl Book {
    fn decode(data: &[u8], tenant: &str, genesis: &[u8; 64]) -> Result<Self> {
        if data.len() > MAX_BOOK_BYTES {
            return Err(Error::RecoveryRequired);
        }
        let book: Self = checked::decode(data).map_err(|_| Error::RecoveryRequired)?;
        book.validate(tenant, genesis)
            .map_err(|_| Error::RecoveryRequired)?;
        Ok(book)
    }

    fn validate(&self, tenant: &str, genesis: &[u8; 64]) -> Result<()> {
        let cancellations = self
            .entries
            .iter()
            .filter(|e| e.cancellation.is_some())
            .count();
        let format = if cancellations == 0 {
            FORMAT
        } else {
            WITH_CANCELLATIONS
        };
        if self.format != format
            || self.tenant != tenant
            || self.genesis != *genesis
            || self.generation < self.checkpoint.sequence()
            || self.entries.len() > MAX_INVOICES
        {
            return Err(Error::RecoveryRequired);
        }
        checked::validate(&self.checkpoint).map_err(|_| Error::RecoveryRequired)?;
        let mut requests = std::collections::BTreeSet::new();
        let mut approvals = std::collections::BTreeMap::new();
        let mut closed = std::collections::BTreeSet::new();
        let active = self.checkpoint.anchor();
        let sequence = self.checkpoint.sequence();
        if self.generation - sequence
            < (self.entries.len() + cancellations) as u64 + u64::from(self.suspended)
        {
            return Err(Error::RecoveryRequired);
        }
        for (idx, entry) in self.entries.iter().enumerate() {
            let inv = &entry.invoice;
            inv.action("validate")?;
            if inv.tenant != tenant || self.entries[..idx].iter().any(|e| e.conflicts(inv)) {
                return Err(Error::RecoveryRequired);
            }
            if let Some(c) = &entry.cancellation {
                label(&c.reference)?;
                if entry.approval.is_some()
                    || c.previous.generation <= idx as u64
                    || c.previous.generation >= self.generation
                    || !closed.insert(c.previous.generation)
                {
                    return Err(Error::RecoveryRequired);
                }
            } else if let Some(r) = &entry.approval {
                label(&r.request)?;
                if r.effect != inv.effect
                    || r.sequence == 0
                    || r.sequence > self.checkpoint.sequence()
                    || !requests.insert(&r.request)
                    || approvals.insert(r.sequence, (r, inv.profile)).is_some()
                {
                    return Err(Error::RecoveryRequired);
                }
            } else {
                active
                    .config
                    .select(OPERATION, Some(inv.profile))
                    .map_err(|_| Error::RecoveryRequired)?;
            }
        }
        // Every transition is exactly one invoice or one policy upgrade.
        let upgrades = sequence
            .checked_sub(approvals.len() as u64)
            .ok_or(Error::RecoveryRequired)?;
        let first_version = active
            .config
            .version
            .checked_sub(upgrades)
            .ok_or(Error::RecoveryRequired)?;
        let unchanged = active.fingerprint().map_err(|_| Error::RecoveryRequired)? == *genesis;
        if first_version == 0
            || unchanged != (upgrades == 0)
            || (upgrades != 0
                && !active
                    .config
                    .operations
                    .iter()
                    .any(|rule| rule.operation == UPGRADE))
        {
            return Err(Error::RecoveryRequired);
        }
        let mut previous: Option<&Receipt> = None;
        for (index, (r, _)) in approvals.values().enumerate() {
            if previous.is_some_and(|prev| prev.accepted_at > r.accepted_at)
                || self.last_accepted.is_some_and(|time| time < r.accepted_at)
            {
                return Err(Error::RecoveryRequired);
            }
            let prior_upgrades = r.sequence - (index as u64 + 1);
            if r.policy
                != first_version
                    .checked_add(prior_upgrades)
                    .ok_or(Error::RecoveryRequired)?
                || previous.is_some_and(|prev| {
                    prev.sequence + 1 == r.sequence && prev.checkpoint != r.predecessor
                })
                || (r.sequence == sequence && fingerprint(&self.checkpoint)? != r.checkpoint)
            {
                return Err(Error::RecoveryRequired);
            }
            previous = Some(r);
        }
        if sequence > 0 && self.last_accepted.is_none() && !approvals.contains_key(&sequence) {
            return Err(Error::RecoveryRequired);
        }
        for head in &active.genesis {
            let count = approvals
                .values()
                .filter(|(r, profile)| {
                    r.policy == active.config.version && *profile == head.profile
                })
                .count();
            if self
                .checkpoint
                .head(head.profile)
                .map_err(|_| Error::RecoveryRequired)?
                .epoch
                != count as u64
            {
                return Err(Error::RecoveryRequired);
            }
        }
        Ok(())
    }
    fn blockers(&self, next: &Anchor) -> Vec<Blocker> {
        self.entries
            .iter()
            .filter_map(|entry| {
                if entry.approval.is_some() || entry.cancellation.is_some() {
                    return None;
                }
                let profile = entry.invoice.profile;
                let required = self
                    .checkpoint
                    .anchor()
                    .config
                    .accounts_for(OPERATION, profile);
                let proposed = next
                    .config
                    .select(OPERATION, Some(profile))
                    .ok()
                    .map(|p| next.config.accounts_for(OPERATION, p));
                if proposed
                    .as_ref()
                    .is_some_and(|accounts| required.iter().all(|a| accounts.contains(a)))
                {
                    return None;
                }
                Some(Blocker {
                    invoice: entry.invoice.clone(),
                    required,
                    proposed,
                })
            })
            .collect()
    }
    fn check_clock(&self, now: UnixSeconds) -> Result<()> {
        if self.last_accepted.is_some_and(|time| time > now.0)
            || self
                .entries
                .iter()
                .any(|e| e.approval.as_ref().is_some_and(|r| r.accepted_at > now.0))
        {
            return Err(Error::Rejected);
        }
        Ok(())
    }
}
impl Entry {
    fn conflicts(&self, invoice: &Invoice) -> bool {
        self.invoice.effect == invoice.effect || self.invoice.invoice == invoice.invoice
    }
}

/// One bounded approval book. Protect the witness in a distinct restore domain.
/// Methods assume the caller authenticates and authorizes access to this scope.
pub struct Host<W, V> {
    witness: W,
    view: V,
    tenant: String,
    genesis: [u8; 64],
}

type Digest = [u8; 64];

impl<W: SnapshotStore, V: SnapshotStore> Host<W, V> {
    /// Enroll only into two empty stores. Authenticate the pin outside the SDK.
    pub fn install(witness: W, view: V, tenant: &str, anchor: Anchor, pin: Digest) -> Result<Self> {
        label(tenant)?;
        let checkpoint = Checkpoint::install(anchor, &pin).map_err(|_| Error::Rejected)?;
        checkpoint
            .anchor()
            .config
            .select(OPERATION, None)
            .map_err(|_| Error::Rejected)?;
        if witness.read()?.is_some() || view.read()?.is_some() {
            return Err(Error::Conflict);
        }
        let mut host = Self {
            witness,
            view,
            tenant: tenant.to_owned(),
            genesis: pin,
        };
        let book = Book {
            format: FORMAT.into(),
            tenant: tenant.into(),
            genesis: pin,
            generation: 0,
            suspended: false,
            last_accepted: None,
            checkpoint,
            entries: vec![],
        };
        host.write(None, &book)?;
        Ok(host)
    }

    /// Reopen only if the witness and recovered application agree.
    pub fn open(witness: W, view: V, tenant: &str, genesis: Digest) -> Result<Self> {
        label(tenant)?;
        let host = Self {
            witness,
            view,
            tenant: tenant.to_owned(),
            genesis,
        };
        host.read()?;
        Ok(host)
    }

    /// Reopen while writers are paused. Supply the latest independently
    /// authenticated position to detect rollback of both stores together.
    pub fn open_at(
        witness: W,
        view: V,
        tenant: &str,
        genesis: Digest,
        expected: &Position,
    ) -> Result<Self> {
        let host = Self::open(witness, view, tenant, genesis)?;
        if host.position()? != *expected {
            return Err(Error::RecoveryRequired);
        }
        Ok(host)
    }

    /// Current position for retention in a separate, authenticated restore domain.
    pub fn position(&self) -> Result<Position> {
        let (book, digest) = self.read()?;
        Ok(Position {
            generation: book.generation,
            digest,
        })
    }

    /// Read the authoritative recovery point without mutating either store.
    pub fn inspect(witness: &W, tenant: &str, pin: Digest) -> Result<Position> {
        let data = witness.read()?.ok_or(Error::RecoveryRequired)?;
        let book = Book::decode(&data, tenant, &pin)?;
        Ok(Position {
            generation: book.generation,
            digest: FileStore::record_fingerprint(&data),
        })
    }

    /// Explicitly rebuild the view from an independently confirmed current
    /// position. With writers paused, durably recommit the identical witness
    /// bytes by CAS before exposing a previously uncertain decision.
    pub fn restore(
        mut witness: W,
        mut view: V,
        tenant: &str,
        pin: Digest,
        expected: &Position,
    ) -> Result<Self> {
        let old = view.read()?;
        let data = witness.read()?.ok_or(Error::RecoveryRequired)?;
        if FileStore::record_fingerprint(&data) != expected.digest
            || Self::inspect(&witness, tenant, pin)? != *expected
        {
            return Err(Error::RecoveryRequired);
        }
        witness.commit(Some(expected.digest), &data, &mut |_| false)?;
        view.commit(
            old.as_deref().map(FileStore::record_fingerprint),
            &data,
            &mut |_| false,
        )?;
        Self::open(witness, view, tenant, pin)
    }

    fn snapshot(&self) -> Result<(Book, Digest, usize)> {
        let data = self.witness.read()?.ok_or(Error::RecoveryRequired)?;
        if self.view.read()?.as_ref() != Some(&data) {
            return Err(Error::RecoveryRequired);
        }
        let book = Book::decode(&data, &self.tenant, &self.genesis)?;
        Ok((book, FileStore::record_fingerprint(&data), data.len()))
    }

    fn read(&self) -> Result<(Book, Digest)> {
        let (book, digest, _) = self.snapshot()?;
        Ok((book, digest))
    }

    /// Inspect both limits before preparing work. Closing an invoice keeps its slot.
    pub fn capacity(&self) -> Result<Capacity> {
        let (book, _, bytes_used) = self.snapshot()?;
        let count = book.entries.len();
        let approved = book.entries.iter().filter(|e| e.approval.is_some()).count();
        let cancelled = book
            .entries
            .iter()
            .filter(|e| e.cancellation.is_some())
            .count();
        Ok(Capacity {
            approved,
            cancelled,
            pending: count - approved - cancelled,
            remaining: MAX_INVOICES - count,
            bytes_used,
            bytes_remaining: MAX_BOOK_BYTES - bytes_used,
        })
    }

    fn write(&mut self, old: Option<Digest>, book: &Book) -> Result<()> {
        let bytes = encode(book)?;
        if bytes.len() > MAX_BOOK_BYTES {
            return Err(Error::Capacity);
        }
        self.witness.commit(old, &bytes, &mut |_| false)?;
        self.view
            .commit(old, &bytes, &mut |_| false)
            .map_err(|_| Error::CommitUncertain)
    }

    fn commit(&mut self, old: Digest, mut book: Book) -> Result<()> {
        book.generation = book.generation.checked_add(1).ok_or(Error::Capacity)?;
        self.write(Some(old), &book)
    }

    /// Read the active state. Verifying against it alone cannot apply an effect.
    pub fn checkpoint(&self) -> Result<Checkpoint> {
        Ok(self.read()?.0.checkpoint)
    }

    /// Record immutable business expectations through a trusted application path.
    pub fn register(&mut self, invoice: Invoice) -> Result<()> {
        let (mut book, old) = self.read()?;
        if book.suspended {
            return Err(Error::Suspended);
        }
        if invoice.tenant != self.tenant {
            return Err(Error::Rejected);
        }
        invoice.action("validate")?;
        book.checkpoint
            .anchor()
            .config
            .select(OPERATION, Some(invoice.profile))
            .map_err(|_| Error::Rejected)?;
        if book.entries.iter().any(|e| e.conflicts(&invoice)) {
            return Err(Error::Conflict);
        }
        if book.entries.len() == MAX_INVOICES {
            return Err(Error::Capacity);
        }
        book.entries.push(Entry {
            invoice,
            approval: None,
            cancellation: None,
        });
        self.commit(old, book)
    }

    /// Supersede an unapproved invoice. A prepared proof for a previous
    /// version loses eligibility even if the verifier sequence has not moved.
    pub fn revise(&mut self, expected_revision: u64, replacement: Invoice) -> Result<()> {
        let (mut book, old) = self.read()?;
        if book.suspended {
            return Err(Error::Suspended);
        }
        replacement.action("validate")?;
        let entry = book
            .entries
            .iter_mut()
            .find(|e| e.invoice.effect == replacement.effect)
            .ok_or(Error::Conflict)?;
        if entry.cancellation.is_some() {
            return Err(Error::Cancelled);
        }
        if entry.approval.is_some()
            || entry.invoice.invoice != replacement.invoice
            || self.tenant != replacement.tenant
            || entry.invoice.revision != expected_revision
            || expected_revision.checked_add(1) != Some(replacement.revision)
            || entry.invoice.profile != replacement.profile
        {
            return Err(Error::Conflict);
        }
        entry.invoice = replacement;
        self.commit(old, book)
    }

    /// Stop new decisions. Already committed receipts remain queryable.
    /// This reference host has no in-place resumption or key-loss override.
    pub fn suspend(&mut self) -> Result<()> {
        let (mut book, old) = self.read()?;
        book.suspended = true;
        self.commit(old, book)
    }

    /// Validate a proposed policy and its independent pin before asking for a
    /// governance signature. No proof is consumed and no write is performed.
    pub fn preflight_upgrade(&self, anchor: &Anchor, pin: Digest) -> Result<Preflight> {
        let (book, digest) = self.read()?;
        if book.suspended {
            return Err(Error::Suspended);
        }
        book.checkpoint
            .anchor()
            .config
            .select(UPGRADE, None)
            .map_err(|_| Error::Rejected)?;
        book.checkpoint
            .pinned_successor(anchor.clone(), &pin)
            .map_err(|_| Error::Rejected)?;
        let successor_profile = anchor
            .config
            .select(OPERATION, None)
            .map_err(|_| Error::Rejected)?;
        Ok(Preflight {
            position: Position {
                generation: book.generation,
                digest,
            },
            successor_profile,
            successor_accounts: anchor.config.accounts_for(OPERATION, successor_profile),
            blockers: book.blockers(anchor),
        })
    }

    /// Close unwanted work through the trusted accounting path used for registration.
    /// The application must authorize the operator and retain its decision under
    /// `reference`. Require the entire reviewed invoice and position, even on retry.
    /// This consumes no Adaptive sequence and grants no authority to sign or pay.
    pub fn cancel(
        &mut self,
        expected: &Position,
        invoice: &Invoice,
        reference: &str,
    ) -> Result<CancellationOutcome> {
        label(reference)?;
        let (mut book, old) = self.read()?;
        let entry = book
            .entries
            .iter_mut()
            .find(|e| e.invoice == *invoice)
            .ok_or(Error::Conflict)?;
        if let Some(c) = &entry.cancellation {
            return if c.reference == reference && c.previous == *expected {
                Ok(CancellationOutcome::AlreadyCancelled)
            } else {
                Err(Error::Conflict)
            };
        }
        if book.suspended {
            return Err(Error::Suspended);
        }
        if entry.approval.is_some() {
            return Err(Error::Conflict);
        }
        if expected.generation != book.generation || expected.digest != old {
            return Err(Error::StaleCheckpoint);
        }
        entry.cancellation = Some(Cancellation {
            reference: reference.to_owned(),
            previous: expected.clone(),
        });
        book.format = WITH_CANCELLATIONS.into();
        self.commit(old, book)?;
        Ok(CancellationOutcome::Cancelled)
    }

    /// Retrieve a permanent closure together with the terms it covered.
    pub fn cancellation(&self, effect: &str) -> Result<Option<(Invoice, Cancellation)>> {
        let (book, _) = self.read()?;
        Ok(book
            .entries
            .into_iter()
            .find(|e| e.invoice.effect == effect)
            .and_then(|e| e.cancellation.map(|c| (e.invoice, c))))
    }

    /// Activate an independently pinned successor with the existing governance
    /// proof. Retains all business decisions and never clears a suspension.
    pub fn upgrade(
        &mut self,
        proof: &Proof,
        anchor: Anchor,
        pin: Digest,
        mut clock: impl FnMut() -> UnixSeconds,
    ) -> Result<()> {
        let (mut book, old) = self.read()?;
        if book.suspended {
            return Err(Error::Suspended);
        }
        if proof.operation != UPGRADE {
            return Err(Error::Rejected);
        }
        let start = clock();
        book.check_clock(start)?;
        verify_time(proof, start)?;
        let successor = book
            .checkpoint
            .upgrade(proof, anchor, &pin, start.0)
            .map_err(|_| Error::Rejected)?;
        if !book.blockers(successor.anchor()).is_empty() {
            return Err(Error::UpgradeBlocked);
        }
        book.checkpoint = successor;
        let decision = clock();
        verify_time(proof, decision)?;
        if decision < start {
            return Err(Error::Rejected);
        }
        book.last_accepted = Some(decision.0);
        self.commit(old, book)
    }

    /// Read an authenticated caller's historical receipt without authorizing work.
    pub fn lookup(&self, request: &str) -> Result<Option<Receipt>> {
        let (book, _) = self.read()?;
        Ok(book
            .entries
            .into_iter()
            .filter_map(|e| e.approval)
            .find(|r| r.request == request))
    }

    /// Accept only the signed bytes reconstructed from this host's invoice.
    /// The approval field *is* the business effect. No payment is dispatched.
    pub fn accept(
        &mut self,
        effect: &str,
        request: &str,
        proof: &Proof,
        mut clock: impl FnMut() -> UnixSeconds,
    ) -> Result<Outcome> {
        let (mut book, old) = self.read()?;
        let identity = fingerprint(proof)?;
        if let Some(r) = book
            .entries
            .iter()
            .filter_map(|e| e.approval.as_ref())
            .find(|r| r.request == request)
        {
            return if r.effect == effect && r.proof == identity {
                Ok(Outcome::AlreadyAccepted(r.clone()))
            } else {
                Err(Error::Conflict)
            };
        }
        if book.suspended {
            return Err(Error::Suspended);
        }
        let index = book
            .entries
            .iter()
            .position(|e| e.invoice.effect == effect)
            .ok_or(Error::Rejected)?;
        if book.entries[index].cancellation.is_some() {
            return Err(Error::Cancelled);
        }
        if book.entries[index].approval.is_some() {
            return Err(Error::Conflict);
        }
        if proof.sequence != book.checkpoint.sequence() {
            return Err(Error::StaleCheckpoint);
        }
        let start = clock();
        book.check_clock(start)?;
        let entry = &mut book.entries[index];
        let payload = entry.invoice.action(request)?;
        verify_time(proof, start)?;
        let next = book
            .checkpoint
            .verify_as(proof, OPERATION, &payload, entry.invoice.profile, start.0)
            .map_err(|_| Error::Rejected)?;
        let predecessor = fingerprint(&book.checkpoint)?;
        let checkpoint = fingerprint(&next)?;
        let decision = clock();
        verify_time(proof, decision)?;
        if decision < start {
            return Err(Error::Rejected);
        }
        let receipt = Receipt {
            request: request.into(),
            effect: effect.into(),
            accepted_at: decision.0,
            sequence: next.sequence(),
            policy: next.anchor().config.version,
            proof: identity,
            predecessor,
            checkpoint,
        };
        entry.approval = Some(receipt.clone());
        book.last_accepted = Some(decision.0);
        book.checkpoint = next;
        self.commit(old, book)?;
        Ok(Outcome::Accepted(receipt))
    }
}

/// Portable, versioned evidence for one approved invoice. Provide the receipt
/// through an authenticated independent lookup before trusting the result.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    format: String,
    invoice: Invoice,
    predecessor: Checkpoint,
    proof: Proof,
    receipt: Receipt,
}

impl Evidence {
    /// Assemble from the retained public artifacts and a confirmed host receipt.
    pub fn export(
        invoice: Invoice,
        predecessor: Checkpoint,
        proof: Proof,
        receipt: Receipt,
    ) -> Result<Vec<u8>> {
        let record = Self {
            format: "ARK-30/INVOICE-EVIDENCE/1".into(),
            invoice,
            predecessor,
            proof,
            receipt,
        };
        record.verify(&record.receipt)?;
        let bytes = encode(&record)?;
        if bytes.len() > checked::MAX_JSON {
            return Err(Error::Capacity);
        }
        Ok(bytes)
    }

    /// Verify a historical signature, time and successor against an
    /// independently obtained receipt. No present-day authorization is implied.
    pub fn verify_bytes(bytes: &[u8], trusted: &Receipt) -> Result<Invoice> {
        let record: Self = checked::decode(bytes).map_err(|_| Error::Rejected)?;
        record.verify(trusted)?;
        Ok(record.invoice)
    }

    fn verify(&self, trusted: &Receipt) -> Result<()> {
        if self.format != "ARK-30/INVOICE-EVIDENCE/1"
            || self.receipt != *trusted
            || self.invoice.effect != trusted.effect
            || self.proof.profile != self.invoice.profile
            || fingerprint(&self.proof)? != trusted.proof
            || fingerprint(&self.predecessor)? != trusted.predecessor
        {
            return Err(Error::Rejected);
        }
        checked::validate(&self.predecessor).map_err(|_| Error::Rejected)?;
        let next = self
            .predecessor
            .verify_as(
                &self.proof,
                OPERATION,
                &self.invoice.action(&trusted.request)?,
                self.invoice.profile,
                trusted.accepted_at,
            )
            .map_err(|_| Error::Rejected)?;
        if fingerprint(&next)? != trusted.checkpoint
            || next.sequence() != trusted.sequence
            || next.anchor().config.version != trusted.policy
        {
            return Err(Error::Rejected);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Issuer;
    use crate::host::MemoryStore;

    #[test]
    fn oversized_write_stops_before_either_store_changes() -> anyhow::Result<()> {
        let config = checked::decode(
            br#"{"protocol":"ARK-30/ADAPTIVE/1","domain":"billing.example",
            "network":"local","identity":"ap","version":1,"max_age_seconds":60,
            "operations":[{"operation":"invoice.approve","profile":"standard"}]}"#,
        )?;
        let (anchor, _) = Issuer::enroll(config, vec![])?;
        let pin = anchor.fingerprint()?;
        let mut host = Host::install(MemoryStore::new(), MemoryStore::new(), "north", anchor, pin)?;
        let position = host.position()?;
        let (mut book, old) = host.read()?;
        // Inject an oversized record below field validation to exercise the writer's
        // independent byte limit even when the entry count is zero.
        book.tenant = "x".repeat(MAX_BOOK_BYTES);
        assert_eq!(host.commit(old, book), Err(Error::Capacity));
        assert_eq!(host.position()?, position);
        Ok(())
    }
}
