//! Fixed-policy invoice service for qualification. The trusted application hands
//! each worker a role and an independently enrolled scope after authenticating it.
//! Never deserialize that grant from an invoice or a caller-selected identifier.
use anyhow::{Context, Result, ensure};
use ark30_adaptive::{
    Anchor, Checkpoint, checked,
    host::invoice::{Evidence, Invoice, OPERATION, Outcome, Receipt},
};
use ark30_crypto::hash_parts;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Accounting,
    Approver,
    Delivery,
    Operations,
}

#[derive(Clone)]
pub struct Grant {
    scope: String,
    tenant: String,
    pin: [u8; 64],
    role: Role,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Boundary {
    BeforeCommit,
    AfterCommit,
    AfterDelivery,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Position {
    pub sequence: u64,
    pub digest: String,
}

#[derive(Default, Debug, Serialize)]
pub struct Metrics {
    pub queue_us: u64,
    pub verify_us: u64,
    pub commit_us: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Health {
    pub approvals: u64,
    pub pending_delivery: u64,
    pub oldest_pending_age_s: u64,
    pub suspended: bool,
    pub database_bytes: u64,
}

fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(value)?)
}
fn hash(value: &impl Serialize) -> Result<[u8; 64]> {
    Ok(hash_parts(&[&encoded(value)?]))
}

impl Grant {
    /// Provision only from a trusted scope-to-role mapping and independent pin.
    pub fn provision(tenant: &str, anchor: &Anchor, pin: [u8; 64], role: Role) -> Result<Self> {
        let policy = &anchor.config;
        ensure!(
            !tenant.is_empty() && anchor.fingerprint()? == pin,
            "untrusted enrollment"
        );
        ensure!(
            policy.operations.len() == 1 && policy.operations[0].operation == OPERATION,
            "fixed invoice policy only"
        );
        Ok(Self {
            scope: serde_json::to_string(&(
                tenant,
                &policy.domain,
                &policy.network,
                &policy.identity,
            ))?,
            tenant: tenant.into(),
            pin,
            role,
        })
    }

    fn require(&self, role: Role) -> Result<()> {
        ensure!(self.role == role, "role denied");
        Ok(())
    }

    pub fn install(&self, db: &Connection, anchor: Anchor) -> Result<()> {
        self.require(Role::Operations)?;
        let cp = Checkpoint::install(anchor, &self.pin)?;
        db.execute(
            "INSERT INTO authority(scope,pin,checkpoint) VALUES(?1,?2,?3)",
            params![self.scope, &self.pin[..], encoded(&cp)?],
        )?;
        Ok(())
    }

    fn load(&self, db: &Connection) -> Result<(Checkpoint, u64, bool)> {
        let (bytes, time, stop): (Vec<u8>, i64, bool) = db.query_row(
            "SELECT checkpoint,last_time,suspended FROM authority WHERE scope=?1 AND pin=?2",
            params![self.scope, &self.pin[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let cp: Checkpoint = checked::decode(&bytes)?;
        checked::validate(&cp)?;
        ensure!(cp.anchor().fingerprint()? == self.pin, "unexpected policy");
        Ok((cp, time.try_into()?, stop))
    }

    pub fn checkpoint(&self, db: &Connection) -> Result<Checkpoint> {
        Ok(self.load(db)?.0)
    }

    pub fn register(&self, db: &mut Connection, invoice: &Invoice) -> Result<()> {
        self.require(Role::Accounting)?;
        ensure!(self.tenant == invoice.tenant, "tenant denied");
        invoice.action("validation")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (cp, _, stop) = self.load(&tx)?;
        ensure!(!stop, "suspended");
        cp.anchor()
            .config
            .select(OPERATION, Some(invoice.profile))?;
        tx.execute(
            "INSERT INTO terms(scope,effect,invoice,body) VALUES(?1,?2,?3,?4)",
            params![
                self.scope,
                invoice.effect,
                invoice.invoice,
                encoded(invoice)?
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn suspend(&self, db: &Connection) -> Result<()> {
        self.require(Role::Operations)?;
        ensure!(
            db.execute(
                "UPDATE authority SET suspended=1 WHERE scope=?1 AND pin=?2",
                params![self.scope, &self.pin[..]]
            )? == 1,
            "unknown authority"
        );
        Ok(())
    }

    pub fn lookup(&self, db: &Connection, request: &str) -> Result<Option<Receipt>> {
        self.load(db)?;
        let bytes: Option<Vec<u8>> = db
            .query_row(
                "SELECT receipt FROM approval WHERE scope=?1 AND request=?2",
                params![self.scope, request],
                |r| r.get(0),
            )
            .optional()?;
        bytes.map(|b| checked::decode(&b)).transpose()
    }

    /// The writer lock spans the authoritative terms read, verification, decision
    /// and durable commit. A caller that loses the result must reconcile by ID.
    pub fn accept(
        &self,
        db: &mut Connection,
        effect: &str,
        request: &str,
        bytes: &[u8],
        mut clock: impl FnMut() -> u64,
        mut fault: impl FnMut(Boundary) -> Result<()>,
    ) -> Result<(Outcome, Metrics)> {
        self.require(Role::Approver)?;
        let proof = checked::proof(bytes)?;
        let id = hash(&proof)?;
        let queued = Instant::now();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let queue_us = queued.elapsed().as_micros() as u64;
        let (cp, last, stop) = self.load(&tx)?;
        if let Some(saved) = self.lookup(&tx, request)? {
            ensure!(
                saved.proof == id && saved.effect == effect,
                "conflicting retry"
            );
            return Ok((
                Outcome::AlreadyAccepted(saved),
                Metrics {
                    queue_us,
                    ..Default::default()
                },
            ));
        }
        ensure!(!stop, "suspended");
        let terms: Vec<u8> = tx.query_row(
            "SELECT body FROM terms WHERE scope=?1 AND effect=?2",
            params![self.scope, effect],
            |r| r.get(0),
        )?;
        let invoice: Invoice = checked::decode(&terms)?;
        ensure!(
            invoice.tenant == self.tenant && invoice.effect == effect,
            "misrouted invoice"
        );
        let start = clock();
        ensure!(start >= last, "clock regressed");
        let verifying = Instant::now();
        let next = cp.verify_as(
            &proof,
            OPERATION,
            &invoice.action(request)?,
            invoice.profile,
            start,
        )?;
        let verify_us = verifying.elapsed().as_micros() as u64;
        let decision = clock();
        ensure!(
            decision >= start && decision < proof.expires_at,
            "outside decision interval"
        );
        let receipt = Receipt {
            request: request.into(),
            effect: effect.into(),
            accepted_at: decision,
            sequence: next.sequence(),
            policy: next.anchor().config.version,
            proof: id,
            predecessor: hash(&cp)?,
            checkpoint: hash(&next)?,
        };
        let evidence = Evidence::export(invoice, cp.clone(), proof.clone(), receipt.clone())?;
        let writing = Instant::now();
        tx.execute("INSERT INTO approval(scope,effect,request,seq,receipt,evidence) VALUES(?1,?2,?3,?4,?5,?6)",
            params![self.scope,effect,request,i64::try_from(next.sequence())?,encoded(&receipt)?,evidence])?;
        ensure!(tx.execute("UPDATE authority SET checkpoint=?1,last_time=?2 WHERE scope=?3 AND checkpoint=?4 AND suspended=0",
            params![encoded(&next)?,i64::try_from(decision)?,self.scope,encoded(&cp)?])?==1,"state changed");
        fault(Boundary::BeforeCommit)?;
        let final_time = clock();
        ensure!(
            final_time >= decision && final_time < proof.expires_at,
            "expired before commit"
        );
        tx.commit()
            .context("commit uncertain, reconcile the original request")?;
        let commit_us = writing.elapsed().as_micros() as u64;
        fault(Boundary::AfterCommit)?;
        Ok((
            Outcome::Accepted(receipt),
            Metrics {
                queue_us,
                verify_us,
                commit_us,
            },
        ))
    }

    /// A separate disposable receiver durably deduplicates by scope and effect.
    /// The same request can be delivered repeatedly after a lost acknowledgment.
    pub fn deliver(
        &self,
        db: &mut Connection,
        sink: &mut Connection,
        mut fault: impl FnMut(Boundary) -> Result<()>,
    ) -> Result<bool> {
        self.require(Role::Delivery)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(!self.load(&tx)?.2, "suspended");
        let pending:Option<(String,Vec<u8>,Vec<u8>)>=tx.query_row(
            "SELECT a.effect,a.receipt,a.evidence FROM approval a LEFT JOIN acknowledgement k USING(scope,effect)
             WHERE a.scope=?1 AND k.effect IS NULL ORDER BY a.seq LIMIT 1",[&self.scope],
             |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let Some((effect, bytes, evidence)) = pending else {
            return Ok(false);
        };
        let receipt: Receipt = checked::decode(&bytes)?;
        let invoice = Evidence::verify_bytes(&evidence, &receipt)?;
        ensure!(
            invoice.tenant == self.tenant && invoice.effect == effect,
            "misrouted delivery"
        );
        let remote = sink.transaction_with_behavior(TransactionBehavior::Immediate)?;
        remote.execute_batch("CREATE TABLE IF NOT EXISTS received(scope TEXT NOT NULL,effect TEXT NOT NULL,receipt BLOB NOT NULL,PRIMARY KEY(scope,effect)) STRICT;")?;
        remote.execute(
            "INSERT INTO received VALUES(?1,?2,?3) ON CONFLICT(scope,effect) DO NOTHING",
            params![self.scope, effect, bytes],
        )?;
        let saved: Vec<u8> = remote.query_row(
            "SELECT receipt FROM received WHERE scope=?1 AND effect=?2",
            params![self.scope, effect],
            |r| r.get(0),
        )?;
        ensure!(saved == bytes, "different receiver result");
        remote.commit()?;
        fault(Boundary::AfterDelivery)?;
        tx.execute(
            "INSERT INTO acknowledgement VALUES(?1,?2)",
            params![self.scope, effect],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn health(&self, db: &Connection, now: u64) -> Result<Health> {
        self.require(Role::Operations)?;
        let tx = db.unchecked_transaction()?;
        let (cp, _, suspended) = self.load(&tx)?;
        let (pending_delivery, oldest): (i64, Option<i64>) = tx.query_row(
            "SELECT COUNT(*),MIN(json_extract(CAST(a.receipt AS TEXT),'$.accepted_at'))
             FROM approval a LEFT JOIN acknowledgement k USING(scope,effect)
             WHERE a.scope=?1 AND k.effect IS NULL",
            [&self.scope],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let database_bytes: i64 = tx.query_row(
            "SELECT page_count*page_size FROM pragma_page_count,pragma_page_size",
            [],
            |r| r.get(0),
        )?;
        Ok(Health {
            approvals: cp.sequence(),
            pending_delivery: pending_delivery.try_into()?,
            oldest_pending_age_s: now
                .saturating_sub(oldest.map(u64::try_from).transpose()?.unwrap_or(now)),
            suspended,
            database_bytes: database_bytes.try_into()?,
        })
    }

    /// Expensive offline recovery check. Hash all terms and decisions and reverify
    /// historical signatures. Retain the result outside the database backup domain.
    pub fn inspect(&self, db: &Connection) -> Result<Position> {
        self.require(Role::Operations)?;
        let tx = db.unchecked_transaction()?;
        let (cp, last, stop) = self.load(&tx)?;
        let mut digest = hash_parts(&[
            b"ARK-30/QUALIFICATION-SNAPSHOT/1",
            &encoded(&(&self.scope, &cp, last, stop))?,
        ]);
        let mut chain = hash(&Checkpoint::install(cp.anchor().clone(), &self.pin)?)?;
        let mut count = 0;
        let mut time = 0;
        let mut statement=tx.prepare(
            "SELECT t.invoice,t.effect,t.body,a.seq,a.request,a.receipt,a.evidence,k.effect IS NOT NULL
             FROM terms t LEFT JOIN approval a USING(scope,effect) LEFT JOIN acknowledgement k USING(scope,effect)
             WHERE t.scope=?1 ORDER BY a.seq,t.effect")?;
        let mut rows = statement.query([&self.scope])?;
        while let Some(row) = rows.next()? {
            let item: Invoice = checked::decode(&row.get::<_, Vec<u8>>(2)?)?;
            ensure!(
                item.tenant == self.tenant
                    && item.invoice == row.get::<_, String>(0)?
                    && item.effect == row.get::<_, String>(1)?
            );
            item.action("validation")?;
            let delivered = row.get::<_, bool>(7)?;
            digest = hash_parts(&[&digest, &encoded(&(&item, delivered))?]);
            if let Some(seq) = row.get::<_, Option<i64>>(3)? {
                let seq = u64::try_from(seq)?;
                count += 1;
                let receipt: Receipt = checked::decode(&row.get::<_, Vec<u8>>(5)?)?;
                let evidence = row.get::<_, Vec<u8>>(6)?;
                ensure!(
                    seq == count
                        && receipt.sequence == seq
                        && receipt.predecessor == chain
                        && receipt.accepted_at >= time
                        && receipt.request == row.get::<_, String>(4)?,
                    "incomplete history"
                );
                ensure!(
                    Evidence::verify_bytes(&evidence, &receipt)? == item,
                    "wrong archived terms"
                );
                chain = receipt.checkpoint;
                time = receipt.accepted_at;
                digest = hash_parts(&[&digest, &encoded(&receipt)?, &evidence]);
            }
        }
        ensure!(
            count == cp.sequence() && time == last && chain == hash(&cp)?,
            "inconsistent recovery head"
        );
        Ok(Position {
            sequence: count,
            digest: hex::encode(digest),
        })
    }

    pub fn confirm_restore(&self, db: &Connection, expected: &Position) -> Result<()> {
        ensure!(
            self.inspect(db)? == *expected,
            "stop writes, restore differs from independent position"
        );
        Ok(())
    }
}
