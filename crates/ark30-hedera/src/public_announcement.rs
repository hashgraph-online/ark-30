use crate::{
    CreatedPublicCatalogue, Error, HederaConfig, Network, PublicFileReference, PublishedHcs1File,
    SavedNativeTransaction, TopicCreationPlan, TopicProvisioner,
};
use ark30_chain::{
    AuthorizationArtifact, ConsensusTime, ExecutionStatus, NumericAccountId, PublicPersistStep,
    PublicRecordStore,
};
use ark30_client::BlockingPool;
use ark30_codec::Value;
use ark30_core::VerifiedAuthorization;
use std::{path::Path, sync::Arc};

/// Public original-ID reservation. It grants neither sending nor Root authority.
#[derive(Clone, Eq, PartialEq)]
pub struct PublicAnnouncementReservation {
    reference: PublicFileReference,
    topic: NumericAccountId,
    plan: TopicCreationPlan,
    sender: [u8; 64],
    after: ConsensusTime,
    file_creation: String,
    catalogue_creation: String,
}
impl PublicAnnouncementReservation {
    /// Exact untrusted retrieval pin announced by the native payload.
    pub fn reference(&self) -> &PublicFileReference {
        &self.reference
    }
    /// Actual independently created catalogue topic.
    pub fn catalogue_topic(&self) -> NumericAccountId {
        self.topic
    }
    /// Original native identity reserved before signing.
    pub fn plan(&self) -> &TopicCreationPlan {
        &self.plan
    }
    /// Latest prerequisite consensus time; announcement must occur later.
    pub fn prerequisites_at(&self) -> ConsensusTime {
        self.after
    }
    /// Original file creation identity, never a replacement attempt.
    pub fn file_creation_transaction_id(&self) -> &str {
        &self.file_creation
    }
    /// Original independently observed catalogue creation identity.
    pub fn catalogue_creation_transaction_id(&self) -> &str {
        &self.catalogue_creation
    }
    /// Eight-field bounded canonical public reservation.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let bytes = ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.reference.encode()?)),
            (3, Value::Text(self.topic.to_string())),
            (4, Value::Text(self.plan.transaction_id().into())),
            (5, Value::Bytes(self.sender.to_vec())),
            (
                6,
                Value::Array(vec![
                    Value::Unsigned(u64::try_from(self.after.seconds).map_err(|_| Error::Limit)?),
                    Value::Unsigned(self.after.nanos.into()),
                ]),
            ),
            (7, Value::Text(self.file_creation.clone())),
            (8, Value::Text(self.catalogue_creation.clone())),
        ]))
        .map_err(|_| Error::InvalidObservation)?;
        if bytes.len() > 4096 {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    /// Strict public decode. It cannot create a signed preparation capability.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let f = fields(bytes, 8, 4096)?;
        let reference = PublicFileReference::decode(blob(&f[1].1)?)?;
        let topic: NumericAccountId = text(&f[2].1)?.parse()?;
        if topic.to_string() != text(&f[2].1)?
            || reference.scope().topic() == topic.to_string()
            || reference.file().topic() == topic
        {
            return Err(Error::BindingMismatch);
        }
        let network = network(reference.scope().network())?;
        let plan = TopicCreationPlan::new(network, text(&f[3].1)?)?;
        let Value::Array(time) = &f[5].1 else {
            return Err(Error::InvalidObservation);
        };
        let [Value::Unsigned(seconds), Value::Unsigned(nanos)] = time.as_slice() else {
            return Err(Error::InvalidObservation);
        };
        let after = ConsensusTime {
            seconds: i64::try_from(*seconds).map_err(|_| Error::Limit)?,
            nanos: u32::try_from(*nanos).map_err(|_| Error::Limit)?,
        };
        if after.nanos >= 1_000_000_000 {
            return Err(Error::InvalidObservation);
        }
        let file_creation = text(&f[6].1)?.to_owned();
        let catalogue_creation = text(&f[7].1)?.to_owned();
        crate::mirror::canonical_id(&file_creation)?;
        crate::mirror::canonical_id(&catalogue_creation)?;
        let r = Self {
            reference,
            topic,
            plan,
            sender: blob(&f[4].1)?
                .try_into()
                .map_err(|_| Error::InvalidObservation)?,
            after,
            file_creation,
            catalogue_creation,
        };
        if r.encode()? != bytes {
            return Err(Error::InvalidObservation);
        }
        Ok(r)
    }
    fn key(&self) -> [u8; 64] {
        reservation_key(&self.reference, self.topic)
    }
}
fn fields(bytes: &[u8], count: usize, max: usize) -> Result<Vec<(u64, Value)>, Error> {
    if bytes.len() > max {
        return Err(Error::Limit);
    }
    let Value::Map(f) = ark30_codec::decode(bytes).map_err(|_| Error::InvalidObservation)? else {
        return Err(Error::InvalidObservation);
    };
    if f.len() != count
        || f[0].1 != Value::Unsigned(1)
        || !f.iter().enumerate().all(|(i, (k, _))| *k == i as u64 + 1)
    {
        return Err(Error::InvalidObservation);
    }
    Ok(f)
}
fn blob(v: &Value) -> Result<&[u8], Error> {
    if let Value::Bytes(b) = v {
        Ok(b)
    } else {
        Err(Error::InvalidObservation)
    }
}
fn text(v: &Value) -> Result<&str, Error> {
    if let Value::Text(s) = v {
        Ok(s)
    } else {
        Err(Error::InvalidObservation)
    }
}
fn network(n: &str) -> Result<Network, Error> {
    match n {
        "hedera:local" => Ok(Network::Local),
        "hedera:testnet" => Ok(Network::Testnet),
        "hedera:mainnet" => Ok(Network::Mainnet),
        _ => Err(Error::BindingMismatch),
    }
}
fn reservation_key(r: &PublicFileReference, topic: NumericAccountId) -> [u8; 64] {
    let mut fields = Vec::new();
    for s in [r.scope().network(), r.scope().topic(), &topic.to_string()] {
        fields.extend_from_slice(&(s.len() as u64).to_be_bytes());
        fields.extend_from_slice(s.as_bytes());
    }
    let kind = match r.kind() {
        crate::PublicFileKind::Authorization => 1u64,
        crate::PublicFileKind::NativeRecord => 2u64,
    };
    ark30_crypto::hash_parts(&[
        b"HOL-ARK-30/HCS1-ANNOUNCEMENT/v1",
        &fields,
        &kind.to_be_bytes(),
        r.lookup_key(),
    ])
}
fn claim_key(r: &PublicAnnouncementReservation) -> [u8; 64] {
    ark30_crypto::hash_parts(&[
        b"HOL-ARK-30/HCS1-ANNOUNCEMENT-ID/v1",
        r.plan.network().namespace().as_bytes(),
        r.plan.transaction_id().as_bytes(),
    ])
}
fn signed_key(r: &PublicAnnouncementReservation) -> [u8; 64] {
    ark30_crypto::hash_parts(&[b"HOL-ARK-30/HCS1-ANNOUNCEMENT-SIGNED/v1", &r.key()])
}

/// Canonical public signed announcement. Decoding grants no sending capability.
#[derive(Clone)]
pub struct SavedPublicAnnouncement {
    reservation: PublicAnnouncementReservation,
    bytes: Vec<u8>,
    hash: [u8; 48],
}
impl SavedPublicAnnouncement {
    /// Original reservation and exact public reference payload.
    pub fn reservation(&self) -> &PublicAnnouncementReservation {
        &self.reservation
    }
    /// Public frozen original native SDK bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Native SHA-384 checked against the exact signed bytes.
    pub fn native_hash(&self) -> &[u8; 48] {
        &self.hash
    }
    /// Four-field canonical signed record, at most 24 KiB/16 KiB native bytes.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.reservation.encode()?)),
            (3, Value::Bytes(self.bytes.clone())),
            (4, Value::Bytes(self.hash.to_vec())),
        ]))
        .map_err(|_| Error::InvalidObservation)
    }
    /// Strict public body/hash/payload decode; no SDK untrusted parser is used.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let f = fields(bytes, 4, 24 * 1024)?;
        let native = blob(&f[2].1)?;
        if native.is_empty() || native.len() > 16 * 1024 {
            return Err(Error::Limit);
        }
        let saved = Self {
            reservation: PublicAnnouncementReservation::decode(blob(&f[1].1)?)?,
            bytes: native.to_vec(),
            hash: blob(&f[3].1)?
                .try_into()
                .map_err(|_| Error::InvalidObservation)?,
        };
        saved.body()?;
        if saved.encode()? != bytes {
            return Err(Error::InvalidObservation);
        }
        Ok(saved)
    }
    fn body(&self) -> Result<hiero_sdk_proto::services::TransactionBody, Error> {
        let (body, payload) = crate::native_message::body(
            &self.bytes,
            &self.hash,
            self.reservation.plan.transaction_id(),
            self.reservation.topic,
        )?;
        if payload != self.reservation.reference.encode()? {
            return Err(Error::BindingMismatch);
        }
        Ok(body)
    }
    fn check(&self, config: &HederaConfig, topic: NumericAccountId) -> Result<(), Error> {
        let r = &self.reservation;
        let body = self.body()?;
        let id = crate::mirror::canonical_id(r.plan.transaction_id())?;
        if r.reference.scope() != config.scope()
            || r.topic != topic
            || r.plan.network() != config.network
            || id.account_id != crate::transactions::account(config.operator)
            || crate::native_message::account(
                body.node_account_id
                    .as_ref()
                    .ok_or(Error::BindingMismatch)?,
            )? != config.node
            || body.transaction_fee > config.maximum_fee.value()
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }
}
/// Exact native announcement review; file fees and future renewal are separate.
pub struct PublicAnnouncementInspection {
    /// Full scoped public file reference, with original hash/size/topic.
    pub reference: PublicFileReference,
    /// Actual catalogue topic selected after successful original creation.
    pub catalogue_topic: NumericAccountId,
    /// Conventional native payer, separate from ARK wallet authority.
    pub payer: NumericAccountId,
    /// Exact single native consensus node.
    pub node: NumericAccountId,
    /// Original planned native identity; never regenerated after approval.
    pub transaction_id: String,
    /// Signed ceiling for this announcement only.
    pub maximum_fee_tinybars: u64,
}
/// Sealed typed publication preparation; public decoding cannot mint it.
/// ```compile_fail
/// let forged = ark30_hedera::PreparedPublicAnnouncement {};
/// ```
pub struct PreparedPublicAnnouncement {
    saved: SavedPublicAnnouncement,
}
impl PreparedPublicAnnouncement {
    /// Exact public record installed only on explicitly approved submission.
    pub fn public_record(&self) -> &SavedPublicAnnouncement {
        &self.saved
    }
    /// Full public native review, suitable for an instance-bound CLI approval.
    pub fn inspect(&self) -> Result<PublicAnnouncementInspection, Error> {
        let body = self.saved.body()?;
        let r = &self.saved.reservation;
        let id = crate::mirror::canonical_id(r.plan.transaction_id())?;
        let node = body
            .node_account_id
            .as_ref()
            .ok_or(Error::BindingMismatch)?;
        let Some(hiero_sdk_proto::services::account_id::Account::AccountNum(number)) = node.account
        else {
            return Err(Error::BindingMismatch);
        };
        Ok(PublicAnnouncementInspection {
            reference: r.reference.clone(),
            catalogue_topic: r.topic,
            payer: NumericAccountId::new(
                id.account_id.shard,
                id.account_id.realm,
                id.account_id.num,
            )?,
            node: NumericAccountId::new(
                u64::try_from(node.shard_num).map_err(|_| Error::Limit)?,
                u64::try_from(node.realm_num).map_err(|_| Error::Limit)?,
                u64::try_from(number).map_err(|_| Error::Limit)?,
            )?,
            transaction_id: r.plan.transaction_id().into(),
            maximum_fee_tinybars: body.transaction_fee,
        })
    }
}
/// Distinct public announcement persistence boundaries; each has five steps.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PublicAnnouncementPersistStep {
    /// Claim the native ID before installing its original reservation.
    IdClaim(PublicPersistStep),
    /// Original request reservation installed before any native signing.
    Reservation(PublicPersistStep),
    /// Exact signed native record installed before all query/send requests.
    Signed(PublicPersistStep),
}
/// Blocking original-ID/native-byte journal. Custom results remain untrusted.
pub trait PublicAnnouncementStore: Send + Sync {
    /// Persist one original reservation, rejecting native ID/key replacements.
    fn reserve(&self, r: &PublicAnnouncementReservation) -> Result<(), Error>;
    /// Retrieve the original request, never replacing expired identities.
    fn reservation(
        &self,
        reference: &PublicFileReference,
        topic: NumericAccountId,
    ) -> Result<Option<PublicAnnouncementReservation>, Error>;
    /// Persist exact signed bytes before any query or native send.
    fn save(&self, p: &PreparedPublicAnnouncement) -> Result<(), Error>;
    /// Retrieve original signed public bytes; absence is not nonexecution.
    fn saved(
        &self,
        r: &PublicAnnouncementReservation,
    ) -> Result<Option<SavedPublicAnnouncement>, Error>;
}
/// Protected immutable original native announcement journal.
pub struct LocalPublicAnnouncementStore {
    inner: PublicRecordStore,
}
impl LocalPublicAnnouncementStore {
    /// Open an existing explicitly created public directory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            inner: PublicRecordStore::open(path)?,
        })
    }
    /// Ten reservation/ID-claim durability steps; identical recovery only.
    pub fn reserve_with_fault(
        &self,
        r: &PublicAnnouncementReservation,
        fault: &mut dyn FnMut(PublicAnnouncementPersistStep) -> bool,
    ) -> Result<(), Error> {
        let bytes = r.encode()?;
        PublicAnnouncementReservation::decode(&bytes)?;
        self.inner.put_with_fault(&claim_key(r), &bytes, &mut |s| {
            fault(PublicAnnouncementPersistStep::IdClaim(s))
        })?;
        Ok(self.inner.put_with_fault(&r.key(), &bytes, &mut |s| {
            fault(PublicAnnouncementPersistStep::Reservation(s))
        })?)
    }
    /// Five original signed-record durability steps after a durable reservation.
    pub fn save_with_fault(
        &self,
        p: &PreparedPublicAnnouncement,
        fault: &mut dyn FnMut(PublicAnnouncementPersistStep) -> bool,
    ) -> Result<(), Error> {
        let r = &p.saved.reservation;
        if self.reservation(&r.reference, r.topic)?.as_ref() != Some(r) {
            return Err(Error::BindingMismatch);
        }
        let bytes = p.saved.encode()?;
        SavedPublicAnnouncement::decode(&bytes)?;
        Ok(self
            .inner
            .put_with_fault(&signed_key(r), &bytes, &mut |s| {
                fault(PublicAnnouncementPersistStep::Signed(s))
            })?)
    }
}
impl PublicAnnouncementStore for LocalPublicAnnouncementStore {
    fn reserve(&self, r: &PublicAnnouncementReservation) -> Result<(), Error> {
        self.reserve_with_fault(r, &mut |_| false)
    }
    fn reservation(
        &self,
        reference: &PublicFileReference,
        topic: NumericAccountId,
    ) -> Result<Option<PublicAnnouncementReservation>, Error> {
        let Some(bytes) = self.inner.get(&reservation_key(reference, topic))? else {
            return Ok(None);
        };
        let r = PublicAnnouncementReservation::decode(&bytes)?;
        if &r.reference != reference
            || r.topic != topic
            || self.inner.get(&claim_key(&r))?.as_deref() != Some(bytes.as_slice())
        {
            return Err(Error::BindingMismatch);
        }
        Ok(Some(r))
    }
    fn save(&self, p: &PreparedPublicAnnouncement) -> Result<(), Error> {
        self.save_with_fault(p, &mut |_| false)
    }
    fn saved(
        &self,
        r: &PublicAnnouncementReservation,
    ) -> Result<Option<SavedPublicAnnouncement>, Error> {
        let Some(bytes) = self.inner.get(&signed_key(r))? else {
            return Ok(None);
        };
        let saved = SavedPublicAnnouncement::decode(&bytes)?;
        if saved.reservation != *r || self.reservation(&r.reference, r.topic)?.as_ref() != Some(r) {
            return Err(Error::BindingMismatch);
        }
        Ok(Some(saved))
    }
}
/// Raw exact original native/message observation. It grants no Root or portable
/// consensus proof and does not attest continued file availability.
pub struct PublicAnnouncementObservation {
    /// Original native identity queried before any possible resend.
    pub transaction_id: String,
    /// Native outcome; failed outcomes have no message sequence.
    pub status: ExecutionStatus,
    /// Exact linked catalogue message sequence only after native success.
    pub topic_sequence: Option<u64>,
    /// Actual original native consensus time.
    pub consensus_time: ConsensusTime,
    /// Charged original fee; duplicates and renewal are separate.
    pub fee_tinybars: u64,
}
/// Native announcement authority. It requires privately observed complete file
/// publication and the original no-admin/no-custom-fee catalogue creation.
pub struct PublicReferencePublisher {
    config: HederaConfig,
    catalogue: Arc<CreatedPublicCatalogue>,
    native: Arc<TopicProvisioner>,
    workers: BlockingPool,
    admission: Arc<tokio::sync::Semaphore>,
}
impl PublicReferencePublisher {
    /// Bind actual catalogue and native authority without credential discovery.
    pub fn new(
        config: HederaConfig,
        catalogue: CreatedPublicCatalogue,
        key: hiero_sdk::PrivateKey,
        workers: BlockingPool,
    ) -> Result<Self, Error> {
        let c = &catalogue.config;
        if config.network != c.network
            || config.operator != c.operator
            || config.node != c.node
            || config.maximum_fee != c.maximum_fee
            || config.consensus_endpoint != c.consensus_endpoint
            || config.mirror != c.mirror
            || config.timeout != c.timeout
            || config.topic == catalogue.topic
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            native: Arc::new(TopicProvisioner::new(config.connection(), key)),
            config,
            catalogue: Arc::new(catalogue),
            workers,
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    /// Prepare only a full artifact matching its private verified authorization.
    pub async fn prepare_authorization(
        &self,
        published: PublishedHcs1File,
        artifact: AuthorizationArtifact,
        verified: VerifiedAuthorization,
        store: Arc<dyn PublicAnnouncementStore>,
        now: i64,
    ) -> Result<PreparedPublicAnnouncement, Error> {
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let scope = self.config.scope().clone();
        let (reference, published) = self
            .workers
            .run(move || {
                Ok((|| {
                    artifact.reference(&verified, &published.reference().locator())?;
                    if verified.envelope().network_id != scope.network() {
                        return Err(Error::BindingMismatch);
                    }
                    check_file(&published, &artifact.encode()?)?;
                    Ok::<_, Error>((
                        PublicFileReference::authorization(
                            scope,
                            artifact.receipt(),
                            published.reference().clone(),
                        )?,
                        published,
                    ))
                })())
            })
            .await
            .map_err(|_| Error::Unavailable)??;
        self.prepare_inner(reference, published, store, now).await
    }
    /// Prepare only exact original checked public native record bytes. This
    /// reveals no operator key and does not claim its execution succeeded.
    pub async fn prepare_native(
        &self,
        published: PublishedHcs1File,
        record: SavedNativeTransaction,
        store: Arc<dyn PublicAnnouncementStore>,
        now: i64,
    ) -> Result<PreparedPublicAnnouncement, Error> {
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let scope = self.config.scope().clone();
        let (reference, published) = self
            .workers
            .run(move || {
                Ok((|| {
                    if record.plan().scope() != &scope {
                        return Err(Error::BindingMismatch);
                    }
                    check_file(&published, &record.encode()?)?;
                    Ok::<_, Error>((
                        PublicFileReference::native_record(
                            record.plan(),
                            published.reference().clone(),
                        )?,
                        published,
                    ))
                })())
            })
            .await
            .map_err(|_| Error::Unavailable)??;
        self.prepare_inner(reference, published, store, now).await
    }
    async fn prepare_inner(
        &self,
        reference: PublicFileReference,
        published: PublishedHcs1File,
        store: Arc<dyn PublicAnnouncementStore>,
        now: i64,
    ) -> Result<PreparedPublicAnnouncement, Error> {
        if published.network() != self.config.network
            || published.mirror_origin() != self.config.mirror_origin()
            || reference.file().topic() == self.catalogue.topic
        {
            return Err(Error::BindingMismatch);
        }
        let native = self.native.clone();
        let catalogue = self.catalogue.clone();
        let config = self.config.clone();
        self.workers
            .run(move || {
                Ok((|| {
                    native.restore_for_memo(
                        catalogue.saved.native.clone(),
                        crate::PUBLIC_REFERENCE_MEMO,
                    )?;
                    let after = [published.completed_at(), catalogue.time]
                        .into_iter()
                        .max_by_key(|t| (t.seconds, t.nanos))
                        .ok_or(Error::Unavailable)?;
                    let existing = store.reservation(&reference, catalogue.topic)?;
                    let r = if let Some(r) = existing {
                        if r.reference != reference
                            || r.topic != catalogue.topic
                            || r.sender != native.fingerprint()
                            || r.after != after
                            || r.file_creation != published.creation_transaction_id()
                            || r.catalogue_creation != catalogue.saved.plan().transaction_id()
                        {
                            return Err(Error::BindingMismatch);
                        }
                        r
                    } else {
                        let r = PublicAnnouncementReservation {
                            reference,
                            topic: catalogue.topic,
                            plan: native.prepare(now)?,
                            sender: native.fingerprint(),
                            after,
                            file_creation: published.creation_transaction_id().into(),
                            catalogue_creation: catalogue.saved.plan().transaction_id().into(),
                        };
                        store.reserve(&r)?;
                        r
                    };
                    let start = crate::mirror::canonical_id(r.plan.transaction_id())?
                        .valid_start
                        .unix_timestamp();
                    let signed =
                        native.message_bytes(&r.plan, r.topic, &r.reference.encode()?, start)?;
                    let saved = SavedPublicAnnouncement {
                        reservation: r,
                        bytes: signed.bytes,
                        hash: signed.hash,
                    };
                    saved.check(&config, catalogue.topic)?;
                    if let Some(existing) = store.saved(&saved.reservation)? {
                        if existing.reservation != saved.reservation
                            || existing.bytes != saved.bytes
                            || existing.hash != saved.hash
                        {
                            return Err(Error::BindingMismatch);
                        }
                    }
                    Ok::<_, Error>(PreparedPublicAnnouncement { saved })
                })())
            })
            .await
            .map_err(|_| Error::Unavailable)?
    }
    /// Approved exact native send. Owned task retains admission after waiter
    /// cancellation. Save precedes every query/send; historical outcome wins,
    /// expired absence never replaces identity, acknowledgment is not proof.
    pub async fn submit(
        &self,
        prepared: PreparedPublicAnnouncement,
        store: Arc<dyn PublicAnnouncementStore>,
        now: i64,
    ) -> Result<Option<PublicAnnouncementObservation>, Error> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::Unavailable)?;
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let native = self.native.clone();
        let workers = self.workers.clone();
        let config = self.config.clone();
        let catalogue = self.catalogue.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let sender = native.clone();
            let checked = config.clone();
            let proof = catalogue.clone();
            let prepared = workers
                .run(move || {
                    Ok((|| {
                        let r = &prepared.saved.reservation;
                        prepared.saved.check(&checked, proof.topic)?;
                        if r.sender != sender.fingerprint()
                            || r.catalogue_creation != proof.saved.plan().transaction_id()
                        {
                            return Err(Error::BindingMismatch);
                        }
                        sender.restore_for_memo(
                            proof.saved.native.clone(),
                            crate::PUBLIC_REFERENCE_MEMO,
                        )?;
                        let start = crate::mirror::canonical_id(r.plan.transaction_id())?
                            .valid_start
                            .unix_timestamp();
                        let signed = sender.message_bytes(
                            &r.plan,
                            r.topic,
                            &r.reference.encode()?,
                            start,
                        )?;
                        if signed.bytes != prepared.saved.bytes
                            || signed.hash != prepared.saved.hash
                        {
                            return Err(Error::BindingMismatch);
                        }
                        store.save(&prepared)?;
                        Ok::<_, Error>(prepared)
                    })())
                })
                .await
                .map_err(|_| Error::Unavailable)??;
            if let Some(observed) = query_public_announcement(
                &config,
                catalogue.topic,
                prepared.saved.clone(),
                &workers,
            )
            .await?
            {
                return Ok(Some(observed));
            }
            let r = prepared.saved.reservation;
            native
                .send_native(
                    crate::provision::SignedNativeMessage {
                        plan: r.plan,
                        bytes: prepared.saved.bytes,
                        hash: prepared.saved.hash,
                        sender: r.sender,
                    },
                    &workers,
                    now,
                )
                .await?;
            Ok(None)
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }
}
fn check_file(published: &PublishedHcs1File, bytes: &[u8]) -> Result<(), Error> {
    if published.reference().hash() != &ark30_crypto::hash_parts(&[bytes])
        || published.reference().original_size() != bytes.len()
    {
        return Err(Error::BindingMismatch);
    }
    Ok(())
}
/// Read-only exact original outcome recovery without any native operator key.
/// Full file recovery/signature verification remains a separate requirement.
pub async fn query_public_announcement(
    config: &HederaConfig,
    topic: NumericAccountId,
    saved: SavedPublicAnnouncement,
    workers: &BlockingPool,
) -> Result<Option<PublicAnnouncementObservation>, Error> {
    let checked = saved.clone();
    let cfg = config.clone();
    workers
        .run(move || Ok(checked.check(&cfg, topic)))
        .await
        .map_err(|_| Error::Unavailable)??;
    let mirror = crate::MirrorClient::new(config.connection().with_topic(topic)?)?;
    let bytes = match mirror
        .transaction(saved.reservation.plan.transaction_id())
        .await?
    {
        crate::MirrorResponse::NotObserved => return Ok(None),
        crate::MirrorResponse::Found(b) => b,
    };
    let cfg = config.connection();
    let copy = saved.clone();
    let record = workers
        .run(move || {
            Ok((|| {
                let records = crate::parse_transactions(&bytes)?;
                let selected =
                    crate::select_transaction(&records, copy.reservation.plan.transaction_id())?;
                if selected.is_none()
                    && records
                        .iter()
                        .any(|r| r.transaction_id == copy.reservation.plan.transaction_id())
                {
                    return Err(Error::SubmissionUncertain);
                }
                if let Some(record) = &selected {
                    crate::native_message::check_outcome(
                        &cfg,
                        crate::native_message::Evidence {
                            plan: &copy.reservation.plan,
                            bytes: &copy.bytes,
                            hash: &copy.hash,
                            topic,
                            after: copy.reservation.after,
                        },
                        record,
                    )?;
                }
                Ok::<_, Error>(selected)
            })())
        })
        .await
        .map_err(|_| Error::Unavailable)??;
    let Some(record) = record else {
        return Ok(None);
    };
    let mut sequence = None;
    if record.status == ExecutionStatus::Succeeded {
        let bytes = match mirror.message_at(&record.timestamp).await? {
            crate::MirrorResponse::NotObserved => return Err(Error::Unavailable),
            crate::MirrorResponse::Found(b) => b,
        };
        let expected = record.clone();
        let cfg = config.connection().with_topic(topic)?;
        let reference = saved.reservation.reference;
        sequence = Some(
            workers
                .run(move || {
                    Ok((|| {
                        let message = crate::parse_topic_message(&bytes, &cfg)?;
                        let payload = reference.encode()?;
                        if message.chunked
                            || message.time != expected.time
                            || message.payer != expected.payer
                            || message.payload != payload
                        {
                            return Err(Error::BindingMismatch);
                        }
                        Ok::<_, Error>(message.sequence)
                    })())
                })
                .await
                .map_err(|_| Error::Unavailable)??,
        );
    }
    Ok(Some(PublicAnnouncementObservation {
        transaction_id: record.transaction_id,
        status: record.status,
        topic_sequence: sequence,
        consensus_time: record.time,
        fee_tinybars: record.charged_fee,
    }))
}

#[cfg(test)]
mod independent_reference {
    use super::*;
    fn hex(text: &str) -> Vec<u8> {
        text.trim()
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }
    #[test]
    fn original_signed_index_matches_independent_python_domain_vector() {
        let reservation = PublicAnnouncementReservation::decode(&hex(include_str!(
            "../../../vectors/ark30/public-announcement-reservation-v1.hex"
        )))
        .unwrap();
        assert_eq!(
            signed_key(&reservation).as_slice(),
            hex(include_str!(
                "../../../vectors/ark30/public-announcement-signed-key-v1.hex"
            ))
        );
    }
}
