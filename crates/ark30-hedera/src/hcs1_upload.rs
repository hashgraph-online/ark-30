use crate::{
    Error, Network, NetworkConfig, SavedHcs1Creation, TopicCreationPlan, TopicProvisioner,
};
use ark30_chain::{
    ConsensusTime, ExecutionStatus, NumericAccountId, PublicPersistStep, PublicRecordStore,
};
use ark30_client::BlockingPool;
use ark30_codec::Value;
use hiero_sdk::PrivateKey;
use hiero_sdk_proto::services;
use std::{path::Path, sync::Arc};

/// Immutable binding of one original public file to its independently created
/// topic. This is public journal data, not native sending or Root authority.
#[derive(Clone, Eq, PartialEq)]
pub struct Hcs1UploadBinding {
    network: Network,
    hash: [u8; 64],
    creation_id: String,
    topic: NumericAccountId,
    count: usize,
    size: usize,
    sender: [u8; 64],
    creation_time: ConsensusTime,
}
impl Hcs1UploadBinding {
    /// Exact numeric file topic; never an authorization topic or discovery host.
    pub fn topic(&self) -> NumericAccountId {
        self.topic
    }
    /// Original full file hash, before compression.
    pub fn file_hash(&self) -> &[u8; 64] {
        &self.hash
    }
    /// Number of separately planned original native chunks.
    pub fn chunk_count(&self) -> usize {
        self.count
    }
    /// Exact bounded canonical public binding record.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Text(self.network.namespace().into())),
            (3, Value::Bytes(self.hash.to_vec())),
            (4, Value::Text(self.creation_id.clone())),
            (5, Value::Text(self.topic.to_string())),
            (6, Value::Unsigned(self.count as u64)),
            (7, Value::Unsigned(self.size as u64)),
            (8, Value::Bytes(self.sender.to_vec())),
            (
                9,
                Value::Array(vec![
                    Value::Unsigned(
                        u64::try_from(self.creation_time.seconds).map_err(|_| Error::Limit)?,
                    ),
                    Value::Unsigned(u64::from(self.creation_time.nanos)),
                ]),
            ),
        ])
    }
    /// Structural public decode, without outcome or sending capability.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let f = fields(bytes, 9, 4096)?;
        let network = network(text(&f[1].1)?)?;
        let hash = blob(&f[2].1)?
            .try_into()
            .map_err(|_| Error::InvalidObservation)?;
        let creation_id = text(&f[3].1)?.to_owned();
        crate::mirror::canonical_id(&creation_id)?;
        let topic = topic(text(&f[4].1)?)?;
        let count = usize::try_from(unsigned(&f[5].1)?).map_err(|_| Error::Limit)?;
        let size = usize::try_from(unsigned(&f[6].1)?).map_err(|_| Error::Limit)?;
        if count == 0
            || count > crate::HCS1_MAX_CHUNKS
            || size == 0
            || size > ark30_codec::MAX_INPUT
        {
            return Err(Error::Limit);
        }
        let sender = blob(&f[7].1)?
            .try_into()
            .map_err(|_| Error::InvalidObservation)?;
        let Value::Array(time) = &f[8].1 else {
            return Err(Error::InvalidObservation);
        };
        if time.len() != 2 {
            return Err(Error::InvalidObservation);
        }
        let creation_time = ConsensusTime {
            seconds: i64::try_from(unsigned(&time[0])?).map_err(|_| Error::Limit)?,
            nanos: u32::try_from(unsigned(&time[1])?).map_err(|_| Error::Limit)?,
        };
        if creation_time.nanos >= 1_000_000_000 {
            return Err(Error::InvalidObservation);
        }
        let value = Self {
            network,
            hash,
            creation_id,
            topic,
            count,
            size,
            sender,
            creation_time,
        };
        if value.encode()? != bytes {
            return Err(Error::InvalidObservation);
        }
        Ok(value)
    }
    fn check(&self, config: &NetworkConfig, file: &SavedHcs1Creation) -> Result<(), Error> {
        self.check_file(file)?;
        let review = file.inspect()?;
        if self.network != config.network
            || review.native.payer != config.operator
            || review.native.node != config.node
            || review.native.maximum_fee_tinybars > config.maximum_fee.value()
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }
    fn check_file(&self, file: &SavedHcs1Creation) -> Result<(), Error> {
        file.inspect()?;
        if self.network != file.native().plan().network()
            || self.hash != *file.file_hash()
            || self.creation_id != file.native().plan().transaction_id()
            || self.topic.number() == 0
            || self.count != file.messages().len()
            || self.size != file.original_size()
            || self.sender != *file.native().sender_fingerprint()
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }
    fn payer(&self) -> Result<NumericAccountId, Error> {
        let id = crate::mirror::canonical_id(&self.creation_id)?;
        Ok(NumericAccountId::new(
            id.account_id.shard,
            id.account_id.realm,
            id.account_id.num,
        )?)
    }
}
/// Original per-index native identity. Persisted before signing, it survives a
/// missing later signed record and never expires into a replacement identity.
#[derive(Clone, Eq, PartialEq)]
pub struct Hcs1ChunkReservation {
    binding: Hcs1UploadBinding,
    index: usize,
    plan: TopicCreationPlan,
}
impl Hcs1ChunkReservation {
    /// Explicit file/topic binding, separate from Root trust.
    pub fn binding(&self) -> &Hcs1UploadBinding {
        &self.binding
    }
    /// Exact original HCS-1 index.
    pub fn index(&self) -> usize {
        self.index
    }
    /// Original native ID, including its fixed validity start.
    pub fn plan(&self) -> &TopicCreationPlan {
        &self.plan
    }
    /// Canonical bounded public reservation; never a signing capability.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.binding.encode()?)),
            (3, Value::Unsigned(self.index as u64)),
            (4, Value::Text(self.plan.transaction_id().into())),
        ])
    }
    /// Structural public decode, preserving the original index/native ID.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let f = fields(bytes, 4, 8192)?;
        let binding = Hcs1UploadBinding::decode(blob(&f[1].1)?)?;
        let index = usize::try_from(unsigned(&f[2].1)?).map_err(|_| Error::Limit)?;
        let plan = TopicCreationPlan::new(binding.network, text(&f[3].1)?)?;
        let id = crate::mirror::canonical_id(plan.transaction_id())?;
        if index >= binding.count
            || id.account_id != crate::transactions::account(binding.payer()?)
            || plan.transaction_id() == binding.creation_id
        {
            return Err(Error::BindingMismatch);
        }
        let value = Self {
            binding,
            index,
            plan,
        };
        if value.encode()? != bytes {
            return Err(Error::InvalidObservation);
        }
        Ok(value)
    }
}
/// Structurally checked public original signed chunk bytes. Decoding this type
/// grants no send capability; native observation and exact file links still apply.
#[derive(Clone)]
pub struct SavedHcs1Chunk {
    reservation: Hcs1ChunkReservation,
    bytes: Vec<u8>,
    hash: [u8; 48],
}
impl SavedHcs1Chunk {
    /// Original fixed native identity and file/index binding.
    pub fn reservation(&self) -> &Hcs1ChunkReservation {
        &self.reservation
    }
    /// Original public signed SDK transaction-list bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// SHA-384 of canonical native signed-transaction bytes.
    pub fn native_hash(&self) -> &[u8; 48] {
        &self.hash
    }
    /// Exact canonical public record, without native authority.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.reservation.encode()?)),
            (3, Value::Bytes(self.bytes.clone())),
            (4, Value::Bytes(self.hash.to_vec())),
        ])
    }
    /// Bounded native hash/header/body/JSON checks and exact re-encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let f = fields(bytes, 4, 24 * 1024)?;
        let value = Self {
            reservation: Hcs1ChunkReservation::decode(blob(&f[1].1)?)?,
            bytes: blob(&f[2].1)?.to_vec(),
            hash: blob(&f[3].1)?
                .try_into()
                .map_err(|_| Error::InvalidObservation)?,
        };
        value.body()?;
        if value.encode()? != bytes {
            return Err(Error::InvalidObservation);
        }
        Ok(value)
    }
    fn body(&self) -> Result<(services::TransactionBody, Vec<u8>), Error> {
        let (body, payload) = crate::native_message::body(
            &self.bytes,
            &self.hash,
            self.reservation.plan.transaction_id(),
            self.reservation.binding.topic,
        )?;
        let json = crate::mirror_json::strict_json(&payload)?;
        let object = json
            .as_object()
            .filter(|o| o.len() == 2)
            .ok_or(Error::InvalidObservation)?;
        if object.get("o").and_then(serde_json::Value::as_u64)
            != Some(self.reservation.index as u64)
            || !object
                .get("c")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|c| !c.is_empty() && c.is_ascii())
        {
            return Err(Error::BindingMismatch);
        }
        Ok((body, payload))
    }
    fn check(&self, config: &NetworkConfig, file: &SavedHcs1Creation) -> Result<Vec<u8>, Error> {
        self.reservation.binding.check(config, file)?;
        self.check_file(file)
    }
    fn check_file(&self, file: &SavedHcs1Creation) -> Result<Vec<u8>, Error> {
        self.reservation.binding.check_file(file)?;
        let (body, payload) = self.body()?;
        let node = body
            .node_account_id
            .as_ref()
            .ok_or(Error::BindingMismatch)?;
        let review = file.inspect()?;
        let expected = crate::transactions::account(review.native.node);
        if node.shard_num != expected.shard as i64
            || node.realm_num != expected.realm as i64
            || node.account
                != Some(services::account_id::Account::AccountNum(
                    expected.num as i64,
                ))
            || body.transaction_fee != review.native.maximum_fee_tinybars
            || file.messages().get(self.reservation.index) != Some(&payload)
        {
            return Err(Error::BindingMismatch);
        }
        Ok(payload)
    }
}
/// Sealed chunk preparation. Public bytes cannot forge the sending capability.
///
/// ```compile_fail
/// let forged = ark30_hedera::PreparedHcs1Chunk {};
/// ```
pub struct PreparedHcs1Chunk {
    saved: SavedHcs1Chunk,
    file: Arc<SavedHcs1Creation>,
}
/// Exact public chunk semantics for native fee/body approval.
pub struct Hcs1ChunkInspection {
    /// Original per-index native transaction ID.
    pub transaction_id: String,
    /// File hash/topic/index binding and original creation metadata.
    pub binding: Hcs1UploadBinding,
    /// Original file chunk index.
    pub index: usize,
    /// Conventional native fee payer.
    pub payer: NumericAccountId,
    /// Exactly selected native consensus node.
    pub node: NumericAccountId,
    /// Original signed native fee ceiling, independent of actual charged fee.
    pub maximum_fee_tinybars: u64,
}
impl PreparedHcs1Chunk {
    /// Original public signed record and exact file/index/transaction identity.
    pub fn public_record(&self) -> &SavedHcs1Chunk {
        &self.saved
    }
    /// Present exact original native semantics before approval. Run bounded
    /// public file/protobuf/hash work on a caller-owned worker.
    pub fn inspect(&self) -> Result<Hcs1ChunkInspection, Error> {
        self.saved.check_file(&self.file)?;
        let review = self.file.inspect()?;
        let reservation = &self.saved.reservation;
        Ok(Hcs1ChunkInspection {
            transaction_id: reservation.plan.transaction_id().into(),
            binding: reservation.binding.clone(),
            index: reservation.index,
            payer: review.native.payer,
            node: review.native.node,
            maximum_fee_tinybars: review.native.maximum_fee_tinybars,
        })
    }
}
/// Durability boundaries for binding, ID claim, reservation and signed bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hcs1UploadPersistStep {
    /// File-to-topic binding before reserving an index.
    Binding(PublicPersistStep),
    /// Global ID claim before installing its per-index reservation.
    IdClaim(PublicPersistStep),
    /// Original per-index reservation before native signing.
    Reservation(PublicPersistStep),
    /// Original signed record before any chunk query/submission.
    SignedRecord(PublicPersistStep),
}
/// Immutable public upload journal. Read methods grant no sending capability.
pub trait Hcs1UploadStore: Send + Sync {
    /// Durably bind exactly one created topic to this file request.
    fn bind(&self, binding: &Hcs1UploadBinding) -> Result<(), Error>;
    /// Retrieve the original binding for explicit network/payer/file hash.
    fn binding(
        &self,
        config: &NetworkConfig,
        hash: &[u8; 64],
    ) -> Result<Option<Hcs1UploadBinding>, Error>;
    /// Persist the original ID before constructing its signed native body.
    fn reserve(&self, reservation: &Hcs1ChunkReservation) -> Result<(), Error>;
    /// Retrieve the original per-index reservation, never regenerate it.
    fn reservation(
        &self,
        binding: &Hcs1UploadBinding,
        index: usize,
    ) -> Result<Option<Hcs1ChunkReservation>, Error>;
    /// Save exact signed bytes; binding/reservation must already be durable.
    fn save(&self, prepared: &PreparedHcs1Chunk) -> Result<(), Error>;
    /// Read original signed bytes; missing bytes are not native nonexecution.
    fn saved(
        &self,
        binding: &Hcs1UploadBinding,
        index: usize,
    ) -> Result<Option<SavedHcs1Chunk>, Error>;
}
/// Explicit protected immutable public upload records, separate from custody.
pub struct LocalHcs1UploadStore {
    inner: PublicRecordStore,
}
impl LocalHcs1UploadStore {
    /// Open an existing caller-owned directory without credential discovery.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            inner: PublicRecordStore::open(directory)?,
        })
    }
    /// Five binding durability fault boundaries; conflicting topics reject.
    pub fn bind_with_fault(
        &self,
        binding: &Hcs1UploadBinding,
        fault: &mut dyn FnMut(Hcs1UploadPersistStep) -> bool,
    ) -> Result<(), Error> {
        let bytes = binding.encode()?;
        Hcs1UploadBinding::decode(&bytes)?;
        self.inner.put_with_fault(
            &root_key(binding.network, binding.payer()?, &binding.hash),
            &bytes,
            &mut |s| fault(Hcs1UploadPersistStep::Binding(s)),
        )?;
        Ok(())
    }
    fn require_binding(&self, binding: &Hcs1UploadBinding) -> Result<(), Error> {
        let bytes = self
            .inner
            .get(&root_key(binding.network, binding.payer()?, &binding.hash))?
            .ok_or(Error::Unavailable)?;
        if bytes != binding.encode()? {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }
    /// Ten claim/reservation boundaries. A partial claim has no send authority.
    pub fn reserve_with_fault(
        &self,
        r: &Hcs1ChunkReservation,
        fault: &mut dyn FnMut(Hcs1UploadPersistStep) -> bool,
    ) -> Result<(), Error> {
        self.require_binding(&r.binding)?;
        let bytes = r.encode()?;
        Hcs1ChunkReservation::decode(&bytes)?;
        let claim = ark30_crypto::hash_parts(&[
            b"HOL-ARK-30/HCS1-ID-CLAIM/v1",
            r.binding.network.namespace().as_bytes(),
            r.plan.transaction_id().as_bytes(),
        ]);
        self.inner.put_with_fault(&claim, &bytes, &mut |s| {
            fault(Hcs1UploadPersistStep::IdClaim(s))
        })?;
        self.inner.put_with_fault(
            &index_key(b"HOL-ARK-30/HCS1-RESERVATION/v1", &r.binding, r.index)?,
            &bytes,
            &mut |s| fault(Hcs1UploadPersistStep::Reservation(s)),
        )?;
        Ok(())
    }
    /// Save only original exact signed bytes after their original reservation.
    pub fn save_with_fault(
        &self,
        p: &PreparedHcs1Chunk,
        fault: &mut dyn FnMut(Hcs1UploadPersistStep) -> bool,
    ) -> Result<(), Error> {
        let r = &p.saved.reservation;
        self.require_binding(&r.binding)?;
        if self.reservation(&r.binding, r.index)?.as_ref() != Some(r) {
            return Err(Error::BindingMismatch);
        }
        p.saved.check_file(&p.file)?;
        let bytes = p.saved.encode()?;
        SavedHcs1Chunk::decode(&bytes)?;
        self.inner.put_with_fault(
            &index_key(b"HOL-ARK-30/HCS1-SIGNED/v1", &r.binding, r.index)?,
            &bytes,
            &mut |s| fault(Hcs1UploadPersistStep::SignedRecord(s)),
        )?;
        Ok(())
    }
}
impl Hcs1UploadStore for LocalHcs1UploadStore {
    fn bind(&self, b: &Hcs1UploadBinding) -> Result<(), Error> {
        self.bind_with_fault(b, &mut |_| false)
    }
    fn binding(
        &self,
        c: &NetworkConfig,
        hash: &[u8; 64],
    ) -> Result<Option<Hcs1UploadBinding>, Error> {
        let Some(bytes) = self.inner.get(&root_key(c.network, c.operator, hash))? else {
            return Ok(None);
        };
        let b = Hcs1UploadBinding::decode(&bytes)?;
        if b.network != c.network || b.hash != *hash || b.payer()? != c.operator {
            return Err(Error::BindingMismatch);
        }
        Ok(Some(b))
    }
    fn reserve(&self, r: &Hcs1ChunkReservation) -> Result<(), Error> {
        self.reserve_with_fault(r, &mut |_| false)
    }
    fn reservation(
        &self,
        b: &Hcs1UploadBinding,
        index: usize,
    ) -> Result<Option<Hcs1ChunkReservation>, Error> {
        self.require_binding(b)?;
        let Some(bytes) =
            self.inner
                .get(&index_key(b"HOL-ARK-30/HCS1-RESERVATION/v1", b, index)?)?
        else {
            return Ok(None);
        };
        let r = Hcs1ChunkReservation::decode(&bytes)?;
        if r.binding != *b || r.index != index {
            return Err(Error::BindingMismatch);
        }
        Ok(Some(r))
    }
    fn save(&self, p: &PreparedHcs1Chunk) -> Result<(), Error> {
        self.save_with_fault(p, &mut |_| false)
    }
    fn saved(&self, b: &Hcs1UploadBinding, index: usize) -> Result<Option<SavedHcs1Chunk>, Error> {
        self.require_binding(b)?;
        let Some(bytes) = self
            .inner
            .get(&index_key(b"HOL-ARK-30/HCS1-SIGNED/v1", b, index)?)?
        else {
            return Ok(None);
        };
        let s = SavedHcs1Chunk::decode(&bytes)?;
        if s.reservation.binding != *b
            || s.reservation.index != index
            || self.reservation(b, index)?.as_ref() != Some(&s.reservation)
        {
            return Err(Error::BindingMismatch);
        }
        Ok(Some(s))
    }
}
fn root_key(n: Network, p: NumericAccountId, h: &[u8; 64]) -> [u8; 64] {
    ark30_crypto::hash_parts(&[
        b"HOL-ARK-30/HCS1-UPLOAD/v1",
        n.namespace().as_bytes(),
        &p.shard().to_be_bytes(),
        &p.realm().to_be_bytes(),
        &p.number().to_be_bytes(),
        h,
    ])
}
fn index_key(domain: &[u8], b: &Hcs1UploadBinding, index: usize) -> Result<[u8; 64], Error> {
    if index >= b.count {
        return Err(Error::Limit);
    }
    Ok(ark30_crypto::hash_parts(&[
        domain,
        &root_key(b.network, b.payer()?, &b.hash),
        &(index as u64).to_be_bytes(),
    ]))
}
/// Raw configured-mirror original chunk outcome. It is no Root/ARK proof.
pub struct Hcs1ChunkObservation {
    /// Exact original native ID, never a duplicate retry's outcome.
    pub transaction_id: String,
    /// Original file chunk index.
    pub index: usize,
    /// Independently observed native success/failure.
    pub status: ExecutionStatus,
    /// Exact successful HCS sequence; absent for native failure.
    pub topic_sequence: Option<u64>,
    /// Observed original consensus time.
    pub consensus_time: ConsensusTime,
    /// Actual charged original native fee.
    pub fee_tinybars: u64,
}
/// Native chunk authority with one admitted workflow and bounded workers/RPC.
/// Constructors do no I/O. The embedding application approves each exact body.
pub struct Hcs1Uploader {
    native: Arc<TopicProvisioner>,
    workers: BlockingPool,
    mirror: crate::MirrorClient,
    admission: Arc<tokio::sync::Semaphore>,
}
impl Hcs1Uploader {
    /// Adopt explicitly supplied native authority, configuration and workers.
    pub fn new(
        config: NetworkConfig,
        key: PrivateKey,
        workers: BlockingPool,
    ) -> Result<Self, Error> {
        Ok(Self {
            mirror: crate::MirrorClient::for_network(config.clone())?,
            native: Arc::new(TopicProvisioner::new(config, key)),
            workers,
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    /// Reserve/reuse one original index only after independently querying the
    /// original successful file creation. Reservation precedes native signing;
    /// signed bytes are saved only by an explicitly approved submit call.
    pub async fn prepare_chunk(
        &self,
        file: Arc<SavedHcs1Creation>,
        index: usize,
        store: Arc<dyn Hcs1UploadStore>,
        now: i64,
    ) -> Result<PreparedHcs1Chunk, Error> {
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let native = self.native.clone();
        let checked = file.clone();
        self.workers
            .run(move || {
                Ok((|| {
                    if index >= checked.messages().len() {
                        return Err(Error::Limit);
                    }
                    native.restore_for_memo(checked.native().clone(), checked.memo())?;
                    Ok(())
                })())
            })
            .await
            .map_err(|_| Error::Unavailable)??;
        let creation =
            crate::query_hcs1_creation(self.native.config(), (*file).clone(), &self.workers)
                .await?
                .ok_or(Error::Unavailable)?;
        if creation.status != ExecutionStatus::Succeeded {
            return Err(Error::Unavailable);
        }
        let topic = creation.topic.ok_or(Error::InvalidObservation)?;
        let native = self.native.clone();
        self.workers
            .run(move || {
                Ok((|| {
                    let binding = Hcs1UploadBinding {
                        network: native.config().network,
                        hash: *file.file_hash(),
                        creation_id: file.native().plan().transaction_id().into(),
                        topic,
                        count: file.messages().len(),
                        size: file.original_size(),
                        sender: native.fingerprint(),
                        creation_time: creation.consensus_time,
                    };
                    binding.check(native.config(), &file)?;
                    store.bind(&binding)?;
                    let reservation = match store.reservation(&binding, index)? {
                        Some(r) => r,
                        None => {
                            let r = Hcs1ChunkReservation {
                                binding: binding.clone(),
                                index,
                                plan: native.prepare(now)?,
                            };
                            store.reserve(&r)?;
                            r
                        }
                    };
                    if reservation.binding != binding || reservation.index != index {
                        return Err(Error::BindingMismatch);
                    }
                    let start = crate::mirror::canonical_id(reservation.plan.transaction_id())?
                        .valid_start
                        .unix_timestamp();
                    let signed = native.message_bytes(
                        &reservation.plan,
                        topic,
                        &file.messages()[index],
                        start,
                    )?;
                    let saved = SavedHcs1Chunk {
                        reservation,
                        bytes: signed.bytes,
                        hash: signed.hash,
                    };
                    saved.check(native.config(), &file)?;
                    if let Some(original) = store.saved(&binding, index)? {
                        if original.encode()? != saved.encode()? {
                            return Err(Error::BindingMismatch);
                        }
                    }
                    Ok(PreparedHcs1Chunk { saved, file })
                })())
            })
            .await
            .map_err(|_| Error::Unavailable)?
    }
    /// Approved exact original chunk submission. The owned task survives waiter
    /// cancellation; its admission permit stays held through reconciliation/send.
    /// Save precedes HTTP/SDK. Historical outcomes never resend; expired absence
    /// fails without replacing the original reservation or signed bytes.
    pub async fn submit_chunk(
        &self,
        prepared: PreparedHcs1Chunk,
        store: Arc<dyn Hcs1UploadStore>,
        now: i64,
    ) -> Result<Option<Hcs1ChunkObservation>, Error> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::Unavailable)?;
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let native = self.native.clone();
        let workers = self.workers.clone();
        let mirror = self.mirror.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let signing = native.clone();
            let prepared = workers
                .run(move || {
                    Ok((|| {
                        let r = &prepared.saved.reservation;
                        let payload = prepared.saved.check(signing.config(), &prepared.file)?;
                        signing.restore_for_memo(
                            prepared.file.native().clone(),
                            prepared.file.memo(),
                        )?;
                        let start = crate::mirror::canonical_id(r.plan.transaction_id())?
                            .valid_start
                            .unix_timestamp();
                        let expected =
                            signing.message_bytes(&r.plan, r.binding.topic, &payload, start)?;
                        if expected.bytes != prepared.saved.bytes
                            || expected.hash != prepared.saved.hash
                        {
                            return Err(Error::BindingMismatch);
                        }
                        store.save(&prepared)?;
                        Ok(prepared)
                    })())
                })
                .await
                .map_err(|_| Error::Unavailable)??;
            if let Some(observed) = query_chunk_with_mirror(
                native.config(),
                prepared.file.clone(),
                prepared.saved.clone(),
                &mirror,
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
                        sender: r.binding.sender,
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
/// Query original exact chunk status/body/message without an operator key.
pub async fn query_hcs1_chunk(
    config: &NetworkConfig,
    file: Arc<SavedHcs1Creation>,
    saved: SavedHcs1Chunk,
    workers: &BlockingPool,
) -> Result<Option<Hcs1ChunkObservation>, Error> {
    let mirror = crate::MirrorClient::for_network(config.clone())?;
    query_chunk_with_mirror(config, file, saved, &mirror, workers).await
}
async fn query_chunk_with_mirror(
    config: &NetworkConfig,
    file: Arc<SavedHcs1Creation>,
    saved: SavedHcs1Chunk,
    mirror: &crate::MirrorClient,
    workers: &BlockingPool,
) -> Result<Option<Hcs1ChunkObservation>, Error> {
    let checked = saved.clone();
    let cfg = config.clone();
    let f = file.clone();
    let payload = workers
        .run(move || Ok(checked.check(&cfg, &f)))
        .await
        .map_err(|_| Error::Unavailable)??;
    let bytes = match mirror
        .transaction(saved.reservation.plan.transaction_id())
        .await?
    {
        crate::MirrorResponse::NotObserved => return Ok(None),
        crate::MirrorResponse::Found(b) => b,
    };
    let cfg = config.clone();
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
                if let Some(r) = &selected {
                    check_record(&cfg, &copy, r)?;
                }
                Ok(selected)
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
        let cfg = config.clone().with_topic(saved.reservation.binding.topic)?;
        let expected = record.clone();
        sequence = Some(
            workers
                .run(move || {
                    Ok((|| {
                        let message = crate::parse_topic_message(&bytes, &cfg)?;
                        if message.chunked
                            || message.time != expected.time
                            || message.payer != expected.payer
                            || message.payload != payload
                        {
                            return Err(Error::BindingMismatch);
                        }
                        Ok(message.sequence)
                    })())
                })
                .await
                .map_err(|_| Error::Unavailable)??,
        );
    }
    Ok(Some(Hcs1ChunkObservation {
        transaction_id: record.transaction_id,
        index: saved.reservation.index,
        status: record.status,
        topic_sequence: sequence,
        consensus_time: record.time,
        fee_tinybars: record.charged_fee,
    }))
}
fn check_record(
    config: &NetworkConfig,
    saved: &SavedHcs1Chunk,
    record: &crate::MirrorTransaction,
) -> Result<(), Error> {
    crate::native_message::check_outcome(
        config,
        crate::native_message::Evidence {
            plan: &saved.reservation.plan,
            bytes: &saved.bytes,
            hash: &saved.hash,
            topic: saved.reservation.binding.topic,
            after: saved.reservation.binding.creation_time,
        },
        record,
    )
}
/// Privately constructed complete configured-mirror availability evidence.
/// This proves neither Root trust nor portable signed native consensus.
///
/// ```compile_fail
/// let forged = ark30_hedera::PublishedHcs1File {};
/// ```
pub struct PublishedHcs1File {
    network: crate::Network,
    mirror_origin: String,
    reference: crate::Hcs1Reference,
    creation_id: String,
    chunks: Vec<Hcs1ChunkObservation>,
    original_fees: u64,
}
impl PublishedHcs1File {
    /// Explicit network used to verify the complete original upload.
    pub fn network(&self) -> crate::Network {
        self.network
    }
    /// Selected observation origin; this is not a portable consensus proof.
    pub fn mirror_origin(&self) -> &str {
        &self.mirror_origin
    }
    /// Latest successful original chunk time, before any announcement.
    pub fn completed_at(&self) -> ConsensusTime {
        self.chunks
            .iter()
            .map(|c| c.consensus_time)
            .max_by_key(|t| (t.seconds, t.nanos))
            .expect("verified nonempty upload")
    }
    /// Public topic/hash/original-size pin suitable for read-only file retrieval.
    pub fn reference(&self) -> &crate::Hcs1Reference {
        &self.reference
    }
    /// Exact original successful native file creation ID.
    pub fn creation_transaction_id(&self) -> &str {
        &self.creation_id
    }
    /// Independently linked original successful chunk outcomes in index order.
    pub fn chunks(&self) -> &[Hcs1ChunkObservation] {
        &self.chunks
    }
    /// Actual fees of the selected original creation/chunk outcomes, excluding
    /// future renewal or any separately charged duplicate retry records.
    pub fn observed_original_fee_tinybars(&self) -> u64 {
        self.original_fees
    }
}
/// Read-only complete original upload verification with one admitted query,
/// bounded workers/HTTP and a whole-query configured deadline. No native key.
pub struct Hcs1UploadObserver {
    config: NetworkConfig,
    workers: BlockingPool,
    mirror: crate::MirrorClient,
    admission: Arc<tokio::sync::Semaphore>,
}
impl Hcs1UploadObserver {
    /// Adopt explicit observation settings without discovering credentials/Root.
    pub fn new(config: NetworkConfig, workers: BlockingPool) -> Result<Self, Error> {
        Ok(Self {
            mirror: crate::MirrorClient::for_network(config.clone())?,
            config,
            workers,
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    /// Verify every original native outcome and exact HCS payload, then retrieve
    /// the complete topic file under its original hash/length pin. Missing
    /// journal/outcomes return None, never proof of nonexecution or partial success.
    pub async fn verify(
        &self,
        file: Arc<SavedHcs1Creation>,
        store: Arc<dyn Hcs1UploadStore>,
    ) -> Result<Option<PublishedHcs1File>, Error> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::Unavailable)?;
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        tokio::time::timeout(self.config.timeout, self.verify_inner(file, store))
            .await
            .map_err(|_| Error::Unavailable)?
    }
    async fn verify_inner(
        &self,
        file: Arc<SavedHcs1Creation>,
        store: Arc<dyn Hcs1UploadStore>,
    ) -> Result<Option<PublishedHcs1File>, Error> {
        let cfg = self.config.clone();
        let checked = file.clone();
        let storage = store.clone();
        let binding = self
            .workers
            .run(move || {
                Ok((|| {
                    let b = storage.binding(&cfg, checked.file_hash())?;
                    if let Some(b) = &b {
                        b.check(&cfg, &checked)?;
                    }
                    Ok::<_, Error>(b)
                })())
            })
            .await
            .map_err(|_| Error::Unavailable)??;
        let Some(binding) = binding else {
            return Ok(None);
        };
        let Some(created) =
            crate::query_hcs1_creation(&self.config, (*file).clone(), &self.workers).await?
        else {
            return Ok(None);
        };
        if created.status != ExecutionStatus::Succeeded
            || created.topic != Some(binding.topic)
            || created.consensus_time != binding.creation_time
        {
            return Err(Error::BindingMismatch);
        }
        let mut chunks = Vec::with_capacity(binding.count);
        let mut sequences = std::collections::BTreeSet::new();
        let mut fees = created.fee_tinybars;
        for index in 0..binding.count {
            let b = binding.clone();
            let storage = store.clone();
            let saved = self
                .workers
                .run(move || {
                    Ok((|| {
                        let saved = storage.saved(&b, index)?;
                        if saved.as_ref().is_some_and(|s| {
                            s.reservation.binding != b || s.reservation.index != index
                        }) {
                            return Err(Error::BindingMismatch);
                        }
                        Ok(saved)
                    })())
                })
                .await
                .map_err(|_| Error::Unavailable)??;
            let Some(saved) = saved else {
                return Ok(None);
            };
            let Some(observed) = query_chunk_with_mirror(
                &self.config,
                file.clone(),
                saved,
                &self.mirror,
                &self.workers,
            )
            .await?
            else {
                return Ok(None);
            };
            if observed.status != ExecutionStatus::Succeeded
                || observed.index != index
                || observed.topic_sequence.is_none_or(|s| !sequences.insert(s))
            {
                return Err(Error::BindingMismatch);
            }
            fees = fees
                .checked_add(observed.fee_tinybars)
                .ok_or(Error::Limit)?;
            chunks.push(observed);
        }
        let reference = crate::Hcs1Reference::new(binding.topic, binding.hash, binding.size)?;
        let reader = crate::Hcs1Reader::new(self.config.clone(), self.workers.clone())?;
        reader.read(&reference).await?;
        Ok(Some(PublishedHcs1File {
            network: self.config.network,
            mirror_origin: self.config.mirror_origin().into(),
            reference,
            creation_id: binding.creation_id,
            chunks,
            original_fees: fees,
        }))
    }
}
fn encode(f: Vec<(u64, Value)>) -> Result<Vec<u8>, Error> {
    ark30_codec::encode(&Value::Map(f)).map_err(|_| Error::InvalidObservation)
}
fn fields(bytes: &[u8], len: usize, max: usize) -> Result<Vec<(u64, Value)>, Error> {
    if bytes.len() > max {
        return Err(Error::Limit);
    }
    let Value::Map(f) = ark30_codec::decode(bytes).map_err(|_| Error::InvalidObservation)? else {
        return Err(Error::InvalidObservation);
    };
    if f.len() != len
        || f.iter().enumerate().any(|(i, (k, _))| *k != i as u64 + 1)
        || f[0].1 != Value::Unsigned(1)
    {
        return Err(Error::InvalidObservation);
    }
    Ok(f)
}
fn text(v: &Value) -> Result<&str, Error> {
    if let Value::Text(s) = v {
        Ok(s)
    } else {
        Err(Error::InvalidObservation)
    }
}
fn blob(v: &Value) -> Result<&[u8], Error> {
    if let Value::Bytes(s) = v {
        Ok(s)
    } else {
        Err(Error::InvalidObservation)
    }
}
fn unsigned(v: &Value) -> Result<u64, Error> {
    if let Value::Unsigned(n) = v {
        Ok(*n)
    } else {
        Err(Error::InvalidObservation)
    }
}
fn network(s: &str) -> Result<Network, Error> {
    match s {
        "hedera:local" => Ok(Network::Local),
        "hedera:testnet" => Ok(Network::Testnet),
        "hedera:mainnet" => Ok(Network::Mainnet),
        _ => Err(Error::InvalidObservation),
    }
}
fn topic(s: &str) -> Result<NumericAccountId, Error> {
    let t: NumericAccountId = s.parse()?;
    if t.number() == 0 || t.to_string() != s {
        Err(Error::InvalidObservation)
    } else {
        Ok(t)
    }
}
