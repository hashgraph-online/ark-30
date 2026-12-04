//! Public, untrusted HCS-1 discovery pins. They never establish Root trust.
use crate::{Error, Hcs1Reader, Hcs1Reference, HederaConfig, MirrorClient, MirrorResponse};
use ark30_chain::{
    ArkReceiptV1, ArtifactStore, ChainScope, LocalArtifactStore, NumericAccountId,
    PublicPersistStep, PublicRecordStore, SubmissionPlan,
};
use ark30_client::BlockingPool;
use ark30_codec::Value;
use std::{collections::BTreeMap, path::Path, sync::Arc};

/// Fixed memo for a separately selected public-reference catalogue topic.
pub const PUBLIC_REFERENCE_MEMO: &str = "ARK-30 v0.1 public references";
/// Maximum catalogue records/pages/aggregate JSON are 1024/16/8 MiB.
pub const MAX_PUBLIC_REFERENCES: usize = 1024;

/// Retrieval purpose only. Neither case is an authorization capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PublicFileKind {
    /// Complete authorization indexed by the exact compact receipt's hash.
    Authorization,
    /// Public signed native record indexed by its original scoped identity.
    NativeRecord,
}
impl PublicFileKind {
    fn number(self) -> u64 {
        match self {
            Self::Authorization => 1,
            Self::NativeRecord => 2,
        }
    }
}
/// Canonical <=1024-byte public discovery record. Its claims remain untrusted
/// until file hashes, exact receipt/native links and existing verification pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicFileReference {
    kind: PublicFileKind,
    scope: ChainScope,
    key: [u8; 64],
    reference: Hcs1Reference,
    native_id: String,
}
impl PublicFileReference {
    /// Pin public bytes under a receipt without establishing signature trust.
    pub fn authorization(
        scope: ChainScope,
        receipt: &ArkReceiptV1,
        reference: Hcs1Reference,
    ) -> Result<Self, Error> {
        Self::checked(Self {
            kind: PublicFileKind::Authorization,
            scope,
            key: receipt_key(receipt)?,
            reference,
            native_id: String::new(),
        })
    }
    /// Pin public native bytes; this does not prove execution or authorize send.
    pub fn native_record(plan: &SubmissionPlan, reference: Hcs1Reference) -> Result<Self, Error> {
        Self::checked(Self {
            kind: PublicFileKind::NativeRecord,
            scope: plan.scope().clone(),
            key: native_key(plan)?,
            reference,
            native_id: plan.transaction_id().into(),
        })
    }
    fn checked(record: Self) -> Result<Self, Error> {
        let topic = numeric_topic(record.scope.topic())?;
        if !matches!(
            record.scope.network(),
            "hedera:local" | "hedera:testnet" | "hedera:mainnet"
        ) || record.reference.topic().number() == 0
            || record.reference.topic() == topic
        {
            return Err(Error::BindingMismatch);
        }
        match record.kind {
            PublicFileKind::Authorization if !record.native_id.is_empty() => {
                return Err(Error::BindingMismatch);
            }
            PublicFileKind::NativeRecord => {
                let plan = SubmissionPlan::new(record.scope.clone(), &record.native_id)?;
                if native_key(&plan)? != record.key {
                    return Err(Error::BindingMismatch);
                }
            }
            _ => {}
        }
        Ok(record)
    }
    /// Selected authorization scope; a record cannot select a host or Root.
    pub fn scope(&self) -> &ChainScope {
        &self.scope
    }
    /// Retrieval purpose, independent of consensus/application authority.
    pub fn kind(&self) -> PublicFileKind {
        self.kind
    }
    /// Receipt hash or domain-separated original native identity hash.
    pub fn lookup_key(&self) -> &[u8; 64] {
        &self.key
    }
    /// Full-file numeric topic/hash/length pins.
    pub fn file(&self) -> &Hcs1Reference {
        &self.reference
    }
    /// Original native ID only for a native-record reference.
    pub fn native_transaction_id(&self) -> Option<&str> {
        (self.kind == PublicFileKind::NativeRecord).then_some(self.native_id.as_str())
    }
    /// Exact nine-field native HCS payload, retaining the compact receipt format.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let bytes = ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Unsigned(self.kind.number())),
            (3, Value::Text(self.scope.network().into())),
            (4, Value::Text(self.scope.topic().into())),
            (5, Value::Bytes(self.key.to_vec())),
            (6, Value::Text(self.reference.topic().to_string())),
            (7, Value::Bytes(self.reference.hash().to_vec())),
            (8, Value::Unsigned(self.reference.original_size() as u64)),
            (9, Value::Text(self.native_id.clone())),
        ]))
        .map_err(|_| Error::InvalidObservation)?;
        if bytes.len() > ark30_chain::MAX_RECEIPT {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    /// Strict public decode. No native key, trusted policy or sending token.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > ark30_chain::MAX_RECEIPT {
            return Err(Error::Limit);
        }
        let Value::Map(f) = ark30_codec::decode(bytes).map_err(|_| Error::InvalidObservation)?
        else {
            return Err(Error::InvalidObservation);
        };
        if f.len() != 9
            || !f.iter().enumerate().all(|(i, (k, _))| *k == i as u64 + 1)
            || number(&f[0].1)? != 1
        {
            return Err(Error::InvalidObservation);
        }
        let kind = match number(&f[1].1)? {
            1 => PublicFileKind::Authorization,
            2 => PublicFileKind::NativeRecord,
            _ => return Err(Error::InvalidObservation),
        };
        let record = Self::checked(Self {
            kind,
            scope: ChainScope::new(text(&f[2].1)?, text(&f[3].1)?)?,
            key: hash(&f[4].1)?,
            reference: Hcs1Reference::new(
                numeric_topic(text(&f[5].1)?)?,
                hash(&f[6].1)?,
                usize::try_from(number(&f[7].1)?).map_err(|_| Error::Limit)?,
            )?,
            native_id: text(&f[8].1)?.into(),
        })?;
        if record.encode()? != bytes {
            return Err(Error::InvalidObservation);
        }
        Ok(record)
    }
    fn storage_key(&self) -> [u8; 64] {
        index_key(&self.scope, self.kind, &self.key)
    }
}
fn number(v: &Value) -> Result<u64, Error> {
    if let Value::Unsigned(n) = v {
        Ok(*n)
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
fn hash(v: &Value) -> Result<[u8; 64], Error> {
    if let Value::Bytes(b) = v {
        b.as_slice()
            .try_into()
            .map_err(|_| Error::InvalidObservation)
    } else {
        Err(Error::InvalidObservation)
    }
}
fn numeric_topic(text: &str) -> Result<NumericAccountId, Error> {
    let topic: NumericAccountId = text.parse()?;
    if topic.number() == 0 || topic.to_string() != text {
        return Err(Error::BindingMismatch);
    }
    Ok(topic)
}
fn receipt_key(receipt: &ArkReceiptV1) -> Result<[u8; 64], Error> {
    Ok(ark30_crypto::hash_parts(&[&receipt.encode()?]))
}
fn scoped_fields(scope: &ChainScope) -> Vec<u8> {
    let mut fields = Vec::new();
    for s in [scope.network(), scope.topic()] {
        fields.extend_from_slice(&(s.len() as u64).to_be_bytes());
        fields.extend_from_slice(s.as_bytes());
    }
    fields
}
fn native_key(plan: &SubmissionPlan) -> Result<[u8; 64], Error> {
    crate::mirror::canonical_id(plan.transaction_id())?;
    let mut fields = scoped_fields(plan.scope());
    fields.extend_from_slice(&(plan.transaction_id().len() as u64).to_be_bytes());
    fields.extend_from_slice(plan.transaction_id().as_bytes());
    Ok(ark30_crypto::hash_parts(&[
        b"HOL-ARK-30/HCS1-NATIVE-REFERENCE/v1",
        &fields,
    ]))
}
fn index_key(scope: &ChainScope, kind: PublicFileKind, key: &[u8; 64]) -> [u8; 64] {
    ark30_crypto::hash_parts(&[
        b"HOL-ARK-30/HCS1-REFERENCE-INDEX/v1",
        &scoped_fields(scope),
        &kind.number().to_be_bytes(),
        key,
    ])
}
/// Blocking untrusted discovery storage. Lookup must recheck exact scope/key;
/// a custom implementation can never grant authorization or send authority.
pub trait PublicFileReferenceStore: Send + Sync {
    /// Durably install one immutable public pin. Conflicting replacement fails.
    fn put(&self, reference: &PublicFileReference) -> Result<(), Error>;
    /// Read a scoped untrusted candidate. Absence is unavailable evidence.
    fn get(
        &self,
        scope: &ChainScope,
        kind: PublicFileKind,
        key: &[u8; 64],
    ) -> Result<Option<PublicFileReference>, Error>;
}
/// Protected immutable public discovery cache, separate from artifact bytes.
pub struct LocalPublicFileReferences {
    inner: PublicRecordStore,
}
impl LocalPublicFileReferences {
    /// Open an existing explicit directory without creating/discovering it.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            inner: PublicRecordStore::open(path)?,
        })
    }
    /// Five explicit public-record durability boundaries. Identical retry only.
    pub fn put_with_fault(
        &self,
        r: &PublicFileReference,
        fault: &mut dyn FnMut(PublicPersistStep) -> bool,
    ) -> Result<(), Error> {
        Ok(self
            .inner
            .put_with_fault(&r.storage_key(), &r.encode()?, fault)?)
    }
}
impl PublicFileReferenceStore for LocalPublicFileReferences {
    fn put(&self, r: &PublicFileReference) -> Result<(), Error> {
        self.put_with_fault(r, &mut |_| false)
    }
    fn get(
        &self,
        scope: &ChainScope,
        kind: PublicFileKind,
        key: &[u8; 64],
    ) -> Result<Option<PublicFileReference>, Error> {
        let Some(bytes) = self.inner.get(&index_key(scope, kind, key))? else {
            return Ok(None);
        };
        let record = PublicFileReference::decode(&bytes)?;
        check_reference(&record, scope, kind, key)?;
        Ok(Some(record))
    }
}
fn check_reference(
    r: &PublicFileReference,
    scope: &ChainScope,
    kind: PublicFileKind,
    key: &[u8; 64],
) -> Result<(), Error> {
    if r.scope() != scope || r.kind() != kind || r.lookup_key() != key {
        return Err(Error::BindingMismatch);
    }
    Ok(())
}
/// Read-only discovery from a separately configured real catalogue topic.
/// Full bounded history/native links are required before any set is returned.
pub struct PublicFileCatalogue {
    scope: ChainScope,
    config: HederaConfig,
    mirror: MirrorClient,
    workers: BlockingPool,
    admission: Arc<tokio::sync::Semaphore>,
}
impl PublicFileCatalogue {
    /// Select actual authorization/catalogue topics and the same mirror/network.
    /// No Root, key, endpoint or topic is learned from an incoming record.
    pub fn new(
        authorization: &HederaConfig,
        catalogue: HederaConfig,
        workers: BlockingPool,
    ) -> Result<Self, Error> {
        if authorization.network() != catalogue.network()
            || authorization.mirror_origin() != catalogue.mirror_origin()
            || authorization.scope() == catalogue.scope()
            || authorization.topic.number() == 0
            || catalogue.topic.number() == 0
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            scope: authorization.scope().clone(),
            mirror: MirrorClient::new(catalogue.clone())?,
            config: catalogue,
            workers,
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    /// Authorization scope selected outside all public records.
    pub fn scope(&self) -> &ChainScope {
        &self.scope
    }
    /// Configured mirror origin, never taken from a file locator.
    pub fn mirror_origin(&self) -> &str {
        self.config.mirror_origin()
    }
    /// Retrieve a complete bounded set; conflicting duplicate pins or a bad
    /// trailing message prevent any partial set being returned.
    pub async fn references(&self) -> Result<Vec<PublicFileReference>, Error> {
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        tokio::runtime::Handle::try_current().map_err(|_| Error::Unavailable)?;
        tokio::time::timeout(self.config.timeout, self.references_inner())
            .await
            .map_err(|_| Error::Unavailable)?
    }
    async fn references_inner(&self) -> Result<Vec<PublicFileReference>, Error> {
        let details = found(self.mirror.topic_details().await?)?;
        let mut total = details.len();
        let topic = self.config.topic;
        self.workers
            .run(move || {
                Ok(
                    crate::hcs1::public_topic_memo(&details, topic).and_then(|memo| {
                        if memo == PUBLIC_REFERENCE_MEMO {
                            Ok(())
                        } else {
                            Err(Error::BindingMismatch)
                        }
                    }),
                )
            })
            .await
            .map_err(|_| Error::Unavailable)??;
        let mut next = None;
        let mut sequence = 0u64;
        let mut prior = None;
        let mut records: BTreeMap<(PublicFileKind, [u8; 64]), PublicFileReference> =
            BTreeMap::new();
        for _ in 0..16 {
            let bytes = found(self.mirror.topic_page(next.as_deref()).await?)?;
            budget(&mut total, bytes.len())?;
            let config = self.config.clone();
            let page = self
                .workers
                .run(move || Ok(crate::parse_topic_page(&bytes, &config)))
                .await
                .map_err(|_| Error::Unavailable)??;
            if page.messages.is_empty() && page.next.is_some() {
                return Err(Error::InvalidObservation);
            }
            for message in page.messages {
                sequence = sequence.checked_add(1).ok_or(Error::Limit)?;
                let time = (message.time.seconds, message.time.nanos);
                if sequence > MAX_PUBLIC_REFERENCES as u64
                    || message.chunked
                    || message.payload.len() > ark30_chain::MAX_RECEIPT
                {
                    return Err(Error::Limit);
                }
                if message.sequence != sequence || prior.is_some_and(|p| time <= p) {
                    return Err(Error::InvalidObservation);
                }
                prior = Some(time);
                let bytes = found(self.mirror.transactions_at(&message.timestamp).await?)?;
                budget(&mut total, bytes.len())?;
                let config = self.config.clone();
                let scope = self.scope.clone();
                let record = self
                    .workers
                    .run(move || {
                        let result: Result<_, Error> = (|| {
                            crate::link_topic_transaction(
                                &message,
                                &crate::parse_transactions(&bytes)?,
                                &config,
                            )?;
                            let reference = PublicFileReference::decode(&message.payload)?;
                            if reference.scope() != &scope
                                || reference.file().topic() == config.topic
                            {
                                return Err(Error::BindingMismatch);
                            }
                            Ok(reference)
                        })();
                        Ok(result)
                    })
                    .await
                    .map_err(|_| Error::Unavailable)??;
                let key = (record.kind(), *record.lookup_key());
                if let Some(previous) = records.get(&key) {
                    if previous != &record {
                        return Err(Error::BindingMismatch);
                    }
                } else {
                    records.insert(key, record);
                }
            }
            next = page.next;
            if next.is_none() {
                return Ok(records.into_values().collect());
            }
        }
        Err(Error::Limit)
    }
}
fn found(r: MirrorResponse) -> Result<Vec<u8>, Error> {
    match r {
        MirrorResponse::Found(b) => Ok(b),
        MirrorResponse::NotObserved => Err(Error::Unavailable),
    }
}
fn budget(total: &mut usize, n: usize) -> Result<(), Error> {
    *total = total.checked_add(n).ok_or(Error::Limit)?;
    if *total > 8 * 1024 * 1024 {
        Err(Error::Limit)
    } else {
        Ok(())
    }
}

/// Explicit read-only public retrieval/cache inputs; no wallet or native key.
pub struct PublicFileResolverInput {
    /// Selected authorization network/topic and mirror.
    pub config: HederaConfig,
    /// Structurally checked public artifact cache used by canonical replay.
    pub artifacts: Arc<LocalArtifactStore>,
    /// Immutable scoped discovery cache; custom records remain untrusted.
    pub references: Arc<dyn PublicFileReferenceStore>,
    /// Optional separately pinned public catalogue for missing local references.
    pub catalogue: Option<Arc<PublicFileCatalogue>>,
    /// Optional exact signed native-record cache for read-only recovery.
    pub native_records: Option<Arc<crate::LocalNativeStore>>,
    /// Caller-owned bounded parsing/hash/storage workers.
    pub workers: BlockingPool,
}
/// Resolves public files into untrusted caches. It cannot mint verification or
/// consensus capabilities; the pure verifier/native observer remain required.
pub struct PublicFileResolver {
    input: PublicFileResolverInput,
    reader: Hcs1Reader,
    admission: Arc<tokio::sync::Semaphore>,
}
impl PublicFileResolver {
    /// Validate configuration before any I/O. Catalogue cannot change scope/host.
    pub fn new(input: PublicFileResolverInput) -> Result<Self, Error> {
        if input.config.topic.number() == 0
            || input.catalogue.as_ref().is_some_and(|c| {
                c.scope() != input.config.scope()
                    || c.mirror_origin() != input.config.mirror_origin()
            })
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            reader: Hcs1Reader::new(input.config.connection(), input.workers.clone())?,
            input,
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    /// Explicit immutable authorization scope.
    pub fn config(&self) -> &HederaConfig {
        &self.input.config
    }
    /// Selected public artifact cache, granting no proof capability.
    pub fn artifact_cache(&self) -> Arc<LocalArtifactStore> {
        self.input.artifacts.clone()
    }
    /// Optional public native-byte cache, granting no sending capability.
    pub fn native_cache(&self) -> Option<Arc<crate::LocalNativeStore>> {
        self.input.native_records.clone()
    }
    async fn reference(
        &self,
        kind: PublicFileKind,
        key: [u8; 64],
    ) -> Result<PublicFileReference, Error> {
        let store = self.input.references.clone();
        let scope = self.input.config.scope().clone();
        let cached = self
            .input
            .workers
            .run(move || Ok(store.get(&scope, kind, &key)))
            .await
            .map_err(|_| Error::Unavailable)??;
        if let Some(r) = cached {
            check_reference(&r, self.input.config.scope(), kind, &key)?;
            return Ok(r);
        }
        let catalogue = self.input.catalogue.as_ref().ok_or(Error::Unavailable)?;
        let records = catalogue.references().await?;
        let selected = records
            .iter()
            .find(|r| r.kind() == kind && r.lookup_key() == &key)
            .cloned()
            .ok_or(Error::Unavailable)?;
        check_reference(&selected, self.input.config.scope(), kind, &key)?;
        let store = self.input.references.clone();
        self.input
            .workers
            .run(move || {
                let result: Result<(), Error> = (|| {
                    for r in records {
                        store.put(&r)?;
                    }
                    Ok(())
                })();
                Ok(result)
            })
            .await
            .map_err(|_| Error::Unavailable)??;
        Ok(selected)
    }
    /// Retrieve only when the exact receipt is absent locally. Corrupt existing
    /// cache never silently falls back. Complete public links must match.
    pub async fn cache_receipt(&self, receipt: &ArkReceiptV1) -> Result<(), Error> {
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        tokio::runtime::Handle::try_current().map_err(|_| Error::Unavailable)?;
        tokio::time::timeout(self.input.config.timeout, self.cache_receipt_inner(receipt))
            .await
            .map_err(|_| Error::Unavailable)?
    }
    async fn cache_receipt_inner(&self, receipt: &ArkReceiptV1) -> Result<(), Error> {
        let store = self.input.artifacts.clone();
        let copy = receipt.clone();
        let present = self
            .input
            .workers
            .run(move || Ok(store.resolve_receipt(&copy)))
            .await
            .map_err(|_| Error::Unavailable)?;
        match present {
            Ok(_) => return Ok(()),
            Err(ark30_chain::Error::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
        let copy = receipt.clone();
        let key = self
            .input
            .workers
            .run(move || Ok(receipt_key(&copy)))
            .await
            .map_err(|_| Error::Unavailable)??;
        let reference = self.reference(PublicFileKind::Authorization, key).await?;
        self.reader
            .cache_authorization(reference.file(), receipt, self.input.artifacts.clone())
            .await
    }
    /// Recover original public native bytes without minting sending authority.
    /// Plan scope/ID and all checked record hashes must match before caching.
    pub async fn cache_native(&self, plan: &SubmissionPlan) -> Result<(), Error> {
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        tokio::runtime::Handle::try_current().map_err(|_| Error::Unavailable)?;
        tokio::time::timeout(self.input.config.timeout, self.cache_native_inner(plan))
            .await
            .map_err(|_| Error::Unavailable)?
    }
    async fn cache_native_inner(&self, plan: &SubmissionPlan) -> Result<(), Error> {
        use crate::NativeByteStore;
        if plan.scope() != self.input.config.scope() {
            return Err(Error::BindingMismatch);
        }
        let store = self
            .input
            .native_records
            .clone()
            .ok_or(Error::Unavailable)?;
        let copy = plan.clone();
        let read = store.clone();
        if self
            .input
            .workers
            .run(move || Ok(read.get(&copy)))
            .await
            .map_err(|_| Error::Unavailable)??
            .is_some()
        {
            return Ok(());
        }
        let copy = plan.clone();
        let key = self
            .input
            .workers
            .run(move || Ok(native_key(&copy)))
            .await
            .map_err(|_| Error::Unavailable)??;
        let reference = self.reference(PublicFileKind::NativeRecord, key).await?;
        let bytes = self.reader.read(reference.file()).await?;
        let copy = plan.clone();
        self.input
            .workers
            .run(move || Ok(store.import_record(&copy, &bytes)))
            .await
            .map_err(|_| Error::Unavailable)?
    }
}
