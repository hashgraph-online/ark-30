use crate::{
    Error, Network, NetworkConfig, PUBLIC_REFERENCE_MEMO, SavedTopicCreation,
    TopicCreationInspection, TopicCreationObservation, TopicCreationPlan, TopicProvisioner,
};
use ark30_chain::{
    ConsensusTime, ExecutionStatus, NumericAccountId, PublicPersistStep, PublicRecordStore,
};
use ark30_client::BlockingPool;
use std::{path::Path, sync::Arc};

/// Original public catalogue creation bytes. Public decode grants no authority.
#[derive(Clone)]
pub struct SavedCatalogueCreation {
    pub(crate) native: SavedTopicCreation,
}
impl SavedCatalogueCreation {
    /// Exact original native creation identity, never replaced on expiry.
    pub fn plan(&self) -> &TopicCreationPlan {
        self.native.plan()
    }
    /// Original public SDK bytes, containing no operator key.
    pub fn bytes(&self) -> &[u8] {
        self.native.bytes()
    }
    /// Checked native SHA-384 of the original signed transaction.
    pub fn native_hash(&self) -> &[u8; 48] {
        self.native.native_hash()
    }
    /// Same six-field public creation wire shape with catalogue-specific memo.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.native.encode()
    }
    /// Strict bounded public decode; authorization-topic records are rejected.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            native: SavedTopicCreation::decode_for_memo(bytes, PUBLIC_REFERENCE_MEMO)?,
        })
    }
    /// Native submit key/no-admin/no-custom-fees/payer/renewal/fee review.
    pub fn inspect(&self) -> Result<TopicCreationInspection, Error> {
        self.native.inspect_for_memo(PUBLIC_REFERENCE_MEMO)
    }
    pub(crate) fn check(&self, config: &NetworkConfig) -> Result<(), Error> {
        let review = self.inspect()?;
        if self.plan().network() != config.network
            || review.payer != config.operator
            || review.node != config.node
            || review.maximum_fee_tinybars > config.maximum_fee.value()
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }
}
/// Sealed native preparation. Public records cannot create this capability.
/// ```compile_fail
/// let forged = ark30_hedera::PreparedCatalogueCreation {};
/// ```
pub struct PreparedCatalogueCreation {
    saved: SavedCatalogueCreation,
}
impl PreparedCatalogueCreation {
    /// Exact public original creation journal record.
    pub fn public_record(&self) -> &SavedCatalogueCreation {
        &self.saved
    }
    /// Full native renewal/fee/submit-key review; no approval is implied.
    pub fn inspect(&self) -> Result<TopicCreationInspection, Error> {
        self.saved.inspect()
    }
}
/// Blocking catalogue journal, separate from authorization-topic setup.
pub trait CatalogueCreationStore: Send + Sync {
    /// Save exact signed bytes durably before any HTTP/SDK request.
    fn save(&self, prepared: &PreparedCatalogueCreation) -> Result<(), Error>;
    /// Load one original network/payer request; absence is unavailable evidence.
    fn load(&self, config: &NetworkConfig) -> Result<Option<SavedCatalogueCreation>, Error>;
}
/// Immutable public catalogue creation journal using protected Unix storage.
pub struct LocalCatalogueCreationStore {
    inner: PublicRecordStore,
}
impl LocalCatalogueCreationStore {
    /// Open an existing explicit protected directory without credential access.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            inner: PublicRecordStore::open(path)?,
        })
    }
    /// Five public-record durability boundaries; retry only identical bytes.
    pub fn save_with_fault(
        &self,
        p: &PreparedCatalogueCreation,
        fault: &mut dyn FnMut(PublicPersistStep) -> bool,
    ) -> Result<(), Error> {
        let bytes = p.saved.encode()?;
        let saved = SavedCatalogueCreation::decode(&bytes)?;
        Ok(self.inner.put_with_fault(
            &key(saved.plan().network(), saved.inspect()?.payer),
            &bytes,
            fault,
        )?)
    }
}
impl CatalogueCreationStore for LocalCatalogueCreationStore {
    fn save(&self, p: &PreparedCatalogueCreation) -> Result<(), Error> {
        self.save_with_fault(p, &mut |_| false)
    }
    fn load(&self, c: &NetworkConfig) -> Result<Option<SavedCatalogueCreation>, Error> {
        let Some(bytes) = self.inner.get(&key(c.network, c.operator))? else {
            return Ok(None);
        };
        let record = SavedCatalogueCreation::decode(&bytes)?;
        record.check(c)?;
        Ok(Some(record))
    }
}
fn key(n: Network, p: NumericAccountId) -> [u8; 64] {
    ark30_crypto::hash_parts(&[
        b"HOL-ARK-30/HCS1-CATALOGUE-CREATION/v1",
        n.namespace().as_bytes(),
        &p.shard().to_be_bytes(),
        &p.realm().to_be_bytes(),
        &p.number().to_be_bytes(),
    ])
}
/// Explicit conventional native creation authority, separate from ARK Root.
pub struct CatalogueProvisioner {
    native: Arc<TopicProvisioner>,
    workers: BlockingPool,
    admission: Arc<tokio::sync::Semaphore>,
}
impl CatalogueProvisioner {
    /// Adopt supplied configuration/key/workers without any discovery or I/O.
    pub fn new(config: NetworkConfig, key: hiero_sdk::PrivateKey, workers: BlockingPool) -> Self {
        Self {
            native: Arc::new(TopicProvisioner::new(config, key)),
            workers,
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
    /// Explicit native connection; neither a Root nor an invented topic.
    pub fn config(&self) -> &NetworkConfig {
        self.native.config()
    }
    /// Restore an existing original request, or build one before approval.
    /// Preparation performs no HTTP/SDK send or journal write.
    pub async fn prepare(
        &self,
        store: Arc<dyn CatalogueCreationStore>,
        now: i64,
    ) -> Result<PreparedCatalogueCreation, Error> {
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let native = self.native.clone();
        self.workers
            .run(move || {
                let result: Result<_, Error> = (|| {
                    let saved = if let Some(saved) = store.load(native.config())? {
                        saved.check(native.config())?;
                        native.restore_for_memo(saved.native.clone(), PUBLIC_REFERENCE_MEMO)?;
                        saved
                    } else {
                        let plan = native.prepare(now)?;
                        SavedCatalogueCreation {
                            native: native.build_for_memo(&plan, now, PUBLIC_REFERENCE_MEMO)?,
                        }
                    };
                    Ok(PreparedCatalogueCreation { saved })
                })();
                Ok(result)
            })
            .await
            .map_err(|_| Error::Unavailable)?
    }
    /// Approved original creation. Owned submission retains admission after
    /// waiter cancellation, saves before all requests and queries before send.
    /// Historical outcomes prevent resend; expired absence cannot replace IDs.
    pub async fn submit(
        &self,
        prepared: PreparedCatalogueCreation,
        store: Arc<dyn CatalogueCreationStore>,
        now: i64,
    ) -> Result<Option<TopicCreationObservation>, Error> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::Unavailable)?;
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let native = self.native.clone();
        let workers = self.workers.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let sender = native.clone();
            let prepared = workers
                .run(move || {
                    Ok((|| {
                        prepared.saved.check(sender.config())?;
                        sender.restore_for_memo(
                            prepared.saved.native.clone(),
                            PUBLIC_REFERENCE_MEMO,
                        )?;
                        store.save(&prepared)?;
                        Ok::<_, Error>(prepared)
                    })())
                })
                .await
                .map_err(|_| Error::Unavailable)??;
            if let Some(observed) =
                query_catalogue_creation(native.config(), prepared.saved.clone(), &workers).await?
            {
                return Ok(Some(observed));
            }
            native
                .send_creation(prepared.saved.native, PUBLIC_REFERENCE_MEMO, &workers, now)
                .await?;
            Ok(None)
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }
}
/// Keyless checked original outcome. Missing/failed observations grant no topic.
pub async fn query_catalogue_creation(
    config: &NetworkConfig,
    saved: SavedCatalogueCreation,
    workers: &BlockingPool,
) -> Result<Option<TopicCreationObservation>, Error> {
    let checked = saved.clone();
    let cfg = config.clone();
    workers
        .run(move || Ok(checked.check(&cfg)))
        .await
        .map_err(|_| Error::Unavailable)??;
    crate::provision::query_creation_for_memo(
        config,
        saved.native,
        PUBLIC_REFERENCE_MEMO.into(),
        workers,
    )
    .await
}
/// Privately constructed no-admin/no-custom-fee catalogue creation observation.
/// Selected mirror evidence is not a portable consensus or ARK Root proof.
/// ```compile_fail
/// let forged = ark30_hedera::CreatedPublicCatalogue {};
/// ```
pub struct CreatedPublicCatalogue {
    pub(crate) config: NetworkConfig,
    pub(crate) saved: SavedCatalogueCreation,
    pub(crate) topic: NumericAccountId,
    pub(crate) time: ConsensusTime,
}
impl CreatedPublicCatalogue {
    /// Require matching original successful native creation before any sending
    /// builder can select this catalogue. No key or Root is consulted here.
    pub async fn observe(
        config: NetworkConfig,
        saved: SavedCatalogueCreation,
        workers: &BlockingPool,
    ) -> Result<Option<Self>, Error> {
        let Some(observed) = query_catalogue_creation(&config, saved.clone(), workers).await?
        else {
            return Ok(None);
        };
        if observed.status != ExecutionStatus::Succeeded {
            return Err(Error::BindingMismatch);
        }
        let topic = observed.topic.ok_or(Error::BindingMismatch)?;
        Ok(Some(Self {
            config,
            saved,
            topic,
            time: observed.consensus_time,
        }))
    }
    /// Actual independently observed created topic.
    pub fn topic(&self) -> NumericAccountId {
        self.topic
    }
    /// Original public creation record; decoding cannot reproduce this proof.
    pub fn creation_record(&self) -> &SavedCatalogueCreation {
        &self.saved
    }
    /// Original successful creation consensus time.
    pub fn consensus_time(&self) -> ConsensusTime {
        self.time
    }
}
