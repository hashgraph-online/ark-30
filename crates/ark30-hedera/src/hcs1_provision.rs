use crate::{
    Error, HCS1_MAX_CHUNKS, Hcs1Encoding, NetworkConfig, SavedTopicCreation,
    TopicCreationInspection, TopicCreationObservation, TopicProvisioner,
};
use ark30_chain::{PublicPersistStep, PublicRecordStore};
use ark30_client::BlockingPool;
use ark30_codec::Value;
use hiero_sdk::PrivateKey;
use std::{path::Path, sync::Arc};

/// Complete public native review for one file topic and its future chunks.
/// Creation fee excludes renewal charges; total ceiling includes every chunk.
pub struct Hcs1CreationInspection {
    /// Conventional native topic policy, payer, node, fee and renewal authority.
    pub native: TopicCreationInspection,
    /// Original complete public file SHA3-512, before compression.
    pub file_hash: [u8; 64],
    /// Original file size, independently of compressed/native byte counts.
    pub original_size: usize,
    /// Number of separately submitted <=1024-byte messages.
    pub chunk_count: usize,
    /// Creation plus all chunk fee ceilings; excludes future renewal charges.
    pub maximum_total_fee_tinybars: u64,
}
/// Sealed offline preparation, distinct from authorization-topic provisioning.
/// Public decoding cannot create this native sending capability.
///
/// ```compile_fail
/// let forged = ark30_hedera::PreparedHcs1Creation {};
/// ```
pub struct PreparedHcs1Creation {
    saved: SavedHcs1Creation,
}
impl PreparedHcs1Creation {
    /// Exact saved public file and original native creation identity.
    pub fn public_record(&self) -> &SavedHcs1Creation {
        &self.saved
    }
    /// Full public review; bounded parsing/hashing belongs on a worker.
    pub fn inspect(&self) -> Result<Hcs1CreationInspection, Error> {
        self.saved.inspect()
    }
}
/// Checked public file journal. It contains only original public file chunks
/// and signed native creation bytes. It grants no native send or Root authority.
#[derive(Clone)]
pub struct SavedHcs1Creation {
    native: SavedTopicCreation,
    hash: [u8; 64],
    size: usize,
    memo: String,
    messages: Vec<Vec<u8>>,
}
impl SavedHcs1Creation {
    /// Original native creation identity, retained across expiry/restart.
    /// Standalone authorization-topic inspect/decode rejects this file memo;
    /// use this file record's inspect method for its complete native review.
    pub fn native(&self) -> &SavedTopicCreation {
        &self.native
    }
    /// Original full file SHA3-512, never the compressed file hash.
    pub fn file_hash(&self) -> &[u8; 64] {
        &self.hash
    }
    /// Original complete public file byte count.
    pub fn original_size(&self) -> usize {
        self.size
    }
    /// Exact standard original-file SHA-256/zstd/base64 topic memo.
    pub fn memo(&self) -> &str {
        &self.memo
    }
    /// Exact original bounded native message payloads, before any chunk send.
    pub fn messages(&self) -> &[Vec<u8>] {
        &self.messages
    }
    /// Complete public fee/topic review; does not approve a send.
    pub fn inspect(&self) -> Result<Hcs1CreationInspection, Error> {
        self.validate()?;
        let native = self.native.inspect_for_memo(&self.memo)?;
        let maximum_total_fee_tinybars = native
            .maximum_fee_tinybars
            .checked_mul(self.messages.len() as u64 + 1)
            .filter(|total| *total <= i64::MAX as u64)
            .ok_or(Error::Limit)?;
        Ok(Hcs1CreationInspection {
            native,
            file_hash: self.hash,
            original_size: self.size,
            chunk_count: self.messages.len(),
            maximum_total_fee_tinybars,
        })
    }
    fn validate(&self) -> Result<(), Error> {
        if self.messages.is_empty() || self.messages.len() > HCS1_MAX_CHUNKS {
            return Err(Error::Limit);
        }
        // Require the encoder's unique ordered indices, even though readers
        // accept reorderings and identical repeats from independent mirrors.
        for (index, message) in self.messages.iter().enumerate() {
            let value = crate::mirror_json::strict_json(message)?;
            if value.get("o").and_then(serde_json::Value::as_u64) != Some(index as u64) {
                return Err(Error::BindingMismatch);
            }
        }
        crate::hcs1::decode_parts(&self.memo, &self.messages, &self.hash, self.size)?;
        self.native.inspect_for_memo(&self.memo)?;
        Ok(())
    }
    /// Canonical bounded manifest. Chunk hashes are one fixed-width byte string
    /// so 512 chunks do not expand the protocol's 64-item container limit.
    /// Payloads must be durably installed before this manifest is published.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let hashes = self
            .messages
            .iter()
            .flat_map(|message| payload_hash(message))
            .collect::<Vec<_>>();
        ark30_codec::encode(&Value::Map(vec![
            (1, Value::Unsigned(1)),
            (2, Value::Bytes(self.hash.to_vec())),
            (3, Value::Unsigned(self.size as u64)),
            (4, Value::Text(self.memo.clone())),
            (5, Value::Bytes(self.native.encode()?)),
            (6, Value::Bytes(hashes)),
        ]))
        .map_err(|_| Error::InvalidObservation)
    }
    /// Decode exact manifest plus its pinned payloads as public data only.
    /// Run decompression/native checks on bounded workers.
    pub fn decode(bytes: &[u8], messages: Vec<Vec<u8>>) -> Result<Self, Error> {
        let (mut saved, hashes) = Self::manifest(bytes)?;
        if messages.len() != hashes.len() {
            return Err(Error::BindingMismatch);
        }
        for (message, expected) in messages.iter().zip(hashes) {
            if payload_hash(message) != expected {
                return Err(Error::BindingMismatch);
            }
        }
        saved.messages = messages;
        saved.inspect()?;
        if saved.encode()? != bytes {
            return Err(Error::InvalidObservation);
        }
        Ok(saved)
    }
    fn manifest(bytes: &[u8]) -> Result<(Self, Vec<[u8; 64]>), Error> {
        if bytes.len() > 64 * 1024 {
            return Err(Error::Limit);
        }
        let Value::Map(fields) =
            ark30_codec::decode(bytes).map_err(|_| Error::InvalidObservation)?
        else {
            return Err(Error::InvalidObservation);
        };
        if fields.len() != 6
            || fields
                .iter()
                .enumerate()
                .any(|(i, (key, _))| *key != i as u64 + 1)
            || fields[0].1 != Value::Unsigned(1)
        {
            return Err(Error::InvalidObservation);
        }
        let blob = |i: usize| match &fields[i].1 {
            Value::Bytes(bytes) => Ok(bytes.as_slice()),
            _ => Err(Error::InvalidObservation),
        };
        let hash = blob(1)?.try_into().map_err(|_| Error::InvalidObservation)?;
        let Value::Unsigned(size) = fields[2].1 else {
            return Err(Error::InvalidObservation);
        };
        let size = usize::try_from(size).map_err(|_| Error::Limit)?;
        if size == 0 || size > ark30_codec::MAX_INPUT {
            return Err(Error::Limit);
        }
        let Value::Text(memo) = &fields[3].1 else {
            return Err(Error::InvalidObservation);
        };
        let native = SavedTopicCreation::decode_for_memo(blob(4)?, memo)?;
        let bytes = blob(5)?;
        if bytes.is_empty() || bytes.len() % 64 != 0 || bytes.len() / 64 > HCS1_MAX_CHUNKS {
            return Err(Error::Limit);
        }
        let hashes = bytes
            .chunks_exact(64)
            .map(|h| h.try_into().unwrap())
            .collect();
        Ok((
            Self {
                native,
                hash,
                size,
                memo: memo.clone(),
                messages: vec![],
            },
            hashes,
        ))
    }
}
/// Public file journal durability boundary; manifests follow every payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hcs1CreationPersistStep {
    /// Durability of the original message at its exact ordered index.
    Payload {
        /// Original message index.
        index: usize,
        /// Existing five-step immutable public storage boundary.
        step: PublicPersistStep,
    },
    /// Complete manifest installation after all payloads are durable.
    Manifest(PublicPersistStep),
}
/// Durable exact public file journal. Loading remains a read-only operation.
pub trait Hcs1CreationStore: Send + Sync {
    /// Persist all payloads and original signed creation before any network use.
    fn save(&self, prepared: &PreparedHcs1Creation) -> Result<(), Error>;
    /// Retrieve the one original request for this network/payer/full-file hash.
    fn load(
        &self,
        config: &NetworkConfig,
        hash: &[u8; 64],
    ) -> Result<Option<SavedHcs1Creation>, Error>;
}
/// Immutable file preparation journal in an explicit protected public directory.
pub struct LocalHcs1CreationStore {
    inner: PublicRecordStore,
}
impl LocalHcs1CreationStore {
    /// Open caller-owned existing storage without credential discovery.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Self {
            inner: PublicRecordStore::open(directory)?,
        })
    }
    /// Inject payload/manifest durability failures; retry only original bytes.
    pub fn save_with_fault(
        &self,
        prepared: &PreparedHcs1Creation,
        fault: &mut dyn FnMut(Hcs1CreationPersistStep) -> bool,
    ) -> Result<(), Error> {
        let saved = &prepared.saved;
        let intent = saved.inspect()?;
        for (index, message) in saved.messages.iter().enumerate() {
            self.inner
                .put_with_fault(&payload_hash(message), message, &mut |step| {
                    fault(Hcs1CreationPersistStep::Payload { index, step })
                })?;
        }
        self.inner.put_with_fault(
            &manifest_key(
                saved.native.plan().network(),
                intent.native.payer,
                &saved.hash,
            ),
            &saved.encode()?,
            &mut |step| fault(Hcs1CreationPersistStep::Manifest(step)),
        )?;
        Ok(())
    }
}
impl Hcs1CreationStore for LocalHcs1CreationStore {
    fn save(&self, prepared: &PreparedHcs1Creation) -> Result<(), Error> {
        self.save_with_fault(prepared, &mut |_| false)
    }
    fn load(
        &self,
        config: &NetworkConfig,
        hash: &[u8; 64],
    ) -> Result<Option<SavedHcs1Creation>, Error> {
        let Some(bytes) = self
            .inner
            .get(&manifest_key(config.network, config.operator, hash))?
        else {
            return Ok(None);
        };
        let (_, hashes) = SavedHcs1Creation::manifest(&bytes)?;
        let mut messages = Vec::with_capacity(hashes.len());
        for key in hashes {
            let message = self.inner.get(&key)?.ok_or(Error::Unavailable)?;
            if message.len() > ark30_chain::MAX_RECEIPT {
                return Err(Error::Limit);
            }
            messages.push(message);
        }
        let saved = SavedHcs1Creation::decode(&bytes, messages)?;
        if saved.hash != *hash
            || saved.native.plan().network() != config.network
            || saved.inspect()?.native.payer != config.operator
        {
            return Err(Error::BindingMismatch);
        }
        Ok(Some(saved))
    }
}
fn payload_hash(message: &[u8]) -> [u8; 64] {
    ark30_crypto::hash_parts(&[b"HOL-ARK-30/HCS1-PAYLOAD/v1", message])
}
fn manifest_key(
    network: crate::Network,
    payer: ark30_chain::NumericAccountId,
    hash: &[u8; 64],
) -> [u8; 64] {
    ark30_crypto::hash_parts(&[
        b"HOL-ARK-30/HCS1-CREATION/v1",
        network.namespace().as_bytes(),
        &payer.shard().to_be_bytes(),
        &payer.realm().to_be_bytes(),
        &payer.number().to_be_bytes(),
        hash,
    ])
}
/// Native file-topic provisioning, distinct from wallet/authorization creation.
/// The embedding application must approve the complete inspection before send.
pub struct Hcs1Provisioner {
    native: Arc<TopicProvisioner>,
}
impl Hcs1Provisioner {
    /// Adopt explicit native authority/configuration without I/O or Root pins.
    pub fn new(config: NetworkConfig, key: PrivateKey) -> Self {
        Self {
            native: Arc::new(TopicProvisioner::new(config, key)),
        }
    }
    /// Exact explicit network/operator/fee configuration.
    pub fn config(&self) -> &NetworkConfig {
        self.native.config()
    }
    /// First preparation only. Persist/reuse this request on retry; a missing
    /// observation or expired ID never authorizes a replacement file topic.
    /// Hashing/compression/native signing belongs on a bounded worker.
    pub fn prepare(&self, encoding: Hcs1Encoding, now: i64) -> Result<PreparedHcs1Creation, Error> {
        let plan = self.native.prepare(now)?;
        let saved = SavedHcs1Creation {
            native: self.native.build_for_memo(&plan, now, encoding.memo())?,
            hash: *encoding.hash(),
            size: encoding.original_size(),
            memo: encoding.memo().into(),
            messages: encoding.messages().to_vec(),
        };
        saved.inspect()?;
        Ok(PreparedHcs1Creation { saved })
    }
    /// Restore only the original exact creation and payloads. The deliberate
    /// native key must reproduce its original signed bytes; no ID is generated.
    /// This also supports historical query after expiry, without permitting send.
    pub async fn restore(
        &self,
        store: Arc<dyn Hcs1CreationStore>,
        hash: [u8; 64],
        workers: &BlockingPool,
    ) -> Result<Option<PreparedHcs1Creation>, Error> {
        let native = self.native.clone();
        workers
            .run(move || {
                let result: Result<_, Error> = (|| {
                    let Some(saved) = store.load(native.config(), &hash)? else {
                        return Ok(None);
                    };
                    if saved.hash != hash {
                        return Err(Error::BindingMismatch);
                    }
                    saved.inspect()?;
                    native.restore_for_memo(saved.native.clone(), &saved.memo)?;
                    Ok(Some(PreparedHcs1Creation { saved }))
                })();
                Ok(result)
            })
            .await
            .map_err(|_| Error::Unavailable)?
    }
    /// Approved creation only. Save all payloads/manifest BEFORE any HTTP/SDK
    /// request, then query original-ID evidence before an exact native send.
    /// A native acknowledgment returns None; only independent metadata gives
    /// an outcome. This method does not submit file chunks or rotate ARK keys.
    pub async fn submit(
        &self,
        prepared: PreparedHcs1Creation,
        store: Arc<dyn Hcs1CreationStore>,
        workers: &BlockingPool,
        now: i64,
    ) -> Result<Option<TopicCreationObservation>, Error> {
        let native = self.native.clone();
        let prepared = workers
            .run(move || {
                let result: Result<_, Error> = (|| {
                    native.restore_for_memo(prepared.saved.native.clone(), &prepared.saved.memo)?;
                    store.save(&prepared)?;
                    Ok(prepared)
                })();
                Ok(result)
            })
            .await
            .map_err(|_| Error::Unavailable)??;
        if let Some(observation) =
            query_hcs1_creation(self.config(), prepared.saved.clone(), workers).await?
        {
            return Ok(Some(observation));
        }
        self.native
            .send_creation(prepared.saved.native, &prepared.saved.memo, workers, now)
            .await?;
        Ok(None)
    }
}
/// Independently recover original file-topic metadata without an operator key.
/// The selected mirror remains a trust boundary; this creates no Root proof.
pub async fn query_hcs1_creation(
    config: &NetworkConfig,
    saved: SavedHcs1Creation,
    workers: &BlockingPool,
) -> Result<Option<TopicCreationObservation>, Error> {
    crate::provision::query_creation_for_memo(config, saved.native, saved.memo, workers).await
}
/// Compare exact original file-topic body and independent native metadata.
/// Returns raw outcome evidence only, never an ARK confirmation token.
pub fn observe_hcs1_creation(
    config: &NetworkConfig,
    saved: &SavedHcs1Creation,
    record: &crate::MirrorTransaction,
) -> Result<TopicCreationObservation, Error> {
    crate::provision::observe_creation_for_memo(config, &saved.native, record, &saved.memo)
}
