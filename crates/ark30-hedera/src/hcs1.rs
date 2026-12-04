use crate::{Error, MirrorClient, MirrorResponse, NetworkConfig, SavedNativeTransaction};
use ark30_chain::{ArkReceiptV1, AuthorizationArtifact, LocalArtifactStore, NumericAccountId};
use ark30_client::BlockingPool;
use ark30_core::VerifiedAuthorization;
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2_native::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read, Write},
    sync::Arc,
};

/// Maximum distinct HCS-1 chunks in the bounded ARK public-file profile.
pub const HCS1_MAX_CHUNKS: usize = 512;
/// Maximum retrieved messages, including identical repeated chunk indices.
pub const HCS1_MAX_MESSAGES: usize = 1024;
const MAX_COMPRESSED: usize = ark30_codec::MAX_INPUT + 4096;
const MAX_ENCODED: usize = MAX_COMPRESSED.div_ceil(3) * 4 + PREFIX.len();
const PREFIX: &str = "data:application/cbor;base64,";
const WINDOW_LOG: u32 = 18;

/// Generated public HCS-1 encoding. Only complete verified authorizations or
/// structurally checked public native records can enter this publishing input.
/// This object contains no native sending/Root confirmation capability.
pub struct Hcs1Encoding {
    memo: String,
    chunks: Vec<Vec<u8>>,
    hash: [u8; 64],
    size: usize,
}
impl Hcs1Encoding {
    /// Verify the full artifact against its private authorization before
    /// lossless compression. Run bounded compression/hash work on a worker.
    pub fn authorization(
        artifact: &AuthorizationArtifact,
        verified: &VerifiedAuthorization,
    ) -> Result<Self, Error> {
        let bytes = artifact.encode()?;
        artifact
            .reference(verified, "ark30:hcs1:prepared")?
            .verify_bytes(verified, &bytes)?;
        Self::encode(&bytes)
    }
    /// Encode an already structurally checked PUBLIC native transaction record.
    /// This does not authenticate its sender metadata or approve a native send.
    pub fn native_record(record: &SavedNativeTransaction) -> Result<Self, Error> {
        Self::encode(&record.encode()?)
    }
    fn encode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > ark30_codec::MAX_INPUT {
            return Err(Error::Limit);
        }
        let mut encoder =
            zstd::stream::write::Encoder::new(Vec::new(), 10).map_err(|_| Error::Unavailable)?;
        encoder
            .window_log(WINDOW_LOG)
            .map_err(|_| Error::Unavailable)?;
        encoder
            .set_pledged_src_size(Some(bytes.len() as u64))
            .map_err(|_| Error::Unavailable)?;
        encoder
            .include_checksum(true)
            .map_err(|_| Error::Unavailable)?;
        encoder.write_all(bytes).map_err(|_| Error::Unavailable)?;
        let compressed = encoder.finish().map_err(|_| Error::Unavailable)?;
        if compressed.len() > MAX_COMPRESSED {
            return Err(Error::Limit);
        }
        let encoded = format!("{PREFIX}{}", STANDARD.encode(compressed));
        let mut chunks = vec![];
        // ASCII content + JSON syntax + at most three index digits is <=1024.
        for (order, content) in encoded.as_bytes().chunks(990).enumerate() {
            if order >= HCS1_MAX_CHUNKS {
                return Err(Error::Limit);
            }
            let content = std::str::from_utf8(content).map_err(|_| Error::InvalidObservation)?;
            let message = serde_json::to_vec(&serde_json::json!({"o": order, "c": content}))
                .map_err(|_| Error::InvalidObservation)?;
            if message.len() > ark30_chain::MAX_RECEIPT {
                return Err(Error::Limit);
            }
            chunks.push(message);
        }
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        Ok(Self {
            memo: format!("{}:zstd:base64", hex(&digest)),
            chunks,
            hash: ark30_crypto::hash_parts(&[bytes]),
            size: bytes.len(),
        })
    }
    /// SHA-256 of the original file, zstd and base64 in the standard topic memo.
    pub fn memo(&self) -> &str {
        &self.memo
    }
    /// Exact JSON native message bodies; each fits in a single <=1024-byte HCS message.
    pub fn messages(&self) -> &[Vec<u8>] {
        &self.chunks
    }
    /// SHA3-512 of original complete canonical public bytes, before compression.
    pub fn hash(&self) -> &[u8; 64] {
        &self.hash
    }
    /// Original bytes, retained separately from compressed/network size accounting.
    pub fn original_size(&self) -> usize {
        self.size
    }
    /// Select an already real object topic. Location alone grants no proof of
    /// publication; a reader checks topic policy, file hashes and exact size.
    pub fn reference(&self, topic: NumericAccountId) -> Hcs1Reference {
        Hcs1Reference {
            topic,
            hash: self.hash,
            size: self.size,
        }
    }
}
/// Public retrieval pin. This is not ArtifactReference or ARK authorization;
/// caller-selected hash/topic/size must originate from its publication/index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hcs1Reference {
    topic: NumericAccountId,
    hash: [u8; 64],
    size: usize,
}
impl Hcs1Reference {
    /// Decode explicit public location/hash/size without learning Root trust.
    pub fn new(topic: NumericAccountId, hash: [u8; 64], size: usize) -> Result<Self, Error> {
        if size == 0 || size > ark30_codec::MAX_INPUT {
            return Err(Error::Limit);
        }
        Ok(Self { topic, hash, size })
    }
    /// Real independently selected overflow topic.
    pub fn topic(&self) -> NumericAccountId {
        self.topic
    }
    /// Original complete-file SHA3-512 retrieval pin.
    pub fn hash(&self) -> &[u8; 64] {
        &self.hash
    }
    /// Exact expected decompressed length.
    pub fn original_size(&self) -> usize {
        self.size
    }
    /// Standard HCS-1 locator; no endpoint or filesystem path can be imported.
    pub fn locator(&self) -> String {
        format!("hcs://1/{}", self.topic)
    }
}
fn memo_hash(memo: &str) -> Result<[u8; 32], Error> {
    let hash = memo
        .strip_suffix(":zstd:base64")
        .ok_or(Error::InvalidObservation)?;
    decode_hex(hash, 32)?
        .try_into()
        .map_err(|_| Error::InvalidObservation)
}
fn decode_hex(text: &str, length: usize) -> Result<Vec<u8>, Error> {
    if text.len() != length * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::InvalidObservation);
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let part = std::str::from_utf8(pair).map_err(|_| Error::InvalidObservation)?;
            u8::from_str_radix(part, 16).map_err(|_| Error::InvalidObservation)
        })
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Validate actual mirror topic ID, file memo, submit key and absent admin key.
/// HCS-1 topic policy is PUBLIC metadata, never native consensus/ARK Root proof.
/// Simple Ed25519/ECDSA keys and their exact protobuf encodings are supported.
pub fn validate_hcs1_topic(bytes: &[u8], reference: &Hcs1Reference) -> Result<String, Error> {
    let memo = public_topic_memo(bytes, reference.topic)?;
    memo_hash(&memo)?;
    Ok(memo)
}
pub(crate) fn public_topic_memo(bytes: &[u8], topic: NumericAccountId) -> Result<String, Error> {
    let value = crate::mirror_json::strict_json(bytes)?;
    if crate::mirror_json::text(&value, "topic_id")? != topic.to_string()
        || value.get("deleted").and_then(serde_json::Value::as_bool) != Some(false)
        || value.get("admin_key").is_none_or(|key| !key.is_null())
    {
        return Err(Error::BindingMismatch);
    }
    let memo = crate::mirror_json::text(&value, "memo")?;
    let key = value
        .get("submit_key")
        .filter(|key| key.is_object())
        .ok_or(Error::InvalidObservation)?;
    let kind = crate::mirror_json::text(key, "_type")?;
    let text = crate::mirror_json::text(key, "key")?;
    match kind {
        "ED25519" => {
            decode_hex(text, 32)?;
        }
        "ECDSA_SECP256K1" => {
            let key = decode_hex(text, 33)?;
            if !matches!(key[0], 2 | 3) {
                return Err(Error::InvalidObservation);
            }
        }
        "ProtobufEncoded" => {
            use prost::Message;
            if text.len() > 128 {
                return Err(Error::Limit);
            }
            let bytes = decode_hex(text, text.len() / 2)?;
            let key = hiero_sdk_proto::services::Key::decode(bytes.as_slice())
                .map_err(|_| Error::InvalidObservation)?;
            if key.encode_to_vec() != bytes {
                return Err(Error::InvalidObservation);
            }
            match key.key {
                Some(hiero_sdk_proto::services::key::Key::Ed25519(key)) if key.len() == 32 => {}
                Some(hiero_sdk_proto::services::key::Key::EcdsaSecp256k1(key))
                    if key.len() == 33 && matches!(key[0], 2 | 3) => {}
                _ => return Err(Error::InvalidObservation),
            }
        }
        _ => return Err(Error::InvalidObservation),
    }
    Ok(memo.into())
}
/// Reassemble bounded HCS-1 JSON chunks, allowing reordered/identical repeated
/// indices but rejecting gaps/conflicts. Enforces canonical base64, one complete
/// zstd frame, a <=256 KiB window/output, memo SHA-256 and original SHA3-512/size.
/// Returned bytes are untrusted public data, not authorization/consensus proof.
pub fn decode_hcs1(
    memo: &str,
    messages: &[Vec<u8>],
    reference: &Hcs1Reference,
) -> Result<Vec<u8>, Error> {
    decode_parts(memo, messages, &reference.hash, reference.size)
}
pub(crate) fn decode_parts(
    memo: &str,
    messages: &[Vec<u8>],
    hash: &[u8; 64],
    size: usize,
) -> Result<Vec<u8>, Error> {
    if size == 0 || size > ark30_codec::MAX_INPUT {
        return Err(Error::Limit);
    }
    let expected_sha256 = memo_hash(memo)?;
    if messages.is_empty() || messages.len() > HCS1_MAX_MESSAGES {
        return Err(Error::Limit);
    }
    let mut chunks: BTreeMap<usize, String> = BTreeMap::new();
    let mut total = 0usize;
    for bytes in messages {
        if bytes.len() > ark30_chain::MAX_RECEIPT {
            return Err(Error::Limit);
        }
        let value = crate::mirror_json::strict_json(bytes)?;
        let object = value
            .as_object()
            .filter(|object| object.len() == 2)
            .ok_or(Error::InvalidObservation)?;
        let order = object
            .get("o")
            .and_then(serde_json::Value::as_u64)
            .filter(|order| *order < HCS1_MAX_CHUNKS as u64)
            .ok_or(Error::InvalidObservation)? as usize;
        let content = object
            .get("c")
            .and_then(serde_json::Value::as_str)
            .filter(|content| !content.is_empty() && content.is_ascii())
            .ok_or(Error::InvalidObservation)?;
        if let Some(prior) = chunks.get(&order) {
            if prior != content {
                return Err(Error::BindingMismatch);
            }
        } else {
            total = total.checked_add(content.len()).ok_or(Error::Limit)?;
            if total > MAX_ENCODED {
                return Err(Error::Limit);
            }
            chunks.insert(order, content.into());
        }
    }
    let mut encoded = String::with_capacity(total);
    for (expected, (order, content)) in chunks.into_iter().enumerate() {
        if order != expected {
            return Err(Error::Unavailable);
        }
        encoded.push_str(&content);
    }
    let encoded = encoded
        .strip_prefix(PREFIX)
        .ok_or(Error::InvalidObservation)?;
    let compressed = crate::mirror_json::decode_base64(encoded, MAX_COMPRESSED)?;
    // Reject skippable/legacy frames before a decoder can conceal extra content.
    if !compressed.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Err(Error::InvalidObservation);
    }
    let mut decoder = zstd::stream::read::Decoder::with_buffer(Cursor::new(compressed.as_slice()))
        .map_err(|_| Error::InvalidObservation)?
        .single_frame();
    decoder
        .window_log_max(WINDOW_LOG)
        .map_err(|_| Error::InvalidObservation)?;
    let mut bytes = Vec::new();
    (&mut decoder)
        .take(size as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::InvalidObservation)?;
    if bytes.len() != size {
        return Err(Error::BindingMismatch);
    }
    if decoder.finish().position() != compressed.len() as u64 {
        return Err(Error::InvalidObservation);
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if digest != expected_sha256 || &ark30_crypto::hash_parts(&[&bytes]) != hash {
        return Err(Error::BindingMismatch);
    }
    Ok(bytes)
}
/// Read-only HCS-1 mirror retrieval with one admitted object/two HTTP requests,
/// sixteen pages/1024 records/8 MiB aggregate JSON, bounded workers and deadlines.
/// Constructors never access a native key, wallet or Root genesis.
pub struct Hcs1Reader {
    config: NetworkConfig,
    mirror: MirrorClient,
    workers: BlockingPool,
    admission: Arc<tokio::sync::Semaphore>,
}
impl Hcs1Reader {
    /// Select explicit mirror settings and caller-owned worker admission.
    pub fn new(config: NetworkConfig, workers: BlockingPool) -> Result<Self, Error> {
        Ok(Self {
            mirror: MirrorClient::for_network(config.clone())?,
            config,
            workers,
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    /// Retrieve exactly pinned public bytes. Missing pages, gaps, unsupported
    /// native chunks and conflicting HCS-1 indices return no partial file.
    pub async fn read(&self, reference: &Hcs1Reference) -> Result<Vec<u8>, Error> {
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        tokio::runtime::Handle::try_current().map_err(|_| Error::Unavailable)?;
        tokio::time::timeout(self.config.timeout, self.read_inner(reference))
            .await
            .map_err(|_| Error::Unavailable)?
    }
    async fn read_inner(&self, reference: &Hcs1Reference) -> Result<Vec<u8>, Error> {
        let config = self.config.clone().with_topic(reference.topic)?;
        let mirror = self.mirror.with_topic(reference.topic);
        let details = observed(mirror.topic_details().await?)?;
        let mut total = details.len();
        let reference = reference.clone();
        let copy = reference.clone();
        let memo = self
            .workers
            .run(move || Ok(validate_hcs1_topic(&details, &copy)))
            .await
            .map_err(|_| Error::Unavailable)??;
        let mut next = None;
        let mut messages = vec![];
        let mut sequence = 0u64;
        let mut prior_time = None;
        for _ in 0..16 {
            let bytes = observed(mirror.topic_page(next.as_deref()).await?)?;
            total = total.checked_add(bytes.len()).ok_or(Error::Limit)?;
            if total > 8 * 1024 * 1024 {
                return Err(Error::Limit);
            }
            let config = config.clone();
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
                if message.sequence != sequence || prior_time.is_some_and(|prior| time <= prior) {
                    return Err(Error::InvalidObservation);
                }
                if message.chunked
                    || message.payload.len() > ark30_chain::MAX_RECEIPT
                    || messages.len() == HCS1_MAX_MESSAGES
                {
                    return Err(Error::Limit);
                }
                prior_time = Some(time);
                messages.push(message.payload);
            }
            next = page.next;
            if next.is_none() {
                return self
                    .workers
                    .run(move || Ok(decode_hcs1(&memo, &messages, &reference)))
                    .await
                    .map_err(|_| Error::Unavailable)?;
            }
        }
        Err(Error::Limit)
    }
    /// Retrieve and check canonical complete artifact/receipt links. Signatures,
    /// freshness and Root trust still belong to the pure verifier/replay caller.
    pub async fn authorization(
        &self,
        reference: &Hcs1Reference,
        receipt: &ArkReceiptV1,
    ) -> Result<AuthorizationArtifact, Error> {
        let bytes = self.read(reference).await?;
        let receipt = receipt.clone();
        self.workers
            .run(move || {
                let result: Result<_, Error> = (|| {
                    let artifact = AuthorizationArtifact::decode(&bytes)?;
                    artifact.validate_links()?;
                    if artifact.encode()? != bytes || artifact.receipt() != &receipt {
                        return Err(Error::BindingMismatch);
                    }
                    Ok(artifact)
                })();
                Ok(result)
            })
            .await
            .map_err(|_| Error::Unavailable)?
    }
    /// Populate only a structurally checked immutable public cache. This grants
    /// no signing/send/Root capability; CanonicalReplay still verifies everything.
    pub async fn cache_authorization(
        &self,
        reference: &Hcs1Reference,
        receipt: &ArkReceiptV1,
        store: Arc<LocalArtifactStore>,
    ) -> Result<(), Error> {
        let bytes = self.read(reference).await?;
        let receipt = receipt.clone();
        self.workers
            .run(move || Ok(store.import_receipt_artifact(&receipt, &bytes)))
            .await
            .map_err(|_| Error::Unavailable)?
            .map_err(Error::from)
    }
}
fn observed(response: MirrorResponse) -> Result<Vec<u8>, Error> {
    match response {
        MirrorResponse::Found(bytes) => Ok(bytes),
        MirrorResponse::NotObserved => Err(Error::Unavailable),
    }
}
