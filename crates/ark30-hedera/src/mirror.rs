use crate::{Error, HederaConfig, NetworkConfig};
use hiero_sdk::TransactionId;
use reqwest::{Client, Url};

/// Hard response bound before JSON/base64 parsing; never read an unbounded body.
pub const MAX_MIRROR_RESPONSE: usize = 2 * 1024 * 1024;
/// Independently retrieved public bytes. A 404 means only not observed at this
/// endpoint now; it cannot authorize transaction replacement or state rollback.
pub enum MirrorResponse {
    /// Bounded JSON response from the explicitly selected origin.
    Found(Vec<u8>),
    /// Transient absence of an observation, with no nonexecution guarantee.
    NotObserved,
}
/// Independent bounded HTTP transport. Constructors perform no request, discover
/// no credentials/proxies, and disable redirects. Parsing/replay belongs on the
/// caller's bounded CPU workers, separately from this asynchronous transport.
#[derive(Clone)]
pub struct MirrorClient {
    config: NetworkConfig,
    topic: Option<ark30_chain::NumericAccountId>,
    client: Client,
    requests: std::sync::Arc<tokio::sync::Semaphore>,
}
impl MirrorClient {
    /// Adopt an already validated endpoint with finite connect/body deadlines.
    pub fn new(config: HederaConfig) -> Result<Self, Error> {
        let topic = config.topic;
        let mut client = Self::for_network(config.connection())?;
        client.topic = Some(topic);
        Ok(client)
    }
    /// Adopt a native connection before topic creation. Raw transaction lookup
    /// is available; topic pagination rejects until a real topic is configured.
    /// No topic/Root trust or native outcome proof is established by construction.
    pub fn for_network(config: NetworkConfig) -> Result<Self, Error> {
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .http1_only()
            .connect_timeout(config.timeout)
            .timeout(config.timeout)
            .build()
            .map_err(|_| Error::Configuration)?;
        Ok(Self {
            config,
            topic: None,
            client,
            requests: std::sync::Arc::new(tokio::sync::Semaphore::new(2)),
        })
    }
    /// Retrieve one ascending configured-topic page, with a strict safe next
    /// link. A caller must additionally enforce contiguous sequences/page bounds.
    pub async fn topic_page(&self, next: Option<&str>) -> Result<MirrorResponse, Error> {
        let topic = self.topic.ok_or(Error::Configuration)?;
        let path = format!("/api/v1/topics/{topic}/messages");
        let url = match next {
            None => {
                let mut url = self
                    .config
                    .mirror
                    .join(&path)
                    .map_err(|_| Error::Configuration)?;
                url.query_pairs_mut()
                    .append_pair("order", "asc")
                    .append_pair("limit", "100");
                url
            }
            Some(link) => self.page_url(link, &path)?,
        };
        self.get(url).await
    }
    /// Select a real public object topic while retaining this transport's
    /// endpoint/deadline/request admission bounds. This grants no Root trust.
    pub fn with_topic(&self, topic: ark30_chain::NumericAccountId) -> Self {
        let mut selected = self.clone();
        selected.topic = Some(topic);
        selected
    }
    /// Fetch selected-topic memo and key metadata before HCS-1 reconstruction.
    /// Caller validates the actual topic ID, submit/admin policy and file hash.
    pub async fn topic_details(&self) -> Result<MirrorResponse, Error> {
        let topic = self.topic.ok_or(Error::Configuration)?;
        let path = format!("/api/v1/topics/{topic}");
        self.get(
            self.config
                .mirror
                .join(&path)
                .map_err(|_| Error::Configuration)?,
        )
        .await
    }
    /// Retrieve one persisted canonical SDK ID. Scheduled/child/aliased IDs are
    /// unsupported; this endpoint never substitutes a newly generated identity.
    pub async fn transaction(&self, id: &str) -> Result<MirrorResponse, Error> {
        let id = canonical_id(id)?;
        let path = format!(
            "/api/v1/transactions/{}-{}-{:09}",
            id.account_id,
            id.valid_start.unix_timestamp(),
            id.valid_start.nanosecond()
        );
        self.get(
            self.config
                .mirror
                .join(&path)
                .map_err(|_| Error::Configuration)?,
        )
        .await
    }
    /// Resolve original native metadata at an exact topic consensus timestamp.
    /// Ordinary HCS messages do not contain the original transaction identity.
    pub async fn transactions_at(&self, timestamp: &str) -> Result<MirrorResponse, Error> {
        crate::parse_timestamp(timestamp)?;
        let mut url = self
            .config
            .mirror
            .join("/api/v1/transactions")
            .map_err(|_| Error::Configuration)?;
        url.query_pairs_mut()
            .append_pair("timestamp", &format!("eq:{timestamp}"))
            .append_pair("limit", "100")
            .append_pair("order", "asc");
        self.get(url).await
    }
    /// Retrieve exact topic payload at observed consensus time for native/HCS
    /// linkage. The decoder still checks topic, payer, time, bytes and sequence.
    pub async fn message_at(&self, timestamp: &str) -> Result<MirrorResponse, Error> {
        crate::parse_timestamp(timestamp)?;
        let path = format!("/api/v1/topics/messages/{timestamp}");
        self.get(
            self.config
                .mirror
                .join(&path)
                .map_err(|_| Error::Configuration)?,
        )
        .await
    }
    fn page_url(&self, link: &str, path: &str) -> Result<Url, Error> {
        if link.is_empty()
            || link.len() > 1024
            || !link.starts_with('/')
            || link.starts_with("//")
            || link.contains(['\\', '#', '@'])
            || link.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Error::InvalidObservation);
        }
        let url = self
            .config
            .mirror
            .join(link)
            .map_err(|_| Error::InvalidObservation)?;
        if url.origin() != self.config.mirror.origin()
            || url.path() != path
            || url.fragment().is_some()
        {
            return Err(Error::InvalidObservation);
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut ascending = false;
        for (key, value) in url.query_pairs() {
            if !seen.insert(key.to_string()) {
                return Err(Error::InvalidObservation);
            }
            match key.as_ref() {
                "order" if value == "asc" => ascending = true,
                "limit" if value == "100" => {}
                "sequencenumber"
                    if value.starts_with("gt:") && canonical_u64(&value[3..]).is_ok() => {}
                "sequencenumber"
                    if value.starts_with("gte:") && canonical_u64(&value[4..]).is_ok() => {}
                _ => return Err(Error::InvalidObservation),
            }
        }
        if !ascending {
            return Err(Error::InvalidObservation);
        }
        Ok(url)
    }
    async fn get(&self, url: Url) -> Result<MirrorResponse, Error> {
        let _permit = self
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let mut response = self
            .client
            .get(url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(MirrorResponse::NotObserved);
        }
        if response.status() != reqwest::StatusCode::OK {
            return Err(Error::Unavailable);
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_MIRROR_RESPONSE as u64)
        {
            return Err(Error::Limit);
        }
        let headers = response.headers();
        if headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .is_none_or(|h| h.split(';').next() != Some("application/json"))
            || headers
                .get(reqwest::header::CONTENT_ENCODING)
                .is_some_and(|h| h != "identity")
        {
            return Err(Error::InvalidObservation);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
            if chunk.len() > MAX_MIRROR_RESPONSE.saturating_sub(bytes.len()) {
                return Err(Error::Limit);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(MirrorResponse::Found(bytes))
    }
}
pub(crate) fn canonical_id(text: &str) -> Result<TransactionId, Error> {
    if text.is_empty() || text.len() > 256 {
        return Err(Error::BindingMismatch);
    }
    let (payer, start) = text.split_once('@').ok_or(Error::BindingMismatch)?;
    let payer = payer
        .parse::<ark30_chain::NumericAccountId>()
        .map_err(|_| Error::BindingMismatch)?;
    let (seconds, nanos) = start.split_once('.').ok_or(Error::BindingMismatch)?;
    let seconds = i64::try_from(canonical_u64(seconds)?).map_err(|_| Error::BindingMismatch)?;
    let nanos = u32::try_from(canonical_u64(nanos)?).map_err(|_| Error::BindingMismatch)?;
    if nanos >= 1_000_000_000 {
        return Err(Error::BindingMismatch);
    }
    let valid_start = time::OffsetDateTime::from_unix_timestamp(seconds)
        .and_then(|time| time.replace_nanosecond(nanos))
        .map_err(|_| Error::BindingMismatch)?;
    let id = TransactionId {
        account_id: crate::transactions::account(payer),
        valid_start,
        scheduled: false,
        nonce: None,
    };
    if id.to_string() != text {
        return Err(Error::BindingMismatch);
    }
    Ok(id)
}
pub(crate) fn canonical_u64(text: &str) -> Result<u64, Error> {
    if text.is_empty()
        || text.len() > 20
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::InvalidObservation);
    }
    text.parse().map_err(|_| Error::InvalidObservation)
}
