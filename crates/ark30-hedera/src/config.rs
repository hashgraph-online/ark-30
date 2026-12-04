use crate::Error;
use ark30_chain::{ChainScope, NumericAccountId, Tinybars};
use reqwest::Url;
use std::{net::IpAddr, time::Duration};

/// Explicit network selection, independent of artifact claims.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Network {
    /// Owned developer network; default and loopback endpoints only.
    #[default]
    Local,
    /// Public development network, with explicitly configured endpoints.
    Testnet,
    /// Requires compilation feature AND deliberate runtime permission.
    Mainnet,
}
impl Network {
    /// Exact ARK envelope namespace.
    pub fn namespace(self) -> &'static str {
        match self {
            Self::Local => "hedera:local",
            Self::Testnet => "hedera:testnet",
            Self::Mainnet => "hedera:mainnet",
        }
    }
}
/// Caller-selected public configuration. Native signing keys are supplied
/// separately; this type never reads environment, files or credential stores.
pub struct ConfigInput {
    /// Selected native/ARK network.
    pub network: Network,
    /// Numeric configured HCS topic.
    pub topic: NumericAccountId,
    /// Numeric native payer/source, independent of ARK wallet keys.
    pub operator: NumericAccountId,
    /// Exactly one selected consensus node; no implicit node regeneration.
    pub node: NumericAccountId,
    /// SDK host:port, no scheme/path/user information.
    pub consensus_endpoint: String,
    /// Independent mirror origin; local HTTP requires literal loopback IP.
    pub mirror_endpoint: String,
    /// Positive HCS fee and native signed-fee ceiling in tinybars.
    pub maximum_fee: Tinybars,
    /// Deliberate mainnet runtime permission, default false for local constructor.
    pub allow_mainnet: bool,
    /// Finite per-RPC duration, 1–120 seconds.
    pub timeout: Duration,
}
impl ConfigInput {
    /// Public local defaults; no process/network/account is provisioned.
    pub fn local(topic: NumericAccountId, operator: NumericAccountId) -> Self {
        Self {
            network: Network::Local,
            topic,
            operator,
            node: NumericAccountId::new(0, 0, 3).expect("constant"),
            consensus_endpoint: "127.0.0.1:50211".into(),
            mirror_endpoint: "http://127.0.0.1:5551".into(),
            maximum_fee: Tinybars::new(100_000_000).expect("constant"),
            allow_mainnet: false,
            timeout: Duration::from_secs(20),
        }
    }
}
/// Public connection settings before an HCS topic or Root genesis exists.
/// Native signing keys are supplied
/// separately; this type never reads environment, files or credential stores.
pub struct NetworkConfigInput {
    /// Selected native/ARK network.
    pub network: Network,
    /// Numeric native payer/source, independent of ARK wallet keys.
    pub operator: NumericAccountId,
    /// Exactly one selected consensus node; no implicit node regeneration.
    pub node: NumericAccountId,
    /// SDK host:port, no scheme/path/user information.
    pub consensus_endpoint: String,
    /// Independent mirror origin; local HTTP requires literal loopback IP.
    pub mirror_endpoint: String,
    /// Positive HCS fee and native signed-fee ceiling in tinybars.
    pub maximum_fee: Tinybars,
    /// Deliberate mainnet runtime permission, default false for local constructor.
    pub allow_mainnet: bool,
    /// Finite per-RPC duration, 1–120 seconds.
    pub timeout: Duration,
}
impl NetworkConfigInput {
    /// Public local defaults; no process/network/account is provisioned.
    pub fn local(operator: NumericAccountId) -> Self {
        Self {
            network: Network::Local,
            operator,
            node: NumericAccountId::new(0, 0, 3).expect("constant"),
            consensus_endpoint: "127.0.0.1:50211".into(),
            mirror_endpoint: "http://127.0.0.1:5551".into(),
            maximum_fee: Tinybars::new(100_000_000).expect("constant"),
            allow_mainnet: false,
            timeout: Duration::from_secs(20),
        }
    }
}
/// Validated native connection before topic creation. No constructor discovers
/// credentials, contacts an endpoint, or establishes Root trust.
#[derive(Clone)]
pub struct NetworkConfig {
    pub(crate) network: Network,
    pub(crate) operator: NumericAccountId,
    pub(crate) node: NumericAccountId,
    pub(crate) consensus_endpoint: String,
    pub(crate) mirror: Url,
    pub(crate) maximum_fee: Tinybars,
    pub(crate) timeout: Duration,
}
impl NetworkConfig {
    /// Validate bounds, schemes, literal local addresses and both mainnet gates.
    pub fn new(input: NetworkConfigInput) -> Result<Self, Error> {
        if input.network == Network::Mainnet && (!cfg!(feature = "mainnet") || !input.allow_mainnet)
            || input.timeout < Duration::from_secs(1)
            || input.timeout > Duration::from_secs(120)
            || input.consensus_endpoint.is_empty()
            || input.consensus_endpoint.len() > 256
            || input.mirror_endpoint.len() > 512
            || input
                .consensus_endpoint
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            || input
                .mirror_endpoint
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Error::Configuration);
        }
        let consensus = Url::parse(&format!("http://{}/", input.consensus_endpoint))
            .map_err(|_| Error::Configuration)?;
        let mirror = Url::parse(&input.mirror_endpoint).map_err(|_| Error::Configuration)?;
        if input
            .consensus_endpoint
            .contains(['/', '@', '?', '#', '\\'])
            || consensus.port().is_none()
            || consensus.host_str().is_none()
            || !mirror.username().is_empty()
            || mirror.password().is_some()
            || mirror.query().is_some()
            || mirror.fragment().is_some()
            || mirror.path() != "/"
            || mirror.host_str().is_none()
        {
            return Err(Error::Configuration);
        }
        if input.network == Network::Local {
            if !loopback(&consensus)
                || !loopback(&mirror)
                || !matches!(mirror.scheme(), "http" | "https")
            {
                return Err(Error::Configuration);
            }
        } else if mirror.scheme() != "https" {
            return Err(Error::Configuration);
        }
        Ok(Self {
            network: input.network,
            operator: input.operator,
            node: input.node,
            consensus_endpoint: input.consensus_endpoint,
            mirror,
            maximum_fee: input.maximum_fee,
            timeout: input.timeout,
        })
    }
    /// Bind a caller-selected real topic after explicit provisioning/selection.
    /// This creates scope only; it cannot establish Root policy or genesis trust.
    pub fn with_topic(self, topic: NumericAccountId) -> Result<HederaConfig, Error> {
        Ok(HederaConfig {
            scope: ChainScope::new(self.network.namespace(), &topic.to_string())?,
            topic,
            network: self.network,
            operator: self.operator,
            node: self.node,
            consensus_endpoint: self.consensus_endpoint,
            maximum_fee: self.maximum_fee,
            timeout: self.timeout,
            mirror: self.mirror,
        })
    }
    /// Explicit selected network, never inferred from a response.
    pub fn network(&self) -> Network {
        self.network
    }
    /// Explicit SDK node address; no environment discovery.
    pub fn consensus_endpoint(&self) -> &str {
        &self.consensus_endpoint
    }
    /// Finite configured per-request deadline.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
    /// Numeric conventional native payer/source.
    pub fn operator(&self) -> NumericAccountId {
        self.operator
    }
    /// Explicit numeric consensus node used in every original native body.
    pub fn node(&self) -> NumericAccountId {
        self.node
    }
    /// Configured HCS/native fee ceiling.
    pub fn maximum_fee(&self) -> Tinybars {
        self.maximum_fee
    }
    /// Selected independent mirror origin, with no user credentials/query.
    pub fn mirror_origin(&self) -> &str {
        self.mirror.as_str()
    }
}
/// Validated immutable configuration. Endpoint namespace is an explicit trust
/// choice; a configured mirror is not a portable cryptographic consensus proof.
#[derive(Clone)]
pub struct HederaConfig {
    pub(crate) network: Network,
    pub(crate) scope: ChainScope,
    pub(crate) topic: NumericAccountId,
    pub(crate) operator: NumericAccountId,
    pub(crate) node: NumericAccountId,
    pub(crate) consensus_endpoint: String,
    pub(crate) mirror: Url,
    pub(crate) maximum_fee: Tinybars,
    pub(crate) timeout: Duration,
}
impl HederaConfig {
    /// Validate shared native connection settings, then bind the selected topic.
    pub fn new(input: ConfigInput) -> Result<Self, Error> {
        let topic = input.topic;
        NetworkConfig::new(NetworkConfigInput {
            network: input.network,
            operator: input.operator,
            node: input.node,
            consensus_endpoint: input.consensus_endpoint,
            maximum_fee: input.maximum_fee,
            timeout: input.timeout,
            mirror_endpoint: input.mirror_endpoint,
            allow_mainnet: input.allow_mainnet,
        })?
        .with_topic(topic)
    }
    /// Exact validated native connection without inventing a topic or Root pin.
    pub fn connection(&self) -> NetworkConfig {
        NetworkConfig {
            network: self.network,
            operator: self.operator,
            node: self.node,
            consensus_endpoint: self.consensus_endpoint.clone(),
            mirror: self.mirror.clone(),
            maximum_fee: self.maximum_fee,
            timeout: self.timeout,
        }
    }
    /// Explicit immutable network/topic scope.
    pub fn scope(&self) -> &ChainScope {
        &self.scope
    }
    /// Explicit selected network, never inferred from a response.
    pub fn network(&self) -> Network {
        self.network
    }
    /// Explicit SDK node address; no environment discovery.
    pub fn consensus_endpoint(&self) -> &str {
        &self.consensus_endpoint
    }
    /// Finite configured per-request deadline.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
    /// Numeric conventional native payer/source.
    pub fn operator(&self) -> NumericAccountId {
        self.operator
    }
    /// Configured HCS/native fee ceiling.
    pub fn maximum_fee(&self) -> Tinybars {
        self.maximum_fee
    }
    /// Selected independent mirror origin, with no user credentials/query.
    pub fn mirror_origin(&self) -> &str {
        self.mirror.as_str()
    }
}
fn loopback(url: &Url) -> bool {
    url.host_str()
        .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback())
}
