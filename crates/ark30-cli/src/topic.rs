use crate::{Error, NetworkServices, files, output};
use ark30_client::{BlockingPool, Clock};
use ark30_hedera::{
    NetworkConfig, PreparedTopicCreation, SavedTopicCreation, TopicCreationInspection,
    TopicCreationObservation, TopicCreationStore, TopicProvisioner, query_topic_creation,
};
use serde_json::{Value, json};
use std::{future::Future, pin::Pin, sync::Arc};

/// Owned complete native setup review. Its private generated body and service
/// binding cannot be cloned, serialized or substituted with public JSON.
///
/// ```compile_fail
/// use ark30_cli::TopicCreationReview;
/// let forged = TopicCreationReview {
///     view: serde_json::json!({"approval_required": false}),
///     owner: [0; 64],
///     prepared: None,
/// };
/// ```
pub struct TopicCreationReview {
    pub(crate) view: Value,
    pub(crate) owner: [u8; 64],
    pub(crate) prepared: Option<TopicCreationPreparation>,
}
pub(crate) enum TopicCreationPreparation {
    Authorization(PreparedTopicCreation),
    Catalogue(ark30_hedera::PreparedCatalogueCreation),
}
impl TopicCreationReview {
    /// Public exact native semantics/outcome; no signing key or raw signatures.
    pub fn view(&self) -> &Value {
        &self.view
    }
    /// True only when a remaining native send requires explicit approval.
    pub fn approval_required(&self) -> bool {
        self.prepared.is_some()
    }
}
/// Topic creation setup before Root trust/topic binding. Native authority and
/// immutable public journal are supplied explicitly; constructors perform no RPC.
pub struct TopicProvisioningInput {
    /// Validated network/payer/node/endpoint/fee settings with no fake topic.
    pub config: NetworkConfig,
    /// Optional explicitly supplied native authority; absent means query only.
    pub operator_key: Option<hiero_sdk::PrivateKey>,
    /// Original public creation journal, required before any native send.
    pub store: Arc<dyn TopicCreationStore>,
    /// Trusted application clock; native validity never generates replacement IDs.
    pub clock: Arc<dyn Clock>,
    /// Bounded public storage/native body/hash/JSON workers.
    pub workers: BlockingPool,
    /// Existing selected topic, checked against independently recovered creation.
    pub configured_topic: Option<ark30_chain::NumericAccountId>,
}
/// Separate native setup capability; no Root observer, wallet adapter or PQ
/// signing authority is implied by topic creation or configured-mirror metadata.
pub struct TopicProvisioningServices {
    config: NetworkConfig,
    native: Option<Arc<TopicProvisioner>>,
    store: Arc<dyn TopicCreationStore>,
    clock: Arc<dyn Clock>,
    workers: BlockingPool,
    owner: [u8; 64],
    configured_topic: Option<ark30_chain::NumericAccountId>,
}
impl TopicProvisioningServices {
    /// Adopt explicit setup authority/public journal without credential discovery,
    /// trusting Root data or creating a topic in construction.
    pub fn new(input: TopicProvisioningInput) -> Result<Self, Error> {
        Ok(Self {
            native: input
                .operator_key
                .map(|key| Arc::new(TopicProvisioner::new(input.config.clone(), key))),
            config: input.config,
            store: input.store,
            clock: input.clock,
            workers: input.workers,
            owner: ark30_crypto::random_array().map_err(|_| Error::Worker)?,
            configured_topic: input.configured_topic,
        })
    }
    async fn saved(&self) -> Result<Option<SavedTopicCreation>, Error> {
        let store = self.store.clone();
        let config = self.config.clone();
        self.workers
            .run(move || Ok(store.load(&config)))
            .await?
            .map_err(crate::hedera::network_error)
    }
    async fn observed(
        &self,
        saved: SavedTopicCreation,
    ) -> Result<Option<TopicCreationObservation>, Error> {
        query_topic_creation(&self.config, saved, &self.workers)
            .await
            .map_err(crate::hedera::network_error)
    }
    fn outcome(
        &self,
        mut view: Value,
        observed: Option<TopicCreationObservation>,
    ) -> Result<Value, Error> {
        view["approval_required"] = json!(false);
        view["evidence_kind"] = json!("configured-mirror-observation");
        if let Some(observed) = observed {
            if self
                .configured_topic
                .is_some_and(|topic| observed.topic != Some(topic))
            {
                return Err(Error::InvalidInput);
            }
            view["outcome"] = json!(match observed.status {
                ark30_chain::ExecutionStatus::Succeeded => "created",
                ark30_chain::ExecutionStatus::Failed(_) => "native-failed",
            });
            view["topic_id"] = json!(observed.topic.map(|topic| topic.to_string()));
            view["native_status"] = json!(match observed.status {
                ark30_chain::ExecutionStatus::Succeeded => "SUCCESS".into(),
                ark30_chain::ExecutionStatus::Failed(code) => code,
            });
            view["fee_tinybars"] = json!(observed.fee_tinybars);
            view["consensus_time"] = json!({"seconds":observed.consensus_time.seconds,"nanos":observed.consensus_time.nanos});
            view["creation_verified_from_configured_mirror"] = json!(true);
        } else {
            view["outcome"] = json!("reconciliation-required");
            view["topic_id"] = Value::Null;
            view["creation_verified_from_configured_mirror"] = json!(false);
        }
        Ok(view)
    }
    fn view(
        &self,
        plan: &ark30_hedera::TopicCreationPlan,
        intent: &TopicCreationInspection,
    ) -> Value {
        json!({"operation":"native-topic-create","network":plan.network().namespace(),"creation_transaction_id":plan.transaction_id(),
            "payer":intent.payer.to_string(),"node":intent.node.to_string(),"maximum_creation_fee_tinybars":intent.maximum_fee_tinybars,
            "topic_memo":intent.topic_memo,"admin_key_present":intent.admin_key_present,
            "submit_key_public_hex":output::hex(&intent.submit_key),"submit_algorithm":intent.submit_algorithm,
            "auto_renew_account":intent.payer.to_string(),"auto_renew_period_seconds":intent.auto_renew_period_seconds,
            "renewal_authority":"configured native payer; future renewal fees are separate from the creation fee ceiling",
            "consensus_endpoint":self.config.consensus_endpoint(),"mirror_origin":self.config.mirror_origin(),
            "native_network_authority":"configured Hedera operator","ark_enforcement_scope":"native topic setup; no ARK authorization",
            "root_trust_established":false,"ark_state_rotated":false,"approval_required":true,
            "native_valid_duration_seconds":120})
    }
}
impl NetworkServices for TopicProvisioningServices {
    fn evidence_kind(&self) -> &'static str {
        "configured-mirror-observation"
    }
    fn operator_key_supplied(&self) -> Option<bool> {
        Some(self.native.is_some())
    }
    fn topic_creation_review<'a>(
        &'a self,
        network: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<TopicCreationReview, Error>> + Send + 'a>> {
        Box::pin(async move {
            if network != self.config.network().namespace() {
                return Err(Error::InvalidInput);
            }
            let saved = self.saved().await?;
            let now = self.clock.now()?;
            if let Some(saved) = saved {
                let for_inspection = saved.clone();
                let intent = self
                    .workers
                    .run(move || Ok(for_inspection.inspect()))
                    .await?
                    .map_err(crate::hedera::network_error)?;
                let view = self.view(saved.plan(), &intent);
                if let Some(observed) = self.observed(saved.clone()).await? {
                    return Ok(TopicCreationReview {
                        view: self.outcome(view, Some(observed))?,
                        owner: self.owner,
                        prepared: None,
                    });
                }
                if self.configured_topic.is_some() {
                    return Ok(TopicCreationReview {
                        view: self.outcome(view, None)?,
                        owner: self.owner,
                        prepared: None,
                    });
                }
                let Some(native) = self.native.clone() else {
                    return Ok(TopicCreationReview {
                        view: self.outcome(view, None)?,
                        owner: self.owner,
                        prepared: None,
                    });
                };
                let plan = saved.plan().clone();
                let result = self
                    .workers
                    .run(move || Ok(native.build(&plan, now)))
                    .await?;
                let prepared = match result {
                    Ok(prepared) => prepared,
                    Err(ark30_hedera::Error::Chain(ark30_chain::Error::InvalidConsensusTime)) => {
                        let mut view = self.outcome(view, None)?;
                        view["native_plan_expired_or_not_yet_valid"] = json!(true);
                        return Ok(TopicCreationReview {
                            view,
                            owner: self.owner,
                            prepared: None,
                        });
                    }
                    Err(error) => return Err(crate::hedera::network_error(error)),
                };
                if prepared.bytes() != saved.bytes()
                    || prepared.native_hash() != saved.native_hash()
                {
                    return Err(Error::InvalidInput);
                }
                return Ok(TopicCreationReview {
                    view,
                    owner: self.owner,
                    prepared: Some(TopicCreationPreparation::Authorization(prepared)),
                });
            }
            if self.configured_topic.is_some() {
                return Err(Error::AlreadyExists);
            }
            let native = self.native.clone().ok_or(Error::Prerequisite)?;
            let (prepared, intent) = self
                .workers
                .run(move || {
                    let result: Result<_, ark30_hedera::Error> = (|| {
                        let prepared = native.build(&native.prepare(now)?, now)?;
                        let intent = prepared.inspect()?;
                        Ok((prepared, intent))
                    })();
                    Ok(result)
                })
                .await?
                .map_err(crate::hedera::network_error)?;
            let view = self.view(prepared.plan(), &intent);
            Ok(TopicCreationReview {
                view,
                owner: self.owner,
                prepared: Some(TopicCreationPreparation::Authorization(prepared)),
            })
        })
    }
    fn create_topic<'a>(
        &'a self,
        review: TopicCreationReview,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>> {
        Box::pin(async move {
            if review.owner != self.owner {
                return Err(Error::InvalidInput);
            }
            let Some(prepared) = review.prepared else {
                return Ok(review.view);
            };
            let TopicCreationPreparation::Authorization(prepared) = prepared else {
                return Err(Error::InvalidInput);
            };
            let native = self.native.clone().ok_or(Error::Prerequisite)?;
            native
                .submit(
                    prepared,
                    self.store.clone(),
                    &self.workers,
                    self.clock.now()?,
                )
                .await
                .map_err(crate::hedera::network_error)?;
            let saved = self.saved().await?.ok_or(Error::Prerequisite)?;
            self.outcome(review.view, self.observed(saved).await?)
        })
    }
}

pub(crate) async fn load(
    cli: &crate::Cli,
    workers: BlockingPool,
) -> Result<Arc<dyn NetworkServices>, Error> {
    if cli.observer_root_policy.is_some() || cli.observer_root_genesis.is_some() {
        return Err(Error::Arguments);
    }
    let data = cli.data_dir.clone();
    let consensus = cli.consensus_endpoint.clone();
    let mirror = cli.mirror_endpoint.clone();
    let node = cli.node.clone();
    let allow_mainnet = cli.allow_mainnet;
    let configured = workers
        .run(move || {
            let configured: Result<_, Error> = (|| {
                let public =
                    files::ChainConfig::decode(&files::read(&data.join("chain.cbor"), 4096)?)?;
                let network = match public.network.as_str() {
                    "hedera:local" => ark30_hedera::Network::Local,
                    "hedera:testnet" => ark30_hedera::Network::Testnet,
                    "hedera:mainnet" => ark30_hedera::Network::Mainnet,
                    _ => return Err(Error::InvalidInput),
                };
                let mut input = ark30_hedera::NetworkConfigInput::local(
                    public.operator.ok_or(Error::Prerequisite)?,
                );
                input.network = network;
                input.maximum_fee = public.fee;
                input.allow_mainnet = allow_mainnet;
                if network != ark30_hedera::Network::Local
                    && (consensus.is_none() || mirror.is_none() || node.is_none())
                {
                    return Err(Error::Prerequisite);
                }
                if let Some(endpoint) = consensus {
                    input.consensus_endpoint = endpoint;
                }
                if let Some(endpoint) = mirror {
                    input.mirror_endpoint = endpoint;
                }
                if let Some(node) = node {
                    input.node = node.parse()?;
                }
                let config = NetworkConfig::new(input).map_err(crate::hedera::network_error)?;
                files::make_dir(&data.join("topic-provisioning"))?;
                let store = Arc::new(
                    ark30_hedera::LocalTopicCreationStore::open(data.join("topic-provisioning"))
                        .map_err(crate::hedera::network_error)?,
                ) as Arc<dyn TopicCreationStore>;
                let configured_topic = public.topic.map(|topic| topic.parse()).transpose()?;
                if configured_topic.is_some()
                    && store
                        .load(&config)
                        .map_err(crate::hedera::network_error)?
                        .is_none()
                {
                    return Err(Error::AlreadyExists);
                }
                Ok((config, store, configured_topic))
            })();
            Ok(configured)
        })
        .await??;
    let operator_requested = cli.operator_key_stdin;
    let construction_workers = workers.clone();
    workers
        .run(move || {
            let constructed: Result<_, Error> = (|| {
                let key = if operator_requested {
                    let line =
                        crate::input::read_line_bounded(&mut std::io::stdin().lock(), 256, true)?;
                    Some(crate::hedera::decode_operator_key(&line)?)
                } else {
                    None
                };
                TopicProvisioningServices::new(TopicProvisioningInput {
                    config: configured.0,
                    store: configured.1,
                    configured_topic: configured.2,
                    operator_key: key,
                    clock: Arc::new(ark30_client::SystemClock),
                    workers: construction_workers,
                })
            })();
            Ok(constructed.map(|service| Arc::new(service) as Arc<dyn NetworkServices>))
        })
        .await?
}
