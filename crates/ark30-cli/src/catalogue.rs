use crate::{
    Error, NetworkServices, files, output,
    topic::{TopicCreationPreparation, TopicCreationReview},
};
use ark30_client::{BlockingPool, Clock};
use ark30_hedera::{
    CatalogueCreationStore, CatalogueProvisioner, NetworkConfig, SavedCatalogueCreation,
    TopicCreationInspection, TopicCreationObservation, query_catalogue_creation,
};
use serde_json::{Value, json};
use std::{future::Future, pin::Pin, sync::Arc};

/// Explicit native catalogue setup, independent of wallet/Root custody.
pub struct CatalogueProvisioningInput {
    /// Validated native connection before any secret input or RPC.
    pub config: NetworkConfig,
    /// Deliberately supplied conventional authority; None means query only.
    pub operator_key: Option<hiero_sdk::PrivateKey>,
    /// Original public catalogue journal, required before every native request.
    pub store: Arc<dyn CatalogueCreationStore>,
    /// Application clock; expired identities never become replacement requests.
    pub clock: Arc<dyn Clock>,
    /// Shared bounded native/JSON/storage workers.
    pub workers: BlockingPool,
    /// Existing configured actual catalogue; not an authorization or Root topic.
    pub configured_topic: Option<ark30_chain::NumericAccountId>,
}
/// Consumed instance-bound review and keyless original catalogue recovery.
pub struct CatalogueProvisioningServices {
    config: NetworkConfig,
    native: Option<Arc<CatalogueProvisioner>>,
    store: Arc<dyn CatalogueCreationStore>,
    clock: Arc<dyn Clock>,
    workers: BlockingPool,
    owner: [u8; 64],
    configured_topic: Option<ark30_chain::NumericAccountId>,
}
impl CatalogueProvisioningServices {
    /// Adopt only explicit authority/configuration; no discovery or RPC.
    pub fn new(input: CatalogueProvisioningInput) -> Result<Self, Error> {
        Ok(Self {
            native: input.operator_key.map(|key| {
                Arc::new(CatalogueProvisioner::new(
                    input.config.clone(),
                    key,
                    input.workers.clone(),
                ))
            }),
            config: input.config,
            store: input.store,
            clock: input.clock,
            workers: input.workers,
            owner: ark30_crypto::random_array().map_err(|_| Error::Worker)?,
            configured_topic: input.configured_topic,
        })
    }
    async fn saved(&self) -> Result<Option<SavedCatalogueCreation>, Error> {
        let store = self.store.clone();
        let config = self.config.clone();
        self.workers
            .run(move || Ok(store.load(&config)))
            .await?
            .map_err(crate::hedera::network_error)
    }
    async fn observed(
        &self,
        saved: SavedCatalogueCreation,
    ) -> Result<Option<TopicCreationObservation>, Error> {
        query_catalogue_creation(&self.config, saved, &self.workers)
            .await
            .map_err(crate::hedera::network_error)
    }
    fn view(
        &self,
        plan: &ark30_hedera::TopicCreationPlan,
        intent: &TopicCreationInspection,
    ) -> Value {
        json!({"operation":"native-public-catalogue-create","network":plan.network().namespace(),"creation_transaction_id":plan.transaction_id(),
            "payer":intent.payer.to_string(),"node":intent.node.to_string(),"maximum_creation_fee_tinybars":intent.maximum_fee_tinybars,
            "topic_memo":intent.topic_memo,"admin_key_present":intent.admin_key_present,
            "submit_key_public_hex":output::hex(&intent.submit_key),"submit_algorithm":intent.submit_algorithm,
            "auto_renew_account":intent.payer.to_string(),"auto_renew_period_seconds":intent.auto_renew_period_seconds,
            "renewal_authority":"configured native payer; future renewal fees are separate from the creation fee ceiling",
            "consensus_endpoint":self.config.consensus_endpoint(),"mirror_origin":self.config.mirror_origin(),
            "native_network_authority":"configured Hedera operator","ark_enforcement_scope":"native catalogue setup; no ARK authorization",
            "root_trust_established":false,"ark_state_rotated":false,"approval_required":true,"native_valid_duration_seconds":120})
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
}
impl NetworkServices for CatalogueProvisioningServices {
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
            let now = self.clock.now()?;
            if let Some(saved) = self.saved().await? {
                let inspected = saved.clone();
                let (intent, start) = self
                    .workers
                    .run(move || {
                        Ok((|| {
                            let intent =
                                inspected.inspect().map_err(crate::hedera::network_error)?;
                            let id = inspected
                                .plan()
                                .transaction_id()
                                .parse::<hiero_sdk::TransactionId>()
                                .map_err(|_| Error::InvalidInput)?;
                            Ok::<_, Error>((intent, id.valid_start.unix_timestamp()))
                        })())
                    })
                    .await??;
                let view = self.view(saved.plan(), &intent);
                if let Some(observed) = self.observed(saved).await? {
                    return Ok(TopicCreationReview {
                        view: self.outcome(view, Some(observed))?,
                        owner: self.owner,
                        prepared: None,
                    });
                }
                if self.native.is_none()
                    || self.configured_topic.is_some()
                    || i128::from(now) < i128::from(start)
                    || i128::from(now) > i128::from(start) + 120
                {
                    let mut view = self.outcome(view, None)?;
                    if i128::from(now) < i128::from(start)
                        || i128::from(now) > i128::from(start) + 120
                    {
                        view["native_plan_expired_or_not_yet_valid"] = json!(true);
                    }
                    return Ok(TopicCreationReview {
                        view,
                        owner: self.owner,
                        prepared: None,
                    });
                }
            } else if self.configured_topic.is_some() {
                return Err(Error::AlreadyExists);
            }
            let native = self.native.as_ref().ok_or(Error::Prerequisite)?;
            let prepared = native
                .prepare(self.store.clone(), now)
                .await
                .map_err(crate::hedera::network_error)?;
            let (prepared, intent) = self
                .workers
                .run(move || {
                    Ok((|| {
                        let intent = prepared.inspect().map_err(crate::hedera::network_error)?;
                        Ok::<_, Error>((prepared, intent))
                    })())
                })
                .await??;
            Ok(TopicCreationReview {
                view: self.view(prepared.public_record().plan(), &intent),
                owner: self.owner,
                prepared: Some(TopicCreationPreparation::Catalogue(prepared)),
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
            let TopicCreationPreparation::Catalogue(prepared) = prepared else {
                return Err(Error::InvalidInput);
            };
            let native = self.native.as_ref().ok_or(Error::Prerequisite)?;
            native
                .submit(prepared, self.store.clone(), self.clock.now()?)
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
            Ok((|| {
                let public =
                    files::ChainConfig::decode(&files::read(&data.join("chain.cbor"), 4096)?)?;
                let mut input = ark30_hedera::NetworkConfigInput::local(
                    public.operator.ok_or(Error::Prerequisite)?,
                );
                input.network = match public.network.as_str() {
                    "hedera:local" => ark30_hedera::Network::Local,
                    "hedera:testnet" => ark30_hedera::Network::Testnet,
                    "hedera:mainnet" => ark30_hedera::Network::Mainnet,
                    _ => return Err(Error::InvalidInput),
                };
                input.maximum_fee = public.fee;
                input.allow_mainnet = allow_mainnet;
                if input.network != ark30_hedera::Network::Local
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
                files::make_dir(&data.join("catalogue-provisioning"))?;
                let store = Arc::new(
                    ark30_hedera::LocalCatalogueCreationStore::open(
                        data.join("catalogue-provisioning"),
                    )
                    .map_err(crate::hedera::network_error)?,
                ) as Arc<dyn CatalogueCreationStore>;
                let selected = public
                    .catalogue_topic
                    .map(|topic| topic.parse())
                    .transpose()?;
                if selected.is_some()
                    && store
                        .load(&config)
                        .map_err(crate::hedera::network_error)?
                        .is_none()
                {
                    return Err(Error::AlreadyExists);
                }
                Ok::<_, Error>((config, store, selected))
            })())
        })
        .await??;
    let requested = cli.operator_key_stdin;
    let construction_workers = workers.clone();
    workers
        .run(move || {
            Ok((|| {
                let key = if requested {
                    let line =
                        crate::input::read_line_bounded(&mut std::io::stdin().lock(), 256, true)?;
                    Some(crate::hedera::decode_operator_key(&line)?)
                } else {
                    None
                };
                let service = CatalogueProvisioningServices::new(CatalogueProvisioningInput {
                    config: configured.0,
                    store: configured.1,
                    configured_topic: configured.2,
                    operator_key: key,
                    clock: Arc::new(ark30_client::SystemClock),
                    workers: construction_workers,
                })?;
                Ok::<_, Error>(Arc::new(service) as Arc<dyn NetworkServices>)
            })())
        })
        .await?
}
