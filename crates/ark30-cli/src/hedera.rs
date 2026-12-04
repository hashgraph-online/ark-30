use crate::{ChainCommand, Cli, Command, Error, NetworkServices, app::decode_state, files, output};
use ark30_chain::{ArtifactStore, ChainAdapter, ReplayLimits};
use ark30_client::{BlockingPool, Clock, SystemClock, WorkerLimits};
use ark30_core::{ArkPolicy, IdentityState, Profile};
use ark30_hedera::{
    CanonicalObserver, ConfigInput, HederaAdapter, HederaConfig, NativeTransactions, Network,
    ObserverInput,
};
use ark30_wallet::WalletBinding;
use serde_json::{Value, json};
use std::{future::Future, pin::Pin, sync::Arc};

/// Explicit typed public trust/configuration and optional conventional operator
/// authority. Constructors never discover credentials or submit transactions.
pub struct HederaServicesInput {
    /// Validated immutable node/mirror/topic/payer/fee configuration.
    pub config: HederaConfig,
    /// Independently pinned canonical Root policy.
    pub root_policy: ArkPolicy,
    /// Independently pinned epoch-zero Root commitment and counters.
    pub genesis: IdentityState,
    /// Shared public artifacts for all policies registered on the topic.
    pub artifacts: Arc<dyn ArtifactStore>,
    /// Caller-supplied native key; None exposes only mirror observation.
    pub operator_key: Option<hiero_sdk::PrivateKey>,
    /// Explicit durable public native-byte store for sends/read-only recovery.
    pub native_bytes: Arc<dyn ark30_hedera::NativeByteStore>,
    /// Optional explicitly configured public discovery. It adopts its public
    /// caches while Root policy/genesis/verifier remain externally pinned.
    pub public_files: Option<Arc<ark30_hedera::PublicFileResolver>>,
    /// Explicit application clock.
    pub clock: Arc<dyn Clock>,
    /// Shared bounded JSON/PQ/native-body/storage workers.
    pub workers: BlockingPool,
}
/// Concrete CLI network services with one shared bounded canonical observer.
/// Raw configured-mirror observations are not portable consensus proofs.
pub struct HederaServices {
    observer: Arc<CanonicalObserver>,
    adapter: Arc<dyn ChainAdapter>,
    artifacts: Arc<dyn ArtifactStore>,
    root_policy_id: [u8; 64],
    workers: BlockingPool,
    operator_key_supplied: bool,
    native_bytes: Arc<dyn ark30_hedera::NativeByteStore>,
    clock: Arc<dyn Clock>,
    publication: Option<Arc<crate::PublicPublicationServices>>,
}
impl HederaServices {
    /// Validate pinned trust and bind optional native authority without RPCs.
    pub fn new(input: HederaServicesInput) -> Result<Self, Error> {
        let root_policy_id = *input.root_policy.policy_id();
        let operator_key_supplied = input.operator_key.is_some();
        let artifacts: Arc<dyn ArtifactStore> = input
            .public_files
            .as_ref()
            .map(|resolver| resolver.artifact_cache() as Arc<dyn ArtifactStore>)
            .unwrap_or(input.artifacts);
        let native_bytes: Arc<dyn ark30_hedera::NativeByteStore> = input
            .public_files
            .as_ref()
            .and_then(|resolver| resolver.native_cache())
            .map(|cache| cache as Arc<dyn ark30_hedera::NativeByteStore>)
            .unwrap_or(input.native_bytes);
        let observer = CanonicalObserver::new(ObserverInput {
            config: input.config.clone(),
            root_policy: input.root_policy,
            genesis: input.genesis,
            artifacts: artifacts.clone(),
            verifier: Arc::new(ark30_crypto::RustCryptoProvider::new()),
            workers: input.workers.clone(),
            replay_limits: ReplayLimits::default(),
            native_bytes: Some(native_bytes.clone()),
        })
        .map_err(network_error)?;
        let observer = Arc::new(if let Some(public_files) = input.public_files {
            observer
                .with_public_files(public_files)
                .map_err(network_error)?
        } else {
            observer
        });
        let adapter: Arc<dyn ChainAdapter> = if let Some(key) = input.operator_key {
            Arc::new(
                HederaAdapter::new_shared(
                    NativeTransactions::new(input.config, key),
                    observer.clone(),
                    input.clock.clone(),
                    input.workers.clone(),
                )
                .map_err(network_error)?
                .with_native_store(native_bytes.clone()),
            )
        } else {
            observer.clone()
        };
        Ok(Self {
            observer,
            adapter,
            artifacts,
            root_policy_id,
            workers: input.workers,
            operator_key_supplied,
            native_bytes,
            clock: input.clock,
            publication: None,
        })
    }
    /// Adopt explicitly constructed paid publication services only under the
    /// observer's exact independently pinned scope and native connection.
    pub fn with_publication(
        mut self,
        publication: Arc<crate::PublicPublicationServices>,
    ) -> Result<Self, Error> {
        let expected = self.observer.config();
        let actual = publication.config();
        if expected.scope() != actual.scope()
            || expected.network() != actual.network()
            || expected.consensus_endpoint() != actual.consensus_endpoint()
            || expected.mirror_origin() != actual.mirror_origin()
            || expected.operator() != actual.operator()
            || expected.maximum_fee() != actual.maximum_fee()
            || expected.timeout() != actual.timeout()
            || expected.connection().node() != actual.connection().node()
        {
            return Err(Error::InvalidInput);
        }
        self.publication = Some(publication);
        Ok(self)
    }
}
impl NetworkServices for HederaServices {
    fn evidence_kind(&self) -> &'static str {
        "configured-mirror-observation"
    }
    fn adapter(&self, binding: &WalletBinding) -> Result<Option<Arc<dyn ChainAdapter>>, Error> {
        binding.validate()?;
        if binding.chain_scope != *self.observer.scope()
            || (binding.policy.manifest().profile == Profile::Root
                && binding.policy.policy_id() != &self.root_policy_id)
        {
            return Err(Error::InvalidInput);
        }
        Ok(Some(self.adapter.clone()))
    }
    fn artifacts(&self) -> Option<Arc<dyn ArtifactStore>> {
        Some(self.artifacts.clone())
    }
    fn operator_key_supplied(&self) -> Option<bool> {
        Some(self.operator_key_supplied)
    }
    fn publication_review<'a>(
        &'a self,
        selection: crate::PublicationSelection,
        network: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<crate::PublicPublicationReview, Error>> + Send + 'a>>
    {
        Box::pin(async move {
            if network != self.observer.scope().network() {
                return Err(Error::InvalidInput);
            }
            let publisher = self.publication.as_ref().ok_or(Error::Prerequisite)?;
            let content = match selection {
                crate::PublicationSelection::Authorization(path) => {
                    let artifact = self
                        .workers
                        .run(move || {
                            Ok((|| {
                                ark30_chain::AuthorizationArtifact::decode(&files::read(
                                    &path,
                                    256 * 1024,
                                )?)
                                .map_err(Error::from)
                            })())
                        })
                        .await??;
                    let replay = self.observer.replay().await.map_err(network_error)?;
                    let now = self.clock.now()?;
                    self.workers
                        .run(move || {
                            Ok((|| {
                                let verified = replay.verify_public_artifact(&artifact, now)?;
                                Ok::<_, Error>(crate::PublicationContent::Authorization {
                                    artifact: Box::new(artifact),
                                    verified: Box::new(verified),
                                })
                            })())
                        })
                        .await??
                }
                crate::PublicationSelection::Native(id) => {
                    let plan =
                        ark30_chain::SubmissionPlan::new(self.observer.scope().clone(), &id)?;
                    let store = self.native_bytes.clone();
                    let record = self
                        .workers
                        .run(move || Ok(store.get(&plan)))
                        .await?
                        .map_err(network_error)?
                        .ok_or(Error::Prerequisite)?;
                    crate::PublicationContent::Native(Box::new(record))
                }
            };
            publisher.review(content).await
        })
    }
    fn publish_public_file<'a>(
        &'a self,
        review: crate::PublicPublicationReview,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>> {
        Box::pin(async move {
            self.publication
                .as_ref()
                .ok_or(Error::Prerequisite)?
                .publish(review)
                .await
        })
    }
    fn command<'a>(
        &'a self,
        command: &'a Command,
        network: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>> {
        Box::pin(async move {
            if network != self.observer.scope().network() {
                return Err(Error::InvalidInput);
            }
            if !matches!(
                command,
                Command::Chain {
                    command: ChainCommand::History
                } | Command::Doctor
            ) {
                return Err(Error::Prerequisite);
            }
            let replay = self.observer.replay().await.map_err(network_error)?;
            if matches!(command, Command::Doctor) {
                return Ok(
                    json!({"mirror_reachability":"passed","canonical_history":"verified-within-configured-limits",
                    "last_topic_sequence":replay.last_topic_sequence(),"evidence_kind":"configured-mirror-observation",
                    "consensus_reachability":"not-checked","consensus_clock_tolerance":"not-checked",
                    "operator_key_supplied":self.operator_key_supplied,"operator_key_matches_account":"not-checked",
                    "consensus_endpoint":self.observer.config().consensus_endpoint(),"mirror_origin":self.observer.config().mirror_origin()}),
                );
            }
            let network = network.to_owned();
            let topic = self.observer.scope().topic().to_owned();
            self.workers.run(move || {
                let mut anchors = replay.accepted_anchors().collect::<Vec<_>>();
                anchors.sort_by_key(|anchor| anchor.topic_sequence);
                let anchors = anchors.into_iter().map(|anchor| json!({
                    "transaction_id":anchor.transaction_id,"topic_sequence":anchor.topic_sequence,
                    "consensus_time":{"seconds":anchor.consensus_time.seconds,"nanos":anchor.consensus_time.nanos},
                    "artifact_sha3_512":output::hex(&ark30_crypto::hash_parts(&[&anchor.artifact_bytes])),
                    "prior_state":output::state(&anchor.prior_state),"next_state":output::state(&anchor.next_state),
                })).collect::<Vec<_>>();
                Ok(json!({"network":network,"topic":topic,"evidence_kind":"configured-mirror-observation",
                    "complete_within_configured_limits":true,"last_topic_sequence":replay.last_topic_sequence(),
                    "accepted_authorizations":anchors,"states":replay.states().map(output::state).collect::<Vec<_>>(),
                    "native_network_authority":"configured Hedera operator","ark_enforcement_scope":"ARK-30 application gate"}))
            }).await.map_err(Error::from)
        })
    }
}

/// Load only explicitly requested public files and, with --operator-key-stdin,
/// one bounded owned secret line. The operator line precedes wallet passwords.
/// No environment, user keychain or credential-file access is performed here.
pub async fn load_hedera_services(cli: &Cli) -> Result<Option<Arc<dyn NetworkServices>>, Error> {
    if !cli.hedera {
        return Ok(None);
    }
    // Offline commands must not consume a native key or construct network clients.
    if matches!(
        cli.command,
        Command::Version
            | Command::Chain {
                command: ChainCommand::Configure { .. }
            }
    ) {
        return Err(Error::Arguments);
    }
    let workers = BlockingPool::new(WorkerLimits::default())?;
    if matches!(
        cli.command,
        Command::Chain {
            command: ChainCommand::Catalogue {
                command: crate::TopicCommand::Create
            }
        }
    ) {
        return crate::catalogue::load(cli, workers).await.map(Some);
    }
    if matches!(
        cli.command,
        Command::Chain {
            command: ChainCommand::Topic {
                command: crate::TopicCommand::Create
            }
        }
    ) {
        return crate::topic::load(cli, workers).await.map(Some);
    }
    let data = cli.data_dir.clone();
    let policy_path = cli.observer_root_policy.clone().ok_or(Error::Arguments)?;
    let state_path = cli.observer_root_genesis.clone().ok_or(Error::Arguments)?;
    let consensus = cli.consensus_endpoint.clone();
    let mirror = cli.mirror_endpoint.clone();
    let node = cli.node.clone();
    let allow_mainnet = cli.allow_mainnet;
    let publication_source = match &cli.command {
        Command::Chain {
            command:
                ChainCommand::Publish {
                    artifact: Some(path),
                    native_transaction: None,
                },
        } => Some(crate::PublicationSelection::Authorization(path.clone())),
        Command::Chain {
            command:
                ChainCommand::Publish {
                    artifact: None,
                    native_transaction: Some(id),
                },
        } => Some(crate::PublicationSelection::Native(id.clone())),
        Command::Chain {
            command: ChainCommand::Publish { .. },
        } => return Err(Error::Arguments),
        _ => None,
    };
    let workers_for_files = workers.clone();
    let configured = workers
        .run(move || {
            let configured: Result<_, Error> = (|| {
                let public =
                    files::ChainConfig::decode(&files::read(&data.join("chain.cbor"), 4096)?)?;
                let network = match public.network.as_str() {
                    "hedera:local" => Network::Local,
                    "hedera:testnet" => Network::Testnet,
                    "hedera:mainnet" => Network::Mainnet,
                    _ => return Err(Error::InvalidInput),
                };
                let mut input = ConfigInput::local(
                    public.topic.ok_or(Error::Prerequisite)?.parse()?,
                    public.operator.ok_or(Error::Prerequisite)?,
                );
                input.network = network;
                input.maximum_fee = public.fee;
                input.allow_mainnet = allow_mainnet;
                if network != Network::Local
                    && (consensus.is_none() || mirror.is_none() || node.is_none())
                {
                    return Err(Error::Prerequisite);
                }
                if let Some(consensus) = consensus {
                    input.consensus_endpoint = consensus;
                }
                if let Some(mirror) = mirror {
                    input.mirror_endpoint = mirror;
                }
                if let Some(node) = node {
                    input.node = node.parse()?;
                }
                let config = HederaConfig::new(input).map_err(network_error)?;
                let policy = ArkPolicy::decode(&files::read(&policy_path, 8192)?)?;
                let genesis = decode_state(&files::read(&state_path, 4096)?)?;
                // Validate public trust before any requested secret is consumed.
                ark30_chain::CanonicalReplay::new(
                    config.scope().clone(),
                    policy.clone(),
                    genesis.clone(),
                    Arc::new(ark30_crypto::RustCryptoProvider::new()),
                    ReplayLimits::default(),
                )?;
                files::make_dir(&data.join("chain-artifacts"))?;
                files::make_dir(&data.join("native-records"))?;
                let native_bytes = Arc::new(
                    ark30_hedera::LocalNativeStore::open(data.join("native-records"))
                        .map_err(network_error)?,
                );
                let artifacts = Arc::new(ark30_chain::LocalArtifactStore::open(
                    data.join("chain-artifacts"),
                )?);
                let catalogue_topic = public
                    .catalogue_topic
                    .as_deref()
                    .map(str::parse::<ark30_chain::NumericAccountId>)
                    .transpose()?;
                let publication = if let Some(source) = publication_source {
                    let topic = catalogue_topic.ok_or(Error::Prerequisite)?;
                    // Validate the explicit public source/journal before consuming
                    // a requested native key. Canonical trust follows full replay.
                    match source {
                        crate::PublicationSelection::Authorization(path) => {
                            ark30_chain::AuthorizationArtifact::decode(&files::read(
                                &path,
                                256 * 1024,
                            )?)?;
                        }
                        crate::PublicationSelection::Native(id) => {
                            let plan =
                                ark30_chain::SubmissionPlan::new(config.scope().clone(), &id)?;
                            ark30_hedera::NativeByteStore::get(native_bytes.as_ref(), &plan)
                                .map_err(network_error)?
                                .ok_or(Error::Prerequisite)?;
                        }
                    }
                    // Existing catalogue creation must be present before opening
                    // any paid file/chunk/announcement journal or reading a key.
                    let catalogue_creations = Arc::new(
                        ark30_hedera::LocalCatalogueCreationStore::open(
                            data.join("catalogue-provisioning"),
                        )
                        .map_err(network_error)?,
                    );
                    ark30_hedera::CatalogueCreationStore::load(
                        catalogue_creations.as_ref(),
                        &config.connection(),
                    )
                    .map_err(network_error)?
                    .ok_or(Error::Prerequisite)?;
                    files::make_dir(&data.join("file-provisioning"))?;
                    files::make_dir(&data.join("file-uploads"))?;
                    files::make_dir(&data.join("public-announcements"))?;
                    Some(crate::PublicPublicationInput {
                        config: config.clone(),
                        catalogue_topic: topic,
                        catalogue_creations,
                        file_creations: Arc::new(
                            ark30_hedera::LocalHcs1CreationStore::open(
                                data.join("file-provisioning"),
                            )
                            .map_err(network_error)?,
                        ),
                        uploads: Arc::new(
                            ark30_hedera::LocalHcs1UploadStore::open(data.join("file-uploads"))
                                .map_err(network_error)?,
                        ),
                        announcements: Arc::new(
                            ark30_hedera::LocalPublicAnnouncementStore::open(
                                data.join("public-announcements"),
                            )
                            .map_err(network_error)?,
                        ),
                        operator_key: None,
                        clock: Arc::new(SystemClock),
                        workers: workers_for_files.clone(),
                    })
                } else {
                    None
                };
                let public_files = if let Some(topic) = catalogue_topic {
                    let catalogue_config = config
                        .connection()
                        .with_topic(topic)
                        .map_err(network_error)?;
                    let catalogue = Arc::new(
                        ark30_hedera::PublicFileCatalogue::new(
                            &config,
                            catalogue_config,
                            workers_for_files.clone(),
                        )
                        .map_err(network_error)?,
                    );
                    files::make_dir(&data.join("public-references"))?;
                    let references = Arc::new(
                        ark30_hedera::LocalPublicFileReferences::open(
                            data.join("public-references"),
                        )
                        .map_err(network_error)?,
                    );
                    Some(Arc::new(
                        ark30_hedera::PublicFileResolver::new(
                            ark30_hedera::PublicFileResolverInput {
                                config: config.clone(),
                                artifacts: artifacts.clone(),
                                native_records: Some(native_bytes.clone()),
                                references,
                                catalogue: Some(catalogue),
                                workers: workers_for_files,
                            },
                        )
                        .map_err(network_error)?,
                    ))
                } else {
                    None
                };
                Ok((
                    config,
                    policy,
                    genesis,
                    artifacts,
                    native_bytes,
                    public_files,
                    publication,
                ))
            })();
            Ok(configured)
        })
        .await??;
    let operator_requested = cli.operator_key_stdin;
    let construction_workers = workers.clone();
    let service = workers
        .run(move || {
            let constructed: Result<_, Error> = (|| {
                let key = if operator_requested {
                    let line =
                        crate::input::read_line_bounded(&mut std::io::stdin().lock(), 256, true)?;
                    Some(decode_operator_key(&line)?)
                } else {
                    None
                };
                let publication = if let Some(mut publication) = configured.6 {
                    publication.operator_key = key.clone();
                    Some(Arc::new(crate::PublicPublicationServices::new(
                        publication,
                    )?))
                } else {
                    None
                };
                let service = HederaServices::new(HederaServicesInput {
                    config: configured.0,
                    root_policy: configured.1,
                    genesis: configured.2,
                    artifacts: configured.3,
                    operator_key: key,
                    native_bytes: configured.4,
                    public_files: configured.5,
                    clock: Arc::new(SystemClock),
                    workers: construction_workers,
                })?;
                if let Some(publication) = publication {
                    service.with_publication(publication)
                } else {
                    Ok(service)
                }
            })();
            Ok(constructed.map(Arc::new))
        })
        .await??;
    Ok(Some(service as Arc<dyn NetworkServices>))
}
pub(crate) fn decode_operator_key(hex: &[u8]) -> Result<hiero_sdk::PrivateKey, Error> {
    if hex.is_empty() || hex.len() > 256 || hex.len() % 2 != 0 {
        return Err(Error::InvalidInput);
    }
    let mut der = zeroize::Zeroizing::new(Vec::with_capacity(hex.len() / 2));
    for pair in hex.chunks_exact(2) {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(Error::InvalidInput),
        };
        der.push(nibble(pair[0])? * 16 + nibble(pair[1])?);
    }
    hiero_sdk::PrivateKey::from_bytes_der(&der).map_err(|_| Error::InvalidInput)
}
pub(crate) fn network_error(error: ark30_hedera::Error) -> Error {
    match error {
        ark30_hedera::Error::Limit => Error::Limit,
        ark30_hedera::Error::Configuration
        | ark30_hedera::Error::BindingMismatch
        | ark30_hedera::Error::InvalidObservation => Error::InvalidInput,
        ark30_hedera::Error::Chain(error) => Error::from(error),
        ark30_hedera::Error::SubmissionUncertain => {
            Error::from(ark30_chain::Error::SubmissionUncertain)
        }
        ark30_hedera::Error::SubmissionPrecheck(code) => Error::NativeSubmissionPrecheck(code),
        ark30_hedera::Error::SubmissionTransport(code) => Error::NativeSubmissionTransport(code),
        _ => Error::Client(ark30_client::Error::Chain(ark30_chain::Error::Unavailable)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_submission_codes_preserve_uncertainty_without_sdk_payloads() {
        for (source, expected) in [
            (
                ark30_hedera::Error::SubmissionPrecheck(11),
                Error::NativeSubmissionPrecheck(11),
            ),
            (
                ark30_hedera::Error::SubmissionTransport(14),
                Error::NativeSubmissionTransport(14),
            ),
        ] {
            let error = network_error(source);
            assert_eq!(error, expected);
            assert_eq!(error.code(), "client_failed");
            assert_eq!(error.exit_code(), 5);
            let result = crate::output::CommandResult::error_json("execute", error);
            assert_eq!(result["ok"], false);
            assert!(result["data"].is_null());
            assert!(
                result["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("reconcile required")
            );
        }
    }
    #[test]
    fn explicit_der_key_input_signs_and_rejects_ambiguous_or_oversized_inputs() {
        for key in [
            hiero_sdk::PrivateKey::generate_ed25519(),
            hiero_sdk::PrivateKey::generate_ecdsa(),
        ] {
            let der = zeroize::Zeroizing::new(key.to_bytes_der());
            let hex = zeroize::Zeroizing::new(output::hex(&der));
            let parsed = decode_operator_key(hex.as_bytes()).unwrap();
            let signature = parsed.sign(b"owned operator-input regression");
            key.public_key()
                .verify(b"owned operator-input regression", &signature)
                .unwrap();
        }
        for input in [
            &b""[..],
            b"0x1234",
            b" 1234",
            b"abc",
            b"not an operator key",
            &[b'a'; 258],
        ] {
            assert!(matches!(
                decode_operator_key(input),
                Err(Error::InvalidInput)
            ));
        }
    }
}
