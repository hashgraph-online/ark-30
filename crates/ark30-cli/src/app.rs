use crate::{
    Error, Interaction,
    args::*,
    files::{self, ChainConfig, Control},
    output::{self, CommandResult},
};
use ark30_chain::{
    ArtifactReference, ChainAdapter, ChainFuture, ChainScope, LocalArtifactStore, SubmissionPlan,
};
use ark30_client::{
    ApprovalDecision, ApprovalMode, ArkClient, AutomationPolicy, BlockingPool, ClientConfig, Clock,
    OperationDraft, SecretPassword, SystemClock, WorkerLimits,
};
use ark30_core::{
    ArkPolicy, IdentityState, PolicyManifest, Profile, SignedAuthorization, VerificationContext,
    VerifiedAuthorization,
};
use ark30_keystore::{FileStore, KdfParameters, SnapshotStore, VaultMetadata};
use ark30_wallet::{InitialTrust, RustCryptoFactory, Wallet, WalletBinding};
use serde_json::{Value, json};
use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Optional concrete network/benchmark integration. Implementations own explicit
/// SDK/operator/mirror configuration; no credentials are inferred from a wallet.
pub trait NetworkServices: Send + Sync {
    /// Honest evidence label for command reports: unavailable by default.
    fn evidence_kind(&self) -> &'static str {
        "unavailable"
    }
    /// Select independently configured observer/SDK for the exact wallet binding.
    /// None uses an explicitly unavailable observer; it can never confirm state.
    fn adapter(&self, _binding: &WalletBinding) -> Result<Option<Arc<dyn ChainAdapter>>, Error> {
        Ok(None)
    }
    /// Shared public artifact availability for all identities in one topic.
    /// The default retains the existing wallet-local content-addressed store.
    fn artifacts(&self) -> Option<Arc<dyn ark30_chain::ArtifactStore>> {
        None
    }
    /// Whether a concrete service was given native authority; this does not
    /// establish key/account matching or native network readiness.
    fn operator_key_supplied(&self) -> Option<bool> {
        None
    }
    /// Complete public native setup inspection bound to an owned exact body.
    /// No default service can synthesize setup approval or Root trust.
    fn topic_creation_review<'a>(
        &'a self,
        _network: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<crate::TopicCreationReview, Error>> + Send + 'a>> {
        Box::pin(async { Err(Error::Prerequisite) })
    }
    /// Consume the reviewed native setup request after explicit application
    /// approval. Read-only already-observed results never require a send.
    fn create_topic<'a>(
        &'a self,
        _review: crate::TopicCreationReview,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>> {
        Box::pin(async { Err(Error::Prerequisite) })
    }
    /// Review a typed public disclosure and the complete native publication fees.
    fn publication_review<'a>(
        &'a self,
        _selection: crate::PublicationSelection,
        _network: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<crate::PublicPublicationReview, Error>> + Send + 'a>>
    {
        Box::pin(async { Err(Error::Prerequisite) })
    }
    /// Consume the exact instance-bound publication review after native approval.
    fn publish_public_file<'a>(
        &'a self,
        _review: crate::PublicPublicationReview,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>> {
        Box::pin(async { Err(Error::Prerequisite) })
    }
    /// Run concrete topic/history/E2E/full-benchmark capabilities. Default fails
    /// closed. Reports must identify genuine network versus simulated evidence.
    fn command<'a>(
        &'a self,
        _command: &'a Command,
        _network: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + 'a>> {
        Box::pin(async { Err(Error::Prerequisite) })
    }
}
/// Command application. Secrets live only for one invocation. Long-lived UI
/// sessions belong to ArkClient/dashboard, not unauthenticated on-disk markers.
pub struct Application {
    interaction: Arc<Mutex<Box<dyn Interaction>>>,
    services: Option<Arc<dyn NetworkServices>>,
    clock: Arc<dyn Clock>,
    pool: BlockingPool,
}
#[derive(Clone)]
pub(crate) struct Options {
    pub(crate) data: PathBuf,
    pub(crate) wallet: String,
    pub(crate) password_stdin: bool,
    pub(crate) yes: bool,
    pub(crate) automation: AutomationPolicy,
    pub(crate) allow_mainnet: bool,
}
impl Application {
    /// Actual bounded current-machine SHA3 diagnostic. This is not Criterion,
    /// an authorization performance result, or the required B0 baseline.
    pub async fn quick_benchmark(&self) -> Result<Value, Error> {
        self.worker(|| {
            let mut samples = Vec::with_capacity(100);
            for _ in 0..100 {
                let time = Instant::now();
                std::hint::black_box(ark30_crypto::hash_parts(&[b"ARK-30 diagnostic"]));
                samples.push(time.elapsed().as_nanos() as u64);
            }
            samples.sort();
            Ok(json!({"kind":"local-diagnostic","b0":false,"criterion":false,
                "sha3_512_samples":100,"median_nanos":samples[50],"p95_nanos":samples[94],"provenance":version()}))
        }).await
    }
    /// Open an explicitly configured long-lived wallet service, initially
    /// locked. No command, credential access or reconciliation occurs here.
    /// The caller must drain/shut down the returned service on exit.
    pub async fn open_wallet_session(&self, cli: &Cli) -> Result<ArkClient<FileStore>, Error> {
        self.open(&session_options(cli), false).await
    }
    /// Unlock an existing matching session from this application's explicit
    /// terminal/stdin/native custody interaction. Browser requests never carry
    /// passwords or native wrapping keys. Mode and complete binding revalidate
    /// before any credential input; this never grants latest-state readiness.
    pub async fn unlock_wallet_session(
        &self,
        cli: &Cli,
        client: &ArkClient<FileStore>,
    ) -> Result<(), Error> {
        let data = cli.data_dir.clone();
        let name = cli.wallet.clone();
        let control = self
            .worker(move || {
                let directory = files::wallet_dir(&data, &name, false)?;
                Control::decode(&files::read(&directory.join("binding.cbor"), 8192)?)
            })
            .await?;
        let expected = client.binding();
        if control.binding.metadata != expected.metadata
            || control.binding.policy != expected.policy
            || control.binding.chain_scope != expected.chain_scope
        {
            return Err(Error::InvalidInput);
        }
        if control.password {
            client
                .unlock_password(SecretPassword::new(
                    self.password("Dashboard vault password (terminal only): ")
                        .await?,
                )?)
                .await?;
        } else {
            if cli.password_stdin {
                return Err(Error::Arguments);
            }
            let id = control.binding.metadata.wallet_id;
            let key = self.worker(move || native_load(&id)).await?;
            client.unlock_wrapped(key).await?;
        }
        Ok(())
    }
    /// Explicit interaction/network selection; no global environment/credential search.
    pub fn new(
        interaction: Box<dyn Interaction>,
        services: Option<Arc<dyn NetworkServices>>,
        clock: Option<Arc<dyn Clock>>,
    ) -> Result<Self, Error> {
        Ok(Self {
            interaction: Arc::new(Mutex::new(interaction)),
            services,
            clock: clock.unwrap_or_else(|| Arc::new(SystemClock)),
            pool: BlockingPool::new(WorkerLimits {
                running: 1,
                queued: 2,
            })?,
        })
    }
    pub(crate) async fn worker<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        self.pool.run(move || Ok(work())).await?
    }
    async fn password(&self, prompt: &'static str) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
        let interaction = self.interaction.clone();
        self.worker(move || {
            interaction
                .lock()
                .map_err(|_| Error::Worker)?
                .password(prompt)
        })
        .await
    }
    async fn new_password(
        &self,
        prompt: &'static str,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
        let first = self.password(prompt).await?;
        let second = self.password("Confirm new password: ").await?;
        if first.as_slice() != second.as_slice() {
            return Err(Error::InvalidInput);
        }
        Ok(first)
    }
    pub(crate) async fn config(&self, options: &Options) -> Result<ChainConfig, Error> {
        let path = options.data.join("chain.cbor");
        let config = self
            .worker(move || {
                if !path.try_exists().map_err(|_| Error::Filesystem)? {
                    return Ok(ChainConfig::default());
                }
                ChainConfig::decode(&files::read(&path, 4096)?)
            })
            .await?;
        if config.network == "hedera:mainnet"
            && (!cfg!(feature = "mainnet") || !options.allow_mainnet)
        {
            return Err(Error::Prerequisite);
        }
        Ok(config)
    }
    pub(crate) async fn open(
        &self,
        options: &Options,
        authenticate: bool,
    ) -> Result<ArkClient<FileStore>, Error> {
        let options = options.clone();
        let config = self.config(&options).await?;
        if config.topic.is_none() {
            return Err(Error::Prerequisite);
        }
        let data = options.data.clone();
        let name = options.wallet.clone();
        let (wallet, control, directory) = self
            .worker(move || {
                let directory = files::wallet_dir(&data, &name, false)?;
                let control =
                    Control::decode(&files::read(&directory.join("binding.cbor"), 8192)?)?;
                let wallet = Wallet::open(
                    FileStore::open(directory.join("wallet.vault"))?,
                    control.binding.clone(),
                    Arc::new(RustCryptoFactory),
                )?;
                Ok((wallet, control, directory))
            })
            .await?;
        if config.network != control.binding.chain_scope.network()
            || config.topic.as_deref() != Some(control.binding.chain_scope.topic())
        {
            return Err(Error::InvalidInput);
        }
        let adapter = if let Some(services) = &self.services {
            services.adapter(&control.binding)?
        } else {
            None
        };
        let adapter = adapter
            .unwrap_or_else(|| Arc::new(UnavailableObserver(control.binding.chain_scope.clone())));
        let artifacts: Arc<dyn ark30_chain::ArtifactStore> = if let Some(artifacts) = self
            .services
            .as_ref()
            .and_then(|service| service.artifacts())
        {
            artifacts
        } else {
            let artifact_dir = directory.join("artifacts");
            self.worker(move || {
                Ok(Arc::new(LocalArtifactStore::open(&artifact_dir)?)
                    as Arc<dyn ark30_chain::ArtifactStore>)
            })
            .await?
        };
        let client = ArkClient::new(
            wallet,
            adapter,
            artifacts,
            self.clock.clone(),
            ClientConfig {
                automation: options.automation,
                native_operator: config.operator,
                maximum_native_fee: config.fee,
                allow_mainnet: options.allow_mainnet,
                ..ClientConfig::default()
            },
        )?;
        if authenticate {
            if control.password {
                client
                    .unlock_password(SecretPassword::new(
                        self.password("Vault password: ").await?,
                    )?)
                    .await?;
            } else {
                if options.password_stdin {
                    return Err(Error::Arguments);
                }
                let id = control.binding.metadata.wallet_id;
                let key = self.worker(move || native_load(&id)).await?;
                client.unlock_wrapped(key).await?;
            }
        }
        Ok(client)
    }
    pub(crate) async fn sign(
        &self,
        client: &ArkClient<FileStore>,
        options: &Options,
        expected: Option<[u8; 64]>,
    ) -> Result<Value, Error> {
        let view = client.inspect().await?;
        if expected.is_some_and(|id| id != *view.authorization_id()) {
            return Err(Error::InvalidInput);
        }
        let mode = if options.yes {
            ApprovalMode::NonInteractive
        } else {
            ApprovalMode::Interactive
        };
        let decision = if options.yes {
            true
        } else {
            let interaction = self.interaction.clone();
            let prompt = view.clone();
            self.worker(move || {
                interaction
                    .lock()
                    .map_err(|_| Error::Worker)?
                    .approve(&prompt)
            })
            .await?
        };
        if !decision {
            return Err(Error::ApprovalDenied);
        }
        let id = output::hex(view.authorization_id());
        let ticket = client
            .approve(view, mode, ApprovalDecision::Approve)
            .await
            .map_err(|e| {
                if e == ark30_client::Error::ApprovalDenied {
                    Error::ApprovalDenied
                } else {
                    e.into()
                }
            })?;
        let signed = client.sign(ticket).await?;
        let hash = self
            .worker(move || Ok(output::hex(&signed.artifact_hash()?)))
            .await?;
        Ok(
            json!({"authorization_id":id,"signed_hash":hash,"persisted":true,"raw_signatures_included":false}),
        )
    }
    /// Honest selected-service label, without claiming consensus acceptance.
    pub fn evidence_kind(&self) -> &'static str {
        self.services
            .as_ref()
            .map_or("unavailable", |service| service.evidence_kind())
    }
    pub(crate) async fn approve_execution(
        &self,
        client: &ArkClient<FileStore>,
        options: &Options,
    ) -> Result<(), Error> {
        let view = client.inspect_execution().await?;
        if view.transfer().is_none() {
            return Err(Error::InvalidInput);
        }
        if options.yes {
            if view.profile() == Profile::Root && !options.automation.root {
                return Err(Error::ApprovalDenied);
            }
        } else {
            let interaction = self.interaction.clone();
            if !self
                .worker(move || {
                    interaction
                        .lock()
                        .map_err(|_| Error::Worker)?
                        .approve(&view)
                })
                .await?
            {
                return Err(Error::ApprovalDenied);
            }
        }
        Ok(())
    }
    /// Execute one parsed command. No error result implies rollback; workflows
    /// retain authenticated journals and the process drops secrets after return.
    pub async fn execute(&self, cli: Cli) -> Result<CommandResult, Error> {
        let options = session_options(&cli);
        match cli.command {
            Command::Version => {
                self.worker(|| Ok(CommandResult::new("version", version())))
                    .await
            }
            Command::Chain {
                command:
                    ChainCommand::Configure {
                        network,
                        topic,
                        catalogue_topic,
                        operator,
                        maximum_fee_hbar,
                        replace,
                    },
            } => {
                if network.namespace() == "hedera:mainnet"
                    && (!cfg!(feature = "mainnet") || !options.allow_mainnet)
                {
                    return Err(Error::Prerequisite);
                }
                let config = ChainConfig {
                    network: network.namespace().into(),
                    topic,
                    catalogue_topic,
                    operator: operator.map(|id| id.parse()).transpose()?,
                    fee: ark30_chain::Tinybars::parse_hbar(&maximum_fee_hbar)?,
                };
                let encoded = config.encode()?;
                ChainConfig::decode(&encoded)?;
                let data = options.data.clone();
                let result = json!({"network":config.network,"topic":config.topic,"catalogue_topic":config.catalogue_topic,"operator":config.operator.map(|id|id.to_string()),"maximum_fee_tinybars":config.fee.value(),"credential_accessed":false});
                self.worker(move || {
                    files::make_dir(&data)?;
                    files::write_chain_config(&data.join("chain.cbor"), &encoded, replace)
                })
                .await?;
                Ok(CommandResult::new("chain.configure", result))
            }
            Command::Wallet {
                command:
                    WalletCommand::Init {
                        profile,
                        identity,
                        domain,
                        root_authority,
                        bootstrap_root,
                        portable,
                        resume_initialization,
                    },
            } => {
                let config = self.config(&options).await?;
                let topic = config.topic.ok_or(Error::Prerequisite)?;
                let profile = profile.profile();
                if bootstrap_root != (profile == Profile::Root) {
                    return Err(Error::Arguments);
                }
                let authority = if profile == Profile::Root {
                    if root_authority.is_some() {
                        return Err(Error::Arguments);
                    }
                    [0; 64]
                } else {
                    output::fixed(&root_authority.ok_or(Error::Prerequisite)?)?
                };
                let mut purposes = vec!["audit".into(), "rotate".into(), "transfer".into()];
                if profile == Profile::Root {
                    purposes.push("register-policy".into());
                    purposes.sort();
                }
                let policy = ArkPolicy::new(PolicyManifest {
                    profile,
                    domain,
                    network_id: config.network.clone(),
                    identity_id: identity.clone(),
                    allowed_purposes: purposes,
                    root_authority: authority,
                    max_lifetime_secs: 600,
                })?;
                let binding = WalletBinding {
                    metadata: VaultMetadata {
                        wallet_id: ark30_crypto::random_array().map_err(|_| Error::Worker)?,
                        identity,
                        policy_id: *policy.policy_id(),
                        network: config.network.clone(),
                    },
                    policy,
                    chain_scope: ChainScope::new(&config.network, &topic)?,
                };
                let password_mode = portable || options.password_stdin;
                let password = if password_mode {
                    Some(self.new_password("New vault password: ").await?)
                } else {
                    None
                };
                let data = options.data;
                let name = options.wallet;
                self.worker(move||{
                    let directory=files::wallet_dir(&data,&name,true)?;
                    let store=FileStore::open(directory.join("wallet.vault"))?;
                    if store.read()?.is_some(){return Err(Error::AlreadyExists);}
                    let control=files::initialize_control(&directory.join("binding.cbor"),Control {binding,password:password_mode},resume_initialization)?;
                    let binding=control.binding;
                    files::make_dir(&directory.join("artifacts"))?;
                    let trust=if profile==Profile::Root {InitialTrust::RootBootstrap}else{InitialTrust::AwaitRootRegistration};
                    let (mut wallet,calibration)=if let Some(password)=password {
                        let calibration=KdfParameters::calibrate(&password,64*1024,Duration::from_millis(250))?;
                        let value=json!({"memory_kib":calibration.parameters.memory_kib,"iterations":calibration.parameters.iterations,"lanes":calibration.parameters.lanes,
                            "measured_micros":calibration.elapsed.as_micros() as u64,"target_reached":calibration.target_reached});
                        (Wallet::create_password(store,binding,&password,calibration.parameters,trust,Arc::new(RustCryptoFactory))?,Some(value))
                    }else{let key=match native_create(&binding.metadata.wallet_id) {Err(Error::Wallet(ark30_wallet::Error::Storage(ark30_keystore::Error::AlreadyExists))) if resume_initialization=>native_load(&binding.metadata.wallet_id)?,result=>result?};(Wallet::create_wrapped(store,binding,key,trust,Arc::new(RustCryptoFactory))?,None)};
                    let status=wallet.status()?;wallet.lock();
                    Ok(CommandResult::new("wallet.init",json!({"status":output::status(&status),"profile":output::profile(profile),"keystore":if password_mode{"password"}else{"native-wrapping-key"},
                        "activation_required":profile!=Profile::Root,"kdf_calibration":calibration,"trusted_root_bootstrap":bootstrap_root})))
                }).await
            }
            Command::Wallet {
                command: WalletCommand::Restore { file },
            } => self.restore(&options, file).await,
            Command::Wallet {
                command: WalletCommand::Backup { file },
            } => {
                let client = self.open(&options, true).await?;
                let password = self.new_password("New backup password: ").await?;
                let binding = client.binding().clone();
                let output = file.clone();
                let target = self
                    .worker(move || {
                        let target = FileStore::open(&output)?;
                        if target.read()?.is_some() {
                            return Err(Error::AlreadyExists);
                        }
                        files::write_new(
                            &files::backup_binding(&output)?,
                            &Control {
                                binding,
                                password: true,
                            }
                            .encode()?,
                        )?;
                        Ok(target)
                    })
                    .await?;
                let (parameters, password) = self
                    .worker(move || {
                        Ok((
                            KdfParameters::calibrate(
                                &password,
                                64 * 1024,
                                Duration::from_millis(250),
                            )?
                            .parameters,
                            password,
                        ))
                    })
                    .await?;
                client
                    .backup_to_password(target, SecretPassword::new(password)?, parameters)
                    .await?;
                Ok(CommandResult::new(
                    "wallet.backup",
                    json!({"created":true,"complete_state_and_journals":true,"restore_requires_latest_checkpoint":true}),
                ))
            }
            Command::Wallet { command } => {
                let authenticate = matches!(
                    command,
                    WalletCommand::Unlock | WalletCommand::Status { authenticate: true }
                );
                let client = self.open(&options, authenticate).await?;
                let label = match command {
                    WalletCommand::Lock => {
                        client.lock().await?;
                        "wallet.lock"
                    }
                    WalletCommand::Unlock => "wallet.unlock",
                    WalletCommand::Status { .. } => "wallet.status",
                    _ => return Err(Error::Arguments),
                };
                let status = client.status().await?;
                Ok(CommandResult::new(label, output::status(&status)))
            }
            Command::Policy {
                command: PolicyCommand::Registration { file },
            } => {
                let client = self.open(&options, true).await?;
                let status = client.status().await?;
                let state = status.state.ok_or(Error::InvalidInput)?;
                if status.registered != Some(false)
                    || state.current_epoch != 0
                    || state.next_sequence != 0
                    || state.recovery_epoch != 0
                {
                    return Err(Error::InvalidInput);
                }
                let registration = ark30_core::PolicyRegistration {
                    policy: client.binding().policy.clone(),
                    initial_commitment: state.current_commitment,
                };
                self.worker(move || {
                    let bytes = registration.encode()?;
                    files::write_new(&file, &bytes)?;
                    Ok(())
                })
                .await?;
                Ok(CommandResult::new(
                    "policy.registration",
                    json!({"exported":true,"unsigned":true,"root_approval_required":true,"initial_commitment":output::hex(&state.current_commitment)}),
                ))
            }
            Command::Policy {
                command:
                    PolicyCommand::Activate {
                        file,
                        root_policy,
                        root_state,
                        transaction,
                    },
            } => {
                let client = self.open(&options, true).await?;
                let (registration, artifact) = self
                    .worker(move || {
                        let signed = SignedAuthorization::decode(&files::read(&file, 128 * 1024)?)?;
                        let historical_time =
                            ark30_core::AuthorizationEnvelope::decode(&signed.envelope_bytes)?
                                .issued_at;
                        let policy = ArkPolicy::decode(&files::read(&root_policy, 8192)?)?;
                        let state = decode_state(&files::read(&root_state, 4096)?)?;
                        let registration = ark30_core::verify_policy_registration(
                            &ark30_crypto::RustCryptoProvider::new(),
                            &policy,
                            &state,
                            &signed,
                            historical_time,
                        )
                        .map_err(Error::Verification)?;
                        let artifact = ark30_chain::AuthorizationArtifact::new(
                            policy,
                            signed,
                            registration.root_authorization(),
                        )?;
                        let hash = ark30_crypto::hash_parts(&[&artifact.encode()?]);
                        let reference = artifact.reference(
                            registration.root_authorization(),
                            &format!("ark30:local:sha3-512:{}", output::hex(&hash)),
                        )?;
                        Ok((registration, reference))
                    })
                    .await?;
                let services = self.services.as_ref().ok_or(Error::Prerequisite)?;
                let adapter = services
                    .adapter(client.binding())?
                    .ok_or(Error::Prerequisite)?;
                let plan = SubmissionPlan::new(client.binding().chain_scope.clone(), &transaction)?;
                let query = tokio::time::timeout(
                    Duration::from_secs(20),
                    ark30_chain::query_anchor(
                        adapter.as_ref(),
                        registration.root_authorization(),
                        &artifact,
                        &plan,
                    ),
                )
                .await
                .map_err(|_| {
                    Error::Client(ark30_client::Error::Chain(ark30_chain::Error::Unavailable))
                })??
                .ok_or(Error::Prerequisite)?;
                let anchor = self
                    .worker(move || Ok(ark30_chain::validate_queried_anchor(query)?))
                    .await?;
                client.activate_registered(registration, anchor).await?;
                Ok(CommandResult::new(
                    "policy.activate",
                    output::status(&client.status().await?),
                ))
            }
            Command::Identity { .. }
            | Command::Policy {
                command: PolicyCommand::Show { .. },
            } => {
                let client = self.open(&options, false).await?;
                let policy = client.binding().policy.clone();
                let data = json!({"configured_only":true,"identity":policy.manifest().identity_id,"network":policy.manifest().network_id,"domain":policy.manifest().domain,
                    "policy_id":output::hex(policy.policy_id()),"profile":output::profile(policy.manifest().profile),"root_authority":output::hex(&policy.manifest().root_authority),
                    "allowed_purposes":policy.manifest().allowed_purposes,"maximum_lifetime_seconds":policy.manifest().max_lifetime_secs,"topic":client.binding().chain_scope.topic()});
                let label = match cli.command {
                    Command::Policy {
                        command: PolicyCommand::Show { file },
                    } => {
                        if let Some(file) = file {
                            self.worker(move || files::write_new(&file, &policy.encode()?))
                                .await?;
                        }
                        "policy.show"
                    }
                    _ => "identity.show",
                };
                Ok(CommandResult::new(label, data))
            }
            Command::Operation {
                command:
                    OperationCommand::Verify {
                        file,
                        policy,
                        state,
                        purpose,
                    },
            } => {
                let now = self.clock.now()?;
                self.worker(move||{
                    let signed=SignedAuthorization::decode(&files::read(&file,128*1024)?)?;
                    let policy=ArkPolicy::decode(&files::read(&policy,8192)?)?;
                    let state=decode_state(&files::read(&state,4096)?)?;
                    let verified=ark30_core::verify_authorization(&ark30_crypto::RustCryptoProvider::new(),&policy,&state,&signed,VerificationContext::new(now,&purpose)).map_err(Error::Verification)?;
                    Ok(CommandResult::new("operation.verify",json!({"verified":true,"authorization_id":output::hex(verified.authorization_id()),"signed_hash":output::hex(verified.artifact_hash()),
                        "policy_id":output::hex(policy.policy_id()),"profile":output::profile(policy.manifest().profile),"network":verified.envelope().network_id,"purpose":purpose,"state_mutated":false,"anchoring_verified":false})))
                }).await
            }
            Command::Operation {
                command: OperationCommand::Inspect,
            } => {
                let client = self.open(&options, true).await?;
                Ok(CommandResult::new(
                    "operation.inspect",
                    output::inspection(&client.inspect().await?),
                ))
            }
            Command::Operation {
                command: OperationCommand::Export { file },
            } => {
                let client = self.open(&options, true).await?;
                let signed = client.export_signed().await?;
                let data=self.worker(move||{let bytes=signed.encode()?;files::write_new(&file,&bytes)?;Ok(json!({"exported":true,"bytes":bytes.len(),"signed_hash":output::hex(&signed.artifact_hash()?)}))}).await?;
                Ok(CommandResult::new("operation.export", data))
            }
            Command::Operation {
                command:
                    OperationCommand::Prepare {
                        file,
                        purpose,
                        context,
                        lifetime,
                    },
            } => {
                let client = self.open(&options, true).await?;
                client.reconcile().await?;
                let (operation, context) = self
                    .worker(move || {
                        Ok((
                            files::read(&file, ark30_core::MAX_OPERATION)?,
                            context
                                .map(|path| files::read(&path, ark30_core::MAX_OPERATION))
                                .transpose()?
                                .unwrap_or_default(),
                        ))
                    })
                    .await?;
                client
                    .prepare(OperationDraft {
                        purpose,
                        operation,
                        context,
                        lifetime_secs: lifetime,
                    })
                    .await?;
                Ok(CommandResult::new(
                    "operation.prepare",
                    output::inspection(&client.inspect().await?),
                ))
            }
            Command::Operation {
                command: OperationCommand::Sign { prepared },
            } => {
                let expected = output::fixed(&prepared)?;
                let client = self.open(&options, true).await?;
                client.reconcile().await?;
                Ok(CommandResult::new(
                    "operation.sign",
                    self.sign(&client, &options, Some(expected)).await?,
                ))
            }
            Command::Operation {
                command: OperationCommand::Cancel { prepared },
            } => {
                let expected = output::fixed::<64>(&prepared)?;
                let client = self.open(&options, true).await?;
                client.reconcile().await?;
                client.cancel_prepared(expected).await?;
                Ok(CommandResult::new(
                    "operation.cancel",
                    json!({"cancelled":true,"authorization_id":output::hex(&expected),
                        "current_checkpoint_unchanged":true,"status":output::status(&client.status().await?)}),
                ))
            }
            Command::Operation {
                command: OperationCommand::Submit { file },
            } => {
                let client = self.open(&options, true).await?;
                let saved = client.export_signed().await?;
                self.worker(move || {
                    let bytes = files::read(&file, 128 * 1024)?;
                    if saved.encode()? != bytes {
                        return Err(Error::InvalidInput);
                    }
                    Ok(())
                })
                .await?;
                let status = client.status().await?;
                if !matches!(
                    status.pending,
                    Some(ark30_wallet::PendingState::Submitted { .. })
                ) {
                    client.reconcile().await?;
                }
                let outcome = client.submit().await?;
                Ok(CommandResult::new(
                    "operation.submit",
                    json!({"outcome":workflow(outcome),"status":output::status(&client.status().await?)}),
                ))
            }
            Command::Rotate {
                command: RotateCommand::Status,
            } => {
                let client = self.open(&options, true).await?;
                Ok(CommandResult::new(
                    "rotate.status",
                    output::status(&client.status().await?),
                ))
            }
            Command::Rotate {
                command: RotateCommand::Reconcile,
            } => {
                let client = self.open(&options, true).await?;
                let outcome = client.reconcile().await?;
                Ok(CommandResult::new(
                    "rotate.reconcile",
                    json!({"outcome":workflow(outcome),"status":output::status(&client.status().await?)}),
                ))
            }
            Command::Rotate {
                command: RotateCommand::Prepare,
            } => {
                let client = self.open(&options, true).await?;
                client.reconcile().await?;
                let operation = ark30_codec::encode(&ark30_codec::Value::Map(vec![
                    (1, ark30_codec::Value::Unsigned(1)),
                    (2, ark30_codec::Value::Text("ark30:rotate".into())),
                ]))?;
                client
                    .prepare(OperationDraft {
                        purpose: "rotate".into(),
                        operation,
                        context: vec![],
                        lifetime_secs: 600,
                    })
                    .await?;
                Ok(CommandResult::new(
                    "rotate.prepare",
                    output::inspection(&client.inspect().await?),
                ))
            }
            Command::Chain {
                command: ChainCommand::Anchor { authorization },
            } => {
                let expected = output::fixed::<64>(&authorization)?;
                let client = self.open(&options, true).await?;
                if client.inspect().await?.authorization_id() != &expected {
                    return Err(Error::InvalidInput);
                }
                if !matches!(
                    client.status().await?.pending,
                    Some(ark30_wallet::PendingState::Submitted { .. })
                ) {
                    client.reconcile().await?;
                }
                let outcome = client.submit().await?;
                Ok(CommandResult::new(
                    "chain.anchor",
                    json!({"outcome":workflow(outcome),"status":output::status(&client.status().await?)}),
                ))
            }
            Command::Demo {
                command:
                    DemoCommand::Transfer {
                        to,
                        hbar,
                        execute,
                        memo,
                    },
            } => {
                let config = self.config(&options).await?;
                let operator = config.operator.ok_or(Error::Prerequisite)?;
                let intent = ark30_chain::TransferIntent::new(
                    &config.network,
                    operator,
                    to.parse()?,
                    ark30_chain::Tinybars::parse_hbar(&hbar)?,
                    config.fee,
                    &memo,
                    if execute {
                        ark30_chain::ExecutionMode::Execute
                    } else {
                        ark30_chain::ExecutionMode::AuditOnly
                    },
                )?;
                let client = self.open(&options, true).await?;
                client.reconcile().await?;
                client
                    .prepare(OperationDraft {
                        purpose: "transfer".into(),
                        operation: intent.encode()?,
                        context: vec![],
                        lifetime_secs: 600,
                    })
                    .await?;
                self.sign(&client, &options, None).await?;
                let anchored = client.submit().await?;
                let native = if execute && anchored == ark30_client::WorkflowOutcome::Rotated {
                    Some(client.execute_pending().await?)
                } else {
                    None
                };
                Ok(CommandResult::new(
                    "demo.transfer",
                    json!({"mode":if execute{"execute"}else{"audit-only"},"authorization":workflow(anchored),"execution":native.map(workflow),
                    "evidence_kind":self.services.as_ref().map_or("unavailable",|s|s.evidence_kind()),"native_network_authority":"configured Hedera operator","ark_enforcement_scope":"ARK-30 application gate","status":output::status(&client.status().await?)}),
                ))
            }
            Command::Doctor => self.doctor(&options).await,
            Command::Demo {
                command:
                    DemoCommand::RunE2e {
                        network,
                        to,
                        hbar,
                        memo,
                        execute,
                        audit_only,
                        wait_seconds,
                        report_file,
                    },
            } => {
                if audit_only && execute {
                    return Err(Error::Arguments);
                }
                crate::e2e::run(
                    self,
                    &options,
                    crate::e2e::Request {
                        network: network.namespace().into(),
                        to,
                        hbar,
                        memo,
                        execute,
                        wait_seconds,
                        report_file,
                    },
                )
                .await
            }
            Command::Chain {
                command:
                    ChainCommand::Publish {
                        artifact,
                        native_transaction,
                    },
            } => {
                let config = self.config(&options).await?;
                let selection = match (artifact, native_transaction) {
                    (Some(path), None) => crate::PublicationSelection::Authorization(path),
                    (None, Some(id)) => crate::PublicationSelection::Native(id),
                    _ => return Err(Error::Arguments),
                };
                let service = self.services.as_ref().ok_or(Error::Prerequisite)?;
                let review = service
                    .publication_review(selection, &config.network)
                    .await?;
                let view = review.view();
                if view.get("operation").and_then(Value::as_str)
                    != Some("native-public-file-publish")
                    || view.get("network").and_then(Value::as_str) != Some(config.network.as_str())
                    || view.get("authorization_topic").and_then(Value::as_str)
                        != config.topic.as_deref()
                    || view.get("catalogue_topic").and_then(Value::as_str)
                        != config.catalogue_topic.as_deref()
                    || view.get("payer").and_then(Value::as_str)
                        != config.operator.map(|id| id.to_string()).as_deref()
                    || view
                        .get("maximum_announcement_fee_tinybars")
                        .and_then(Value::as_u64)
                        .is_none_or(|fee| fee == 0 || fee > config.fee.value())
                {
                    return Err(Error::InvalidInput);
                }
                if review.approval_required() && !options.yes {
                    let view = view.clone();
                    let interaction = self.interaction.clone();
                    if !self
                        .worker(move || {
                            interaction
                                .lock()
                                .map_err(|_| Error::Worker)?
                                .approve_native_setup(&view)
                        })
                        .await?
                    {
                        return Err(Error::ApprovalDenied);
                    }
                }
                Ok(CommandResult::new(
                    "chain.publish",
                    service.publish_public_file(review).await?,
                ))
            }
            Command::Chain {
                command:
                    command @ (ChainCommand::Topic {
                        command: TopicCommand::Create,
                    }
                    | ChainCommand::Catalogue {
                        command: TopicCommand::Create,
                    }),
            } => {
                let catalogue = matches!(command, ChainCommand::Catalogue { .. });
                let config = self.config(&options).await?;
                let expected = config.encode()?;
                let service = self.services.as_ref().ok_or(Error::Prerequisite)?;
                let review = service.topic_creation_review(&config.network).await?;
                if review.view().get("operation").and_then(Value::as_str)
                    != Some(if catalogue {
                        "native-public-catalogue-create"
                    } else {
                        "native-topic-create"
                    })
                {
                    return Err(Error::InvalidInput);
                }
                if review.view().get("payer").and_then(Value::as_str)
                    != config.operator.map(|id| id.to_string()).as_deref()
                    || review
                        .view()
                        .get("maximum_creation_fee_tinybars")
                        .and_then(Value::as_u64)
                        .is_none_or(|fee| fee == 0 || fee > config.fee.value())
                {
                    return Err(Error::InvalidInput);
                }
                if review.approval_required() && !options.yes {
                    let view = review.view().clone();
                    let interaction = self.interaction.clone();
                    if !self
                        .worker(move || {
                            interaction
                                .lock()
                                .map_err(|_| Error::Worker)?
                                .approve_native_setup(&view)
                        })
                        .await?
                    {
                        return Err(Error::ApprovalDenied);
                    }
                }
                let mut result = service.create_topic(review).await?;
                if let Some(topic) = result
                    .get("topic_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                {
                    let path = options.data.join("chain.cbor");
                    self.worker(move || {
                        if catalogue {
                            files::configure_created_catalogue(&path, &expected, &topic)
                        } else {
                            files::configure_created_topic(&path, &expected, &topic)
                        }
                    })
                    .await?;
                    result["topic_configured"] = json!(true);
                } else {
                    result["topic_configured"] = json!(false);
                }
                Ok(CommandResult::new(
                    if catalogue {
                        "chain.catalogue.create"
                    } else {
                        "chain.topic.create"
                    },
                    result,
                ))
            }
            Command::Operation {
                command: OperationCommand::Execute { authorization },
            } => {
                let expected = output::fixed::<64>(&authorization)?;
                let client = self.open(&options, true).await?;
                let initial = client.status().await?;
                if let Some(execution) = &initial.execution {
                    if execution.authorization_id != expected {
                        return Err(Error::InvalidInput);
                    }
                    client.reconcile().await?;
                } else if !initial
                    .execution_history
                    .iter()
                    .any(|entry| entry.receipt.authorization_id() == &expected)
                {
                    return Err(Error::InvalidInput);
                }
                let status = client.status().await?;
                let outcome = if status.execution.is_none() {
                    if !status
                        .execution_history
                        .iter()
                        .any(|entry| entry.receipt.authorization_id() == &expected)
                    {
                        return Err(Error::InvalidInput);
                    }
                    ark30_client::WorkflowOutcome::ExecutionRecorded
                } else {
                    let view = client.inspect_execution().await?;
                    if view.authorization_id() != &expected || view.transfer().is_none() {
                        return Err(Error::InvalidInput);
                    }
                    if options.yes {
                        if view.profile() == Profile::Root && !options.automation.root {
                            return Err(Error::ApprovalDenied);
                        }
                    } else {
                        let interaction = self.interaction.clone();
                        if !self
                            .worker(move || {
                                interaction
                                    .lock()
                                    .map_err(|_| Error::Worker)?
                                    .approve(&view)
                            })
                            .await?
                        {
                            return Err(Error::ApprovalDenied);
                        }
                    }
                    client.execute_pending().await?
                };
                Ok(CommandResult::new(
                    "operation.execute",
                    json!({"authorization_id":output::hex(&expected),"outcome":workflow(outcome),"status":output::status(&client.status().await?),
                    "evidence_kind":self.services.as_ref().map_or("unavailable",|s|s.evidence_kind()),"native_network_authority":"configured Hedera operator","ark_enforcement_scope":"ARK-30 application gate"}),
                ))
            }
            Command::Benchmark {
                command: BenchmarkCommand::Quick,
            } => Ok(CommandResult::new(
                "benchmark.quick",
                self.quick_benchmark().await?,
            )),
            command => {
                let config = self.config(&options).await?;
                let network = config.network.as_str();
                if network != config.network {
                    return Err(Error::InvalidInput);
                }
                let service = self.services.as_ref().ok_or(Error::Prerequisite)?;
                let result = service.command(&command, network).await?;
                Ok(CommandResult::new("network-service", result))
            }
        }
    }
    async fn restore(&self, options: &Options, file: PathBuf) -> Result<CommandResult, Error> {
        let source = self
            .worker({
                let file = file.clone();
                move || Control::decode(&files::read(&files::backup_binding(&file)?, 8192)?)
            })
            .await?;
        if !source.password {
            return Err(Error::InvalidInput);
        }
        let old_password = self.password("Backup password: ").await?;
        let password = self.new_password("New restored vault password: ").await?;
        let options = options.clone();
        self.worker(move||{
            let mut source_wallet=Wallet::open(FileStore::open(&file)?,source.binding.clone(),Arc::new(RustCryptoFactory))?;
            source_wallet.unlock_password(&old_password)?;
            let directory=files::wallet_dir(&options.data,&options.wallet,true)?;let target=FileStore::open(directory.join("wallet.vault"))?;
            if target.read()?.is_some(){return Err(Error::AlreadyExists);}
            files::write_new(&directory.join("binding.cbor"),&source.encode()?)?;
            files::make_dir(&directory.join("artifacts"))?;
            let calibration=KdfParameters::calibrate(&password,64*1024,Duration::from_millis(250))?;
            source_wallet.backup_to_password(target,&password,calibration.parameters)?;
            Ok(CommandResult::new("wallet.restore",json!({"restored":true,"locked":true,"reconciliation_required":true,"new_operation_permitted":false})))
        }).await
    }
    async fn doctor(&self, options: &Options) -> Result<CommandResult, Error> {
        let config = self.config(options).await?;
        let network = config.network.clone();
        let data = options.data.clone();
        let name = options.wallet.clone();
        let now = self.clock.now()?;
        let mut result=self.worker(move||{
            let kat=output::hex(&ark30_crypto::hash_parts(&[b"abc"]))=="b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0";
            let codec=ark30_codec::decode(&[0xa1,1,2]).and_then(|v|ark30_codec::encode(&v)).is_ok_and(|b|b==[0xa1,1,2]);
            let configured=files::wallet_dir(&data,&name,false).is_ok();
            Ok(json!({"ready":false,"provenance":version(),"sha3_known_answer":kat,"canonical_wire_known_answer":codec,
                "primitive_acvp":"not-run-by-doctor","provider_audit_approved":false,"wallet_directory_available":configured,"vault_authenticated":false,
                "network":config.network,"topic":config.topic,"catalogue_topic":config.catalogue_topic,"operator_configured":config.operator.is_some(),"operator_credential":"not-accessed",
                "network_reachability":"not-checked","mirror_reachability":"not-checked","clock_unix_seconds":now,"clock_consensus_tolerance":"not-checked",
                "maximum_fee_tinybars":config.fee.value(),"pending_reconciliation":"unknown-without-authentication"}))
        }).await?;
        if let Ok(client) = self.open(options, false).await {
            result["locked_status"] = output::status(&client.status().await?);
        }
        if let Some(service) = &self.services {
            if let Some(supplied) = service.operator_key_supplied() {
                result["operator_credential"] = json!(if supplied {
                    "supplied-explicitly"
                } else {
                    "not-supplied"
                });
            }
            result["network_checks"] = match service.command(&Command::Doctor, &network).await {
                Ok(checks) => {
                    if let Some(mirror) = checks.get("mirror_reachability") {
                        result["mirror_reachability"] = mirror.clone();
                    }
                    checks
                }
                Err(error) => {
                    json!({"canonical_history":"failed-or-unavailable","error_code":error.code()})
                }
            };
        }
        Ok(CommandResult::new("doctor", result))
    }
}
fn session_options(cli: &Cli) -> Options {
    Options {
        data: cli.data_dir.clone(),
        wallet: cli.wallet.clone(),
        password_stdin: cli.password_stdin,
        yes: cli.yes,
        allow_mainnet: cli.allow_mainnet,
        automation: AutomationPolicy {
            root: cli.allow_root_automation,
            policy_changes: cli.allow_policy_automation,
            recovery: cli.allow_recovery_automation,
            other_purposes: cli.allow_other_automation,
        },
    }
}
fn workflow(value: ark30_client::WorkflowOutcome) -> &'static str {
    match value {
        ark30_client::WorkflowOutcome::Ready => "ready",
        ark30_client::WorkflowOutcome::Pending => "pending",
        ark30_client::WorkflowOutcome::Rotated => "rotated",
        ark30_client::WorkflowOutcome::ExecutionRecorded => "execution-recorded",
    }
}
/// Actual embedded lock/provider/toolchain provenance; audit remains honest.
pub fn version() -> Value {
    json!({"sdk_version":env!("CARGO_PKG_VERSION"),"protocol_version":1,"rust_msrv":"1.88","edition":"2024",
    "lock_sha3_512":output::hex(&ark30_crypto::hash_parts(&[include_bytes!(concat!(env!("OUT_DIR"), "/Cargo.lock"))])),
    "providers":{"ml_dsa":"0.1.1","slh_dsa":"0.1.0","sha3":"0.12.0"},"release_audit":"pending","mainnet_compiled":cfg!(feature="mainnet")})
}
pub(crate) fn decode_state(bytes: &[u8]) -> Result<IdentityState, Error> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Checkpoint {
        identity_id: String,
        policy_id: String,
        current_epoch: u64,
        next_sequence: u64,
        current_commitment: String,
        recovery_epoch: u64,
    }
    let state: Checkpoint = serde_json::from_slice(bytes).map_err(|_| Error::InvalidInput)?;
    Ok(IdentityState {
        identity_id: state.identity_id,
        policy_id: output::fixed(&state.policy_id)?,
        current_epoch: state.current_epoch,
        next_sequence: state.next_sequence,
        current_commitment: output::fixed(&state.current_commitment)?,
        recovery_epoch: state.recovery_epoch,
    })
}
#[cfg(feature = "native-keyring")]
fn native_create(id: &[u8; 16]) -> Result<ark30_keystore::WrappingKey, Error> {
    use ark30_keystore::WrappingKeyStore;
    Ok(ark30_keystore::NativeWrappingKeys::new("org.hol.ark30")?.create(id)?)
}
#[cfg(feature = "native-keyring")]
fn native_load(id: &[u8; 16]) -> Result<ark30_keystore::WrappingKey, Error> {
    use ark30_keystore::WrappingKeyStore;
    Ok(ark30_keystore::NativeWrappingKeys::new("org.hol.ark30")?.load(id)?)
}
#[cfg(not(feature = "native-keyring"))]
fn native_create(_: &[u8; 16]) -> Result<ark30_keystore::WrappingKey, Error> {
    Err(Error::Prerequisite)
}
#[cfg(not(feature = "native-keyring"))]
fn native_load(_: &[u8; 16]) -> Result<ark30_keystore::WrappingKey, Error> {
    Err(Error::Prerequisite)
}

struct UnavailableObserver(ChainScope);
impl ChainAdapter for UnavailableObserver {
    fn scope(&self) -> &ChainScope {
        &self.0
    }
    fn prepare_anchor<'a>(
        &'a self,
        _: &'a VerifiedAuthorization,
        _: &'a ArtifactReference,
    ) -> ChainFuture<'a, SubmissionPlan> {
        Box::pin(async { Err(ark30_chain::Error::Unavailable) })
    }
    fn anchor_authorization<'a>(
        &'a self,
        _: &'a VerifiedAuthorization,
        _: &'a ArtifactReference,
        _: &'a SubmissionPlan,
    ) -> ChainFuture<'a, ark30_chain::SubmissionOutcome> {
        Box::pin(async { Err(ark30_chain::Error::Unavailable) })
    }
    fn lookup_anchor<'a>(
        &'a self,
        _: &'a [u8; 64],
        _: &'a SubmissionPlan,
        _: &'a ArtifactReference,
    ) -> ChainFuture<'a, Option<ark30_chain::AnchorObservation>> {
        Box::pin(async { Err(ark30_chain::Error::Unavailable) })
    }
    fn lookup_state<'a>(
        &'a self,
        _: &'a str,
        _: &'a [u8; 64],
    ) -> ChainFuture<'a, Option<ark30_chain::StateObservation>> {
        Box::pin(async { Err(ark30_chain::Error::Unavailable) })
    }
    fn execute_operation<'a>(
        &'a self,
        _: &'a VerifiedAuthorization,
        _: &'a ark30_chain::ValidatedAnchor,
        _: &'a SubmissionPlan,
    ) -> ChainFuture<'a, ark30_chain::ExecutionOutcome> {
        Box::pin(async { Err(ark30_chain::Error::Unavailable) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checkpoint_json_rejects_duplicate_unknown_missing_and_overflow_fields() {
        let state = IdentityState {
            identity_id: "fixture".into(),
            policy_id: [1; 64],
            current_epoch: 0,
            next_sequence: 0,
            current_commitment: [2; 64],
            recovery_epoch: 0,
        };
        let value = output::state(&state);
        let pretty = serde_json::to_vec_pretty(&value).unwrap();
        assert_eq!(decode_state(&pretty).unwrap(), state);
        let text = serde_json::to_string(&value).unwrap();
        let duplicate = format!("{{\"current_epoch\":0,{}", &text[1..]);
        assert!(decode_state(duplicate.as_bytes()).is_err());
        let mut unknown = value.clone();
        unknown["extra"] = json!(1);
        assert!(decode_state(&serde_json::to_vec(&unknown).unwrap()).is_err());
        let mut missing = value;
        missing.as_object_mut().unwrap().remove("current_epoch");
        assert!(decode_state(&serde_json::to_vec(&missing).unwrap()).is_err());
        let overflow = text.replace(
            "\"current_epoch\":0",
            "\"current_epoch\":18446744073709551616",
        );
        assert!(decode_state(overflow.as_bytes()).is_err());
    }
}
