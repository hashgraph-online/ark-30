use crate::{Error, output};
use ark30_chain::{AuthorizationArtifact, ExecutionStatus, NumericAccountId};
use ark30_client::{BlockingPool, Clock};
use ark30_core::VerifiedAuthorization;
use ark30_hedera::*;
use serde_json::{Value, json};
use std::{future::Future, path::PathBuf, sync::Arc, time::Duration};

/// Explicit public source selected for paid availability publication.
pub enum PublicationSelection {
    /// Complete bounded canonical public authorization artifact.
    Authorization(PathBuf),
    /// Original public native record in the configured durable journal.
    Native(String),
}

/// Typed public disclosure, never a wallet/native signing key. Authorization
/// requires a private token obtained under independently pinned canonical trust.
pub enum PublicationContent {
    /// Complete original artifact and its matching private pure verification.
    Authorization {
        /// Exact canonical public artifact, including its original signed bytes.
        artifact: Box<AuthorizationArtifact>,
        /// Matching opaque verification under independently selected trust.
        verified: Box<VerifiedAuthorization>,
    },
    /// Original structurally checked public native record; no execution claim.
    Native(Box<SavedNativeTransaction>),
}
impl PublicationContent {
    fn encoding(&self) -> Result<Hcs1Encoding, Error> {
        match self {
            Self::Authorization { artifact, verified } => {
                Hcs1Encoding::authorization(artifact, verified)
            }
            Self::Native(record) => Hcs1Encoding::native_record(record),
        }
        .map_err(crate::hedera::network_error)
    }
    fn reference(
        &self,
        scope: ark30_chain::ChainScope,
        file: Hcs1Reference,
    ) -> Result<PublicFileReference, Error> {
        match self {
            Self::Authorization { artifact, .. } => {
                PublicFileReference::authorization(scope, artifact.receipt(), file)
            }
            Self::Native(record) => PublicFileReference::native_record(record.plan(), file),
        }
        .map_err(crate::hedera::network_error)
    }
}
/// Explicit original public journals and conventional native publication authority.
pub struct PublicPublicationInput {
    /// Authorization scope/network/mirror; never learned from public content.
    pub config: HederaConfig,
    /// Actual separate configured public catalogue.
    pub catalogue_topic: NumericAccountId,
    /// Original independently checked catalogue creation journal.
    pub catalogue_creations: Arc<dyn CatalogueCreationStore>,
    /// Exact original file payload/creation journal.
    pub file_creations: Arc<dyn Hcs1CreationStore>,
    /// Original per-index native chunk journal.
    pub uploads: Arc<dyn Hcs1UploadStore>,
    /// Original native catalogue announcement journal.
    pub announcements: Arc<dyn PublicAnnouncementStore>,
    /// Deliberately supplied operator/submit authority; None is recovery only.
    pub operator_key: Option<hiero_sdk::PrivateKey>,
    /// Trusted application clock, refreshed at each new native step.
    pub clock: Arc<dyn Clock>,
    /// Bounded public hashing/encoding/native/store workers.
    pub workers: BlockingPool,
}
struct NativePublication {
    creator: Arc<Hcs1Provisioner>,
    uploader: Arc<Hcs1Uploader>,
    key: hiero_sdk::PrivateKey,
}
/// One complete fee/disclosure review; public JSON cannot mint or replace it.
/// ```compile_fail
/// let forged = ark30_cli::PublicPublicationReview {};
/// ```
pub struct PublicPublicationReview {
    owner: [u8; 64],
    view: Value,
    content: Option<PublicationContent>,
    prepared: Option<PreparedHcs1Creation>,
}
impl PublicPublicationReview {
    /// Public complete content/native fee/renewal review, without raw signatures.
    pub fn view(&self) -> &Value {
        &self.view
    }
    /// Whether any remaining native request needs explicit disclosure/fee approval.
    pub fn approval_required(&self) -> bool {
        self.prepared.is_some()
    }
}
/// Bounded native file/announcement orchestration. It never obtains PQ custody,
/// advances ARK state or initiates a new native value-transfer body.
pub struct PublicPublicationServices {
    input: PublicPublicationInput,
    native: Option<NativePublication>,
    owner: [u8; 64],
    admission: Arc<tokio::sync::Semaphore>,
}
impl PublicPublicationServices {
    /// Validate explicit scope/catalogue and adopt journals; no RPC/discovery.
    pub fn new(mut input: PublicPublicationInput) -> Result<Self, Error> {
        let catalogue = input
            .config
            .connection()
            .with_topic(input.catalogue_topic)
            .map_err(crate::hedera::network_error)?;
        PublicFileCatalogue::new(&input.config, catalogue, input.workers.clone())
            .map_err(crate::hedera::network_error)?;
        let native = input
            .operator_key
            .take()
            .map(|key| {
                Ok::<_, Error>(NativePublication {
                    creator: Arc::new(Hcs1Provisioner::new(input.config.connection(), key.clone())),
                    uploader: Arc::new(
                        Hcs1Uploader::new(
                            input.config.connection(),
                            key.clone(),
                            input.workers.clone(),
                        )
                        .map_err(crate::hedera::network_error)?,
                    ),
                    key,
                })
            })
            .transpose()?;
        Ok(Self {
            input,
            native,
            owner: ark30_crypto::random_array().map_err(|_| Error::Worker)?,
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
    /// Exact immutable authorization scope for caller/service binding.
    pub fn config(&self) -> &HederaConfig {
        &self.input.config
    }
    /// Independently configured actual catalogue, separate from authorization.
    pub fn catalogue_topic(&self) -> NumericAccountId {
        self.input.catalogue_topic
    }
    async fn catalogue(&self) -> Result<CreatedPublicCatalogue, Error> {
        let config = self.input.config.connection();
        let store = self.input.catalogue_creations.clone();
        let c = config.clone();
        let saved = self
            .input
            .workers
            .run(move || Ok(store.load(&c)))
            .await?
            .map_err(crate::hedera::network_error)?
            .ok_or(Error::Prerequisite)?;
        let proof = CreatedPublicCatalogue::observe(config, saved, &self.input.workers)
            .await
            .map_err(crate::hedera::network_error)?
            .ok_or(Error::Prerequisite)?;
        if proof.topic() != self.input.catalogue_topic {
            return Err(Error::InvalidInput);
        }
        Ok(proof)
    }
    /// Build a complete aggregate review without saving creation/native bytes or
    /// sending. Existing complete original outcomes recover without native keys.
    pub async fn review(
        &self,
        content: PublicationContent,
    ) -> Result<PublicPublicationReview, Error> {
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Prerequisite)?;
        let scope = self.input.config.scope().clone();
        let (content, encoding) = self
            .input
            .workers
            .run(move || {
                Ok((|| {
                    match &content {
                        PublicationContent::Authorization { artifact, verified } => {
                            artifact.reference(verified, "review:public-file")?;
                            if verified.envelope().network_id != scope.network() {
                                return Err(Error::InvalidInput);
                            }
                        }
                        PublicationContent::Native(record) => {
                            if record.plan().scope() != &scope {
                                return Err(Error::InvalidInput);
                            }
                        }
                    }
                    let encoding = content.encoding()?;
                    Ok::<_, Error>((content, encoding))
                })())
            })
            .await??;
        let catalogue = self.catalogue().await?;
        let cfg = self.input.config.connection();
        let store = self.input.file_creations.clone();
        let hash = *encoding.hash();
        let saved = self
            .input
            .workers
            .run(move || Ok(store.load(&cfg, &hash)))
            .await?
            .map_err(crate::hedera::network_error)?;
        if let Some(file) = &saved {
            let expected = hash;
            let checked = file.clone();
            let size = encoding.original_size();
            self.input
                .workers
                .run(move || {
                    Ok((|| {
                        if checked.file_hash() != &expected || checked.original_size() != size {
                            return Err(Error::InvalidInput);
                        }
                        checked.inspect().map_err(crate::hedera::network_error)?;
                        Ok::<_, Error>(())
                    })())
                })
                .await??;
        }
        if let Some(file) = &saved {
            if let Some(published) =
                Hcs1UploadObserver::new(self.input.config.connection(), self.input.workers.clone())
                    .map_err(crate::hedera::network_error)?
                    .verify(Arc::new(file.clone()), self.input.uploads.clone())
                    .await
                    .map_err(crate::hedera::network_error)?
            {
                let reference = content.reference(
                    self.input.config.scope().clone(),
                    published.reference().clone(),
                )?;
                let store = self.input.announcements.clone();
                let r = reference.clone();
                let topic = self.input.catalogue_topic;
                let signed = self
                    .input
                    .workers
                    .run(move || {
                        Ok((|| {
                            let Some(reservation) = store.reservation(&r, topic)? else {
                                return Ok(None);
                            };
                            if reservation.reference() != &r
                                || reservation.catalogue_topic() != topic
                            {
                                return Err(ark30_hedera::Error::BindingMismatch);
                            }
                            let saved = store.saved(&reservation)?;
                            if saved
                                .as_ref()
                                .is_some_and(|saved| saved.reservation() != &reservation)
                            {
                                return Err(ark30_hedera::Error::BindingMismatch);
                            }
                            Ok(saved)
                        })())
                    })
                    .await?
                    .map_err(crate::hedera::network_error)?;
                if let Some(signed) = signed {
                    check_prerequisites(&signed, &published, &catalogue)?;
                    if let Some(outcome) = query_public_announcement(
                        &self.input.config,
                        self.input.catalogue_topic,
                        signed.clone(),
                        &self.input.workers,
                    )
                    .await
                    .map_err(crate::hedera::network_error)?
                    {
                        let view = outcome_view(
                            &reference,
                            &published,
                            &outcome,
                            &self.input.config,
                            self.input.catalogue_topic,
                        );
                        return Ok(PublicPublicationReview {
                            owner: self.owner,
                            view,
                            content: None,
                            prepared: None,
                        });
                    }
                }
            }
        }
        let native = self.native.as_ref().ok_or(Error::Prerequisite)?;
        // Require the supplied native key to reproduce the original catalogue
        // before any file preparation or paid request can occur.
        let checker = CatalogueProvisioner::new(
            self.input.config.connection(),
            native.key.clone(),
            self.input.workers.clone(),
        );
        let restored = checker
            .prepare(
                self.input.catalogue_creations.clone(),
                self.input.clock.now()?,
            )
            .await
            .map_err(crate::hedera::network_error)?;
        if restored.public_record().bytes() != catalogue.creation_record().bytes() {
            return Err(Error::InvalidInput);
        }
        let prepared = if saved.is_some() {
            native
                .creator
                .restore(self.input.file_creations.clone(), hash, &self.input.workers)
                .await
                .map_err(crate::hedera::network_error)?
                .ok_or(Error::Prerequisite)?
        } else {
            let creator = native.creator.clone();
            let now = self.input.clock.now()?;
            self.input
                .workers
                .run(move || Ok(creator.prepare(encoding, now)))
                .await?
                .map_err(crate::hedera::network_error)?
        };
        let config = self.input.config.clone();
        let cat = self.input.catalogue_topic;
        let disclosure = match &content {
            PublicationContent::Authorization { .. } => {
                json!({"content_kind":"authorization","original_native_transaction_id":null})
            }
            PublicationContent::Native(record) => {
                json!({"content_kind":"native-record","original_native_transaction_id":record.plan().transaction_id(),"public_signed_bytes_relayable_for_original_body_while_valid":true})
            }
        };
        let (prepared,view)=self.input.workers.run(move ||Ok((|| {
            let review=prepared.inspect().map_err(crate::hedera::network_error)?;
            let total=review.maximum_total_fee_tinybars.checked_add(config.maximum_fee().value()).filter(|sum|*sum<=i64::MAX as u64).ok_or(Error::Limit)?;
            let view=json!({"operation":"native-public-file-publish","network":config.scope().network(),"authorization_topic":config.scope().topic(),"catalogue_topic":cat.to_string(),
                "file_sha3_512":output::hex(&review.file_hash),"original_size":review.original_size,"chunk_count":review.chunk_count,
                "creation_transaction_id":prepared.public_record().native().plan().transaction_id(),"payer":review.native.payer.to_string(),"node":review.native.node.to_string(),
                "maximum_file_creation_and_chunk_fee_tinybars":review.maximum_total_fee_tinybars,"maximum_announcement_fee_tinybars":config.maximum_fee().value(),"maximum_total_original_fee_tinybars":total,
                "duplicate_retry_fees_excluded":true,"existing_catalogue_creation_fee_excluded":true,"renewal_fees_excluded":true,
                "auto_renew_account":review.native.payer.to_string(),"auto_renew_period_seconds":review.native.auto_renew_period_seconds,"submit_key_public_hex":output::hex(&review.native.submit_key),
                "submit_algorithm":review.native.submit_algorithm,"topic_memo":review.native.topic_memo,"admin_key_present":review.native.admin_key_present,
                "native_network_authority":"configured Hedera operator","ark_enforcement_scope":"public availability; no new ARK authorization or native transfer body",
                    "ark_state_rotated":false,"native_execution_verified":false,"raw_signatures_included":false,"approval_required":true,"outcome":"approval-required","public_disclosure":disclosure});
            Ok::<_,Error>((prepared,view))
        })())).await??;
        Ok(PublicPublicationReview {
            owner: self.owner,
            view,
            content: Some(content),
            prepared: Some(prepared),
        })
    }
    /// Consume the exact aggregate review after explicit approval. An owned
    /// task keeps admission/journals through waiter cancellation. Every newly
    /// planned chunk uses the current clock; existing identities remain fixed.
    pub async fn publish(
        self: &Arc<Self>,
        review: PublicPublicationReview,
    ) -> Result<Value, Error> {
        if review.owner != self.owner {
            return Err(Error::InvalidInput);
        }
        if review.prepared.is_none() {
            return Ok(review.view);
        }
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Prerequisite)?;
        let service = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            service.publish_inner(review).await
        })
        .await
        .map_err(|_| Error::Worker)?
    }
    async fn publish_inner(&self, review: PublicPublicationReview) -> Result<Value, Error> {
        let native = self.native.as_ref().ok_or(Error::Prerequisite)?;
        let prepared = review.prepared.ok_or(Error::InvalidInput)?;
        let file = Arc::new(prepared.public_record().clone());
        let content = review.content.ok_or(Error::InvalidInput)?;
        // Revalidate the original catalogue before saving/sending file creation.
        let catalogue = self.catalogue().await?;
        let checker = CatalogueProvisioner::new(
            self.input.config.connection(),
            native.key.clone(),
            self.input.workers.clone(),
        );
        let restored = checker
            .prepare(
                self.input.catalogue_creations.clone(),
                self.input.clock.now()?,
            )
            .await
            .map_err(crate::hedera::network_error)?;
        if restored.public_record().bytes() != catalogue.creation_record().bytes() {
            return Err(Error::InvalidInput);
        }
        let created = native
            .creator
            .submit(
                prepared,
                self.input.file_creations.clone(),
                &self.input.workers,
                self.input.clock.now()?,
            )
            .await;
        let created = recoverable_submission(created)?;
        let created = if let Some(created) = created {
            Some(created)
        } else {
            wait_original(self.input.config.timeout(), || async {
                query_hcs1_creation(
                    &self.input.config.connection(),
                    (*file).clone(),
                    &self.input.workers,
                )
                .await
                .map_err(crate::hedera::network_error)
            })
            .await?
        };
        let Some(created) = created else {
            return Ok(pending(
                review.view,
                "file-creation",
                0,
                file.native().plan().transaction_id(),
            ));
        };
        if created.status != ExecutionStatus::Succeeded {
            return Ok(native_failed(review.view, "file-creation"));
        }
        for index in 0..file.messages().len() {
            let prepared = native
                .uploader
                .prepare_chunk(
                    file.clone(),
                    index,
                    self.input.uploads.clone(),
                    self.input.clock.now()?,
                )
                .await
                .map_err(crate::hedera::network_error)?;
            let saved = prepared.public_record().clone();
            let outcome = native
                .uploader
                .submit_chunk(
                    prepared,
                    self.input.uploads.clone(),
                    self.input.clock.now()?,
                )
                .await;
            let outcome = recoverable_submission(outcome)?;
            let outcome = if let Some(outcome) = outcome {
                Some(outcome)
            } else {
                wait_original(self.input.config.timeout(), || async {
                    query_hcs1_chunk(
                        &self.input.config.connection(),
                        file.clone(),
                        saved.clone(),
                        &self.input.workers,
                    )
                    .await
                    .map_err(crate::hedera::network_error)
                })
                .await?
            };
            let Some(outcome) = outcome else {
                return Ok(pending(
                    review.view,
                    "file-chunks",
                    index,
                    saved.reservation().plan().transaction_id(),
                ));
            };
            if outcome.status != ExecutionStatus::Succeeded {
                return Ok(native_failed(review.view, "file-chunks"));
            }
        }
        let chunk_count = file.messages().len();
        let published =
            Hcs1UploadObserver::new(self.input.config.connection(), self.input.workers.clone())
                .map_err(crate::hedera::network_error)?
                .verify(file, self.input.uploads.clone())
                .await
                .map_err(crate::hedera::network_error)?
                .ok_or(Error::Prerequisite)?;
        let publisher = PublicReferencePublisher::new(
            self.input.config.clone(),
            catalogue,
            native.key.clone(),
            self.input.workers.clone(),
        )
        .map_err(crate::hedera::network_error)?;
        let prepared = match content {
            PublicationContent::Authorization { artifact, verified } => {
                publisher
                    .prepare_authorization(
                        published,
                        *artifact,
                        *verified,
                        self.input.announcements.clone(),
                        self.input.clock.now()?,
                    )
                    .await
            }
            PublicationContent::Native(record) => {
                publisher
                    .prepare_native(
                        published,
                        *record,
                        self.input.announcements.clone(),
                        self.input.clock.now()?,
                    )
                    .await
            }
        }
        .map_err(crate::hedera::network_error)?;
        let saved = prepared.public_record().clone();
        let outcome = publisher
            .submit(
                prepared,
                self.input.announcements.clone(),
                self.input.clock.now()?,
            )
            .await;
        let outcome = recoverable_submission(outcome)?;
        let outcome = if let Some(outcome) = outcome {
            Some(outcome)
        } else {
            wait_original(self.input.config.timeout(), || async {
                query_public_announcement(
                    &self.input.config,
                    self.input.catalogue_topic,
                    saved.clone(),
                    &self.input.workers,
                )
                .await
                .map_err(crate::hedera::network_error)
            })
            .await?
        };
        let Some(outcome) = outcome else {
            return Ok(pending(
                review.view,
                "announcement",
                chunk_count,
                saved.reservation().plan().transaction_id(),
            ));
        };
        let mut view = review.view;
        view["approval_required"] = json!(false);
        view["outcome"] = json!(if outcome.status == ExecutionStatus::Succeeded {
            "published"
        } else {
            "native-failed"
        });
        view["announcement_transaction_id"] = json!(outcome.transaction_id);
        view["announcement_topic_sequence"] = json!(outcome.topic_sequence);
        view["observed_announcement_fee_tinybars"] = json!(outcome.fee_tinybars);
        view["file_topic"] = json!(saved.reservation().reference().file().topic().to_string());
        view["evidence_kind"] = json!("configured-mirror-observation");
        Ok(view)
    }
}
fn check_prerequisites(
    saved: &SavedPublicAnnouncement,
    file: &PublishedHcs1File,
    catalogue: &CreatedPublicCatalogue,
) -> Result<(), Error> {
    let r = saved.reservation();
    let after = [file.completed_at(), catalogue.consensus_time()]
        .into_iter()
        .max_by_key(|t| (t.seconds, t.nanos))
        .ok_or(Error::Prerequisite)?;
    if r.reference().file() != file.reference()
        || r.file_creation_transaction_id() != file.creation_transaction_id()
        || r.catalogue_creation_transaction_id()
            != catalogue.creation_record().plan().transaction_id()
        || r.prerequisites_at() != after
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}
fn pending(mut view: Value, phase: &str, completed: usize, transaction_id: &str) -> Value {
    view["approval_required"] = json!(false);
    view["outcome"] = json!("reconciliation-required");
    view["phase"] = json!(phase);
    view["completed_original_chunks"] = json!(completed);
    view["pending_transaction_id"] = json!(transaction_id);
    view["evidence_kind"] = json!("configured-mirror-observation");
    view
}
// A missing original outcome after expiry/transport uncertainty is recovery,
// never permission to generate another ID or send a different signed body.
fn recoverable_submission<T>(
    result: Result<Option<T>, ark30_hedera::Error>,
) -> Result<Option<T>, Error> {
    match result {
        Ok(outcome) => Ok(outcome),
        Err(
            ark30_hedera::Error::Chain(ark30_chain::Error::InvalidConsensusTime)
            | ark30_hedera::Error::SubmissionUncertain
            | ark30_hedera::Error::SubmissionPrecheck(_)
            | ark30_hedera::Error::SubmissionTransport(_),
        ) => Ok(None),
        Err(error) => Err(crate::hedera::network_error(error)),
    }
}
async fn wait_original<T, F, Fut>(budget: Duration, mut query: F) -> Result<Option<T>, Error>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Option<T>, Error>>,
{
    tokio::time::timeout(budget, async {
        loop {
            if let Some(outcome) = query().await? {
                return Ok(Some(outcome));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or(Ok(None))
}
fn native_failed(mut view: Value, phase: &str) -> Value {
    view["approval_required"] = json!(false);
    view["outcome"] = json!("native-failed");
    view["phase"] = json!(phase);
    view["evidence_kind"] = json!("configured-mirror-observation");
    view
}
fn outcome_view(
    reference: &PublicFileReference,
    file: &PublishedHcs1File,
    outcome: &PublicAnnouncementObservation,
    config: &HederaConfig,
    catalogue_topic: NumericAccountId,
) -> Value {
    json!({"operation":"native-public-file-publish","network":reference.scope().network(),"authorization_topic":reference.scope().topic(),"file_topic":file.reference().topic().to_string(),"file_sha3_512":output::hex(file.reference().hash()),"original_size":file.reference().original_size(),
        "catalogue_topic":catalogue_topic.to_string(),"payer":config.operator().to_string(),"maximum_announcement_fee_tinybars":config.maximum_fee().value(),
        "outcome":if outcome.status==ExecutionStatus::Succeeded {"published"}else{"native-failed"},"approval_required":false,"announcement_transaction_id":outcome.transaction_id,"announcement_topic_sequence":outcome.topic_sequence,
        "observed_file_original_fee_tinybars":file.observed_original_fee_tinybars(),"observed_announcement_fee_tinybars":outcome.fee_tinybars,"evidence_kind":"configured-mirror-observation","ark_state_rotated":false,"native_execution_verified":false,"raw_signatures_included":false})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_outcome_wait_is_bounded_and_preserves_rejections_and_observations() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let started = std::time::Instant::now();
                let missing = wait_original(Duration::from_millis(25), || async {
                    Ok::<Option<u8>, Error>(None)
                })
                .await
                .unwrap();
                assert_eq!(missing, None);
                assert!(started.elapsed() < Duration::from_secs(1));
                assert!(matches!(
                    wait_original(Duration::from_secs(1), || async {
                        Err::<Option<u8>, Error>(Error::InvalidInput)
                    })
                    .await,
                    Err(Error::InvalidInput)
                ));
                assert_eq!(
                    wait_original(Duration::from_secs(1), || async { Ok::<_, Error>(Some(7)) })
                        .await
                        .unwrap(),
                    Some(7)
                );
            });
    }

    #[test]
    fn expired_or_uncertain_submission_only_permits_original_reconciliation() {
        assert_eq!(
            recoverable_submission::<u8>(Err(ark30_hedera::Error::Chain(
                ark30_chain::Error::InvalidConsensusTime
            )))
            .unwrap(),
            None
        );
        assert_eq!(
            recoverable_submission::<u8>(Err(ark30_hedera::Error::SubmissionUncertain)).unwrap(),
            None
        );
        for error in [
            ark30_hedera::Error::SubmissionPrecheck(11),
            ark30_hedera::Error::SubmissionTransport(14),
        ] {
            assert_eq!(recoverable_submission::<u8>(Err(error)).unwrap(), None);
        }
        assert_eq!(recoverable_submission(Ok(Some(7))).unwrap(), Some(7));
        assert!(matches!(
            recoverable_submission::<u8>(Err(ark30_hedera::Error::BindingMismatch)),
            Err(Error::InvalidInput)
        ));
    }
}
