//! Pinned official Hiero SDK integration. Native operators are distinct from ARK
//! wallet keys; queried ledger outcomes never replace canonical ARK verification.
#![forbid(unsafe_code)]
mod adapter;
mod catalogue_provision;
mod config;
mod hcs1;
mod hcs1_provision;
mod hcs1_upload;
mod mirror;
mod mirror_json;
mod native_message;
mod native_store;
mod observer;
mod provision;
mod public_announcement;
mod public_files;
mod record;
mod submission_error;
mod transactions;
pub use adapter::HederaAdapter;
pub use catalogue_provision::{
    CatalogueCreationStore, CatalogueProvisioner, CreatedPublicCatalogue,
    LocalCatalogueCreationStore, PreparedCatalogueCreation, SavedCatalogueCreation,
    query_catalogue_creation,
};
pub use config::{ConfigInput, HederaConfig, Network, NetworkConfig, NetworkConfigInput};
pub use hcs1::{
    HCS1_MAX_CHUNKS, HCS1_MAX_MESSAGES, Hcs1Encoding, Hcs1Reader, Hcs1Reference, decode_hcs1,
    validate_hcs1_topic,
};
pub use hcs1_provision::{
    Hcs1CreationInspection, Hcs1CreationPersistStep, Hcs1CreationStore, Hcs1Provisioner,
    LocalHcs1CreationStore, PreparedHcs1Creation, SavedHcs1Creation, observe_hcs1_creation,
    query_hcs1_creation,
};
pub use hcs1_upload::{
    Hcs1ChunkInspection, Hcs1ChunkObservation, Hcs1ChunkReservation, Hcs1UploadBinding,
    Hcs1UploadObserver, Hcs1UploadPersistStep, Hcs1UploadStore, Hcs1Uploader, LocalHcs1UploadStore,
    PreparedHcs1Chunk, PublishedHcs1File, SavedHcs1Chunk, query_hcs1_chunk,
};
pub use mirror::{MAX_MIRROR_RESPONSE, MirrorClient, MirrorResponse};
pub use mirror_json::parse_topic_message;
pub use mirror_json::{MirrorMessage, MirrorPage, parse_timestamp, parse_topic_page};
pub use native_store::{LocalNativeStore, NativeByteStore, SavedNativeTransaction};
pub use observer::{CanonicalObserver, ObserverInput};
pub use provision::{
    LocalTopicCreationStore, PreparedTopicCreation, SavedTopicCreation, TOPIC_MEMO,
    TOPIC_RENEW_SECONDS, TopicCreationInspection, TopicCreationObservation, TopicCreationPlan,
    TopicCreationStore, TopicProvisioner, observe_topic_creation, query_topic_creation,
};
pub use public_announcement::{
    LocalPublicAnnouncementStore, PreparedPublicAnnouncement, PublicAnnouncementInspection,
    PublicAnnouncementObservation, PublicAnnouncementPersistStep, PublicAnnouncementReservation,
    PublicAnnouncementStore, PublicReferencePublisher, SavedPublicAnnouncement,
    query_public_announcement,
};
pub use public_files::{
    LocalPublicFileReferences, MAX_PUBLIC_REFERENCES, PUBLIC_REFERENCE_MEMO, PublicFileCatalogue,
    PublicFileKind, PublicFileReference, PublicFileReferenceStore, PublicFileResolver,
    PublicFileResolverInput,
};
pub use record::{
    MirrorTransaction, link_topic_transaction, parse_transactions, select_transaction,
};
pub use transactions::{
    NativeTransactions, PreparedTransaction, TransactionKind, observe_saved_transfer,
};

/// Exact official SDK release used by this adapter.
pub const SDK_VERSION: &str = "0.45.0";

/// Bounded redacted network integration failures. No underlying SDK/HTTP error
/// payload is formatted, so configuration and signing inputs cannot leak.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Invalid or unsupported immutable network configuration.
    Configuration,
    /// A response/body or retained work exceeds its explicit bound.
    Limit,
    /// Definite malformed independently retrieved metadata or native bytes.
    InvalidObservation,
    /// Required network/body evidence is unavailable, never proof of absence.
    Unavailable,
    /// Native submission may have reached consensus; retain its exact plan.
    SubmissionUncertain,
    /// Public native precheck code after an attempted send. This is diagnostic
    /// only: retain the original plan, query its outcome and never infer absence.
    SubmissionPrecheck(i32),
    /// Public gRPC status code after an attempted send. No server message,
    /// signing/configuration input or underlying error is retained/formatted.
    SubmissionTransport(u8),
    /// Plan/native body/receipt differs from the approved action.
    BindingMismatch,
    /// SDK parsing/building/signing failed before an attempted send.
    Sdk,
    /// Common verified-only gate rejected the action.
    Chain(ark30_chain::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SubmissionPrecheck(code) => {
                return write!(
                    f,
                    "Hiero submission uncertain; native precheck {code}; reconcile required"
                );
            }
            Self::SubmissionTransport(code) => {
                return write!(
                    f,
                    "Hiero submission uncertain; gRPC status {code}; reconcile required"
                );
            }
            _ => {}
        }
        f.write_str(match self {
            Self::Configuration => "invalid Hiero configuration",
            Self::Limit => "Hiero integration resource limit exceeded",
            Self::InvalidObservation => "invalid independent Hiero observation",
            Self::Unavailable => "Hiero evidence unavailable",
            Self::SubmissionUncertain => "Hiero submission uncertain; reconcile required",
            Self::BindingMismatch => "Hiero plan or body binding mismatch",
            Self::Sdk => "Hiero SDK operation failed",
            Self::Chain(_) => "ARK chain gate rejected Hiero operation",
            Self::SubmissionPrecheck(_) | Self::SubmissionTransport(_) => unreachable!(),
        })
    }
}
impl std::error::Error for Error {}
impl From<ark30_chain::Error> for Error {
    fn from(error: ark30_chain::Error) -> Self {
        Self::Chain(error)
    }
}
