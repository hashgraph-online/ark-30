//! Test-only authorization RPC gate for cancellation and timeout integration.
#![allow(dead_code)]
use ark30_chain::*;
use ark30_core::VerifiedAuthorization;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
pub struct GatedChain {
    pub inner: Arc<crate::support::native::NativeChain>,
    pub entered: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
    pub delay: AtomicBool,
}
impl GatedChain {
    pub fn new(inner: Arc<crate::support::native::NativeChain>) -> Self {
        Self {
            inner,
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            delay: AtomicBool::new(true),
        }
    }
}
impl ChainAdapter for GatedChain {
    fn scope(&self) -> &ChainScope {
        self.inner.scope()
    }
    fn prepare_anchor<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ArtifactReference,
    ) -> ChainFuture<'a, SubmissionPlan> {
        self.inner.prepare_anchor(a, r)
    }
    fn anchor_authorization<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ArtifactReference,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, SubmissionOutcome> {
        Box::pin(async move {
            if self.delay.swap(false, Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            self.inner.anchor_authorization(a, r, p).await
        })
    }
    fn lookup_anchor<'a>(
        &'a self,
        a: &'a [u8; 64],
        p: &'a SubmissionPlan,
        r: &'a ArtifactReference,
    ) -> ChainFuture<'a, Option<AnchorObservation>> {
        self.inner.lookup_anchor(a, p, r)
    }
    fn lookup_state<'a>(
        &'a self,
        i: &'a str,
        p: &'a [u8; 64],
    ) -> ChainFuture<'a, Option<StateObservation>> {
        self.inner.lookup_state(i, p)
    }
    fn execute_operation<'a>(
        &'a self,
        a: &'a VerifiedAuthorization,
        r: &'a ValidatedAnchor,
        p: &'a SubmissionPlan,
    ) -> ChainFuture<'a, ExecutionOutcome> {
        self.inner.execute_operation(a, r, p)
    }
}
