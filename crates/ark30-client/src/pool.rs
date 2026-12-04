use crate::Error;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Explicit bounded CPU/storage work and admitted waiting queue limits.
#[derive(Clone, Copy, Debug)]
pub struct WorkerLimits {
    /// Concurrent blocking closures, 1..=16 (default 2).
    pub running: usize,
    /// Additional admitted waiting closures, 0..=128 (default 16).
    pub queued: usize,
}
impl Default for WorkerLimits {
    fn default() -> Self {
        Self {
            running: 2,
            queued: 16,
        }
    }
}
/// Shared bounded blocking executor. Admission fails immediately when full;
/// cancellation before spawn releases admission. Once a closure starts, it owns
/// both permits until completion even if its awaiting caller disappears.
#[derive(Clone)]
pub struct BlockingPool {
    running: Arc<Semaphore>,
    admitted: Arc<Semaphore>,
}
impl BlockingPool {
    /// Configure explicit bounded worker capacity without spawning a runtime.
    pub fn new(limits: WorkerLimits) -> Result<Self, Error> {
        if !(1..=16).contains(&limits.running) || limits.queued > 128 {
            return Err(Error::InvalidConfiguration);
        }
        Ok(Self {
            running: Arc::new(Semaphore::new(limits.running)),
            admitted: Arc::new(Semaphore::new(limits.running + limits.queued)),
        })
    }
    /// Reject future admission. Already admitted/started closures retain permits
    /// and finish; shutdown is not a claim that a submitted action was cancelled.
    pub fn close(&self) {
        self.admitted.close();
    }
    /// Run finite owned work off executor threads. Public callers must bound their
    /// captured data; typed ArkClient operations enforce protocol input bounds.
    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::RuntimeRequired)?;
        let admission = self.admitted.clone().try_acquire_owned().map_err(|error| {
            if error == tokio::sync::TryAcquireError::Closed {
                Error::Closed
            } else {
                Error::Busy
            }
        })?;
        self.execute(admission, work).await
    }
    // Service has stopped public admission before this finite shutdown task.
    // Wait for capacity rather than abandoning secret locking with Busy.
    pub(crate) async fn run_drain<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let admission = self
            .admitted
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::Closed)?;
        self.execute(admission, work).await
    }
    async fn execute<T: Send + 'static>(
        &self,
        admission: OwnedSemaphorePermit,
        work: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let running = self
            .running
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::Closed)?;
        tokio::task::spawn_blocking(move || {
            let _admission = admission;
            let _running = running;
            work()
        })
        .await
        .map_err(|_| Error::WorkerFailed)?
    }
}
