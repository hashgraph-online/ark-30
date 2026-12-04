//! Real executor/admission/cancellation tests; no network or secret inputs.
use ark30_client::{BlockingPool, Error, WorkerLimits};
use std::{
    sync::{Arc, Barrier},
    time::Duration,
};
use tokio::runtime::Builder;

fn runtime() -> tokio::runtime::Runtime {
    Builder::new_current_thread().enable_time().build().unwrap()
}
#[test]
fn started_worker_retains_capacity_after_waiter_cancellation_and_timer_runs() {
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits {
            running: 1,
            queued: 0,
        })
        .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let release = barrier.clone();
        let (started, receive) = tokio::sync::oneshot::channel();
        let worker_pool = pool.clone();
        let waiter = tokio::spawn(async move {
            worker_pool
                .run(move || {
                    started.send(()).unwrap();
                    release.wait();
                    Ok(())
                })
                .await
        });
        receive.await.unwrap();
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert_eq!(pool.run(|| Ok(())).await, Err(Error::Busy));
        // This timer can progress on a single async executor while the blocking
        // closure is still waiting. A misplaced CPU closure deadlocks this test.
        tokio::time::timeout(
            Duration::from_secs(1),
            tokio::time::sleep(Duration::from_millis(10)),
        )
        .await
        .unwrap();
        barrier.wait();
        for _ in 0..100 {
            if pool.run(|| Ok(())).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("worker retained capacity after completion");
    });
}
#[test]
fn queue_is_bounded_cancelled_queue_releases_admission_and_panic_is_redacted() {
    runtime().block_on(async {
        let pool = BlockingPool::new(WorkerLimits {
            running: 1,
            queued: 1,
        })
        .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let release = barrier.clone();
        let (started, receive) = tokio::sync::oneshot::channel();
        let worker_pool = pool.clone();
        let running = tokio::spawn(async move {
            worker_pool
                .run(move || {
                    started.send(()).unwrap();
                    release.wait();
                    Ok(())
                })
                .await
        });
        receive.await.unwrap();
        let worker_pool = pool.clone();
        let queued = tokio::spawn(async move { worker_pool.run(|| Ok(())).await });
        tokio::task::yield_now().await;
        assert_eq!(pool.run(|| Ok(())).await, Err(Error::Busy));
        queued.abort();
        assert!(queued.await.unwrap_err().is_cancelled());
        let worker_pool = pool.clone();
        let admitted = tokio::spawn(async move { worker_pool.run(|| Ok(())).await });
        tokio::task::yield_now().await;
        pool.close();
        assert_eq!(pool.run(|| Ok(())).await, Err(Error::Closed));
        barrier.wait();
        assert_eq!(running.await.unwrap(), Ok(()));
        assert_eq!(admitted.await.unwrap(), Ok(()));
        let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
        let panic_result: Result<(), Error> = pool
            .run(|| panic!("test panic payload is never returned"))
            .await;
        assert_eq!(panic_result, Err(Error::WorkerFailed));
        assert_eq!(pool.run(|| Ok(())).await, Ok(()));
    });
}
#[test]
fn invalid_limits_reject_without_starting_runtime() {
    for limits in [
        WorkerLimits {
            running: 0,
            queued: 1,
        },
        WorkerLimits {
            running: 17,
            queued: 0,
        },
        WorkerLimits {
            running: 1,
            queued: 129,
        },
    ] {
        assert!(matches!(
            BlockingPool::new(limits),
            Err(Error::InvalidConfiguration)
        ));
    }
}

#[test]
fn worker_without_runtime_returns_structured_error_instead_of_panicking() {
    use std::{
        future::Future,
        task::{Context, Poll, Wake, Waker},
    };
    struct Noop;
    impl Wake for Noop {
        fn wake(self: Arc<Self>) {}
    }
    let pool = BlockingPool::new(WorkerLimits::default()).unwrap();
    let waker = Waker::from(Arc::new(Noop));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(pool.run(|| Ok(())));
    assert_eq!(
        future.as_mut().poll(&mut context),
        Poll::Ready(Err(Error::RuntimeRequired))
    );
}
