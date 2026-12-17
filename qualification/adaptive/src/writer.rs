//! Bounded FIFO admission for the threads writing a single SQLite database.
//! Every operation releases its turn, including a failed transaction or delivery.
use anyhow::{Result, bail, ensure};
use std::{
    collections::VecDeque,
    sync::{Condvar, Mutex},
    thread::{self, ThreadId},
    time::Duration,
};

pub struct WriterQueue {
    limit: usize,
    timeout: Duration,
    workers: Mutex<VecDeque<ThreadId>>,
    ready: Condvar,
}

pub struct Turn<'a> {
    queue: &'a WriterQueue,
    owner: ThreadId,
}

impl WriterQueue {
    pub fn new(limit: usize, timeout: Duration) -> Self {
        Self {
            limit,
            timeout,
            workers: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
        }
    }

    /// Count the active writer and queued workers together.
    pub fn depth(&self) -> usize {
        self.workers.lock().expect("writer queue poisoned").len()
    }

    pub fn acquire(&self) -> Result<Turn<'_>> {
        let owner = thread::current().id();
        let mut workers = self.workers.lock().expect("writer queue poisoned");
        ensure!(!workers.contains(&owner), "recursive writer");
        ensure!(workers.len() < self.limit, "writer queue at capacity");
        workers.push_back(owner);
        let (mut workers, _) = self
            .ready
            .wait_timeout_while(workers, self.timeout, |q| q.front() != Some(&owner))
            .expect("writer queue poisoned");
        if workers.front() != Some(&owner) {
            workers.retain(|id| *id != owner);
            bail!("writer admission timed out");
        }
        Ok(Turn { queue: self, owner })
    }

    pub fn run<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let _turn = self.acquire()?;
        operation()
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut workers = self.queue.workers.lock().expect("writer queue poisoned");
        assert_eq!(workers.pop_front(), Some(self.owner));
        self.queue.ready.notify_all();
    }
}
