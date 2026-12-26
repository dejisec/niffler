//! Lazy pool of read-only connections. Reads and streams never run on the writer.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::StoreError;
use super::open;

pub(crate) const READERS: usize = 4;
pub(crate) const LEASE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long [`ReaderPool::close`] waits for leased connections.
pub(crate) const CLOSE_WAIT: Duration = Duration::from_secs(2);
const INTERRUPT_EVERY: Duration = Duration::from_millis(50);

struct Reader {
    conn: tokio_rusqlite::Connection,
    interrupt: rusqlite::InterruptHandle,
}

impl From<rusqlite::Connection> for Reader {
    fn from(c: rusqlite::Connection) -> Self {
        Self {
            interrupt: c.get_interrupt_handle(),
            conn: c.into(),
        }
    }
}

pub(crate) struct ReaderPool {
    path: PathBuf,
    busy: Duration,
    idle: Mutex<Vec<Reader>>,
    permits: Arc<Semaphore>,
    max: u32,
    lease_timeout: Mutex<Duration>,
}

pub(crate) struct ReaderLease {
    conn: Option<Reader>,
    poisoned: bool,
    pool: Arc<ReaderPool>,
    _permit: OwnedSemaphorePermit,
}

impl ReaderPool {
    pub(crate) fn new(
        path: PathBuf,
        busy: Duration,
        max: u32,
        first: Option<rusqlite::Connection>,
    ) -> Self {
        Self {
            path,
            busy,
            idle: Mutex::new(first.into_iter().map(Into::into).collect()),
            permits: Arc::new(Semaphore::new(max as usize)),
            max,
            lease_timeout: Mutex::new(LEASE_TIMEOUT),
        }
    }

    fn idle(&self) -> std::sync::MutexGuard<'_, Vec<Reader>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) async fn acquire(self: &Arc<Self>) -> Result<ReaderLease, StoreError> {
        let wait = *self
            .lease_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let permit = tokio::time::timeout(wait, Arc::clone(&self.permits).acquire_owned())
            .await
            .map_err(|_| StoreError::ReadersExhausted)?
            .map_err(|_| StoreError::Closed)?;
        let idle = self.idle().pop();
        let (conn, permit) = match idle {
            Some(r) => (r, permit),
            None => {
                let (path, busy) = (self.path.clone(), self.busy);
                // The permit goes along, so `close` also waits for an open nobody awaits.
                let (c, permit) = tokio::task::spawn_blocking(move || {
                    open::open_reader(&path, busy).map(|c| (c, permit))
                })
                .await
                .map_err(|e| {
                    StoreError::io("open reader", &self.path, std::io::Error::other(e))
                })??;
                (c.into(), permit)
            }
        };
        Ok(ReaderLease {
            conn: Some(conn),
            poisoned: false,
            pool: Arc::clone(self),
            _permit: permit,
        })
    }

    /// Closes the connections. The reader of a finished stream may still be on its way back, so
    /// leased ones are waited for, but only for `CLOSE_WAIT`. A read whose caller has
    /// gone still runs on its thread and is interrupted.
    pub(crate) async fn close(&self) {
        let all = self.permits.acquire_many(self.max);
        if tokio::time::timeout(CLOSE_WAIT, all).await.is_err() {
            tracing::debug!(path = %self.path.display(), "closing with a reader still in use");
        }
        let readers = std::mem::take(&mut *self.idle());
        for Reader { conn, interrupt } in readers {
            // Never dropped early: the reader thread panics when nobody takes its answer.
            let mut close = std::pin::pin!(conn.close());
            let closed = loop {
                // An interrupt between two statements does not stop the next one.
                interrupt.interrupt();
                tokio::select! {
                    biased;
                    end = &mut close => break end,
                    () = tokio::time::sleep(INTERRUPT_EVERY) => {}
                }
            };
            if let Err(e) = closed {
                tracing::debug!(path = %self.path.display(), "closing a reader failed: {e}");
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn set_lease_timeout(&self, d: Duration) {
        *self
            .lease_timeout
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = d;
    }

    #[cfg(test)]
    pub(crate) fn idle_count(&self) -> usize {
        self.idle().len()
    }

    /// Closes every idle connection, as a dead reader thread would look to the next lease.
    #[cfg(test)]
    pub(crate) async fn close_idle_for_test(&self) {
        let conns: Vec<_> = self.idle().iter().map(|r| r.conn.clone()).collect();
        for c in conns {
            let _ = c.close().await;
        }
    }
}

impl ReaderLease {
    pub(crate) fn conn(&self) -> &tokio_rusqlite::Connection {
        &self
            .conn
            .as_ref()
            .expect("a lease holds its connection until dropped")
            .conn
    }

    pub(crate) async fn call<R: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut rusqlite::Connection) -> Result<R, StoreError> + Send + 'static,
    ) -> Result<R, StoreError> {
        let run = self
            .conn()
            .call(move |c| Ok::<_, std::convert::Infallible>((f(c), ends_clean(c))))
            .await;
        match run {
            Ok((r, clean)) => {
                self.poisoned |= !clean;
                r
            }
            Err(_) => {
                self.poisoned = true;
                Err(StoreError::Closed)
            }
        }
    }
}

/// A reader that goes back to the pool inside a transaction fails every later `BEGIN` and
/// pins its WAL snapshot, so one that cannot be rolled back is discarded instead.
fn ends_clean(c: &rusqlite::Connection) -> bool {
    if c.is_autocommit() {
        return true;
    }
    if let Err(e) = c.execute_batch("ROLLBACK") {
        tracing::debug!("discarding a reader left inside a transaction: {e}");
    }
    c.is_autocommit()
}

impl Drop for ReaderLease {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take()
            && !self.poisoned
        {
            self.pool.idle().push(conn);
        }
    }
}
