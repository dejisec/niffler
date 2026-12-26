//! Versioned SQLite store (schema v2): open modes with read-only classification, file safety,
//! scan recording, the read and annotation API, and streaming reads.

mod annotations;
mod error;
mod fts;
mod open;
pub(crate) mod pool;
mod query;
mod recorder;
mod schema;
mod sql;
mod stream;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
mod types;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Weak};

use rusqlite::TransactionBehavior;

use crate::core::fs::OwnerPolicy;
use open::StoreTuning;
use pool::ReaderPool;

pub use error::StoreError;
pub use recorder::{HEARTBEAT_EVERY, HeartbeatGuard, STALE_AFTER, ScanRecorder};
pub use schema::{APPLICATION_ID, SCHEMA_VERSION};
pub use stream::{FindingRows, FindingStream, StreamInterrupt};
pub use types::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    ReadWrite,
    Existing,
    ReadOnly,
}

#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
}

struct Inner {
    path: PathBuf,
    mode: OpenMode,
    policy: OwnerPolicy,
    // Readers drop first, so the writer is usually the last connection to close and
    // checkpoints the WAL away; `Store::close` makes that order certain.
    readers: Arc<ReaderPool>,
    writer: Option<tokio_rusqlite::Connection>,
    rows_streamed: Arc<AtomicU64>,
}

/// A handle that does not keep the store open, for background tasks that must not delay
/// [`Store::close`].
#[derive(Clone)]
pub(crate) struct WeakStore(Weak<Inner>);

impl WeakStore {
    pub(crate) fn upgrade(&self) -> Option<Store> {
        self.0.upgrade().map(|inner| Store { inner })
    }
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.inner.path)
            .field("mode", &self.inner.mode)
            .field("writable", &self.is_writable())
            .finish_non_exhaustive()
    }
}

impl Store {
    /// For scan and shell: creates the file (0600, sudo-chowned), refuses one that is not
    /// writable, classifies it read-only, then initializes or migrates it, verifies the side
    /// files and sweeps dead local runs.
    pub async fn open_rw(path: &Path) -> Result<Self, StoreError> {
        Self::open_with(path, OpenMode::ReadWrite, OwnerPolicy::current()).await
    }

    /// For serve: a v2 niffler DB must exist. No create and no DDL. Annotation writes work when
    /// the file is writable for us; otherwise the store is read-only.
    pub async fn open_existing(path: &Path) -> Result<Self, StoreError> {
        Self::open_with(path, OpenMode::Existing, OwnerPolicy::current()).await
    }

    /// For export and `serve --read-only`: read-only connections only, until [`Store::close`]
    /// removes the side files they created.
    pub async fn open_ro(path: &Path) -> Result<Self, StoreError> {
        Self::open_with(path, OpenMode::ReadOnly, OwnerPolicy::current()).await
    }

    pub(crate) async fn open_with(
        path: &Path,
        mode: OpenMode,
        policy: OwnerPolicy,
    ) -> Result<Self, StoreError> {
        Self::open_tuned(path, mode, policy, StoreTuning::default()).await
    }

    pub(crate) async fn open_tuned(
        path: &Path,
        mode: OpenMode,
        policy: OwnerPolicy,
        tuning: StoreTuning,
    ) -> Result<Self, StoreError> {
        let path = path.to_owned();
        let opened =
            tokio::task::spawn_blocking(move || open::open_sync(&path, mode, policy, tuning))
                .await
                .map_err(|e| StoreError::Io {
                    op: "open",
                    path: PathBuf::new(),
                    source: std::io::Error::other(e),
                })??;
        let readers = Arc::new(ReaderPool::new(
            opened.path.clone(),
            tuning.reader_busy,
            pool::READERS as u32,
            Some(opened.reader),
        ));
        let store = Self {
            inner: Arc::new(Inner {
                path: opened.path,
                mode,
                policy,
                writer: opened.writer.map(Into::into),
                readers,
                rows_streamed: Arc::default(),
            }),
        };
        if mode == OpenMode::ReadWrite {
            recorder::sweep_dead_runs(&store).await?;
        }
        Ok(store)
    }

    /// Closes the connections, readers before the writer so the writer can checkpoint. A
    /// read-only connection cannot remove the `-wal`/`-shm` files it created, so the last handle
    /// then lets a short read-write connection remove them, which SQLite does only when no other
    /// connection, in any process, still has the database open. A read-only database of ours
    /// is made writable for the moment that opens it. Other clones stay open, and this one only
    /// drops.
    pub async fn close(self) {
        let inner = match Arc::try_unwrap(self.inner) {
            Ok(inner) => inner,
            Err(inner) => {
                tracing::debug!(
                    path = %inner.path.display(),
                    "store still in use elsewhere; its connections close with the last handle"
                );
                return;
            }
        };
        inner.readers.close().await;
        let had_writer = inner.writer.is_some();
        if let Some(writer) = inner.writer
            && let Err(e) = writer.close().await
        {
            tracing::debug!(path = %inner.path.display(), "closing the writer failed: {e}");
        }
        let (path, policy) = (inner.path, inner.policy);
        let _ = tokio::task::spawn_blocking(move || open::tidy(&path, policy, had_writer)).await;
    }

    /// The absolute path the store was opened with (symlinks resolved for `open_existing` and
    /// `open_ro`).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// The database file followed by its SQLite side files (`-wal`, `-shm`, `-journal`),
    /// whether or not they exist.
    #[must_use]
    pub fn files(&self) -> [PathBuf; 4] {
        Self::files_at(&self.inner.path)
    }

    /// [`Store::files`] for a database path that has not been opened.
    #[must_use]
    pub fn files_at(path: &Path) -> [PathBuf; 4] {
        let [wal, shm, journal] = open::side_paths(path);
        [path.to_path_buf(), wal, shm, journal]
    }

    #[must_use]
    pub fn is_writable(&self) -> bool {
        self.inner.writer.is_some()
    }

    /// One IMMEDIATE transaction on the single writer connection.
    pub(crate) async fn write<R: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<R, StoreError> + Send + 'static,
    ) -> Result<R, StoreError> {
        let writer = self.inner.writer.as_ref().ok_or(StoreError::ReadOnly)?;
        writer
            .call(move |c| {
                let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let r = f(&tx)?;
                tx.commit()?;
                Ok(r)
            })
            .await
            .map_err(StoreError::from)
    }

    /// One deferred transaction on a leased reader, so multi-statement reads share a snapshot.
    pub(crate) async fn read<R: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<R, StoreError> + Send + 'static,
    ) -> Result<R, StoreError> {
        let mut lease = self.inner.readers.acquire().await?;
        lease
            .call(move |c| {
                let tx = c.transaction()?;
                f(&tx)
            })
            .await
    }

    pub(crate) fn downgrade(&self) -> WeakStore {
        WeakStore(Arc::downgrade(&self.inner))
    }

    pub(crate) fn readers(&self) -> &Arc<ReaderPool> {
        &self.inner.readers
    }

    pub(crate) fn rows_streamed(&self) -> &Arc<AtomicU64> {
        &self.inner.rows_streamed
    }
}

#[cfg(test)]
mod tests;
