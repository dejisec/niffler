//! Side effects a command must not leave behind. Remote ones are registered before the request
//! that makes them, so a command that fails, is cancelled or is dropped mid-request still has
//! them cleaned up or named; local ones are removed by [`PartialFile`]'s drop.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::nfs::{AuthCreds, NfsFh};

/// How long one cleanup may take, lease included.
pub(crate) const CLEANUP_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

pub(crate) enum PendingRemote {
    /// A squash-test probe file, removed as the identity that created it.
    Remove {
        dir: NfsFh,
        name: String,
        creds: Arc<AuthCreds>,
        display: String,
    },
    /// A remote file a transfer left incomplete; only named, since removing it could delete a
    /// file the operator meant to replace.
    Report(String),
}

#[must_use = "settle the registration once the outcome is known"]
pub(crate) struct PendingId(u64);

#[derive(Default)]
pub(crate) struct PendingRemotes {
    next: u64,
    items: Vec<(u64, PendingRemote)>,
}

impl PendingRemotes {
    pub(crate) fn add(&mut self, p: PendingRemote) -> PendingId {
        self.next += 1;
        self.items.push((self.next, p));
        PendingId(self.next)
    }

    pub(crate) fn settle(&mut self, id: PendingId) {
        self.items.retain(|(i, _)| *i != id.0);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub(crate) fn take(&mut self) -> Vec<PendingRemote> {
        self.items.drain(..).map(|(_, p)| p).collect()
    }
}

/// A local file this command created; removed on drop unless committed, so an error, a
/// cancel or a dropped command future never leaves a partial download behind.
#[derive(Debug)]
pub(crate) struct PartialFile {
    path: PathBuf,
    committed: bool,
}

impl PartialFile {
    pub(crate) const fn new(path: PathBuf) -> Self {
        Self {
            path,
            committed: false,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for PartialFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
