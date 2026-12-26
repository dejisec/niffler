use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use tokio::sync::mpsc::{Receiver, Sender};

use crate::core::{FileRef, ServerPath};
use crate::nfs::{AuthCreds, NfsAttrs, NfsError, NfsFh, NfsVersion};
use crate::output::sink::{self, SINK_CHANNEL_BOUND, SinkCounters, SinkRx, SinkTx};
use crate::walker::LocalRoot;

use super::conn::HostRef;
use super::creds::{CredConfig, CredentialSet};
use super::queues::FileCredit;

/// Discovery → Walker. An export nested in another queued export of its host is sent after that
/// one, which walks the nested tree and lists it in `nested`.
#[derive(Debug, Clone)]
pub struct ExportMsg {
    /// Names the host in findings and store rows.
    pub host: Arc<str>,
    /// What the walker connects to: an IP literal, or the name under a proxy.
    pub addr: Arc<str>,
    pub export: ServerPath,
    pub version: NfsVersion,
    pub namespace: ExportNamespace,
    /// Owners to try after the primary identity, in rank order.
    pub harvested: Vec<AuthCreds>,
    pub nested: Vec<ServerPath>,
}

impl ExportMsg {
    #[must_use]
    pub fn new(addr: &str, export: ServerPath, version: NfsVersion) -> Self {
        let addr: Arc<str> = addr.into();
        Self {
            host: Arc::clone(&addr),
            addr,
            export,
            version,
            namespace: ExportNamespace::Export,
            harvested: Vec::new(),
            nested: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExportNamespace {
    #[default]
    Export,
    /// The NFSv4 pseudo-root: export rules apply to every directory below it.
    V4PseudoRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ExportId(pub u32);

#[derive(Debug)]
pub(crate) struct ExportCtx {
    pub id: ExportId,
    pub host: Arc<str>,
    pub export: ServerPath,
    pub kind: ExportKind,
    pub namespace: ExportNamespace,
    /// Set once the export cannot be mounted; later files fail fast without I/O.
    unavailable: OnceLock<NfsError>,
}

#[derive(Debug)]
pub(crate) enum ExportKind {
    Nfs {
        version: NfsVersion,
        creds: CredentialSet,
        conn: HostRef,
    },
    Local,
}

impl ExportCtx {
    #[must_use]
    pub(crate) fn nfs(id: ExportId, msg: &ExportMsg, conn: HostRef, cfg: &CredConfig) -> Self {
        Self {
            id,
            host: Arc::clone(&msg.host),
            export: msg.export.clone(),
            kind: ExportKind::Nfs {
                version: msg.version,
                creds: CredentialSet::from_cfg(cfg, &msg.harvested),
                conn,
            },
            namespace: msg.namespace,
            unavailable: OnceLock::new(),
        }
    }

    #[must_use]
    pub(crate) fn local(id: ExportId, host: Arc<str>, root: &LocalRoot) -> Self {
        Self {
            id,
            host,
            export: root.export(),
            kind: ExportKind::Local,
            namespace: ExportNamespace::Export,
            unavailable: OnceLock::new(),
        }
    }

    /// The first export-level error wins.
    pub(crate) fn mark_unavailable(&self, e: NfsError) {
        let _ = self.unavailable.set(e);
    }

    #[must_use]
    pub(crate) fn unavailable(&self) -> Option<&NfsError> {
        self.unavailable.get()
    }

    #[must_use]
    pub(crate) const fn conn(&self) -> Option<&HostRef> {
        match &self.kind {
            ExportKind::Nfs { conn, .. } => Some(conn),
            ExportKind::Local => None,
        }
    }

    #[must_use]
    pub(crate) const fn is_v4(&self) -> bool {
        matches!(
            self.kind,
            ExportKind::Nfs {
                version: NfsVersion::V4,
                ..
            }
        )
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn creds(&self) -> Option<&CredentialSet> {
        match &self.kind {
            ExportKind::Nfs { creds, .. } => Some(creds),
            ExportKind::Local => None,
        }
    }
}

/// Local jobs keep the OS path, so non-UTF-8 names still open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileHandle {
    Nfs(NfsFh),
    Local(PathBuf),
}

/// Walker → Scanner.
#[derive(Debug)]
pub(crate) struct FileJob {
    pub export: Arc<ExportCtx>,
    /// Absolute: the export joined with the path below it.
    pub path: ServerPath,
    pub handle: FileHandle,
    pub attrs: NfsAttrs,
    /// The identity that listed the parent directory; tried first.
    pub listed_as: Option<Arc<AuthCreds>>,
    /// Released when the job is dropped at its terminal outcome; `None` for jobs no walker
    /// budgeted (local roots, tests).
    pub credit: Option<FileCredit>,
}

impl FileJob {
    #[must_use]
    pub(crate) fn file_ref(&self) -> FileRef {
        FileRef::new(
            &*self.export.host,
            self.export.export.clone().without_trailing_slash(),
            self.path.clone(),
        )
    }
}

/// Every producer reports through the one sink channel.
pub(crate) struct PipelineChannels {
    pub export_tx: Sender<ExportMsg>,
    pub export_rx: Receiver<ExportMsg>,
    pub file_tx: Sender<FileJob>,
    pub file_rx: Receiver<FileJob>,
    pub sink_tx: SinkTx,
    pub sink_rx: SinkRx,
}

pub(crate) const DEFAULT_EXPORT_CHANNEL_BOUND: usize = 5000;
pub(crate) const DEFAULT_FILE_CHANNEL_BOUND: usize = 50000;

impl PipelineChannels {
    #[must_use]
    pub(crate) fn new(
        export_bound: usize,
        file_bound: usize,
        sink_bound: usize,
        counters: Arc<SinkCounters>,
    ) -> Self {
        let (export_tx, export_rx) = tokio::sync::mpsc::channel(export_bound.max(1));
        let (file_tx, file_rx) = tokio::sync::mpsc::channel(file_bound.max(1));
        let (sink_tx, sink_rx) = sink::channel(sink_bound, counters);
        Self {
            export_tx,
            export_rx,
            file_tx,
            file_rx,
            sink_tx,
            sink_rx,
        }
    }

    #[must_use]
    pub(crate) fn with_counters(counters: Arc<SinkCounters>) -> Self {
        Self::new(
            DEFAULT_EXPORT_CHANNEL_BOUND,
            DEFAULT_FILE_CHANNEL_BOUND,
            SINK_CHANNEL_BOUND,
            counters,
        )
    }
}
