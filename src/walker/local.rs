use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::Metadata;
use std::io;
use std::num::NonZeroU64;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use walkdir::{DirEntry, WalkDir};

use crate::classifier::{DirSubject, RuleHit, RuleSet};
use crate::core::{
    ExportWalkReport, FileRef, FileStat, ServerPath, WalkCounts, WalkFailure, WalkStatus,
};
use crate::nfs::NfsAttrs;
use crate::output::{SendError, SinkTx};
use crate::pipeline::{Counter, ExportCtx, ExportId, FileHandle, FileJob, PipelineStats};
use crate::scanner::finding;

use super::error::WalkError;
use super::report::{Budget, WalkSummary};

/// A `-i` path as `prepare()` resolved it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalRoot {
    /// Canonical, so entry paths below it are canonical too.
    pub path: PathBuf,
    pub is_file: bool,
    pub dev_ino: (u64, u64),
}

impl LocalRoot {
    /// Blocking.
    pub(crate) fn resolve(path: &Path) -> io::Result<Self> {
        let path = std::fs::canonicalize(path)?;
        let meta = std::fs::metadata(&path)?;
        Ok(Self {
            is_file: meta.is_file(),
            dev_ino: (meta.dev(), meta.ino()),
            path,
        })
    }

    /// The root, or a file root's parent.
    #[must_use]
    pub(crate) fn export(&self) -> ServerPath {
        let dir = match self.path.parent() {
            Some(parent) if self.is_file => parent,
            _ => &self.path,
        };
        server_path(dir)
    }
}

/// Never reported: the output database and its sidecars.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SkipSet {
    ids: HashSet<(u64, u64)>,
    paths: HashSet<PathBuf>,
}

/// Within `LOCAL_FDS`; walkdir has no limit of its own.
const MAX_OPEN_DIRS: usize = 10;

const DB_SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];

impl SkipSet {
    /// Blocking. Sidecars are also matched by path, which covers those created after this call.
    #[must_use]
    pub(crate) fn for_database(db: &Path) -> Self {
        let db = canonical_file_path(db);
        let mut set = Self::default();
        for suffix in DB_SUFFIXES {
            let mut name = OsString::from(db.as_os_str());
            name.push(suffix);
            let path = PathBuf::from(name);
            if let Ok(m) = std::fs::metadata(&path) {
                set.ids.insert((m.dev(), m.ino()));
            }
            set.paths.insert(path);
        }
        set
    }

    fn contains(&self, path: &Path, meta: &Metadata) -> bool {
        self.ids.contains(&(meta.dev(), meta.ino())) || self.paths.contains(path)
    }
}

fn canonical_file_path(path: &Path) -> PathBuf {
    if let Ok(p) = std::fs::canonicalize(path) {
        return p;
    }
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    match (abs.parent(), abs.file_name()) {
        (Some(dir), Some(name)) => {
            std::fs::canonicalize(dir).map_or_else(|_| abs.clone(), |d| d.join(name))
        }
        _ => abs,
    }
}

/// Keeps scans of different machines apart in one database.
#[must_use]
pub(crate) fn local_host() -> Arc<str> {
    format!("local:{}", crate::sys::hostname()).into()
}

/// Owned, so aborting `run_local` cannot free any of it.
#[derive(Clone)]
pub(crate) struct LocalEnv {
    pub rules: Arc<RuleSet>,
    pub stats: Arc<PipelineStats>,
    pub files: mpsc::Sender<FileJob>,
    pub sink: SinkTx,
    pub cancel: CancellationToken,
    pub skip: Arc<SkipSet>,
    pub host: Arc<str>,
    pub max_depth: usize,
    /// Files sent per root before the walk stops with `budget_exhausted`.
    pub max_files: NonZeroU64,
}

/// Sends one walk report per root, also for the roots a cancel or a closed channel kept from being
/// walked. An aborted caller does not stop the blocking thread; it stops at its next cancel check
/// or failed send.
pub(crate) async fn run_local(
    env: LocalEnv,
    roots: Vec<LocalRoot>,
) -> Result<WalkSummary, WalkError> {
    let rt = Handle::current();
    match tokio::task::spawn_blocking(move || walk_roots(&rt, &env, roots)).await {
        Ok(result) => result,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        // Only when the runtime shuts down under the walk.
        Err(_) => Ok(WalkSummary::default()),
    }
}

#[derive(Debug)]
enum Stop {
    /// The root itself could not be read.
    Root(io::Error),
    Budget,
    Files,
    Sink,
}

impl Stop {
    fn into_walk_error(self) -> Option<WalkError> {
        match self {
            Self::Root(_) | Self::Budget => None,
            Self::Files => Some(WalkError::FilesClosed),
            Self::Sink => Some(WalkError::SinkClosed),
        }
    }
}

fn walk_roots(
    rt: &Handle,
    env: &LocalEnv,
    roots: Vec<LocalRoot>,
) -> Result<WalkSummary, WalkError> {
    let mut stopped: Option<WalkError> = None;
    let mut summary = WalkSummary::default();
    for (id, root) in (0u32..).zip(roots) {
        summary.exports_received += 1;
        let ctx = Arc::new(ExportCtx::local(ExportId(id), Arc::clone(&env.host), &root));
        let mut counts = WalkCounts::default();
        let status = if env.cancel.is_cancelled() {
            WalkStatus::Cancelled
        } else if let Some(e) = &stopped {
            WalkStatus::Failed(WalkFailure::ExportFatal(e.to_string()))
        } else {
            let result = Walk {
                rt,
                env,
                ctx: &ctx,
                counts: &mut counts,
            }
            .run(&root);
            let status = status_of(&result, &counts, &env.cancel);
            stopped = result.err().and_then(Stop::into_walk_error);
            status
        };
        if matches!(status, WalkStatus::Complete | WalkStatus::Partial) {
            summary.exports_walked += 1;
        }
        warn_outcome(&root, &status, &counts);
        let report = ExportWalkReport {
            host: Arc::clone(&ctx.host),
            export: ctx.export.clone(),
            status,
            counts,
        };
        if env.sink.blocking_report(report).is_err() {
            tracing::debug!(root = %server_path(&root.path), "output sink closed; walk report not saved");
        }
    }
    stopped.map_or(Ok(summary), Err)
}

fn status_of(
    result: &Result<(), Stop>,
    counts: &WalkCounts,
    cancel: &CancellationToken,
) -> WalkStatus {
    match result {
        Err(Stop::Root(e)) if e.kind() == io::ErrorKind::PermissionDenied => {
            WalkStatus::Failed(WalkFailure::Denied)
        }
        Err(Stop::Root(e)) => WalkStatus::Failed(WalkFailure::ExportFatal(e.to_string())),
        _ if cancel.is_cancelled() => WalkStatus::Cancelled,
        Err(Stop::Files) => {
            WalkStatus::Failed(WalkFailure::ExportFatal(WalkError::FilesClosed.to_string()))
        }
        Err(Stop::Sink) => {
            WalkStatus::Failed(WalkFailure::ExportFatal(WalkError::SinkClosed.to_string()))
        }
        Err(Stop::Budget) => WalkStatus::Partial,
        Ok(()) if counts.dirs_denied + counts.dirs_failed + counts.depth_truncated > 0 => {
            WalkStatus::Partial
        }
        Ok(()) => WalkStatus::Complete,
    }
}

fn warn_outcome(root: &LocalRoot, status: &WalkStatus, c: &WalkCounts) {
    let root = server_path(&root.path);
    match status {
        WalkStatus::Failed(WalkFailure::Denied) => {
            tracing::warn!("cannot walk {root}: permission denied");
        }
        WalkStatus::Failed(WalkFailure::ExportFatal(e)) => {
            tracing::warn!("cannot walk {root}: {e}")
        }
        WalkStatus::Partial if c.budget_exhausted => tracing::warn!(
            "walked {root} partly: {} reached after {} files",
            Budget::Files,
            c.files
        ),
        WalkStatus::Partial => tracing::warn!(
            "walked {root} with gaps: {} directories denied, {} failed, {} not entered (max depth)",
            c.dirs_denied,
            c.dirs_failed,
            c.depth_truncated
        ),
        _ => {}
    }
}

struct Walk<'a> {
    rt: &'a Handle,
    env: &'a LocalEnv,
    ctx: &'a Arc<ExportCtx>,
    counts: &'a mut WalkCounts,
}

impl Walk<'_> {
    fn run(&mut self, root: &LocalRoot) -> Result<(), Stop> {
        let env = self.env;
        let mask = env
            .rules
            .discard_mask(&DirSubject::new(server_path(&root.path).as_str()));
        let mut entries = WalkDir::new(&root.path)
            .follow_links(false)
            .max_depth(env.max_depth)
            .max_open(MAX_OPEN_DIRS)
            .into_iter();
        // walkdir opens a directory after yielding it, so a failed open is the very next item, at
        // the directory's own depth. A failed read has the same path one level deeper.
        let mut opened: Option<(PathBuf, usize)> = None;
        while let Some(next) = entries.next() {
            if env.cancel.is_cancelled() {
                return Ok(());
            }
            let listing = opened.take();
            let entry = match next {
                Ok(entry) => entry,
                Err(e) if e.depth() == 0 => {
                    let io = e
                        .into_io_error()
                        .unwrap_or_else(|| io::Error::other("walk loop"));
                    return Err(Stop::Root(io));
                }
                Err(e) => {
                    if listing.is_some_and(|(dir, depth)| {
                        e.path() != Some(dir.as_path()) || e.depth() != depth
                    }) {
                        self.listed();
                    }
                    self.dir_error(&e);
                    continue;
                }
            };
            if listing.is_some() {
                self.listed();
            }
            let file_type = entry.file_type();
            if file_type.is_dir() {
                let path = server_path(entry.path());
                let verdict = env
                    .rules
                    .classify_dir(&DirSubject::new(path.as_str()), &mask);
                if entry.depth() > 0 && verdict.is_discarded() {
                    env.stats.inc(Counter::DirsDiscarded);
                    entries.skip_current_dir();
                    continue;
                }
                self.dir_hits(&entry, path, &verdict.hits)?;
                if entry.depth() >= env.max_depth {
                    env.stats.inc(Counter::DirsDepthTruncated);
                    self.counts.depth_truncated += 1;
                } else {
                    let depth = entry.depth();
                    opened = Some((entry.into_path(), depth));
                }
            } else if file_type.is_file() || file_type.is_symlink() {
                self.file(entry)?;
            } else {
                env.stats.inc(Counter::EntriesSkipped);
            }
        }
        if opened.is_some() {
            self.listed();
        }
        Ok(())
    }

    fn listed(&mut self) {
        self.env.stats.inc(Counter::DirsWalked);
        self.counts.dirs += 1;
    }

    fn dir_error(&mut self, e: &walkdir::Error) {
        let (counter, count) = match e.io_error().map(io::Error::kind) {
            Some(io::ErrorKind::PermissionDenied) => {
                (Counter::DirsDenied, &mut self.counts.dirs_denied)
            }
            Some(io::ErrorKind::NotFound) => {
                (Counter::DirsVanished, &mut self.counts.dirs_vanished)
            }
            _ => (Counter::DirsFailed, &mut self.counts.dirs_failed),
        };
        *count += 1;
        self.env.stats.inc(counter);
        if let (Some(path), Some(io)) = (e.path(), e.io_error()) {
            tracing::debug!("skipping {}: {io}", server_path(path));
        }
    }

    fn file(&mut self, entry: DirEntry) -> Result<(), Stop> {
        let env = self.env;
        let meta = match std::fs::symlink_metadata(entry.path()) {
            Ok(m) => m,
            Err(e) => {
                env.stats.inc(Counter::EntriesSkipped);
                tracing::debug!("skipping {}: {e}", server_path(entry.path()));
                return Ok(());
            }
        };
        if env.skip.contains(entry.path(), &meta) {
            tracing::debug!(
                "skipping {}: the output database",
                server_path(entry.path())
            );
            return Ok(());
        }
        if self.counts.files >= env.max_files.get() {
            self.counts.budget_exhausted = true;
            return Err(Stop::Budget);
        }
        let attrs = NfsAttrs::from_metadata(&meta);
        let symlink = attrs.file_type == crate::nfs::NfsFileType::Symlink;
        let job = FileJob {
            export: Arc::clone(self.ctx),
            path: server_path(entry.path()),
            handle: FileHandle::Local(entry.into_path()),
            attrs,
            listed_as: None,
            credit: None,
        };
        env.files.blocking_send(job).map_err(|_| Stop::Files)?;
        if symlink {
            env.stats.inc(Counter::SymlinksSeen);
        }
        env.stats.inc(Counter::FilesDiscovered);
        self.counts.files += 1;
        Ok(())
    }

    fn dir_hits(&self, entry: &DirEntry, path: ServerPath, hits: &[RuleHit]) -> Result<(), Stop> {
        if hits.is_empty() {
            return Ok(());
        }
        let env = self.env;
        let stat = match std::fs::symlink_metadata(entry.path()) {
            Ok(m) => FileStat::from(&NfsAttrs::from_metadata(&m)),
            Err(e) => {
                tracing::debug!("directory hits on {path} not reported: {e}");
                return Ok(());
            }
        };
        let dir = FileRef::new(&*self.ctx.host, self.ctx.export.clone(), path);
        for hit in hits {
            match self
                .rt
                .block_on(env.sink.send(finding(&dir, &stat, hit, None), &env.cancel))
            {
                Ok(()) => env.stats.inc(Counter::FindingsEmitted),
                Err(SendError::Cancelled) => return Ok(()),
                Err(SendError::Closed) => return Err(Stop::Sink),
            }
        }
        Ok(())
    }
}

fn server_path(path: &Path) -> ServerPath {
    ServerPath::from_bytes(path.as_os_str().as_bytes())
}

#[cfg(test)]
mod tests;
