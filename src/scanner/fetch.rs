use std::fs::OpenOptions;
use std::future::Future;
use std::io::{self, Read};
use std::num::NonZeroU32;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::nfs::{AuthCreds, NfsAttrs, NfsError, NfsFh, NfsOps, NfsResult, NfsVersion};
use crate::pipeline::retry::OUTAGE_RETRY_CAP;
use crate::pipeline::{
    ConnError, ConnKey, ConnectionManager, Counter, ExportKind, FileHandle, FileJob, HostRef,
    Lease, LeaseError, PipelineStats, RetryPolicy, Verdict,
};

/// The buffer grows past this only as data arrives.
const INITIAL_CAPACITY: u64 = 1 << 20;

#[derive(Debug)]
pub(crate) struct Fetched {
    pub bytes: Vec<u8>,
    /// The read stopped at the limit with more of the file left.
    pub truncated: bool,
}

pub(crate) trait ContentFetcher: Send {
    /// At most `limit` bytes from the start of the file.
    fn fetch(&mut self, limit: u64) -> impl Future<Output = Result<Fetched, FetchError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum FetchError {
    #[error("permission denied after {attempts} identities: {last}")]
    Denied {
        attempts: usize,
        #[source]
        last: NfsError,
    },
    #[error("file vanished: {0}")]
    Vanished(#[source] NfsError),
    #[error("host unavailable")]
    HostUnavailable,
    #[error("host cooling down")]
    Deferred,
    #[error("export unavailable: {0}")]
    ExportUnavailable(#[source] NfsError),
    #[error("read did not finish within {0:?} of I/O")]
    TimedOut(Duration),
    #[error("server returned no data at offset {offset} for a {size}-byte file")]
    ShortRead { offset: u64, size: u64 },
    #[error(transparent)]
    Nfs(NfsError),
    #[error(transparent)]
    Connect(LeaseError),
    #[error("local read: {0}")]
    Local(#[source] io::Error),
    #[error("not a regular file")]
    NotRegular,
    #[error("file changed since it was listed")]
    Changed,
    #[error("cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnreadableKind {
    Denied,
    Vanished,
    HostUnavailable,
    TimedOut,
    Failed,
}

impl FetchError {
    #[must_use]
    pub(crate) fn kind(&self) -> UnreadableKind {
        match self {
            Self::Denied { .. } => UnreadableKind::Denied,
            Self::Vanished(_) => UnreadableKind::Vanished,
            Self::HostUnavailable => UnreadableKind::HostUnavailable,
            Self::TimedOut(_) => UnreadableKind::TimedOut,
            Self::Local(e) if e.kind() == io::ErrorKind::PermissionDenied => UnreadableKind::Denied,
            Self::Local(e) if e.kind() == io::ErrorKind::NotFound => UnreadableKind::Vanished,
            _ => UnreadableKind::Failed,
        }
    }
}

/// How far a read got before it was deferred: the next fetcher resumes at the same identity
/// with the retries, outages and I/O time already spent.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FetchProgress {
    candidate: usize,
    retries: u32,
    outages: u32,
    io_spent: Duration,
}

/// Tries each candidate identity while the read is denied. The lease is released before `fetch`
/// returns.
pub(crate) struct NfsFetcher<'a> {
    conns: &'a ConnectionManager,
    job: &'a FileJob,
    chunk: NonZeroU32,
    retry: RetryPolicy,
    cancel: &'a CancellationToken,
    io_budget: Option<Duration>,
    defer: bool,
    stats: Option<&'a PipelineStats>,
    progress: FetchProgress,
}

enum Miss {
    /// The next candidate may read it.
    Denied(NfsError),
    /// Retry per the error's verdict; `tripped`: the host's breaker tripped meanwhile.
    Failed(ConnError, bool),
    Stop(FetchError),
}

struct ReadOutcome {
    fetched: Fetched,
    /// A non-empty file the server returned nothing for: its current size.
    short: Option<u64>,
}

impl<'a> NfsFetcher<'a> {
    #[must_use]
    pub(crate) const fn new(
        conns: &'a ConnectionManager,
        job: &'a FileJob,
        chunk: NonZeroU32,
        retry: RetryPolicy,
        cancel: &'a CancellationToken,
    ) -> Self {
        Self {
            conns,
            job,
            chunk,
            retry,
            cancel,
            io_budget: None,
            defer: false,
            stats: None,
            progress: FetchProgress {
                candidate: 0,
                retries: 0,
                outages: 0,
                io_spent: Duration::ZERO,
            },
        }
    }

    /// Bounds the time spent holding a lease, never lease waits, cooldowns or backoff.
    #[must_use]
    pub(crate) const fn io_budget(mut self, d: Duration) -> Self {
        self.io_budget = Some(d);
        self
    }

    /// Returns [`FetchError::Deferred`] instead of waiting while the host cools down.
    #[must_use]
    pub(crate) const fn defer_when_down(mut self) -> Self {
        self.defer = true;
        self
    }

    /// Counts `retries` here.
    #[must_use]
    pub(crate) const fn counting(mut self, stats: &'a PipelineStats) -> Self {
        self.stats = Some(stats);
        self
    }

    #[must_use]
    pub(crate) const fn resume(mut self, progress: FetchProgress) -> Self {
        self.progress = progress;
        self
    }

    /// Pass it to [`Self::resume`] after a deferral.
    #[must_use]
    pub(crate) const fn progress(&self) -> FetchProgress {
        self.progress
    }

    async fn read(&self, limit: u64, p: &mut FetchProgress) -> Result<Fetched, FetchError> {
        let job = self.job;
        let ctx = &job.export;
        if let Some(e) = ctx.unavailable() {
            return Err(FetchError::ExportUnavailable(e.clone()));
        }
        let (
            ExportKind::Nfs {
                version,
                creds,
                conn,
            },
            FileHandle::Nfs(fh),
        ) = (&ctx.kind, &job.handle)
        else {
            return Err(FetchError::Nfs(NfsError::Unsupported(
                "not an NFS file".into(),
            )));
        };
        let candidates: Vec<Arc<AuthCreds>> = creds
            .candidates(job.listed_as.as_ref(), Some((job.attrs.uid, job.attrs.gid)))
            .collect();
        let mut lease = None;
        let mut last = NfsError::PermissionDenied;
        for (i, cred) in candidates.iter().enumerate().skip(p.candidate) {
            if i != p.candidate {
                *p = FetchProgress {
                    candidate: i,
                    retries: 0,
                    outages: 0,
                    ..*p
                };
            }
            let target = Target {
                host: conn,
                version: *version,
                cred,
                fh,
            };
            match self.with_retries(&target, &mut lease, p, limit).await {
                Ok(fetched) => return Ok(fetched),
                Err(Miss::Denied(e)) => last = e,
                Err(Miss::Stop(e)) => return Err(e),
                Err(Miss::Failed(e, _)) => return Err(failure(e)),
            }
        }
        Err(FetchError::Denied {
            attempts: candidates.len(),
            last,
        })
    }

    async fn with_retries(
        &self,
        target: &Target<'_>,
        lease: &mut Option<Lease>,
        p: &mut FetchProgress,
        limit: u64,
    ) -> Result<Fetched, Miss> {
        loop {
            let (err, tripped) = match self.once(target, lease, p, limit).await {
                Err(Miss::Failed(e, tripped)) => (e, tripped),
                other => return other,
            };
            match err.verdict(tripped) {
                Verdict::Fatal => return Err(Miss::Failed(err, tripped)),
                Verdict::Retry if p.retries >= self.retry.max_retries() => {
                    return Err(Miss::Failed(err, tripped));
                }
                Verdict::Retry => {
                    *lease = None;
                    if self.retry.sleep(p.retries, self.cancel).await.is_break() {
                        return Err(Miss::Stop(FetchError::Cancelled));
                    }
                    p.retries += 1;
                }
                Verdict::RetryAfterOutage if p.outages >= OUTAGE_RETRY_CAP => {
                    return Err(Miss::Failed(err, tripped));
                }
                Verdict::RetryAfterOutage => p.outages += 1,
            }
            tracing::debug!(file = %self.job.path, "retrying a read: {err}");
            if let Some(stats) = self.stats {
                stats.inc(Counter::Retries);
            }
        }
    }

    async fn once(
        &self,
        target: &Target<'_>,
        lease: &mut Option<Lease>,
        p: &mut FetchProgress,
        limit: u64,
    ) -> Result<Fetched, Miss> {
        let host = target.host;
        if lease.as_ref().is_none_or(Lease::is_poisoned) {
            *lease = None;
            *lease = Some(self.lease(target).await?);
        }
        let Some(l) = lease.as_mut() else {
            return Err(Miss::Stop(FetchError::Cancelled));
        };
        if let Err(e) = l.set_creds(target.cred) {
            return Err(Miss::Failed(ConnError::Nfs(e), false));
        }
        let trips = host.trips();
        let started = Instant::now();
        let (fh, chunk, size) = (target.fh, self.chunk, self.job.attrs.size);
        let call = l.call(|ops| Box::pin(read_all(ops, fh, limit, chunk, size)));
        let budget = self.io_budget.map(|b| b.saturating_sub(p.io_spent));
        let read = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(Miss::Stop(FetchError::Cancelled)),
            r = within(budget, call) => r,
        };
        p.io_spent += started.elapsed();
        match read {
            None => Err(Miss::Stop(FetchError::TimedOut(
                self.io_budget.unwrap_or_default(),
            ))),
            Some(Ok(ReadOutcome {
                short: Some(size), ..
            })) => Err(Miss::Stop(FetchError::ShortRead { offset: 0, size })),
            Some(Ok(read)) => Ok(read.fetched),
            Some(Err(e)) if e.should_cycle_uid() => Err(Miss::Denied(e)),
            Some(Err(e @ (NfsError::NotFound | NfsError::StaleHandle))) => {
                Err(Miss::Stop(FetchError::Vanished(e)))
            }
            Some(Err(e)) => Err(Miss::Failed(ConnError::Nfs(e), host.trips() > trips)),
        }
    }

    async fn lease(&self, target: &Target<'_>) -> Result<Lease, Miss> {
        let key = ConnKey {
            export: self.job.export.export.clone(),
            version: target.version,
            creds: Arc::clone(target.cred),
        };
        let trips = target.host.trips();
        let leased = if self.defer {
            self.conns.lease_or_defer(target.host, key).await
        } else {
            self.conns.lease(target.host, key).await
        };
        match leased {
            Ok(lease) => Ok(lease),
            Err(LeaseError::Cancelled) => Err(Miss::Stop(FetchError::Cancelled)),
            Err(LeaseError::HostUnavailable(_)) => Err(Miss::Stop(FetchError::HostUnavailable)),
            Err(LeaseError::Deferred(_)) => Err(Miss::Stop(FetchError::Deferred)),
            Err(LeaseError::Connect(e)) if e.should_cycle_uid() => Err(Miss::Denied(e)),
            Err(e) => {
                let e = ConnError::Lease(e);
                if e.is_export_level()
                    && let ConnError::Lease(LeaseError::Connect(nfs)) = e
                {
                    self.job.export.mark_unavailable(nfs.clone());
                    return Err(Miss::Stop(FetchError::ExportUnavailable(nfs)));
                }
                Err(Miss::Failed(e, target.host.trips() > trips))
            }
        }
    }
}

impl ContentFetcher for NfsFetcher<'_> {
    async fn fetch(&mut self, limit: u64) -> Result<Fetched, FetchError> {
        let mut progress = self.progress;
        let fetched = self.read(limit, &mut progress).await;
        self.progress = progress;
        fetched
    }
}

struct Target<'a> {
    host: &'a HostRef,
    version: NfsVersion,
    cred: &'a Arc<AuthCreds>,
    fh: &'a NfsFh,
}

fn failure(e: ConnError) -> FetchError {
    match e {
        ConnError::Lease(e) => FetchError::Connect(e),
        ConnError::Nfs(e) => FetchError::Nfs(e),
    }
}

async fn within<F: Future>(budget: Option<Duration>, f: F) -> Option<F::Output> {
    match budget {
        Some(d) => tokio::time::timeout(d, f).await.ok(),
        None => Some(f.await),
    }
}

/// Reads until EOF or `limit`, whatever size the walker saw: an empty reply is EOF.
async fn read_all(
    ops: &mut dyn NfsOps,
    fh: &NfsFh,
    limit: u64,
    chunk: NonZeroU32,
    listed_size: u64,
) -> NfsResult<ReadOutcome> {
    let capacity = limit.min(listed_size).min(INITIAL_CAPACITY);
    let mut bytes = Vec::with_capacity(usize::try_from(capacity).unwrap_or(0));
    let mut offset = 0u64;
    let mut eof = false;
    while offset < limit {
        let count =
            u32::try_from((limit - offset).min(u64::from(chunk.get()))).unwrap_or(chunk.get());
        let r = ops.read(fh, offset, count).await?;
        if r.data.is_empty() {
            eof = true;
            break;
        }
        offset = offset.saturating_add(r.data.len() as u64);
        bytes.extend_from_slice(&r.data);
        if r.eof {
            eof = true;
            break;
        }
    }
    bytes.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let short = if offset == 0 && limit > 0 && listed_size > 0 {
        let size = ops.getattr(fh).await?.size;
        (size > 0).then_some(size)
    } else {
        None
    };
    Ok(ReadOutcome {
        fetched: Fetched {
            bytes,
            truncated: !eof && offset >= limit,
        },
        short,
    })
}

/// Reads a local file off the runtime threads. Opens without following a symlink or
/// blocking on a FIFO, and only the file the walker listed (same device and inode).
pub(crate) struct LocalFetcher<'a> {
    path: &'a Path,
    expect: Option<(u64, u64)>,
}

impl<'a> LocalFetcher<'a> {
    #[must_use]
    pub(crate) fn new(path: &'a Path, listed: &NfsAttrs) -> Self {
        Self {
            path,
            expect: listed
                .fsid
                .filter(|_| listed.fileid != 0)
                .map(|dev| (dev, listed.fileid)),
        }
    }
}

impl ContentFetcher for LocalFetcher<'_> {
    async fn fetch(&mut self, limit: u64) -> Result<Fetched, FetchError> {
        let (path, expect) = (self.path.to_path_buf(), self.expect);
        tokio::task::spawn_blocking(move || read_local(&path, expect, limit))
            .await
            .unwrap_or_else(|e| Err(FetchError::Local(io::Error::other(e.to_string()))))
    }
}

fn read_local(
    path: &PathBuf,
    expect: Option<(u64, u64)>,
    limit: u64,
) -> Result<Fetched, FetchError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                FetchError::NotRegular
            } else {
                FetchError::Local(e)
            }
        })?;
    let meta = file.metadata().map_err(FetchError::Local)?;
    if !meta.file_type().is_file() {
        return Err(FetchError::NotRegular);
    }
    if expect.is_some_and(|want| want != (meta.dev(), meta.ino())) {
        return Err(FetchError::Changed);
    }
    let mut bytes = Vec::new();
    (&file)
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(FetchError::Local)?;
    let truncated = bytes.len() as u64 > limit;
    bytes.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    Ok(Fetched { bytes, truncated })
}

#[cfg(test)]
mod tests;
