//! The file dispatcher: plans each job as it arrives, sends its name findings at once, and
//! runs reads in a bounded task set, round-robin over hosts that may take another read.

use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::{Id, JoinError, JoinSet};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

use crate::classifier::{Encoding, MetaVerdict};
use crate::config::{NifflerConfig, OperatingMode};
use crate::core::{FileRef, Finding, ServerPath};
use crate::nfs::NfsAttrs;
use crate::output::{SendError, SinkTx};
use crate::pipeline::queues::{HostQueues, Ready};
use crate::pipeline::{
    ConnectionManager, Counter, FileHandle, FileJob, HostRef, PipelineStats, RetryPolicy,
};

use super::core::{FileOutcome, FileStatus, ScanCore};
use super::error::ScannerError;
use super::fetch::{
    ContentFetcher, FetchError, FetchProgress, LocalFetcher, NfsFetcher, UnreadableKind,
};

/// How long a cancelled scan keeps sending the findings it already has and the name findings
/// of files it will not read.
pub(crate) const CANCEL_FLUSH: Duration = Duration::from_secs(2);

pub(crate) struct ScanEnv {
    pub core: ScanCore,
    /// `None` for a local scan.
    pub conns: Option<ConnectionManager>,
    pub stats: Arc<PipelineStats>,
    pub sink: SinkTx,
    pub mode: ScanMode,
    pub limits: ScanLimits,
    pub cancel: CancellationToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanMode {
    /// Name rules only; nothing is read.
    Enumerate,
    Content,
}

impl From<OperatingMode> for ScanMode {
    fn from(mode: OperatingMode) -> Self {
        if mode.runs_content_scan() {
            Self::Content
        } else {
            Self::Enumerate
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ScanLimits {
    pub tasks: NonZeroUsize,
    pub per_host: NonZeroUsize,
    /// I/O time per file, lease waits and cooldowns excluded.
    pub task_timeout: Duration,
    pub retry: RetryPolicy,
}

impl ScanLimits {
    #[must_use]
    pub(crate) fn from_config(cfg: &NifflerConfig) -> Self {
        Self {
            tasks: NonZeroUsize::new(cfg.scanner.tasks).unwrap_or(NonZeroUsize::MIN),
            per_host: NonZeroUsize::new(cfg.nfs.max_connections_per_host)
                .unwrap_or(NonZeroUsize::MIN),
            task_timeout: Duration::from_secs(cfg.scanner.task_timeout_secs),
            retry: RetryPolicy::from_config(cfg.scanner.retries, cfg.scanner.retry_delay_ms),
        }
    }
}

/// Waiting for its read; its `now` findings are already sent.
struct Pending {
    job: FileJob,
    file: FileRef,
    verdict: MetaVerdict,
    /// Carried across deferrals, so a file that keeps tripping its host runs out of retries.
    progress: FetchProgress,
}

enum Ended {
    Done,
    Deferred(Box<Pending>),
    SinkClosed,
}

/// What a file's findings are made from should its task panic.
struct Running {
    file: FileRef,
    attrs: NfsAttrs,
    host: Option<HostRef>,
}

struct Dispatcher {
    env: Arc<ScanEnv>,
    /// Ends every send, `CANCEL_FLUSH` after the scan's cancel.
    flush: CancellationToken,
    queues: HostQueues<Pending>,
    local: VecDeque<Pending>,
    tasks: JoinSet<Ended>,
    running: HashMap<Id, Running>,
}

/// Every job ends in exactly one terminal counter on a completed run.
pub(crate) async fn run(
    env: Arc<ScanEnv>,
    mut files: mpsc::Receiver<FileJob>,
) -> Result<(), ScannerError> {
    let mut health = env.conns.as_ref().map(ConnectionManager::health_changes);
    let flush = CancellationToken::new();
    // Armed before the loop, which can itself wait on a full sink when the cancel comes.
    let _window = AbortOnDropHandle::new(tokio::spawn({
        let (cancel, flush) = (env.cancel.clone(), flush.clone());
        async move {
            cancel.cancelled().await;
            tokio::time::sleep(CANCEL_FLUSH).await;
            flush.cancel();
        }
    }));
    let mut d = Dispatcher {
        queues: HostQueues::new(env.limits.per_host),
        local: VecDeque::new(),
        tasks: JoinSet::new(),
        running: HashMap::new(),
        env,
        flush,
    };
    let mut open = true;
    loop {
        d.spawn_ready().await?;
        if !open && d.tasks.is_empty() && d.local.is_empty() && d.queues.len() == 0 {
            return Ok(());
        }
        let waiting = d.queues.len() > 0;
        tokio::select! {
            biased;
            () = d.env.cancel.cancelled() => break,
            Some(joined) = d.tasks.join_next_with_id(), if !d.tasks.is_empty() => {
                d.reap(joined).await?;
            }
            job = files.recv(), if open => match job {
                Some(job) => d.receive(job).await?,
                None => open = false,
            },
            () = changed(&mut health), if waiting => {}
        }
    }
    d.flush(&mut files).await;
    while let Some(joined) = d.tasks.join_next_with_id().await {
        d.reap(joined).await?;
    }
    // Reads deferred just before the cancel came back to the queues.
    d.flush_queued().await;
    Ok(())
}

async fn changed(rx: &mut Option<watch::Receiver<u64>>) {
    if let Some(rx) = rx
        && rx.changed().await.is_ok()
    {
        return;
    }
    std::future::pending().await
}

impl Dispatcher {
    async fn receive(&mut self, job: FileJob) -> Result<(), ScannerError> {
        let env = Arc::clone(&self.env);
        let file = job.file_ref();
        let planned = env.core.plan(&file, &job.attrs);
        if planned.is_discard() {
            env.stats.inc(Counter::FilesDiscarded);
            return Ok(());
        }
        send(&env, planned.now, &self.flush).await?;
        let verdict = planned.verdict;
        let unreadable = if env.mode == ScanMode::Enumerate || !planned.read {
            Some(Counter::FilesNameOnly)
        } else if let Some(e) = job.export.unavailable() {
            tracing::debug!(file = %job.path, "not read, the export is unavailable: {e}");
            Some(Counter::FilesFailed)
        } else {
            None
        };
        if let Some(counter) = unreadable {
            env.stats.inc(counter);
            return send(
                &env,
                env.core.unread(&file, &job.attrs, verdict),
                &self.flush,
            )
            .await;
        }
        let host = job.export.conn().cloned();
        let pending = Pending {
            job,
            file,
            verdict,
            progress: FetchProgress::default(),
        };
        match (&pending.job.handle, host) {
            (FileHandle::Local(_), _) => self.local.push_back(pending),
            (FileHandle::Nfs(_), Some(host)) if env.conns.is_some() => {
                self.queues.push(&host, pending);
            }
            (FileHandle::Nfs(_), _) => {
                tracing::debug!(file = %pending.job.path, "NFS file without a connection manager");
                env.stats.inc(Counter::FilesFailed);
                let Pending {
                    job, file, verdict, ..
                } = pending;
                return send(
                    &env,
                    env.core.unread(&file, &job.attrs, verdict),
                    &self.flush,
                )
                .await;
            }
        }
        Ok(())
    }

    async fn spawn_ready(&mut self) -> Result<(), ScannerError> {
        while self.tasks.len() < self.env.limits.tasks.get() {
            if let Some(p) = self.local.pop_front() {
                self.spawn(p, None);
                continue;
            }
            match self.queues.next() {
                Some((host, p, Ready::Run)) => self.spawn(p, Some(host)),
                Some((_, p, Ready::Drain)) => {
                    let env = Arc::clone(&self.env);
                    env.stats.inc(Counter::FilesHostUnavailable);
                    let findings = env.core.unread(&p.file, &p.job.attrs, p.verdict);
                    send(&env, findings, &self.flush).await?;
                }
                None => break,
            }
        }
        Ok(())
    }

    fn spawn(&mut self, p: Pending, host: Option<HostRef>) {
        let (file, attrs) = (p.file.clone(), p.job.attrs.clone());
        let (env, flush) = (Arc::clone(&self.env), self.flush.clone());
        let handle = match &host {
            Some(_) => self.tasks.spawn(remote_task(env, p, flush)),
            None => self.tasks.spawn(local_task(env, p, flush)),
        };
        self.running
            .insert(handle.id(), Running { file, attrs, host });
    }

    async fn reap(&mut self, joined: Result<(Id, Ended), JoinError>) -> Result<(), ScannerError> {
        let id = match &joined {
            Ok((id, _)) => *id,
            Err(e) => e.id(),
        };
        let Some(Running { file, attrs, host }) = self.running.remove(&id) else {
            return Ok(());
        };
        if let Some(host) = &host {
            self.queues.done(host);
        }
        match (joined, host) {
            (Ok((_, Ended::Deferred(p))), Some(host)) => self.queues.push_front(&host, *p),
            (Ok((_, Ended::SinkClosed)), _) => return Err(ScannerError::SinkClosed),
            (Err(e), _) if e.is_panic() => {
                tracing::error!(file = %file.path, "file task panicked: {e}");
                self.env.stats.inc(Counter::FilesFailed);
                self.env.stats.inc(Counter::Panics);
                let verdict = self.env.core.plan(&file, &attrs).verdict;
                let findings = self.env.core.unread(&file, &attrs, verdict);
                return send(&self.env, findings, &self.flush).await;
            }
            _ => {}
        }
        Ok(())
    }

    /// Sends the name findings of files that were found but will not be read, until the flush
    /// window closes.
    async fn flush(&mut self, files: &mut mpsc::Receiver<FileJob>) {
        let env = Arc::clone(&self.env);
        if !self.flush_queued().await {
            return;
        }
        while !self.flush.is_cancelled()
            && let Ok(job) = files.try_recv()
        {
            let file = job.file_ref();
            let planned = env.core.plan(&file, &job.attrs);
            if planned.is_discard() {
                continue;
            }
            let mut findings = planned.now;
            findings.extend(env.core.unread(&file, &job.attrs, planned.verdict));
            if send(&env, findings, &self.flush).await.is_err() {
                break;
            }
        }
    }

    /// False when the flush window closed or the sink went away.
    async fn flush_queued(&mut self) -> bool {
        let queued: Vec<Pending> = self.local.drain(..).chain(self.queues.take_all()).collect();
        for p in queued {
            if self.flush.is_cancelled() {
                return false;
            }
            let findings = self.env.core.unread(&p.file, &p.job.attrs, p.verdict);
            if send(&self.env, findings, &self.flush).await.is_err() {
                return false;
            }
        }
        true
    }
}

async fn remote_task(env: Arc<ScanEnv>, mut p: Pending, flush: CancellationToken) -> Ended {
    let Some(conns) = env.conns.as_ref() else {
        return Ended::Done;
    };
    let mut fetcher = NfsFetcher::new(
        conns,
        &p.job,
        env.core.limits().read_chunk,
        env.limits.retry,
        &env.cancel,
    )
    .io_budget(env.limits.task_timeout)
    .defer_when_down()
    .counting(&env.stats)
    .resume(p.progress);
    let fetched = fetcher.fetch(env.core.limits().max_read).await;
    let progress = fetcher.progress();
    let outcome = match fetched {
        Err(FetchError::Deferred) => {
            p.progress = progress;
            return Ended::Deferred(Box::new(p));
        }
        fetched => outcome(&env, p.file.clone(), &p.job, p.verdict, fetched).await,
    };
    finish(&env, &p.job.path, outcome, &flush).await
}

async fn local_task(env: Arc<ScanEnv>, p: Pending, flush: CancellationToken) -> Ended {
    let FileHandle::Local(path) = &p.job.handle else {
        return Ended::Done;
    };
    let fetched = LocalFetcher::new(path, &p.job.attrs)
        .fetch(env.core.limits().max_read)
        .await;
    let outcome = outcome(&env, p.file.clone(), &p.job, p.verdict, fetched).await;
    finish(&env, &p.job.path, outcome, &flush).await
}

async fn outcome(
    env: &ScanEnv,
    file: FileRef,
    job: &FileJob,
    verdict: MetaVerdict,
    fetched: Result<super::fetch::Fetched, FetchError>,
) -> FileOutcome {
    match fetched {
        Ok(content) => {
            env.core
                .classify(file, job.attrs.clone(), verdict, content, &env.cancel)
                .await
        }
        Err(e) => FileOutcome {
            findings: env.core.unread(&file, &job.attrs, verdict),
            status: match e {
                FetchError::Cancelled => FileStatus::Cancelled,
                e => FileStatus::Unreadable(e),
            },
        },
    }
}

async fn finish(
    env: &ScanEnv,
    path: &ServerPath,
    outcome: FileOutcome,
    flush: &CancellationToken,
) -> Ended {
    count(&env.stats, path, &outcome.status);
    match send(env, outcome.findings, flush).await {
        Err(ScannerError::SinkClosed) => Ended::SinkClosed,
        Ok(()) => Ended::Done,
    }
}

fn count(stats: &PipelineStats, path: &ServerPath, status: &FileStatus) {
    match status {
        FileStatus::Discarded => stats.inc(Counter::FilesDiscarded),
        FileStatus::NameOnly => stats.inc(Counter::FilesNameOnly),
        FileStatus::Scanned {
            bytes,
            truncated,
            encoding,
        } => {
            stats.inc(Counter::FilesContentScanned);
            stats.add(Counter::BytesRead, *bytes);
            if *truncated {
                stats.inc(Counter::FilesTruncated);
            }
            match encoding {
                Encoding::Binary => stats.inc(Counter::FilesBinary),
                Encoding::Utf16Le | Encoding::Utf16Be => stats.inc(Counter::FilesUtf16),
                Encoding::Utf8 | Encoding::Utf8Lossy => {}
            }
        }
        FileStatus::Unreadable(e) => {
            tracing::debug!(file = %path, "not read: {e}");
            stats.inc(match e.kind() {
                UnreadableKind::Denied => Counter::FilesDenied,
                UnreadableKind::Vanished => Counter::FilesVanished,
                UnreadableKind::TimedOut => Counter::FilesTimedOut,
                UnreadableKind::HostUnavailable => Counter::FilesHostUnavailable,
                UnreadableKind::Failed => Counter::FilesFailed,
            });
        }
        FileStatus::Cancelled => {}
    }
}

/// `findings_emitted` counts only delivered findings; a send ended by `flush` stops quietly.
async fn send(
    env: &ScanEnv,
    findings: Vec<Finding>,
    flush: &CancellationToken,
) -> Result<(), ScannerError> {
    for f in findings {
        match env.sink.send(f, flush).await {
            Ok(()) => env.stats.inc(Counter::FindingsEmitted),
            Err(SendError::Cancelled) => return Ok(()),
            Err(SendError::Closed) => return Err(ScannerError::SinkClosed),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
