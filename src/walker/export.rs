use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::classifier::{DirSubject, RuleHit, RuleMask, RuleSet};
use crate::config::NifflerConfig;
use crate::core::{
    ExportWalkReport, FileRef, FileStat, ServerPath, WalkCounts, WalkFailure, WalkStatus,
};
use crate::nfs::{
    AuthCreds, DirListing, NfsAttrs, NfsError, NfsFh, NfsFileType, NfsVersion,
    V4_LISTING_PERMITS_PER_HOST,
};
use crate::output::{SendError, SinkTx};
use crate::pipeline::report::panic_message;
use crate::pipeline::retry::OUTAGE_RETRY_CAP;
use crate::pipeline::{
    ConnError, ConnKey, ConnectionManager, Counter, CredConfig, CredentialSet, ExportCtx,
    ExportKind, ExportNamespace, FileCredits, FileHandle, FileJob, HostRef, Lease, LeaseError,
    PipelineStats, RetryPolicy, Verdict,
};
use crate::scanner::finding;

use super::error::WalkError;
use super::queue::{DirGuard, DirQueue, DirTask, PathNode};
use super::report::{Budget, Tally, Tick};
use super::visited::{Claim, CycleSet, DirKey, VisitedRegistry};

#[derive(Debug, Clone, Copy)]
pub(crate) struct WalkLimits {
    /// Exports walked at once.
    pub walker_tasks: NonZeroUsize,
    pub exports_per_host: NonZeroUsize,
    /// Per export.
    pub parallel_dirs: NonZeroUsize,
    /// A directory at depth `d` (the root is 0) is listed iff `d < max_depth`.
    pub max_depth: usize,
    pub max_dirs: NonZeroU64,
    pub max_files: NonZeroU64,
    pub max_queued_dirs: NonZeroUsize,
    pub max_export_time: Duration,
    /// Per directory listing.
    pub retry: RetryPolicy,
}

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap_or(NonZeroUsize::MIN)
}

fn nz64(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap_or(NonZeroU64::MIN)
}

impl WalkLimits {
    #[must_use]
    pub(crate) fn from_config(cfg: &NifflerConfig) -> Self {
        let w = &cfg.walker;
        let per_host = nz(cfg.nfs.max_connections_per_host);
        let parallel_dirs = nz(w.parallel_dirs).min(per_host);
        Self {
            walker_tasks: nz(w.tasks),
            exports_per_host: nz(per_host.get() / parallel_dirs),
            parallel_dirs,
            max_depth: w.max_depth,
            max_dirs: nz64(w.max_dirs_per_export),
            max_files: nz64(w.max_files_per_export),
            max_queued_dirs: nz(w.max_queued_dirs),
            max_export_time: Duration::from_secs(w.max_export_secs),
            retry: RetryPolicy::from_config(w.retries, w.retry_delay_ms),
        }
    }

    /// v4 listings wait inside the call for one of the host's listing permits, so more
    /// workers would only hold connections while they wait.
    #[must_use]
    pub(crate) fn workers(&self, version: NfsVersion) -> usize {
        match version {
            NfsVersion::V3 => self.parallel_dirs.get(),
            NfsVersion::V4 => self.parallel_dirs.get().min(V4_LISTING_PERMITS_PER_HOST),
        }
    }
}

pub(crate) struct WalkEnv {
    pub conns: ConnectionManager,
    pub rules: Arc<RuleSet>,
    pub stats: Arc<PipelineStats>,
    pub limits: WalkLimits,
    pub creds: CredConfig,
    pub cancel: CancellationToken,
    pub files: mpsc::Sender<FileJob>,
    pub sink: SinkTx,
    pub visited: VisitedRegistry,
    pub credits: Arc<FileCredits>,
    pub tap: Option<WalkTap>,
}

/// What the walker reports about entries that never become a [`FileJob`].
#[derive(Debug)]
pub(crate) enum WalkNotice {
    /// A directory (discarded and depth-limited ones too) or a device, FIFO or socket; only
    /// when [`WalkTap::entries`] is set.
    Entry { path: ServerPath, attrs: NfsAttrs },
    DirFailed {
        path: ServerPath,
        failure: DirFailure,
    },
}

#[derive(Debug)]
pub(crate) enum DirFailure {
    /// Denied for every identity tried.
    Denied,
    Vanished,
    Failed(ConnError),
}

/// A second output of the walk for interactive callers. Sends never hold a lease while the
/// channel is full, and stop when the walk stops.
#[derive(Debug, Clone)]
pub(crate) struct WalkTap {
    pub tx: mpsc::Sender<WalkNotice>,
    pub entries: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct SubtreeRoot {
    pub fh: NfsFh,
    pub path: ServerPath,
    pub attrs: NfsAttrs,
    pub creds: Arc<AuthCreds>,
}

pub(crate) fn report(ctx: &ExportCtx, status: WalkStatus, counts: WalkCounts) -> ExportWalkReport {
    ExportWalkReport {
        host: Arc::clone(&ctx.host),
        export: ctx.export.clone(),
        status,
        counts,
    }
}

fn label(ctx: &ExportCtx) -> String {
    format!("{}:{}", ctx.host, ctx.export)
}

fn not_nfs(ctx: &ExportCtx) -> ExportWalkReport {
    report(
        ctx,
        WalkStatus::Failed(WalkFailure::ExportFatal("not an NFS export".into())),
        WalkCounts::default(),
    )
}

pub(crate) async fn walk_export(
    env: Arc<WalkEnv>,
    ctx: Arc<ExportCtx>,
) -> Result<ExportWalkReport, WalkError> {
    match open_root(&env, &ctx).await {
        Ok(root) => walk_subtree(env, ctx, root).await,
        Err(status) => Ok(report(&ctx, status, WalkCounts::default())),
    }
}

/// Depth counts from `root` and its own Discard rules are masked.
pub(crate) async fn walk_subtree(
    env: Arc<WalkEnv>,
    ctx: Arc<ExportCtx>,
    root: SubtreeRoot,
) -> Result<ExportWalkReport, WalkError> {
    let (ExportKind::Nfs { version, creds, .. }, Some(host)) = (&ctx.kind, ctx.conn()) else {
        return Ok(not_nfs(&ctx));
    };
    let (version, creds, host) = (*version, creds.clone(), host.clone());
    let export = ctx.export.clone().without_trailing_slash();
    let subject = DirSubject::new(root.path.as_str());
    let mask = env.rules.discard_mask(&subject);
    let key = DirKey::of(&root.attrs, &root.fh);
    let claim = key.across_exports(&root.path, &ctx);
    if let Claim::Covered { by } = env.visited.claim_root(&host, claim, &ctx) {
        tracing::info!("{}: already walked as part of {by}", label(&ctx));
        return Ok(report(
            &ctx,
            WalkStatus::Covered { by },
            WalkCounts::default(),
        ));
    }
    let hits = env.rules.classify_dir(&subject, &mask).hits;
    let dir = FileRef::new(&*ctx.host, export.clone(), root.path.clone());
    match emit_hits(&env, &dir, &root.attrs, &hits).await {
        Ok(()) => {}
        Err(SendError::Cancelled) => {
            env.visited.release_export(&host, &ctx);
            return Ok(report(&ctx, WalkStatus::Cancelled, WalkCounts::default()));
        }
        Err(SendError::Closed) => return Err(WalkError::SinkClosed),
    }
    let mut cycles = CycleSet::new();
    cycles.insert(&key);
    let walk = Arc::new(Walk {
        child: env.cancel.child_token(),
        tally: Tally::new(Arc::clone(&env.stats)),
        queue: DirQueue::new(env.limits.max_queued_dirs.get()),
        base_depth: root.path.split('/').filter(|c| !c.is_empty()).count(),
        base: root.path,
        pseudo: ctx.namespace == ExportNamespace::V4PseudoRoot,
        cycles: Mutex::new(cycles),
        outcome: Mutex::new(None),
        dirs_queued: AtomicU64::new(1),
        files_sent: AtomicU64::new(0),
        warned_truncated: AtomicBool::new(false),
        mask,
        export,
        version,
        creds,
        host,
        ctx,
        env,
    });
    let first = DirTask {
        fh: root.fh,
        path: PathNode::root(),
        depth: 0,
        owner: (root.attrs.uid, root.attrs.gid),
        creds: root.creds,
        claim: None,
    };
    if walk.env.limits.max_depth > 0 {
        let _ = walk.queue.push(first);
    } else {
        walk.tally.tick(Tick::DepthTruncated);
    }
    drive(walk).await
}

enum RootMiss {
    Denied,
    Done(WalkStatus),
}

async fn open_root(env: &WalkEnv, ctx: &ExportCtx) -> Result<SubtreeRoot, WalkStatus> {
    let ExportKind::Nfs {
        version,
        creds,
        conn,
    } = &ctx.kind
    else {
        return Err(not_nfs(ctx).status);
    };
    for cand in creds.candidates(None, None) {
        match root_as(env, ctx, conn, *version, &cand).await {
            Ok((fh, attrs)) => {
                return Ok(SubtreeRoot {
                    fh,
                    path: ctx.export.clone().without_trailing_slash(),
                    attrs,
                    creds: cand,
                });
            }
            Err(RootMiss::Denied) => {}
            Err(RootMiss::Done(status)) => return Err(status),
        }
    }
    tracing::warn!(
        "cannot walk {}: permission denied for every identity tried",
        label(ctx)
    );
    Err(WalkStatus::Failed(WalkFailure::Denied))
}

async fn root_as(
    env: &WalkEnv,
    ctx: &ExportCtx,
    host: &HostRef,
    version: NfsVersion,
    cand: &Arc<AuthCreds>,
) -> Result<(NfsFh, NfsAttrs), RootMiss> {
    let failed = |failure: WalkFailure, err: &ConnError| {
        tracing::warn!("cannot walk {}: {err}", label(ctx));
        RootMiss::Done(WalkStatus::Failed(failure))
    };
    let mut retry = Retries::default();
    loop {
        let trips = host.trips();
        let key = ConnKey {
            export: ctx.export.clone(),
            version,
            creds: Arc::clone(cand),
        };
        let err = match env.conns.lease(host, key).await {
            Ok(mut lease) => {
                let fh = lease.root().clone();
                let got = tokio::select! {
                    biased;
                    () = env.cancel.cancelled() => return Err(RootMiss::Done(WalkStatus::Cancelled)),
                    r = lease.call(|o| Box::pin(o.getattr(&fh))) => r,
                };
                match got {
                    Ok(attrs) => return Ok((fh, attrs)),
                    Err(e) => ConnError::Nfs(e),
                }
            }
            Err(e) => ConnError::Lease(e),
        };
        if err.is_denied() {
            return Err(RootMiss::Denied);
        }
        match &err {
            ConnError::Lease(LeaseError::Cancelled) => {
                return Err(RootMiss::Done(WalkStatus::Cancelled));
            }
            ConnError::Lease(LeaseError::HostUnavailable(_)) => {
                return Err(failed(WalkFailure::HostUnavailable, &err));
            }
            ConnError::Lease(LeaseError::Connect(
                NfsError::MountRefused(_) | NfsError::AuthRequired(_),
            )) => return Err(failed(WalkFailure::Denied, &err)),
            _ if err.is_export_level() => {
                return Err(failed(WalkFailure::ExportFatal(err.to_string()), &err));
            }
            _ => {}
        }
        let tripped = host.trips() > trips;
        match retry
            .next(&env.limits.retry, &err, tripped, &env.cancel, &env.stats)
            .await
        {
            Next::Again => {}
            Next::Cancelled => return Err(RootMiss::Done(WalkStatus::Cancelled)),
            Next::GiveUp => return Err(failed(root_failure(&err), &err)),
        }
    }
}

/// For an export root, once retries are spent.
fn root_failure(err: &ConnError) -> WalkFailure {
    match err {
        ConnError::Lease(LeaseError::LocalResources(e)) => {
            WalkFailure::ExportFatal(format!("local resources exhausted: {e}"))
        }
        ConnError::Lease(LeaseError::ConnectTimeout(_)) => WalkFailure::Unreachable,
        ConnError::Lease(LeaseError::Connect(e)) | ConnError::Nfs(e) if e.is_connectivity() => {
            WalkFailure::Unreachable
        }
        _ => WalkFailure::ExportFatal(err.to_string()),
    }
}

#[derive(Default)]
struct Retries {
    retries: u32,
    outages: u32,
}

enum Next {
    Again,
    GiveUp,
    Cancelled,
}

impl Retries {
    /// Backs off per `err`'s verdict. The caller holds no lease.
    async fn next(
        &mut self,
        policy: &RetryPolicy,
        err: &ConnError,
        tripped: bool,
        cancel: &CancellationToken,
        stats: &PipelineStats,
    ) -> Next {
        match err.verdict(tripped) {
            Verdict::Fatal => return Next::GiveUp,
            Verdict::Retry if self.retries >= policy.max_retries() => return Next::GiveUp,
            Verdict::Retry => {
                if policy.sleep(self.retries, cancel).await.is_break() {
                    return Next::Cancelled;
                }
                self.retries += 1;
            }
            Verdict::RetryAfterOutage if self.outages >= OUTAGE_RETRY_CAP => return Next::GiveUp,
            Verdict::RetryAfterOutage => self.outages += 1,
        }
        stats.inc(Counter::Retries);
        Next::Again
    }
}

async fn emit_hits(
    env: &WalkEnv,
    dir: &FileRef,
    attrs: &NfsAttrs,
    hits: &[RuleHit],
) -> Result<(), SendError> {
    if hits.is_empty() {
        return Ok(());
    }
    let stat = FileStat::from(attrs);
    for hit in hits {
        env.sink
            .send(finding(dir, &stat, hit, None), &env.cancel)
            .await?;
        env.stats.inc(Counter::FindingsEmitted);
    }
    Ok(())
}

/// Why an export's walk stopped before its queue emptied.
enum Outcome {
    Failed(WalkFailure),
    Error(WalkError),
}

/// Shared by the export's directory workers.
struct Walk {
    env: Arc<WalkEnv>,
    ctx: Arc<ExportCtx>,
    host: HostRef,
    version: NfsVersion,
    creds: CredentialSet,
    /// The walk root's path; directory paths are rendered below it.
    base: ServerPath,
    base_depth: usize,
    /// The export as findings name it.
    export: ServerPath,
    mask: RuleMask,
    pseudo: bool,
    queue: DirQueue,
    cycles: Mutex<CycleSet>,
    tally: Tally,
    /// Stops this export's workers: run cancel, a budget, or an export-level failure.
    child: CancellationToken,
    outcome: Mutex<Option<Outcome>>,
    dirs_queued: AtomicU64,
    files_sent: AtomicU64,
    warned_truncated: AtomicBool,
}

enum Listed {
    Ok(DirListing),
    Denied,
    Vanished(ConnError),
    Failed(ConnError),
    Stop,
}

impl Walk {
    fn label(&self) -> String {
        label(&self.ctx)
    }

    /// The first stop reason wins.
    fn stop(&self, o: Outcome) {
        let mut outcome = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        if outcome.is_none() {
            *outcome = Some(o);
        }
        drop(outcome);
        self.child.cancel();
    }

    fn budget(&self, b: Budget) {
        if self.tally.exhausted(b) {
            tracing::warn!("{}: stopped part of the walk at {b}", self.label());
        }
    }

    async fn dir(&self, task: DirTask, lease: &mut Option<Lease>) -> Result<(), WalkError> {
        let path = task.path.render(&self.base);
        let mut listed = None;
        for cand in self.creds.candidates(Some(&task.creds), Some(task.owner)) {
            match self.list_as(&task.fh, &cand, lease).await {
                Listed::Ok(l) => {
                    listed = Some((l, cand));
                    break;
                }
                Listed::Denied => {}
                Listed::Vanished(e) => {
                    self.tally.tick(Tick::Vanished);
                    tracing::debug!(
                        "{}{path}: gone before it was listed: {e}",
                        self.host_prefix()
                    );
                    self.dir_failed(path, DirFailure::Vanished, lease).await;
                    self.unclaim(&task);
                    self.root_failed(&task, || WalkFailure::ExportFatal(e.to_string()));
                    return Ok(());
                }
                Listed::Failed(e) => {
                    self.tally.tick(Tick::Failed);
                    tracing::debug!("{}{path}: listing failed: {e}", self.host_prefix());
                    let failure = root_failure(&e);
                    self.dir_failed(path, DirFailure::Failed(e), lease).await;
                    self.unclaim(&task);
                    self.root_failed(&task, || failure);
                    return Ok(());
                }
                Listed::Stop => return Ok(()),
            }
        }
        let Some((listing, cand)) = listed else {
            self.tally.tick(Tick::Denied);
            tracing::debug!("{}{path}: listing denied", self.host_prefix());
            self.dir_failed(path, DirFailure::Denied, lease).await;
            self.unclaim(&task);
            self.root_failed(&task, || WalkFailure::Denied);
            return Ok(());
        };
        self.tally.tick(Tick::Listed);
        if listing.truncated || listing.incomplete.is_some() {
            self.tally.tick(Tick::Truncated);
            if !self.warned_truncated.swap(true, Ordering::Relaxed) {
                listing.warn_once(&self.ctx.host, path.as_str());
            }
        }
        if listing.skipped > 0 {
            self.env
                .stats
                .add(Counter::EntriesSkipped, u64::from(listing.skipped));
        }
        for entry in listing.entries {
            if self.child.is_cancelled() {
                break;
            }
            match entry.attrs.file_type {
                NfsFileType::Regular | NfsFileType::Symlink => {
                    let job = FileJob {
                        export: Arc::clone(&self.ctx),
                        path: path.join(entry.name.as_bytes()),
                        handle: FileHandle::Nfs(entry.fh),
                        attrs: entry.attrs,
                        listed_as: Some(Arc::clone(&cand)),
                        credit: None,
                    };
                    self.file(job, lease).await?;
                }
                NfsFileType::Directory => {
                    let name = entry.name.as_bytes();
                    let sub = Sub {
                        path: path.join(name),
                        node: PathNode::child(&task.path, name),
                        fh: entry.fh,
                        attrs: entry.attrs,
                    };
                    if self.taps_entries() {
                        let (path, attrs) = (sub.path.clone(), sub.attrs.clone());
                        self.notify(WalkNotice::Entry { path, attrs }, lease).await;
                    }
                    self.subdir(sub, &task, &cand, lease).await?;
                }
                _ => {
                    self.env.stats.inc(Counter::EntriesSkipped);
                    if self.taps_entries() {
                        let path = path.join(entry.name.as_bytes());
                        let attrs = entry.attrs;
                        self.notify(WalkNotice::Entry { path, attrs }, lease).await;
                    }
                }
            }
        }
        Ok(())
    }

    fn taps_entries(&self) -> bool {
        self.env.tap.as_ref().is_some_and(|t| t.entries)
    }

    async fn dir_failed(&self, path: ServerPath, failure: DirFailure, lease: &mut Option<Lease>) {
        if self.env.tap.is_some() {
            self.notify(WalkNotice::DirFailed { path, failure }, lease)
                .await;
        }
    }

    /// A closed tap is ignored: the walk does not depend on it.
    async fn notify(&self, notice: WalkNotice, lease: &mut Option<Lease>) {
        let Some(tap) = &self.env.tap else {
            return;
        };
        if let Err(TrySendError::Full(notice)) = tap.tx.try_send(notice) {
            *lease = None;
            tokio::select! {
                biased;
                () = self.child.cancelled() => {}
                _ = tap.tx.send(notice) => {}
            }
        }
    }

    fn unclaim(&self, task: &DirTask) {
        if let Some(key) = &task.claim {
            self.env.visited.release_dir(&self.host, key, &self.ctx);
        }
    }

    /// A walk root that cannot be listed fails the export: nothing below it was walked.
    fn root_failed(&self, task: &DirTask, failure: impl FnOnce() -> WalkFailure) {
        if task.depth != 0 {
            return;
        }
        let failure = failure();
        let cause = match &failure {
            WalkFailure::Denied => "permission denied for every identity tried",
            WalkFailure::Unreachable => "the server stopped answering",
            WalkFailure::HostUnavailable => "the host is unavailable",
            WalkFailure::ExportFatal(e) => e,
        };
        tracing::warn!("cannot walk {}: {cause}", self.label());
        self.stop(Outcome::Failed(failure));
    }

    fn host_prefix(&self) -> String {
        format!("{}:", self.ctx.host)
    }

    async fn list_as(
        &self,
        fh: &NfsFh,
        cand: &Arc<AuthCreds>,
        lease: &mut Option<Lease>,
    ) -> Listed {
        let mut retry = Retries::default();
        loop {
            let trips = self.host.trips();
            let err = match self.list_once(fh, cand, lease).await {
                Ok(listing) => return Listed::Ok(listing),
                Err(None) => return Listed::Stop,
                Err(Some(e)) => e,
            };
            if err.is_denied() {
                return Listed::Denied;
            }
            if err.is_vanished() {
                return Listed::Vanished(err);
            }
            match &err {
                ConnError::Lease(LeaseError::Cancelled) => return Listed::Stop,
                ConnError::Lease(LeaseError::HostUnavailable(_)) => {
                    self.stop(Outcome::Failed(WalkFailure::HostUnavailable));
                    return Listed::Stop;
                }
                ConnError::Lease(LeaseError::Connect(e)) if err.is_export_level() => {
                    tracing::warn!("stopped walking {}: {e}", self.label());
                    self.ctx.mark_unavailable(e.clone());
                    self.stop(Outcome::Failed(WalkFailure::ExportFatal(e.to_string())));
                    return Listed::Stop;
                }
                _ => {}
            }
            *lease = None;
            let tripped = self.host.trips() > trips;
            match retry
                .next(
                    &self.env.limits.retry,
                    &err,
                    tripped,
                    &self.child,
                    &self.env.stats,
                )
                .await
            {
                Next::Again => {}
                Next::Cancelled => return Listed::Stop,
                Next::GiveUp => return Listed::Failed(err),
            }
        }
    }

    /// `Err(None)`: the walk is stopping.
    async fn list_once(
        &self,
        fh: &NfsFh,
        cand: &Arc<AuthCreds>,
        lease: &mut Option<Lease>,
    ) -> Result<DirListing, Option<ConnError>> {
        if !lease.as_ref().is_some_and(Lease::is_reusable) {
            *lease = None;
            let key = ConnKey {
                export: self.ctx.export.clone(),
                version: self.version,
                creds: Arc::clone(cand),
            };
            let leased = tokio::select! {
                biased;
                () = self.child.cancelled() => return Err(None),
                r = self.env.conns.lease(&self.host, key) => r,
            };
            *lease = Some(leased.map_err(|e| Some(ConnError::Lease(e)))?);
        }
        let Some(l) = lease.as_mut() else {
            return Err(None);
        };
        l.set_creds(cand).map_err(|e| Some(ConnError::Nfs(e)))?;
        tokio::select! {
            biased;
            () = self.child.cancelled() => Err(None),
            r = l.call(|o| Box::pin(o.read_dir(fh))) => r.map_err(|e| Some(ConnError::Nfs(e))),
        }
    }

    async fn file(&self, mut job: FileJob, lease: &mut Option<Lease>) -> Result<(), WalkError> {
        if self.files_sent.fetch_add(1, Ordering::Relaxed) >= self.env.limits.max_files.get() {
            self.budget(Budget::Files);
            self.child.cancel();
            return Ok(());
        }
        let credit = match self.env.credits.try_acquire(&self.host) {
            Some(c) => c,
            None => {
                *lease = None;
                match self.env.credits.acquire(&self.host, &self.child).await {
                    Some(c) => c,
                    None => return Ok(()),
                }
            }
        };
        job.credit = Some(credit);
        let symlink = job.attrs.is_symlink();
        match self.env.files.try_send(job) {
            Ok(()) => {}
            Err(TrySendError::Closed(_)) => return Err(WalkError::FilesClosed),
            Err(TrySendError::Full(job)) => {
                *lease = None;
                tokio::select! {
                    biased;
                    () = self.child.cancelled() => return Ok(()),
                    r = self.env.files.send(job) => r.map_err(|_| WalkError::FilesClosed)?,
                }
            }
        }
        if symlink {
            self.env.stats.inc(Counter::SymlinksSeen);
        }
        self.tally.tick(Tick::File);
        Ok(())
    }

    fn nested(&self, path: &ServerPath, by: &ServerPath) {
        self.tally.tick(Tick::Nested);
        tracing::debug!("{}{path}: walked as export {by}", self.host_prefix());
    }

    async fn subdir(
        &self,
        sub: Sub,
        parent: &DirTask,
        cand: &Arc<AuthCreds>,
        lease: &mut Option<Lease>,
    ) -> Result<(), WalkError> {
        let rules = &self.env.rules;
        let verdict = rules.classify_dir(&DirSubject::new(sub.path.as_str()), &self.mask);
        if verdict.is_discarded()
            || (self.pseudo && rules.classify_export(sub.path.as_str()).is_discarded())
        {
            self.env.stats.inc(Counter::DirsDiscarded);
            return Ok(());
        }
        let key = DirKey::of(&sub.attrs, &sub.fh);
        let claim = key.across_exports(&sub.path, &self.ctx);
        // Before the hits and the depth limit: the other walk filed the hits and goes deeper. Over
        // v3 it may know the directory under another path, whose name matches other rules.
        if let Some(by) = self.env.visited.walked_by(&self.host, &claim, &self.ctx)
            && (self.ctx.is_v4() || by.clone().without_trailing_slash() == sub.path)
        {
            self.nested(&sub.path, &by);
            return Ok(());
        }
        if !verdict.hits.is_empty() {
            *lease = None;
            let dir = FileRef::new(&*self.ctx.host, self.export.clone(), sub.path.clone());
            match emit_hits(&self.env, &dir, &sub.attrs, &verdict.hits).await {
                Ok(()) => {}
                Err(SendError::Cancelled) => return Ok(()),
                Err(SendError::Closed) => return Err(WalkError::SinkClosed),
            }
        }
        let depth = parent.depth + 1;
        if usize::try_from(depth).unwrap_or(usize::MAX) >= self.env.limits.max_depth {
            self.tally.tick(Tick::DepthTruncated);
            return Ok(());
        }
        if !self
            .cycles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(&key)
        {
            self.tally.tick(Tick::Cycle);
            return Ok(());
        }
        let abs_depth = self.base_depth + depth as usize;
        if let Claim::Covered { by } = self
            .env
            .visited
            .claim_dir(&self.host, &claim, &sub.path, abs_depth, &self.ctx)
        {
            self.nested(&sub.path, &by);
            return Ok(());
        }
        let task = DirTask {
            fh: sub.fh,
            path: sub.node,
            depth,
            creds: Arc::clone(cand),
            owner: (sub.attrs.uid, sub.attrs.gid),
            claim: Some(claim),
        };
        if self.dirs_queued.fetch_add(1, Ordering::Relaxed) >= self.env.limits.max_dirs.get() {
            self.unclaim(&task);
            self.budget(Budget::Dirs);
            self.child.cancel();
            return Ok(());
        }
        if let Err(task) = self.queue.push(task) {
            self.unclaim(&task);
            self.env.stats.inc(Counter::DirsBudgetSkipped);
            self.budget(Budget::Queue);
        }
        Ok(())
    }
}

struct Sub {
    path: ServerPath,
    node: Arc<PathNode>,
    fh: NfsFh,
    attrs: NfsAttrs,
}

async fn worker(walk: Arc<Walk>) {
    let mut lease: Option<Lease> = None;
    loop {
        let task = if let Some(t) = walk.queue.try_pop() {
            t
        } else {
            lease = None;
            match walk.queue.pop(&walk.child).await {
                Some(t) => t,
                None => return,
            }
        };
        let _done = DirGuard(&walk.queue);
        if walk.child.is_cancelled() {
            return;
        }
        if let Err(e) = walk.dir(task, &mut lease).await {
            walk.stop(Outcome::Error(e));
            return;
        }
        if lease.is_some() && walk.env.conns.should_yield(&walk.host) {
            lease = None;
        }
    }
}

async fn drive(walk: Arc<Walk>) -> Result<ExportWalkReport, WalkError> {
    let mut workers = JoinSet::new();
    for _ in 0..walk.env.limits.workers(walk.version) {
        workers.spawn(worker(Arc::clone(&walk)));
    }
    let deadline = tokio::time::sleep(walk.env.limits.max_export_time);
    tokio::pin!(deadline);
    let mut timed_out = false;
    loop {
        tokio::select! {
            biased;
            () = &mut deadline, if !timed_out => {
                timed_out = true;
                walk.budget(Budget::Time);
                walk.child.cancel();
            }
            joined = workers.join_next() => match joined {
                None => break,
                Some(Err(e)) if e.is_panic() => {
                    walk.env.stats.inc(Counter::Panics);
                    walk.tally.tick(Tick::Failed);
                    tracing::error!(
                        "{}: a directory worker panicked: {}",
                        walk.label(),
                        panic_message(&*e.into_panic())
                    );
                    if walk.queue.pending() > 0 && !walk.child.is_cancelled() {
                        workers.spawn(worker(Arc::clone(&walk)));
                    }
                }
                Some(_) => {}
            },
        }
    }
    if walk.child.is_cancelled() {
        walk.env.visited.release_export(&walk.host, &walk.ctx);
    }
    let counts = walk.tally.counts();
    let outcome = walk
        .outcome
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let status = if walk.env.cancel.is_cancelled() {
        WalkStatus::Cancelled
    } else {
        match outcome {
            Some(Outcome::Error(e)) => return Err(e),
            Some(Outcome::Failed(f)) => WalkStatus::Failed(f),
            None if walk.tally.is_partial() => WalkStatus::Partial,
            None => WalkStatus::Complete,
        }
    };
    if status == WalkStatus::Partial {
        tracing::warn!(
            "walked {} with gaps: {} directories denied, {} failed, {} truncated, {} not entered (max depth){}",
            walk.label(),
            counts.dirs_denied,
            counts.dirs_failed,
            counts.dirs_truncated,
            counts.depth_truncated,
            if counts.budget_exhausted {
                ", a walk limit was reached"
            } else {
                ""
            }
        );
    }
    Ok(report(&walk.ctx, status, counts))
}

#[cfg(test)]
mod tests;
