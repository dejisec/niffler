//! scan, find and snaffle on the subtree walker and the scanner core: the walk, plan, reads
//! and findings are the pipeline's, streamed while the walk runs.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::{Id, JoinSet};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

use crate::classifier::{Encoding, RuleSet};
use crate::config::NifflerConfig;
use crate::core::display::{human_size, sanitize};
use crate::core::{ExportWalkReport, Finding, ServerPath, WalkCounts, WalkFailure, WalkStatus};
use crate::nfs::{NfsAttrs, NfsError, NfsFileType};
use crate::output::{SinkEvent, SinkRx};
use crate::pipeline::report::panic_message;
use crate::pipeline::{
    ConnectionManager, Counter, CredConfig, CreditLimits, ExportCtx, ExportId, ExportMsg,
    ExportNamespace, FileCredits, FileHandle, FileJob, PipelineStats, RetryPolicy,
};
use crate::scanner::{
    CoreLimits, FetchError, FileOutcome, FileStatus, NfsFetcher, ScanCore, ScanLimits,
    UnreadableKind,
};
use crate::shell::cmd::{Cx, frames, last};
use crate::shell::command::{EntryKind, WalkOverrides};
use crate::shell::error::ShellError;
use crate::shell::out::{Out, Seg, Style, Text};
use crate::shell::path::{Anchor, Node};
use crate::shell::record::FileCounts;
use crate::shell::session::Session;
use crate::walker::{
    self, DirFailure, SubtreeRoot, VisitedRegistry, WalkEnv, WalkError, WalkLimits, WalkNotice,
    WalkTap,
};

const FILE_CHANNEL_BOUND: usize = 1024;
const SINK_CHANNEL_BOUND: usize = 1024;
const TAP_CHANNEL_BOUND: usize = 256;
/// Findings per store transaction while a recording scan runs.
const RECORD_BATCH: usize = 256;
/// Directories named in warnings; the rest are counted.
const WARNED_DIRS: usize = 5;
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

pub(super) struct ScanOpts {
    pub record: bool,
    pub verbose: bool,
    pub limits: WalkOverrides,
}

pub(super) struct FindOpts {
    pub full_path: bool,
    pub kind: Option<EntryKind>,
    pub limits: WalkOverrides,
}

#[derive(Clone, Copy)]
struct Reads {
    retry: RetryPolicy,
    op_timeout: Duration,
}

/// The mount as the walker and the fetcher see it, cloned off the session so a command can
/// record through the session while it walks.
struct Scope {
    conns: ConnectionManager,
    ctx: Arc<ExportCtx>,
    creds: CredConfig,
    export: ServerPath,
    reads: Reads,
    per_host: usize,
}

impl Scope {
    fn of(sh: &Session) -> Result<Self, ShellError> {
        let m = sh.mount()?;
        let target = sh.target().ok_or(ShellError::NoHost)?;
        let (conns, host) = m.conns();
        let creds = CredConfig {
            primary: Arc::clone(m.creds()),
            auto_cycle: sh.auto_cycle(),
            max_attempts: sh.max_attempts(),
        };
        let msg = ExportMsg {
            host: Arc::clone(&target.label),
            addr: Arc::clone(&target.addr),
            export: m.export().clone(),
            version: m.version(),
            namespace: ExportNamespace::Export,
            harvested: sh.harvested().to_vec(),
            nested: Vec::new(),
        };
        let cfg = sh.config();
        Ok(Self {
            ctx: Arc::new(ExportCtx::nfs(ExportId(0), &msg, host.clone(), &creds)),
            conns: conns.clone(),
            creds,
            export: m.export().clone(),
            reads: Reads {
                retry: ScanLimits::from_config(cfg).retry,
                op_timeout: Duration::from_secs(cfg.shell.op_timeout_secs),
            },
            per_host: cfg.nfs.max_connections_per_host.max(1),
        })
    }

    /// A job for one file the operator named, as the walker would have sent it.
    fn job(&self, n: &Node) -> FileJob {
        FileJob {
            export: Arc::clone(&self.ctx),
            path: n.path.walk_path(&self.export),
            handle: FileHandle::Nfs(n.fh.clone()),
            attrs: n.attrs.clone(),
            listed_as: Some(Arc::clone(&self.creds.primary)),
            credit: None,
        }
    }

    fn read(
        &self,
        core: &ScanCore,
        job: FileJob,
        cancel: CancellationToken,
    ) -> impl Future<Output = (FileJob, FileOutcome)> + Send + use<> {
        read(core.clone(), self.conns.clone(), self.reads, job, cancel)
    }

    fn walk(&self, cfg: &NifflerConfig, w: WalkStart<'_>, cancel: &CancellationToken) -> Walking {
        let stats = Arc::new(PipelineStats::new());
        let (sink_tx, sink) = crate::output::channel(SINK_CHANNEL_BOUND, Arc::clone(&stats.sink));
        let (files_tx, files) = mpsc::channel(FILE_CHANNEL_BOUND);
        let (tap_tx, tap) = mpsc::channel(TAP_CHANNEL_BOUND);
        let mut limits = WalkLimits::from_config(cfg);
        // `--max-depth N` descends N levels below the start; the walker lists depth d < max_depth.
        if let Some(d) = w.overrides.max_depth {
            limits.max_depth = d.saturating_add(1);
        }
        if let Some(f) = w.overrides.max_files {
            limits.max_files = f;
        }
        let stop = cancel.child_token();
        let env = Arc::new(WalkEnv {
            conns: self.conns.clone(),
            rules: w.rules,
            stats: Arc::clone(&stats),
            limits,
            creds: self.creds.clone(),
            cancel: stop.clone(),
            files: files_tx,
            sink: sink_tx,
            visited: VisitedRegistry::default(),
            credits: Arc::new(FileCredits::new(CreditLimits::default())),
            tap: Some(WalkTap {
                tx: tap_tx,
                entries: w.entries,
            }),
        });
        let root = SubtreeRoot {
            fh: w.start.fh.clone(),
            path: w.root,
            attrs: w.start.attrs.clone(),
            creds: Arc::clone(&self.creds.primary),
        };
        let task = AbortOnDropHandle::new(tokio::spawn(walker::walk_subtree(
            env,
            Arc::clone(&self.ctx),
            root,
        )));
        Walking {
            task,
            files,
            sink,
            tap,
            open: [true; 3],
            stats,
            limits,
            stop,
        }
    }
}

struct WalkStart<'a> {
    start: &'a Node,
    root: ServerPath,
    rules: Arc<RuleSet>,
    overrides: WalkOverrides,
    entries: bool,
}

/// One file through the core, as the pipeline scans it; the job (and its credit) comes back.
async fn read(
    core: ScanCore,
    conns: ConnectionManager,
    reads: Reads,
    job: FileJob,
    cancel: CancellationToken,
) -> (FileJob, FileOutcome) {
    let outcome = {
        let mut fetcher =
            NfsFetcher::new(&conns, &job, core.limits().read_chunk, reads.retry, &cancel)
                .io_budget(reads.op_timeout);
        core.scan(job.file_ref(), &job.attrs, &mut fetcher, &cancel)
            .await
    };
    (job, outcome)
}

fn core(sh: &Session, rules: Arc<RuleSet>) -> ScanCore {
    ScanCore::new(rules, CoreLimits::from_config(&sh.config().scanner))
}

/// Turns the walk's absolute paths back into the shell's display paths.
struct Shown {
    root: ServerPath,
    prefix: String,
}

impl Shown {
    fn new(export: &ServerPath, start: &Node) -> Self {
        Self {
            root: start.path.walk_path(export),
            prefix: start.path.display(),
        }
    }

    fn path(&self, p: &ServerPath) -> String {
        let rest = match self.root.as_str() {
            "/" => p.as_str(),
            root => p.as_str().strip_prefix(root).unwrap_or(p.as_str()),
        };
        match (self.prefix.as_str(), rest) {
            ("/", "") => "/".to_owned(),
            ("/", rest) => rest.to_owned(),
            (prefix, rest) => format!("{prefix}{rest}"),
        }
    }
}

enum Event {
    File(FileJob),
    Notice(WalkNotice),
    Finding(Finding),
}

struct Walking {
    task: AbortOnDropHandle<Result<ExportWalkReport, WalkError>>,
    files: mpsc::Receiver<FileJob>,
    sink: SinkRx,
    tap: mpsc::Receiver<WalkNotice>,
    /// Still open: files, sink, tap.
    open: [bool; 3],
    stats: Arc<PipelineStats>,
    limits: WalkLimits,
    /// Stops the walk and the reads it fed.
    stop: CancellationToken,
}

impl Walking {
    const fn done(&self) -> bool {
        !(self.open[0] || self.open[1] || self.open[2])
    }

    /// The next thing the walk produced, files only when `files`; cancel-safe.
    async fn next(&mut self, files: bool) -> Option<Event> {
        loop {
            tokio::select! {
                biased;
                n = self.tap.recv(), if self.open[2] => match n {
                    Some(n) => return Some(Event::Notice(n)),
                    None => self.open[2] = false,
                },
                e = self.sink.recv(), if self.open[1] => match e {
                    Some(SinkEvent::Finding(f)) => return Some(Event::Finding(f)),
                    Some(_) => {}
                    None => self.open[1] = false,
                },
                j = self.files.recv(), if files && self.open[0] => match j {
                    Some(j) => return Some(Event::File(j)),
                    None => self.open[0] = false,
                },
                else => {
                    if self.open[0] {
                        std::future::pending::<()>().await;
                    }
                    return None;
                }
            }
        }
    }

    /// The walk's report; the outputs are dropped first, so a stopped walk cannot block on
    /// them.
    async fn end(self) -> Result<ExportWalkReport, String> {
        let Self {
            task,
            files,
            sink,
            tap,
            ..
        } = self;
        drop((files, sink, tap));
        match task.await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(e.to_string()),
            Err(e) if e.is_panic() => Err(format!(
                "the walker panicked: {}",
                panic_message(&*e.into_panic())
            )),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Directories the walk could not list: the first few by name, the walk root kept apart.
#[derive(Default)]
struct Failures {
    named: usize,
    more: u64,
    root: Option<String>,
}

impl Failures {
    fn note(&mut self, out: &Out, shown: &Shown, path: &ServerPath, failure: &DirFailure) {
        let reason = match failure {
            DirFailure::Denied => "permission denied".to_owned(),
            DirFailure::Vanished => "it no longer exists".to_owned(),
            DirFailure::Failed(e) => e.to_string(),
        };
        if *path == shown.root {
            self.root = Some(reason);
        } else if self.named < WARNED_DIRS {
            self.named += 1;
            out.warn(&format!("cannot list {}: {reason}", shown.path(path)));
        } else {
            self.more += 1;
        }
    }

    fn finish(&self, out: &Out) {
        if self.more > 0 {
            out.warn(&format!(
                "{} more {} could not be listed",
                self.more,
                plural(self.more, "directory", "directories")
            ));
        }
    }

    /// Why the walk failed as a whole, and whether that was its root (nothing was walked).
    fn walk_error(&self, shown: &Shown, report: &ExportWalkReport) -> Option<(ShellError, bool)> {
        let WalkStatus::Failed(f) = &report.status else {
            return None;
        };
        let reason = self.root.clone().unwrap_or_else(|| match f {
            WalkFailure::Denied => "permission denied for every identity tried".to_owned(),
            WalkFailure::Unreachable => "the server stopped answering".to_owned(),
            WalkFailure::HostUnavailable => "the host is unavailable".to_owned(),
            WalkFailure::ExportFatal(e) => e.clone(),
        });
        let e = ShellError::Walk {
            path: shown.prefix.clone(),
            reason,
        };
        Some((e, self.root.is_some()))
    }
}

const fn plural(n: u64, one: &'static str, many: &'static str) -> &'static str {
    if n == 1 { one } else { many }
}

const KINDS: [(UnreadableKind, &str); 5] = [
    (UnreadableKind::Denied, "denied"),
    (UnreadableKind::Vanished, "vanished"),
    (UnreadableKind::HostUnavailable, "host unavailable"),
    (UnreadableKind::TimedOut, "timed out"),
    (UnreadableKind::Failed, "failed"),
];

#[derive(Default)]
struct Tally {
    read: u64,
    truncated: u64,
    binary: u64,
    name_only: u64,
    discarded: u64,
    unreadable: [u64; KINDS.len()],
    findings: u64,
}

impl Tally {
    /// `None` for a read a stop cut short.
    fn file(&mut self, s: &FileStatus) -> Option<FileCounts> {
        let mut c = FileCounts {
            seen: 1,
            ..FileCounts::default()
        };
        match s {
            FileStatus::Scanned {
                truncated,
                encoding,
                ..
            } => {
                self.read += 1;
                self.truncated += u64::from(*truncated);
                self.binary += u64::from(*encoding == Encoding::Binary);
                c.read = 1;
            }
            FileStatus::NameOnly => self.name_only += 1,
            FileStatus::Discarded => self.discarded += 1,
            FileStatus::Unreadable(e) => {
                self.failed(e.kind());
                c.errors = 1;
            }
            FileStatus::Cancelled => return None,
        }
        Some(c)
    }

    fn failed(&mut self, kind: UnreadableKind) {
        if let Some(i) = KINDS.iter().position(|(k, _)| *k == kind) {
            self.unreadable[i] += 1;
        }
    }

    fn files(&self) -> u64 {
        self.read + self.name_only + self.discarded + self.unreadable.iter().sum::<u64>()
    }

    fn line(&self, max_read: u64) -> String {
        let mut read = Vec::new();
        if self.truncated > 0 {
            read.push(format!(
                "{} truncated at {}",
                self.truncated,
                human_size(max_read)
            ));
        }
        if self.binary > 0 {
            read.push(format!("{} binary", self.binary));
        }
        let unreadable: Vec<String> = KINDS
            .iter()
            .zip(self.unreadable)
            .filter(|(_, n)| *n > 0)
            .map(|((_, label), n)| format!("{n} {label}"))
            .collect();
        format!(
            "scanned {} file(s): {} read{}, {} name-only, {} discarded, {} unreadable{}",
            self.files(),
            self.read,
            parenthesized(&read),
            self.name_only,
            self.discarded,
            self.unreadable.iter().sum::<u64>(),
            parenthesized(&unreadable),
        )
    }
}

fn parenthesized(parts: &[String]) -> String {
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

fn walk_line(c: &WalkCounts, stats: &PipelineStats) -> String {
    let skipped = stats.get(Counter::EntriesSkipped);
    let mut s = format!(
        "walked {} dir(s): {} denied, {} failed, {} pruned by rules, {} {} skipped, {} {} skipped",
        c.dirs,
        c.dirs_denied,
        c.dirs_failed,
        stats.get(Counter::DirsDiscarded),
        c.skipped_cycle,
        plural(c.skipped_cycle, "cycle", "cycles"),
        skipped,
        plural(skipped, "entry", "entries"),
    );
    for (n, what) in [
        (c.dirs_vanished, "vanished"),
        (c.depth_truncated, "not entered (max depth)"),
        (c.dirs_truncated, "listings cut short"),
    ] {
        if n > 0 {
            s.push_str(&format!(", {n} {what}"));
        }
    }
    s
}

fn budget_note(c: &WalkCounts, limits: &WalkLimits) -> String {
    if !c.budget_exhausted {
        String::new()
    } else if c.files >= limits.max_files.get() {
        format!(
            "  [walk stopped early: file budget ({}) reached]",
            limits.max_files
        )
    } else {
        "  [walk stopped early: a walk budget (dirs/queue/time) reached]".to_owned()
    }
}

async fn emit(cx: &Cx, f: &Finding, shown: &str, verbose: bool) -> Result<(), ShellError> {
    cx.writable().await?;
    cx.out.styled(&[
        Seg(Text::Safe(f.triage.label()), Style::Triage(f.triage)),
        Seg(
            Text::Safe(&format!(
                "  {shown}  [{}] {}",
                sanitize(&f.rule),
                sanitize(&f.matched_pattern)
            )),
            Style::Plain,
        ),
    ]);
    if verbose && let Some(context) = f.context() {
        cx.out.block(&format!(
            "    {}",
            context.trim_end().replace('\n', "\n    ")
        ));
    }
    Ok(())
}

fn refuse_handle_record(n: &Node) -> Result<(), ShellError> {
    match n.path.anchor() {
        Anchor::Handle(_) => Err(ShellError::Usage(
            "findings below a handle have no export path to record; cd from the export root".into(),
        )),
        Anchor::Root => Ok(()),
    }
}

pub(super) async fn scan(
    sh: &mut Session,
    cx: &Cx,
    arg: Option<&str>,
    opts: ScanOpts,
) -> Result<(), ShellError> {
    let rules = sh.rules().await?;
    let start = frames(sh, cx, arg).await?;
    let node = last(&start);
    if opts.record {
        refuse_handle_record(node)?;
    }
    if node.attrs.is_dir() {
        scan_tree(sh, cx, node, rules, &opts).await
    } else if node.attrs.is_file() {
        scan_file(sh, cx, node, rules, &opts).await
    } else {
        Err(ShellError::NotFile(node.path.display()))
    }
}

/// The transient `scanning…` line, erased before anything else is printed.
struct Progress<'a> {
    out: &'a Out,
    shown: bool,
}

impl Progress<'_> {
    fn clear(&mut self) {
        if self.shown {
            self.out.clear_progress();
            self.shown = false;
        }
    }

    fn show(&mut self, text: &str) {
        self.out.progress(text);
        self.shown = true;
    }
}

/// A recording scan's findings and counts not yet in the store.
#[derive(Default)]
struct Batch {
    findings: Vec<Finding>,
    files: FileCounts,
    flushed: bool,
}

impl Batch {
    fn count(&mut self, c: FileCounts) {
        self.files.seen += c.seen;
        self.files.read += c.read;
        self.files.errors += c.errors;
    }

    fn pending(&self) -> bool {
        !self.findings.is_empty() || self.files != FileCounts::default()
    }

    async fn flush(&mut self, sh: &mut Session) -> Result<(), ShellError> {
        let findings = std::mem::take(&mut self.findings);
        let files = std::mem::take(&mut self.files);
        sh.record(findings, files).await?;
        self.flushed = true;
        Ok(())
    }
}

struct ScanState<'a> {
    cx: &'a Cx,
    shown: Shown,
    verbose: bool,
    record: bool,
    tally: Tally,
    failures: Failures,
    batch: Batch,
    progress: Progress<'a>,
}

impl ScanState<'_> {
    async fn finding(&mut self, f: Finding, path: &str) -> Result<(), ShellError> {
        self.progress.clear();
        emit(self.cx, &f, path, self.verbose).await?;
        self.tally.findings += 1;
        if self.record {
            self.batch.findings.push(f);
        }
        Ok(())
    }

    async fn file(&mut self, job: FileJob, outcome: FileOutcome) -> Result<(), ShellError> {
        let path = self.shown.path(&job.path);
        drop(job);
        if let Some(c) = self.tally.file(&outcome.status) {
            self.batch.count(c);
        }
        for f in outcome.findings {
            self.finding(f, &path).await?;
        }
        Ok(())
    }

    fn panicked(&mut self, path: Option<&ServerPath>, msg: &str) {
        self.progress.clear();
        let path = path.map_or_else(|| "?".to_owned(), |p| self.shown.path(p));
        self.cx
            .out
            .warn(&format!("{path}: scanning it panicked: {msg}"));
        self.tally.failed(UnreadableKind::Failed);
        self.batch.count(FileCounts {
            seen: 1,
            read: 0,
            errors: 1,
        });
    }
}

async fn scan_tree(
    sh: &mut Session,
    cx: &Cx,
    node: &Node,
    rules: Arc<RuleSet>,
    opts: &ScanOpts,
) -> Result<(), ShellError> {
    let scope = Scope::of(sh)?;
    let shown = Shown::new(&scope.export, node);
    let core = core(sh, Arc::clone(&rules));
    let mut walking = scope.walk(
        sh.config(),
        WalkStart {
            start: node,
            root: shown.root.clone(),
            rules,
            overrides: opts.limits,
            entries: false,
        },
        &cx.cancel,
    );
    let mut st = ScanState {
        cx,
        shown,
        verbose: opts.verbose,
        record: opts.record,
        tally: Tally::default(),
        failures: Failures::default(),
        batch: Batch::default(),
        progress: Progress {
            out: &cx.out,
            shown: false,
        },
    };
    let mut scans = JoinSet::new();
    let mut running: HashMap<Id, ServerPath> = HashMap::new();
    let mut tick = tokio::time::interval_at(Instant::now() + PROGRESS_EVERY, PROGRESS_EVERY);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let ticking = cx.out.shows_progress();
    let mut stopped = None;
    let mut record_error = None;

    while !(walking.done() && scans.is_empty()) {
        let scanning = !scans.is_empty();
        let take = scans.len() < scope.per_host;
        let walking_on = !walking.done();
        let step = tokio::select! {
            biased;
            () = cx.cancel.cancelled() => Err(ShellError::Cancelled),
            Some(joined) = scans.join_next_with_id(), if scanning => match joined {
                Ok((id, (job, outcome))) => {
                    running.remove(&id);
                    st.file(job, outcome).await
                }
                Err(e) => {
                    let path = running.remove(&e.id());
                    if e.is_panic() {
                        st.panicked(path.as_ref(), &panic_message(&*e.into_panic()));
                    }
                    Ok(())
                }
            },
            ev = walking.next(take), if walking_on => match ev {
                Some(Event::File(job)) => {
                    let path = job.path.clone();
                    let id = scans
                        .spawn(scope.read(&core, job, walking.stop.clone()))
                        .id();
                    running.insert(id, path);
                    Ok(())
                }
                Some(Event::Notice(WalkNotice::DirFailed { path, failure })) => {
                    st.progress.clear();
                    st.failures.note(&cx.out, &st.shown, &path, &failure);
                    Ok(())
                }
                Some(Event::Finding(f)) => {
                    let path = st.shown.path(&f.file.path);
                    st.finding(f, &path).await
                }
                Some(Event::Notice(WalkNotice::Entry { .. })) | None => Ok(()),
            },
            _ = tick.tick(), if ticking => {
                st.progress.show(&format!(
                    "scanning… {} files, {} dirs, {} findings",
                    st.tally.files(),
                    walking.stats.get(Counter::DirsWalked),
                    st.tally.findings
                ));
                Ok(())
            }
        };
        if let Err(e) = step {
            stopped = Some(e);
            break;
        }
        if opts.record
            && st.batch.findings.len() >= RECORD_BATCH
            && let Err(e) = st.batch.flush(sh).await
        {
            record_error = Some(e);
            break;
        }
    }
    st.progress.clear();
    if stopped.is_some() || record_error.is_some() {
        walking.stop.cancel();
    }
    scans.abort_all();
    while scans.join_next().await.is_some() {}
    let stats = Arc::clone(&walking.stats);
    let limits = walking.limits;
    let report = walking.end().await;
    st.failures.finish(&cx.out);

    let recorded = match record_error {
        Some(e) => Err(e),
        None if opts.record && (st.batch.pending() || (stopped.is_none() && !st.batch.flushed)) => {
            st.batch.flush(sh).await.map(|()| true)
        }
        None => Ok(st.batch.flushed),
    };
    let report = report.map_err(|reason| ShellError::Walk {
        path: st.shown.prefix.clone(),
        reason,
    })?;
    let walk_error = match st.failures.walk_error(&st.shown, &report) {
        Some((e, true)) => return Err(e),
        Some((e, false)) => Some(e),
        None => None,
    };

    cx.say(&st.tally.line(core.limits().max_read));
    cx.say(&walk_line(&report.counts, &stats));
    let mut summary = format!("{} finding(s)", st.tally.findings);
    if matches!(recorded, Ok(true)) {
        summary.push_str(", recorded");
    }
    summary.push_str(&budget_note(&report.counts, &limits));
    if stopped.is_some() {
        summary.push_str("  [interrupted]");
    }
    cx.say(&summary);
    match (stopped, recorded) {
        (Some(e), Err(r)) => {
            cx.out.warn(&format!("findings not recorded: {r}"));
            Err(e)
        }
        (Some(e), _) | (None, Err(e)) => Err(e),
        (None, Ok(_)) => walk_error.map_or(Ok(()), Err),
    }
}

async fn scan_file(
    sh: &mut Session,
    cx: &Cx,
    node: &Node,
    rules: Arc<RuleSet>,
    opts: &ScanOpts,
) -> Result<(), ShellError> {
    let scope = Scope::of(sh)?;
    let core = core(sh, rules);
    let (_, outcome) = scope.read(&core, scope.job(node), cx.cancel.clone()).await;
    let mut tally = Tally::default();
    let files = tally.file(&outcome.status).ok_or(ShellError::Cancelled)?;
    let shown = node.path.display();
    for f in &outcome.findings {
        emit(cx, f, &shown, opts.verbose).await?;
    }
    tally.findings = outcome.findings.len() as u64;
    let mut recorded = "";
    if opts.record {
        sh.record(outcome.findings, files).await?;
        recorded = ", recorded";
    }
    cx.say(&tally.line(core.limits().max_read));
    cx.say(&format!("{} finding(s){recorded}", tally.findings));
    Ok(())
}

pub(super) async fn find(
    sh: &mut Session,
    cx: &Cx,
    pattern: &str,
    arg: Option<&str>,
    opts: FindOpts,
) -> Result<(), ShellError> {
    let re =
        regex::Regex::new(pattern).map_err(|e| ShellError::Usage(format!("invalid regex: {e}")))?;
    let start = frames(sh, cx, arg).await?;
    let node = last(&start);
    if !node.attrs.is_dir() {
        return Err(ShellError::NotDir(node.path.display()));
    }
    let scope = Scope::of(sh)?;
    let shown = Shown::new(&scope.export, node);
    let mut walking = scope.walk(
        sh.config(),
        WalkStart {
            start: node,
            root: shown.root.clone(),
            rules: Arc::new(RuleSet::empty()),
            overrides: opts.limits,
            entries: matches!(opts.kind, None | Some(EntryKind::Dir)),
        },
        &cx.cancel,
    );
    let mut failures = Failures::default();
    let mut matches = 0u64;
    let mut stopped = None;
    while !walking.done() {
        let step = tokio::select! {
            biased;
            () = cx.cancel.cancelled() => Err(ShellError::Cancelled),
            ev = walking.next(true) => match ev {
                Some(Event::File(job)) => found(cx, &shown, &re, &opts, &job.path, &job.attrs).await,
                Some(Event::Notice(WalkNotice::Entry { path, attrs })) => {
                    found(cx, &shown, &re, &opts, &path, &attrs).await
                }
                Some(Event::Notice(WalkNotice::DirFailed { path, failure })) => {
                    failures.note(&cx.out, &shown, &path, &failure);
                    Ok(false)
                }
                Some(Event::Finding(_)) | None => Ok(false),
            },
        };
        match step {
            Ok(hit) => matches += u64::from(hit),
            Err(e) => {
                stopped = Some(e);
                walking.stop.cancel();
                break;
            }
        }
    }
    let limits = walking.limits;
    let report = walking.end().await;
    failures.finish(&cx.out);
    let report = report.map_err(|reason| ShellError::Walk {
        path: shown.prefix.clone(),
        reason,
    })?;
    let walk_error = match failures.walk_error(&shown, &report) {
        Some((e, true)) => return Err(e),
        Some((e, false)) => Some(e),
        None => None,
    };
    let c = &report.counts;
    let head = match matches {
        0 => "no matches".to_owned(),
        n => format!("{n} match(es)"),
    };
    cx.say(&format!(
        "{head}; walked {} dir(s) ({} denied, {} failed){}{}",
        c.dirs,
        c.dirs_denied,
        c.dirs_failed,
        budget_note(c, &limits),
        if stopped.is_some() {
            "  [interrupted]"
        } else {
            ""
        }
    ));
    match stopped.or(walk_error) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

async fn found(
    cx: &Cx,
    shown: &Shown,
    re: &regex::Regex,
    opts: &FindOpts,
    path: &ServerPath,
    attrs: &NfsAttrs,
) -> Result<bool, ShellError> {
    let wanted = match opts.kind {
        None => true,
        Some(EntryKind::File) => attrs.is_file(),
        Some(EntryKind::Dir) => attrs.is_dir(),
        Some(EntryKind::Link) => attrs.is_symlink(),
    };
    if !wanted {
        return Ok(false);
    }
    let display = shown.path(path);
    let subject = if opts.full_path {
        display.as_str()
    } else {
        display.rsplit('/').next().unwrap_or(&display)
    };
    if !re.is_match(subject) {
        return Ok(false);
    }
    cx.writable().await?;
    let suffix = match attrs.file_type {
        NfsFileType::Directory => "/",
        NfsFileType::Symlink => "@",
        _ => "",
    };
    cx.show(&format!("{display}{suffix}"));
    Ok(true)
}

/// `scan -r` for a directory; a file is classified and recorded on its own.
pub(super) async fn snaffle(sh: &mut Session, cx: &Cx, arg: &str) -> Result<(), ShellError> {
    let rules = sh.rules().await?;
    let start = frames(sh, cx, Some(arg)).await?;
    let node = last(&start);
    refuse_handle_record(node)?;
    if node.attrs.is_dir() {
        let opts = ScanOpts {
            record: true,
            verbose: false,
            limits: WalkOverrides::default(),
        };
        return scan_tree(sh, cx, node, rules, &opts).await;
    }
    if !node.attrs.is_file() {
        return Err(ShellError::NotFile(node.path.display()));
    }
    let scope = Scope::of(sh)?;
    let core = core(sh, rules);
    let (_, FileOutcome { findings, status }) =
        scope.read(&core, scope.job(node), cx.cancel.clone()).await;
    let files = Tally::default()
        .file(&status)
        .ok_or(ShellError::Cancelled)?;
    let n = findings.len();
    let counts = sh.record(findings, files).await?;
    let failed = match status {
        FileStatus::Unreadable(e) => Some(e),
        _ => None,
    };
    match failed {
        Some(e) if n == 0 => {
            let source = match e {
                FetchError::Denied { last, .. } => last,
                FetchError::Vanished(e) | FetchError::Nfs(e) => e,
                e => NfsError::Protocol(e.to_string()),
            };
            return Err(ShellError::Nfs {
                op: "read",
                path: node.path.display(),
                source,
                maybe_applied: false,
            });
        }
        _ if n == 0 => {
            cx.say(&format!("no findings in {arg}"));
            return Ok(());
        }
        _ => {}
    }
    let repeats = match counts.repeats {
        0 => String::new(),
        r => format!(", {r} already recorded in this scan"),
    };
    let note = failed.map_or_else(String::new, |e| format!(" (content unreadable: {e})"));
    cx.say(&format!(
        "recorded {n} finding(s) from {arg}{repeats}{note}"
    ));
    Ok(())
}

#[cfg(test)]
mod tests;
