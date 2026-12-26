//! The scan display. `Reporter` owns the dashboard or the line writer and the heartbeat, and
//! hands the pipeline a `ReporterSink` that never blocks the sink's observer thread.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tracing::level_filters::LevelFilter;

use crate::core::display::escape;
use crate::core::term::Colors;
use crate::core::{Finding, MisconfigRecord, Triage};
use crate::logging::LogRouter;
use crate::output::FindingObserver;
use crate::pipeline::{PipelineStats, RunReport, ScanHeader};
use crate::shutdown::Shutdown;
use crate::store::{FindingQuery, PageRequest, Scope, SortDir, SortKey, Store, StoreError};
use crate::tui::display::{DisplayResolution, EffectiveDisplay};
use crate::tui::line::{LineHandle, LineWriter};
use crate::tui::session::{DoneBanner, SessionOptions, TuiSession};
use crate::tui::summary::{
    DIGEST_ROWS, DigestSource, ScanSummary, SummaryOutcome, SummaryOutcomeKind, format_digest,
    format_heartbeat, format_log_replay, format_summary, target_label,
};
use crate::tui::view::FindingView;

/// Items buffered for the dashboard; more are counted as not shown live.
pub(crate) const FEED_CHAN: usize = 4096;
const HEARTBEAT: Duration = Duration::from_secs(10);
const WRITER_CLOSE: Duration = Duration::from_secs(2);
const HEARTBEAT_STOP: Duration = Duration::from_secs(1);
const TOP_HOSTS: usize = 5;
/// The digest falls back to the live feed when the database takes longer.
const DIGEST_WAIT: Duration = Duration::from_secs(5);

pub struct ReporterIo {
    /// Plain finding lines.
    pub stdout: Box<dyn Write + Send>,
    /// Heartbeat and summary card. Write errors are ignored.
    pub stderr: Arc<Mutex<dyn Write + Send>>,
}

impl ReporterIo {
    #[must_use]
    pub fn std() -> Self {
        Self {
            stdout: Box::new(io::stdout()),
            stderr: Arc::new(Mutex::new(io::stderr())),
        }
    }
}

pub struct ReporterOptions {
    pub resolution: DisplayResolution,
    pub header: ScanHeader,
    pub stats: Arc<PipelineStats>,
    pub logs: LogRouter,
    /// The dashboard's stop keys request on it; a new request also cuts the final waits short.
    pub shutdown: Shutdown,
    pub colors: Colors,
    /// A progress line on stderr every 10 s while findings print as lines (no dashboard).
    pub heartbeat: bool,
    /// The console level: after a dashboard, the warnings and errors it allows are replayed.
    pub replay_max: LevelFilter,
    /// After a completed scan the dashboard stays open until the user closes it.
    pub linger: bool,
    pub db_path: PathBuf,
    pub io: ReporterIo,
}

#[derive(Clone)]
pub(crate) enum Item {
    Finding(Arc<Finding>),
    Misconfig(Arc<MisconfigRecord>),
}

impl Item {
    pub(crate) fn view(&self, seq: u64) -> FindingView {
        match self {
            Self::Finding(f) => FindingView::from_finding(f, seq),
            Self::Misconfig(m) => FindingView::from_misconfig(m, seq),
        }
    }
}

/// Counted once for the dashboard, heartbeat and card.
#[derive(Default)]
pub(crate) struct DisplayCounters {
    findings: [AtomicU64; 4],
    misconfigs: [AtomicU64; 4],
    /// `escape`d host -> findings plus misconfigs.
    per_host: Mutex<HashMap<Box<str>, u64>>,
    pub(crate) not_shown_live: AtomicU64,
    pub(crate) printed: AtomicU64,
    pub(crate) not_printed: AtomicU64,
    pub(crate) stdout_failed: AtomicBool,
}

impl DisplayCounters {
    pub(crate) fn count_finding(&self, host: &str, t: Triage) {
        self.findings[usize::from(t.rank())].fetch_add(1, Ordering::Relaxed);
        self.count_host(host);
    }

    pub(crate) fn count_misconfig(&self, host: &str, t: Triage) {
        self.misconfigs[usize::from(t.rank())].fetch_add(1, Ordering::Relaxed);
        self.count_host(host);
    }

    fn count_host(&self, host: &str) {
        let key = escape(host);
        let mut hosts = lock(&self.per_host);
        if let Some(n) = hosts.get_mut(&*key) {
            *n += 1;
        } else {
            hosts.insert(key.into(), 1);
        }
    }

    /// Everything but the per-host figures; cheap enough for every frame.
    pub(crate) fn snapshot_live(&self) -> TallySnapshot {
        TallySnapshot {
            findings: TriageCounts::load(&self.findings),
            misconfigs: TriageCounts::load(&self.misconfigs),
            hosts_with_findings: 0,
            top_hosts: Vec::new(),
            not_shown_live: self.not_shown_live.load(Ordering::Relaxed),
            printed: self.printed.load(Ordering::Relaxed),
            not_printed: self.not_printed.load(Ordering::Relaxed),
            stdout_failed: self.stdout_failed.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn snapshot(&self) -> TallySnapshot {
        let mut snap = self.snapshot_live();
        let hosts = lock(&self.per_host);
        snap.hosts_with_findings = hosts.len();
        let mut top: Vec<(String, u64)> = hosts.iter().map(|(h, n)| (h.to_string(), *n)).collect();
        drop(hosts);
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top.truncate(TOP_HOSTS);
        snap.top_hosts = top;
        snap
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TriageCounts {
    pub black: u64,
    pub red: u64,
    pub yellow: u64,
    pub green: u64,
}

impl TriageCounts {
    fn load(by_rank: &[AtomicU64; 4]) -> Self {
        let n = |t: Triage| by_rank[usize::from(t.rank())].load(Ordering::Relaxed);
        Self {
            black: n(Triage::Black),
            red: n(Triage::Red),
            yellow: n(Triage::Yellow),
            green: n(Triage::Green),
        }
    }

    #[must_use]
    pub fn total(&self) -> u64 {
        self.black + self.red + self.yellow + self.green
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TallySnapshot {
    /// `finding()` calls; misconfigurations are never among them.
    pub findings: TriageCounts,
    pub misconfigs: TriageCounts,
    /// Hosts with at least one finding or misconfiguration.
    pub hosts_with_findings: usize,
    /// The top five by count, then host; already `escape`d.
    pub top_hosts: Vec<(String, u64)>,
    pub not_shown_live: u64,
    pub printed: u64,
    pub not_printed: u64,
    pub stdout_failed: bool,
}

/// The pipeline's observer. Each call updates atomics and does one `try_send` per consumer, so a
/// stalled terminal or stdout never holds up the sink; whatever does not fit is counted.
pub(crate) struct ReporterSink {
    counters: Arc<DisplayCounters>,
    feed: Option<SyncSender<Item>>,
    /// Cleared when the dashboard stops reading; what it misses after that is not a drop.
    feed_alive: Arc<AtomicBool>,
    /// Set at start (lines or tee) or by the crash fallback.
    line: OnceLock<LineHandle>,
}

impl ReporterSink {
    fn deliver(&self, item: impl FnOnce() -> Item) {
        let feed = self
            .feed
            .as_ref()
            .filter(|_| self.feed_alive.load(Ordering::Acquire));
        let line = self.line.get();
        if feed.is_none() && line.is_none() {
            return;
        }
        let item = item();
        if let Some(feed) = feed
            && feed.try_send(item.clone()).is_err()
        {
            self.counters.not_shown_live.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(line) = line {
            line.send(item);
        }
    }
}

impl FindingObserver for ReporterSink {
    fn finding(&self, f: &Finding) {
        self.counters.count_finding(&f.file.host, f.triage);
        self.deliver(|| Item::Finding(Arc::new(f.clone())));
    }

    fn misconfig(&self, m: &MisconfigRecord) {
        let Some(t) = m.triage() else {
            return;
        };
        self.counters.count_misconfig(&m.host, t);
        self.deliver(|| Item::Misconfig(Arc::new(m.clone())));
    }
}

struct Heartbeat {
    stop: mpsc::Sender<()>,
    join: JoinHandle<()>,
}

impl Heartbeat {
    fn spawn(
        stats: Arc<PipelineStats>,
        counters: Arc<DisplayCounters>,
        header: ScanHeader,
        stderr: Arc<Mutex<dyn Write + Send>>,
        every: Duration,
    ) -> io::Result<Self> {
        let (stop, rx) = mpsc::channel::<()>();
        let started = Instant::now();
        let join = thread::Builder::new()
            .name("niffler-heartbeat".into())
            .spawn(move || {
                while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(every) {
                    let line = format_heartbeat(
                        &stats.snapshot(),
                        &counters.snapshot_live(),
                        started.elapsed(),
                        &header,
                    );
                    let _ = writeln!(lock(&stderr), "{line}");
                }
            })?;
        Ok(Self { stop, join })
    }

    fn stop(self, limit: Duration) {
        drop(self.stop);
        join_within(self.join, limit);
    }
}

/// Joins `h` if it ends within `limit`; otherwise leaves it running detached.
pub(crate) fn join_within(h: JoinHandle<()>, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while !h.is_finished() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let _ = h.join();
    true
}

pub struct Reporter {
    counters: Arc<DisplayCounters>,
    sink: Arc<ReporterSink>,
    tui: Option<TuiSession>,
    /// Filled at start or by the crash fallback on the render thread.
    line: Arc<Mutex<Option<LineWriter>>>,
    heartbeat: Arc<Mutex<Option<Heartbeat>>>,
    logs: LogRouter,
    replay_max: LevelFilter,
    shutdown: Shutdown,
    header: ScanHeader,
    db_path: PathBuf,
    linger: bool,
    colors: Colors,
    stderr: Arc<Mutex<dyn Write + Send>>,
    /// A dashboard owned the terminal, so the console missed what was logged meanwhile.
    captured: bool,
}

/// Lines on stdout and the heartbeat: what runs without a dashboard, from the start or once a
/// dashboard stops early. Clones share the slots, so stdout gets one writer at most.
#[derive(Clone)]
struct Fallback {
    counters: Arc<DisplayCounters>,
    sink: Arc<ReporterSink>,
    stdout: Arc<Mutex<Option<Box<dyn Write + Send>>>>,
    line: Arc<Mutex<Option<LineWriter>>>,
    heartbeat: Arc<Mutex<Option<Heartbeat>>>,
    stats: Arc<PipelineStats>,
    header: ScanHeader,
    color: bool,
    stderr: Arc<Mutex<dyn Write + Send>>,
}

impl Fallback {
    /// Starts the line writer unless stdout already has one.
    fn lines(&self) {
        let Some(out) = lock(&self.stdout).take() else {
            return;
        };
        match LineWriter::spawn(out, self.color, Arc::clone(&self.counters)) {
            Ok(w) => {
                let _ = self.sink.line.set(w.handle());
                *lock(&self.line) = Some(w);
            }
            Err(e) => tracing::warn!(
                "cannot start the line writer ({e}); findings are only stored in the database"
            ),
        }
    }

    fn heartbeat(&self) {
        let mut slot = lock(&self.heartbeat);
        if slot.is_some() {
            return;
        }
        match Heartbeat::spawn(
            Arc::clone(&self.stats),
            Arc::clone(&self.counters),
            self.header.clone(),
            Arc::clone(&self.stderr),
            HEARTBEAT,
        ) {
            Ok(h) => *slot = Some(h),
            Err(e) => tracing::warn!("cannot start the progress heartbeat ({e})"),
        }
    }

    fn without_dashboard(&self, heartbeat: bool) {
        self.lines();
        if heartbeat {
            self.heartbeat();
        }
    }
}

impl Reporter {
    /// Never fails. A dashboard that cannot start (no size, the terminal refused raw mode or
    /// the alternate screen, no thread) is logged once and replaced by lines.
    #[must_use]
    pub fn start(opts: ReporterOptions) -> Self {
        let counters = Arc::new(DisplayCounters::default());
        let tui_wanted = opts.resolution.display == EffectiveDisplay::Tui;
        let (feed, feed_rx) = if tui_wanted {
            let (tx, rx) = mpsc::sync_channel(FEED_CHAN);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let feed_alive = Arc::new(AtomicBool::new(tui_wanted));
        let sink = Arc::new(ReporterSink {
            counters: Arc::clone(&counters),
            feed,
            feed_alive: Arc::clone(&feed_alive),
            line: OnceLock::new(),
        });
        let fallback = Fallback {
            counters: Arc::clone(&counters),
            sink: Arc::clone(&sink),
            stdout: Arc::new(Mutex::new(Some(opts.io.stdout))),
            line: Arc::default(),
            heartbeat: Arc::default(),
            stats: Arc::clone(&opts.stats),
            header: opts.header.clone(),
            color: opts.colors.stdout,
            stderr: Arc::clone(&opts.io.stderr),
        };
        if opts.resolution.tee_stdout {
            fallback.lines();
        }
        let tui = feed_rx.and_then(|rx| {
            let on_crash = {
                let (fallback, heartbeat) = (fallback.clone(), opts.heartbeat);
                move || fallback.without_dashboard(heartbeat)
            };
            let session = SessionOptions {
                header: opts.header.clone(),
                label: target_label(&opts.header),
                stats: Arc::clone(&opts.stats),
                counters: Arc::clone(&counters),
                logs: opts.logs.clone(),
                shutdown: opts.shutdown.clone(),
                color: opts.colors.stderr,
                feed_alive: Arc::clone(&feed_alive),
                on_crash: Box::new(on_crash),
            };
            TuiSession::start(session, rx)
                .inspect_err(|e| {
                    feed_alive.store(false, Ordering::Release);
                    tracing::warn!("cannot start the dashboard ({e}); printing findings as lines");
                })
                .ok()
        });
        if tui.is_none() {
            fallback.without_dashboard(opts.heartbeat);
        }
        Self {
            counters,
            sink,
            captured: tui.is_some(),
            tui,
            line: fallback.line,
            heartbeat: fallback.heartbeat,
            logs: opts.logs,
            replay_max: opts.replay_max,
            shutdown: opts.shutdown,
            header: opts.header,
            db_path: opts.db_path,
            linger: opts.linger,
            colors: opts.colors,
            stderr: opts.io.stderr,
        }
    }

    #[must_use]
    pub fn observer(&self) -> Arc<dyn FindingObserver> {
        Arc::clone(&self.sink) as Arc<dyn FindingObserver>
    }

    #[must_use]
    pub fn tally(&self) -> TallySnapshot {
        self.counters.snapshot()
    }

    /// Closes the dashboard (after the linger of a completed scan) and the writers, then
    /// prints on stderr the warnings and errors a dashboard hid, its top findings and the
    /// summary card. It only awaits, so signals stay live meanwhile.
    pub async fn finish(mut self, report: &RunReport) {
        let dashboard = self.captured;
        let mut live = Vec::new();
        if let Some(tui) = self.tui.take() {
            let kind = SummaryOutcome::of(
                &report.status,
                report.phase_errors.len(),
                self.logs.totals().errors,
            )
            .kind();
            let banner = DoneBanner {
                kind,
                abandoned_hosts: report.stats.hosts_unavailable,
                linger: self.linger && kind == SummaryOutcomeKind::Completed,
            };
            if let Some(exit) = tui.finish(banner, &self.shutdown).await {
                live = exit.live_digest;
            }
        }
        let line = lock(&self.line).take();
        if let Some(w) = line {
            w.close(self.shutdown.next_request()).await;
        }
        self.stop_heartbeat();
        self.replay();
        if dashboard {
            let digest = self.digest(report.sink.is_some(), live).await;
            let _ = write!(lock(&self.stderr), "{digest}");
        }
        let summary = ScanSummary::build(
            report,
            &self.header,
            self.tally(),
            self.logs.totals(),
            &self.db_path,
        );
        let card = format_summary(&summary, self.colors.stderr);
        let _ = write!(lock(&self.stderr), "{card}");
    }

    /// This scan's top findings from the database, so findings the lossy feed dropped still
    /// show; what the feed held when the database cannot be read.
    async fn digest(&self, persisted: bool, live: Vec<FindingView>) -> String {
        let color = self.colors.stderr;
        let stored = if persisted {
            let read = tokio::time::timeout(
                DIGEST_WAIT,
                store_digest(&self.db_path, Scope::Scan(self.header.scan_id)),
            );
            tokio::select! {
                biased;
                () = self.shutdown.next_request() => None,
                r = read => match r {
                    Ok(Ok(d)) => Some(d),
                    Ok(Err(e)) => {
                        tracing::debug!("cannot read the top findings from the database: {e}");
                        None
                    }
                    Err(_) => None,
                },
            }
        } else {
            None
        };
        match stored {
            Some((rows, total)) => {
                format_digest(&rows, DigestSource::Store, total, &self.db_path, color)
            }
            None => {
                let total = self.counters.snapshot_live().findings.total();
                format_digest(&live, DigestSource::Live, total, &self.db_path, color)
            }
        }
    }

    fn stop_heartbeat(&self) {
        let heartbeat = lock(&self.heartbeat).take();
        if let Some(h) = heartbeat {
            h.stop(HEARTBEAT_STOP);
        }
    }

    /// Once, after a dashboard run.
    fn replay(&mut self) {
        if !std::mem::take(&mut self.captured) {
            return;
        }
        let replay = format_log_replay(
            &self.logs.alerts(),
            self.logs.totals(),
            self.replay_max,
            self.colors.stderr,
        );
        let _ = write!(lock(&self.stderr), "{replay}");
    }
}

/// The unfinished path (a `?` return or unwinding): bounded closes, the terminal restored and
/// the hidden warnings and errors (a panic message among them) replayed. No card: main prints
/// the error.
impl Drop for Reporter {
    fn drop(&mut self) {
        if let Some(mut tui) = self.tui.take() {
            tui.close_now();
        }
        let line = lock(&self.line).take();
        if let Some(w) = line {
            w.close_bounded(WRITER_CLOSE);
        }
        self.stop_heartbeat();
        self.logs.set_capture(false);
        self.replay();
    }
}

/// The scope's findings by effective severity, newest first, and how many there are.
async fn store_digest(db: &Path, scope: Scope) -> Result<(Vec<FindingView>, u64), StoreError> {
    let store = Store::open_ro(db).await?;
    let query = FindingQuery {
        scope,
        sort: SortKey::Severity,
        dir: SortDir::Desc,
        ..FindingQuery::default()
    };
    let page = store
        .find_page(
            &query,
            PageRequest {
                page: 1,
                per_page: u32::try_from(DIGEST_ROWS).unwrap_or(u32::MAX),
            },
        )
        .await;
    store.close().await;
    let page = page?;
    let rows = page
        .rows
        .iter()
        .map(|r| {
            let mut f = r.finding.clone();
            f.triage = r.effective_triage();
            FindingView::from_finding(&f, 0)
        })
        .collect();
    Ok((rows, page.total))
}

fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
