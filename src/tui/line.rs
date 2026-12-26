//! Plain line-mode output (non-TTY / `--plain`): one display-safe line per finding and per
//! reported misconfiguration, written by a dedicated thread so stdout never stalls the sink.

use std::future::Future;
use std::io::{self, BufWriter, Write};
use std::iter;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::core::display::truncate_end;
use crate::core::term::{paint, triage_ansi};
use crate::tui::reporter::{DisplayCounters, Item};
use crate::tui::view::{Detail, FindingView};

/// Columns of context or evidence on a plain line.
pub(crate) const PLAIN_CONTEXT_COLS: usize = 160;

/// `{SEVERITY}  {host:path}  [{rule}]  ({size}, mode {0644}, uid {u}, {mtime})  {context}`, or
/// `{SEVERITY}  {host}:{export}  [misconfig:{kind} {status}]  {evidence}`. Only the severity word
/// is colored; the view is already neutralized, so every item prints as exactly one line.
#[must_use]
pub(crate) fn format_line(v: &FindingView, color: bool) -> String {
    let severity = paint(
        &format!("{:<6}", v.triage.label()),
        triage_ansi(v.triage),
        color,
    );
    let mut line = format!("{severity}  {}  [{}", v.location, v.label);
    match &v.detail {
        Detail::File { meta, .. } => {
            line.push(']');
            if let Some(m) = meta {
                let mtime = m.mtime.as_deref().unwrap_or("mtime unknown");
                line.push_str(&format!(
                    "  ({}, mode {}, uid {}, {mtime})",
                    m.size, m.mode, m.uid
                ));
            }
        }
        Detail::Export { status, .. } => {
            line.push(' ');
            line.push_str(status);
            line.push(']');
        }
    }
    if let Some(ctx) = v.context() {
        line.push_str("  ");
        line.push_str(&truncate_end(ctx, PLAIN_CONTEXT_COLS));
    }
    line
}

/// Lines queued for stdout; more are counted as not printed.
pub(crate) const LINE_CHAN: usize = 8192;
const POLL: Duration = Duration::from_millis(100);

/// Owns the stdout writer thread. Sends go through `LineHandle`s; closing stops the thread
/// through its own flag, so outstanding handles never keep it alive.
pub(crate) struct LineWriter {
    tx: SyncSender<Item>,
    ctl: Arc<LineCtl>,
    exited: oneshot::Receiver<()>,
    join: Option<JoinHandle<()>>,
}

/// What the sink holds: a bounded `try_send` that counts what does not fit.
pub(crate) struct LineHandle {
    tx: SyncSender<Item>,
    ctl: Arc<LineCtl>,
}

struct LineCtl {
    stop: AtomicBool,
    detached: AtomicBool,
    /// Sent but not yet taken by the thread.
    queued: AtomicU64,
    /// Written into the buffer since its last successful flush.
    pending: AtomicU64,
    counters: Arc<DisplayCounters>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CloseOutcome {
    Drained,
    Detached { lost: u64 },
}

impl LineCtl {
    /// Once detached, the closer has counted everything outstanding.
    fn not_printed(&self, n: u64) {
        if n > 0 && !self.detached.load(Ordering::Acquire) {
            self.counters.not_printed.fetch_add(n, Ordering::Relaxed);
        }
    }

    fn printed(&self, n: u64) {
        if !self.detached.load(Ordering::Acquire) {
            self.counters.printed.fetch_add(n, Ordering::Relaxed);
        }
    }
}

impl LineHandle {
    pub(crate) fn send(&self, item: Item) {
        if self.ctl.detached.load(Ordering::Acquire) {
            self.ctl
                .counters
                .not_printed
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.ctl.queued.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(item).is_err() {
            self.ctl.queued.fetch_sub(1, Ordering::Relaxed);
            self.ctl
                .counters
                .not_printed
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl LineWriter {
    pub(crate) fn spawn(
        out: Box<dyn Write + Send>,
        color: bool,
        counters: Arc<DisplayCounters>,
    ) -> io::Result<Self> {
        Self::spawn_with(out, color, counters, LINE_CHAN)
    }

    pub(crate) fn spawn_with(
        out: Box<dyn Write + Send>,
        color: bool,
        counters: Arc<DisplayCounters>,
        cap: usize,
    ) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(cap);
        let (exited_tx, exited) = oneshot::channel();
        let ctl = Arc::new(LineCtl {
            stop: AtomicBool::new(false),
            detached: AtomicBool::new(false),
            queued: AtomicU64::new(0),
            pending: AtomicU64::new(0),
            counters,
        });
        let thread_ctl = Arc::clone(&ctl);
        let join = thread::Builder::new()
            .name("niffler-stdout".into())
            .spawn(move || {
                write_lines(&rx, out, color, &thread_ctl, cap);
                drop(rx);
                let _ = exited_tx.send(());
            })?;
        Ok(Self {
            tx,
            ctl,
            exited,
            join: Some(join),
        })
    }

    pub(crate) fn handle(&self) -> LineHandle {
        LineHandle {
            tx: self.tx.clone(),
            ctl: Arc::clone(&self.ctl),
        }
    }

    /// Stops the thread once it has written everything queued before this call. The wait has
    /// no limit while stdout is merely slow and ends early when `abort` resolves (a new stop
    /// request); then the thread is detached and what it still held counts as not printed.
    pub(crate) async fn close(mut self, abort: impl Future<Output = ()>) -> CloseOutcome {
        self.ctl.stop.store(true, Ordering::Release);
        tokio::select! {
            biased;
            _ = &mut self.exited => self.drained(),
            () = abort => CloseOutcome::Detached { lost: self.detach() },
        }
    }

    /// The unfinished path: like `close`, but waits at most `limit`.
    pub(crate) fn close_bounded(mut self, limit: Duration) -> CloseOutcome {
        self.ctl.stop.store(true, Ordering::Release);
        let deadline = Instant::now() + limit;
        loop {
            match self.exited.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(oneshot::error::TryRecvError::Empty) => {
                    return CloseOutcome::Detached {
                        lost: self.detach(),
                    };
                }
                Ok(()) | Err(oneshot::error::TryRecvError::Closed) => return self.drained(),
            }
        }
    }

    fn drained(&mut self) -> CloseOutcome {
        let panicked = self.join.take().is_some_and(|j| j.join().is_err());
        if panicked {
            self.detach();
        }
        CloseOutcome::Drained
    }

    fn detach(&self) -> u64 {
        self.ctl.detached.store(true, Ordering::Release);
        let lost =
            self.ctl.queued.swap(0, Ordering::AcqRel) + self.ctl.pending.swap(0, Ordering::AcqRel);
        self.ctl
            .counters
            .not_printed
            .fetch_add(lost, Ordering::Relaxed);
        lost
    }
}

impl Drop for LineWriter {
    fn drop(&mut self) {
        self.ctl.stop.store(true, Ordering::Release);
    }
}

fn write_lines(
    rx: &Receiver<Item>,
    out: Box<dyn Write + Send>,
    color: bool,
    ctl: &LineCtl,
    burst: usize,
) {
    let mut w = Lines {
        out: BufWriter::with_capacity(64 * 1024, out),
        color,
        dead: false,
        ctl,
    };
    loop {
        // Read before draining: everything sent before stop is written.
        let stopping = ctl.stop.load(Ordering::Acquire);
        let first = match rx.recv_timeout(POLL) {
            Ok(it) => Some(it),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        for it in first
            .into_iter()
            .chain(iter::from_fn(|| rx.try_recv().ok()))
            .take(burst.max(1))
        {
            ctl.queued.fetch_sub(1, Ordering::Relaxed);
            w.write(&it);
        }
        w.flush();
        if stopping || ctl.detached.load(Ordering::Acquire) {
            break;
        }
    }
    w.flush();
    while rx.try_recv().is_ok() {
        ctl.queued.fetch_sub(1, Ordering::Relaxed);
        ctl.not_printed(1);
    }
    if w.dead {
        // Never retry the failed bytes from BufWriter's drop.
        let _ = w.out.into_parts();
    }
}

struct Lines<'a> {
    out: BufWriter<Box<dyn Write + Send>>,
    color: bool,
    dead: bool,
    ctl: &'a LineCtl,
}

impl Lines<'_> {
    fn write(&mut self, it: &Item) {
        if self.dead {
            self.ctl.not_printed(1);
            return;
        }
        let line = format_line(&it.view(0), self.color);
        match writeln!(self.out, "{line}") {
            Ok(()) => {
                self.ctl.pending.fetch_add(1, Ordering::AcqRel);
            }
            Err(e) => self.fail(&e, 1),
        }
    }

    fn flush(&mut self) {
        if self.dead || self.ctl.pending.load(Ordering::Acquire) == 0 {
            return;
        }
        match self.out.flush() {
            Ok(()) => {
                let n = self.ctl.pending.swap(0, Ordering::AcqRel);
                self.ctl.printed(n);
            }
            Err(e) => self.fail(&e, 0),
        }
    }

    /// SQLite is the primary sink, so the scan goes on; later lines are only counted.
    fn fail(&mut self, e: &io::Error, unwritten: u64) {
        self.dead = true;
        let pending = self.ctl.pending.swap(0, Ordering::AcqRel);
        self.ctl.not_printed(pending + unwritten);
        self.ctl
            .counters
            .stdout_failed
            .store(true, Ordering::Relaxed);
        tracing::warn!(
            "stdout closed ({}); further findings are only stored in the database",
            e.kind()
        );
    }
}

#[cfg(test)]
mod tests;
