//! The dashboard session. It is started on the caller's thread, so a terminal that cannot be
//! taken falls back to lines before the scan runs, and its render thread restores the terminal
//! however it ends: closed, failed or panicked.

use std::fs::File;
use std::io::{self, BufWriter, ErrorKind, IsTerminal, Stderr};
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::KeyEvent;
use ratatui::crossterm::style::Colored;
use ratatui::layout::Rect;
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::oneshot;

use crate::logging::LogRouter;
use crate::pipeline::{PipelineStats, ScanHeader};
use crate::shutdown::Shutdown;
use crate::tui::app::{Action, App, PhaseStep};
use crate::tui::keys::KeyParser;
use crate::tui::render::{FrameCtx, draw, layout, phase_rows};
use crate::tui::reporter::{DisplayCounters, Item};
use crate::tui::summary::{DIGEST_ROWS, SummaryOutcomeKind};
use crate::tui::terminal::{
    TERM, TtyInput, install_panic_hook_once, is_foreground, stderr_size, tty_input,
};
use crate::tui::theme::Theme;
use crate::tui::view::FindingView;

type Backend = CrosstermBackend<BufWriter<Stderr>>;

const TICK: Duration = Duration::from_millis(100);
const CLOSE_WAIT: Duration = Duration::from_secs(1);
/// How long a dashboard nobody lingers on may take to close, slow last frame included.
const FINISH_WAIT: Duration = Duration::from_secs(5);
const SUSPENDED_POLL: Duration = Duration::from_millis(500);
const DRAW_FAILURES: u32 = 20;
const READ_FAILURES: u32 = 50;

/// How the scan ended, published to the render thread by `finish`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DoneBanner {
    pub kind: SummaryOutcomeKind,
    /// Joins the Done headline, as on the card's header.
    pub abandoned_hosts: u64,
    /// Keep the dashboard open until a close key, a signal or the idle limit.
    pub linger: bool,
}

pub(crate) struct RenderExit {
    /// The top findings still in the feed; empty after a crash.
    pub live_digest: Vec<FindingView>,
}

pub(crate) struct SessionOptions {
    pub header: ScanHeader,
    pub label: String,
    pub stats: Arc<PipelineStats>,
    pub counters: Arc<DisplayCounters>,
    pub logs: LogRouter,
    pub shutdown: Shutdown,
    pub color: bool,
    /// Cleared when the dashboard stops reading the feed.
    pub feed_alive: Arc<AtomicBool>,
    /// Runs on the render thread when the dashboard stops before the scan is done, so the rest
    /// of the scan prints as lines.
    pub on_crash: Box<dyn FnOnce() + Send>,
}

struct SessionShared {
    done: Mutex<Option<DoneBanner>>,
    /// The owner gave up waiting: close now.
    close: AtomicBool,
    on_crash: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl SessionShared {
    fn done(&self) -> Option<DoneBanner> {
        *lock(&self.done)
    }

    fn asked_to_end(&self) -> bool {
        self.done().is_some() || self.close.load(Ordering::Acquire)
    }
}

pub(crate) struct TuiSession {
    shared: Arc<SessionShared>,
    exited: oneshot::Receiver<RenderExit>,
    join: Option<JoinHandle<()>>,
    logs: LogRouter,
    feed_alive: Arc<AtomicBool>,
}

impl TuiSession {
    /// Any failure leaves the terminal and the console as they were.
    pub(crate) fn start(opts: SessionOptions, feed: Receiver<Item>) -> io::Result<Self> {
        install_panic_hook_once();
        let (cols, rows) =
            stderr_size().ok_or_else(|| io::Error::other("the terminal size is unknown"))?;
        let area = Rect::new(0, 0, cols, rows);
        let tty = InputTty::open()?;
        let logs = opts.logs.clone();
        // Before the screen switch, so no line lands on the alternate screen.
        logs.set_capture(true);
        let undo = |e: io::Error| {
            TERM.restore();
            logs.set_capture(false);
            e
        };
        TERM.enter().map_err(undo)?;
        let backend = CrosstermBackend::new(BufWriter::with_capacity(64 * 1024, io::stderr()));
        let term = Terminal::with_options(
            backend,
            TerminalOptions {
                viewport: Viewport::Fixed(area),
            },
        )
        .map_err(undo)?;
        if opts.color {
            // CLICOLOR_FORCE must win over crossterm's own NO_COLOR check.
            Colored::set_ansi_color_disabled(false);
        }
        let shared = Arc::new(SessionShared {
            done: Mutex::new(None),
            close: AtomicBool::new(false),
            on_crash: Mutex::new(Some(opts.on_crash)),
        });
        let (exit_tx, exited) = oneshot::channel();
        let feed_alive = Arc::clone(&opts.feed_alive);
        let ctx = RenderCtx {
            term: ManuallyDrop::new(term),
            area,
            app: App::new(Instant::now()),
            feed,
            header: opts.header,
            label: opts.label,
            stats: opts.stats,
            counters: opts.counters,
            logs: opts.logs,
            shutdown: opts.shutdown,
            theme: Theme::new(opts.color),
            started: Instant::now(),
            tty,
            shared: Arc::clone(&shared),
            feed_alive: opts.feed_alive,
            exit_tx: Some(exit_tx),
        };
        let join = thread::Builder::new()
            .name("niffler-tui".into())
            .spawn(move || render_main(ctx))
            .map_err(undo)?;
        Ok(Self {
            shared,
            exited,
            join: Some(join),
            logs,
            feed_alive,
        })
    }

    /// Shows the banner and waits for the render thread to restore the terminal, without a time
    /// limit while the user lingers, otherwise for `FINISH_WAIT`. A new stop request (a signal)
    /// cuts the wait to one more second. `None` when the render thread did not report back.
    pub(crate) async fn finish(
        mut self,
        banner: DoneBanner,
        shutdown: &Shutdown,
    ) -> Option<RenderExit> {
        *lock(&self.shared.done) = Some(banner);
        let abort = shutdown.next_request();
        let limit = async {
            if banner.linger {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(FINISH_WAIT).await;
        };
        let exit = tokio::select! {
            biased;
            r = &mut self.exited => Some(r.ok()),
            () = abort => {
                self.shared.close.store(true, Ordering::Release);
                tokio::time::timeout(CLOSE_WAIT, &mut self.exited).await.ok().map(Result::ok)
            }
            () = limit => {
                self.shared.close.store(true, Ordering::Release);
                None
            }
        };
        self.settle(exit.is_some());
        exit.flatten()
    }

    /// The unfinished path (`?` return or unwinding): close at once, wait at most a second.
    pub(crate) fn close_now(&mut self) -> Option<RenderExit> {
        self.join.as_ref()?;
        self.shared.close.store(true, Ordering::Release);
        let deadline = Instant::now() + CLOSE_WAIT;
        let exit = loop {
            match self.exited.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(oneshot::error::TryRecvError::Empty) => break None,
                Ok(e) => break Some(Some(e)),
                Err(oneshot::error::TryRecvError::Closed) => break Some(None),
            }
        };
        self.settle(exit.is_some());
        exit.flatten()
    }

    /// A render thread that did not exit in time is detached: the terminal is restored from
    /// here, and it can no longer start the line fallback.
    fn settle(&mut self, exited: bool) {
        drop(lock(&self.shared.on_crash).take());
        let join = self.join.take();
        if exited {
            if let Some(j) = join {
                let _ = j.join();
            }
        } else {
            TERM.restore();
            self.logs.set_capture(false);
            self.feed_alive.store(false, Ordering::Release);
        }
    }
}

impl Drop for TuiSession {
    fn drop(&mut self) {
        self.close_now();
    }
}

enum InputTty {
    Stdin,
    DevTty(File),
}

impl InputTty {
    fn open() -> io::Result<Self> {
        if io::stdin().is_terminal() {
            return Ok(Self::Stdin);
        }
        File::options()
            .read(true)
            .custom_flags(libc::O_NOCTTY)
            .open("/dev/tty")
            .map(Self::DevTty)
    }

    fn fd(&self) -> RawFd {
        match self {
            Self::Stdin => libc::STDIN_FILENO,
            Self::DevTty(f) => f.as_raw_fd(),
        }
    }
}

struct RenderCtx {
    /// Never dropped: ratatui's `Drop` would show the cursor and `eprintln!` on failure, and a
    /// half-written frame would be flushed onto the primary screen. `TERM.restore()` does both
    /// jobs properly.
    term: ManuallyDrop<Terminal<Backend>>,
    area: Rect,
    app: App,
    feed: Receiver<Item>,
    header: ScanHeader,
    label: String,
    stats: Arc<PipelineStats>,
    counters: Arc<DisplayCounters>,
    logs: LogRouter,
    shutdown: Shutdown,
    theme: Theme,
    started: Instant,
    tty: InputTty,
    shared: Arc<SessionShared>,
    feed_alive: Arc<AtomicBool>,
    exit_tx: Option<oneshot::Sender<RenderExit>>,
}

enum LoopEnd {
    Closed,
    Failed(&'static str),
}

fn render_main(mut ctx: RenderCtx) {
    let end = panic::catch_unwind(AssertUnwindSafe(|| render_loop(&mut ctx)));
    TERM.restore();
    ctx.logs.set_capture(false);
    ctx.feed_alive.store(false, Ordering::Release);
    let asked = ctx.shared.asked_to_end();
    let crashed = end.is_err();
    let failure = match end {
        Ok(LoopEnd::Closed) => None,
        Ok(LoopEnd::Failed(_)) if asked => None,
        Ok(LoopEnd::Failed(why)) => Some(why),
        Err(_) => Some("it crashed"),
    };
    if let Some(why) = failure {
        tracing::error!("the dashboard stopped ({why}); continuing with plain output");
        if let Some(fallback) = lock(&ctx.shared.on_crash).take() {
            fallback();
        }
    }
    // After a panic the app may be half-updated; its feed is not trusted.
    let live_digest = if crashed {
        Vec::new()
    } else {
        ctx.app.digest(DIGEST_ROWS)
    };
    if let Some(tx) = ctx.exit_tx.take() {
        let _ = tx.send(RenderExit { live_digest });
    }
}

fn render_loop(ctx: &mut RenderCtx) -> LoopEnd {
    let mut dirty = true;
    let mut last_draw: Option<Instant> = None;
    let mut draw_failures = 0;
    let mut read_failures = 0;
    let mut suspended = false;
    let mut keys = KeyReader::new(ctx.tty.fd());
    loop {
        if suspended {
            if ctx.shared.asked_to_end() {
                return LoopEnd::Closed;
            }
            // In the background the tty is never touched, so the job is not stopped again
            // by SIGTTOU or SIGTTIN.
            if is_foreground(ctx.tty.fd()) != Some(true) {
                thread::sleep(SUSPENDED_POLL);
                continue;
            }
            ctx.logs.set_capture(true);
            if TERM.resume().is_err() {
                ctx.logs.set_capture(false);
                return LoopEnd::Failed("cannot take the terminal back");
            }
            fit(ctx);
            suspended = false;
            dirty = true;
        }
        if stderr_size().is_some_and(|size| size != (ctx.area.width, ctx.area.height)) {
            fit(ctx);
            dirty = true;
        }
        dirty |= ctx.app.ingest(&ctx.feed);
        let now = Instant::now();
        match ctx
            .app
            .set_phase(ctx.shared.done().as_ref(), ctx.shutdown.is_requested(), now)
        {
            PhaseStep::Close => return LoopEnd::Closed,
            PhaseStep::Changed => dirty = true,
            PhaseStep::Unchanged => {}
        }
        if ctx.shared.close.load(Ordering::Acquire) {
            return LoopEnd::Closed;
        }
        if dirty || last_draw.is_none_or(|t| now.duration_since(t) >= TICK) {
            let rows = phase_rows(&ctx.header, &ctx.stats.snapshot());
            let areas = layout(ctx.area, &ctx.app, &rows);
            ctx.app.set_page(areas.feed_rows());
            ctx.app
                .set_log_bounds(ctx.logs.pane_len(), areas.log_rows());
            let frame = FrameCtx {
                app: &ctx.app,
                mode: ctx.header.mode,
                rows: &rows,
                tally: ctx.counters.snapshot_live(),
                logs: &ctx.logs,
                // The clock stops when the scan does.
                elapsed: ctx
                    .app
                    .done_since()
                    .unwrap_or(now)
                    .saturating_duration_since(ctx.started),
                target_label: &ctx.label,
            };
            let theme = ctx.theme;
            let term = &mut ctx.term;
            match TERM.with_active(|| term.draw(|f| draw(f, &areas, &frame, theme))) {
                Some(Ok(_)) => draw_failures = 0,
                Some(Err(_)) => {
                    draw_failures += 1;
                    if draw_failures >= DRAW_FAILURES {
                        return LoopEnd::Failed("cannot draw");
                    }
                }
                // Restored by someone else (forced exit, a closer that gave up waiting).
                None => return LoopEnd::Closed,
            }
            last_draw = Some(now);
            dirty = false;
        }
        let typed = match keys.next(TICK.saturating_sub(now.elapsed())) {
            Input::Keys(typed) => typed,
            Input::Gone => {
                if !ctx.shared.asked_to_end() && ctx.shutdown.hang_up() {
                    tracing::warn!("the terminal is gone: stopping after in-flight work");
                }
                return LoopEnd::Closed;
            }
            Input::Failed => {
                read_failures += 1;
                if read_failures >= READ_FAILURES {
                    return LoopEnd::Failed("cannot read keys");
                }
                continue;
            }
        };
        read_failures = 0;
        for key in typed {
            match ctx.app.handle_key(key, Instant::now()) {
                Action::None => {}
                Action::Redraw => dirty = true,
                Action::RequestStop => {
                    ctx.shutdown.request();
                    dirty = true;
                }
                Action::Repaint => {
                    if TERM.reassert().is_err() {
                        return LoopEnd::Failed("cannot reset the terminal");
                    }
                    // `Terminal::clear` asks stdout for the cursor position and waits for the reply.
                    resize(ctx);
                    dirty = true;
                }
                Action::Suspend => {
                    if suspend(ctx) {
                        keys = KeyReader::new(ctx.tty.fd());
                        suspended = true;
                        break;
                    }
                }
                Action::Close => return LoopEnd::Closed,
            }
        }
    }
}

enum Input {
    Keys(Vec<KeyEvent>),
    /// The terminal hung up.
    Gone,
    Failed,
}

struct KeyReader {
    fd: RawFd,
    parser: KeyParser,
    last_read: Instant,
}

impl KeyReader {
    fn new(fd: RawFd) -> Self {
        Self {
            fd,
            parser: KeyParser::default(),
            last_read: Instant::now(),
        }
    }

    /// The keys of at most one read, after at most `limit`. The rest of a long paste is still
    /// there on the next call.
    fn next(&mut self, limit: Duration) -> Input {
        let started = Instant::now();
        let quiet_in = self
            .parser
            .patience()
            .map(|p| p.saturating_sub(self.last_read.elapsed()))
            .filter(|left| *left <= limit);
        match tty_input(self.fd, quiet_in.unwrap_or(limit)) {
            TtyInput::Gone => return Input::Gone,
            TtyInput::Quiet => {
                let last = quiet_in.and_then(|_| self.parser.flush());
                return Input::Keys(last.into_iter().collect());
            }
            TtyInput::Ready => {
                let mut buf = [0u8; 1024];
                // SAFETY: the buffer is valid for the length given.
                let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
                match usize::try_from(n) {
                    Ok(0) => {}
                    Ok(n) => {
                        self.last_read = Instant::now();
                        return Input::Keys(self.parser.feed(&buf[..n]));
                    }
                    Err(_) => {
                        let e = io::Error::last_os_error().kind();
                        if matches!(e, ErrorKind::Interrupted | ErrorKind::WouldBlock) {
                            return Input::Keys(Vec::new());
                        }
                    }
                }
            }
            TtyInput::Unknown => {}
        }
        thread::sleep(limit.saturating_sub(started.elapsed()));
        Input::Failed
    }
}

fn fit(ctx: &mut RenderCtx) {
    if let Some((w, h)) = stderr_size() {
        ctx.area = Rect::new(0, 0, w, h);
    }
    resize(ctx);
}

fn resize(ctx: &mut RenderCtx) {
    let (area, term) = (ctx.area, &mut ctx.term);
    let _ = TERM.with_active(|| term.resize(area));
}

/// Ctrl+Z: give the terminal back, then stop the whole job as the shell expects. Returns once
/// the job is continued (`fg` or `bg`).
fn suspend(ctx: &mut RenderCtx) -> bool {
    if !TERM.suspend() {
        return false;
    }
    ctx.logs.set_capture(false);
    // SAFETY: raise has no preconditions; SIGTSTP keeps its default action (niffler installs
    // no handler for it).
    unsafe { libc::raise(libc::SIGTSTP) };
    true
}

fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
