//! The process-wide tracing stack. Every subcommand installs it once: a console layer on stderr,
//! a pane ring the dashboard reads while it owns the terminal, a verbosity-independent alerts
//! layer that counts and keeps warnings and errors for the replay, and an optional log file.
//! Every field value is neutralized by [`SafeFields`], so no layer writes an escape sequence
//! that came from data.

use std::cell::Cell;
use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tracing::field::{Field, Visit};
use tracing::{Level, Metadata, Subscriber};
use tracing_subscriber::field::RecordFields;
use tracing_subscriber::filter::{EnvFilter, FilterExt, LevelFilter, dynamic_filter_fn};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::fmt::{FormatFields, MakeWriter};
use tracing_subscriber::layer::{Layer, SubscriberExt};
use tracing_subscriber::registry::Registry;
use tracing_subscriber::util::{SubscriberInitExt, TryInitError};

use crate::core::display::sanitize;

const PANE_CAP: usize = 1000;
const ALERT_HEAD: usize = 10;
const ALERT_TAIL: usize = 20;
/// Used when `LogSetup::directives` does not parse.
const FALLBACK_DIRECTIVES: &str = "warn";

pub struct LogSetup {
    /// `EnvFilter` directives for the console, pane and file layers; the alerts layer takes
    /// every warning and error whatever they say.
    pub directives: String,
    pub stderr_ansi: bool,
    /// Off: console lines carry no timestamp. The file always has one.
    pub timestamps: bool,
    pub file: Option<File>,
}

#[derive(Debug, thiserror::Error)]
#[error("cannot install the log subscriber")]
pub struct LogInitError(#[from] TryInitError);

pub fn install(setup: LogSetup) -> Result<LogRouter, LogInitError> {
    let (subscriber, router) = build(setup, BoxMakeWriter::new(io::stderr));
    subscriber.try_init()?;
    Ok(router)
}

type Boxed = Box<dyn Layer<Registry> + Send + Sync>;

pub fn build(
    setup: LogSetup,
    stderr: BoxMakeWriter,
) -> (impl Subscriber + Send + Sync + 'static, LogRouter) {
    let router = LogRouter::new();
    let env = || {
        EnvFilter::try_new(&setup.directives)
            .unwrap_or_else(|_| EnvFilter::new(FALLBACK_DIRECTIVES))
    };
    let capturing = |want: bool| {
        let r = router.clone();
        dynamic_filter_fn(move |_, _| r.capturing() == want).with_max_level_hint(LevelFilter::TRACE)
    };
    let ring = |ring: Ring| {
        tracing_subscriber::fmt::layer()
            .fmt_fields(SafeFields)
            .with_ansi(false)
            .without_time()
            .with_level(false)
            .with_target(false)
            .log_internal_errors(false)
            .with_writer(RingWriter {
                inner: Arc::clone(&router.inner),
                ring,
            })
    };

    let console = tracing_subscriber::fmt::layer()
        .fmt_fields(SafeFields)
        .with_ansi(setup.stderr_ansi)
        .with_target(false)
        .log_internal_errors(false)
        .with_writer(stderr);
    let console_filter = env().and(capturing(false));
    let console: Boxed = if setup.timestamps {
        console.with_filter(console_filter).boxed()
    } else {
        console.without_time().with_filter(console_filter).boxed()
    };
    let mut layers = vec![
        console,
        ring(Ring::Pane)
            .with_filter(env().and(capturing(true)))
            .boxed(),
        ring(Ring::Alerts).with_filter(LevelFilter::WARN).boxed(),
    ];
    if let Some(file) = setup.file {
        layers.push(
            tracing_subscriber::fmt::layer()
                .fmt_fields(SafeFields)
                .with_ansi(false)
                .log_internal_errors(false)
                .with_writer(Mutex::new(file))
                .with_filter(env())
                .boxed(),
        );
    }
    (tracing_subscriber::registry().with(layers), router)
}

/// Renders fields like fmt's `DefaultFields` (bare message, `name=value` with `?`/`%` as
/// given, errors as `e name.sources=[..]`, `log.*` skipped), but runs every rendered value
/// through `sanitize` and writes no ANSI of its own.
#[derive(Clone, Copy, Debug, Default)]
pub struct SafeFields;

impl<'w> FormatFields<'w> for SafeFields {
    fn format_fields<R: RecordFields>(&self, writer: Writer<'w>, fields: R) -> fmt::Result {
        let mut v = SafeVisitor {
            out: writer,
            empty: true,
            result: Ok(()),
        };
        fields.record(&mut v);
        v.result
    }
}

struct SafeVisitor<'w> {
    out: Writer<'w>,
    empty: bool,
    result: fmt::Result,
}

/// Sanitizes each chunk; `is_unsafe_char` is per char, so chunking never splits an escape.
struct Sanitized<'a, 'w>(&'a mut Writer<'w>);

impl fmt::Write for Sanitized<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.write_str(&sanitize(s))
    }
}

impl SafeVisitor<'_> {
    /// Writes the separator and `name=`; false when the field is skipped or a write failed.
    fn begin(&mut self, field: &Field) -> bool {
        let name = field.name();
        if self.result.is_err() || name.starts_with("log.") {
            return false;
        }
        if !self.empty {
            self.result = self.out.write_char(' ');
        }
        self.empty = false;
        if name != "message" && self.result.is_ok() {
            let name = name.strip_prefix("r#").unwrap_or(name);
            self.result = write!(self.out, "{name}=");
        }
        self.result.is_ok()
    }
}

impl Visit for SafeVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.record_debug(field, &format_args!("{value}"));
        } else {
            self.record_debug(field, &value);
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        if !self.begin(field) {
            return;
        }
        let name = field.name();
        self.result = (|| {
            write!(Sanitized(&mut self.out), "{value}")?;
            let Some(first) = value.source() else {
                return Ok(());
            };
            write!(self.out, " {name}.sources=[")?;
            let mut next = Some(first);
            let mut sep = "";
            while let Some(e) = next {
                self.out.write_str(sep)?;
                write!(Sanitized(&mut self.out), "{e}")?;
                sep = ", ";
                next = e.source();
            }
            self.out.write_char(']')
        })();
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if self.begin(field) {
            self.result = write!(Sanitized(&mut self.out), "{value:?}");
        }
    }
}

/// One formatted event: no timestamp, level text or trailing newline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    pub seq: u64,
    pub level: Level,
    pub text: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LogTotals {
    pub warnings: u64,
    pub errors: u64,
}

/// The first warnings and errors, the last ones, and how many fell between.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Alerts {
    pub head: Vec<LogLine>,
    pub tail: Vec<LogLine>,
    pub omitted: u64,
}

/// Switches the console off while the dashboard owns the terminal and holds what the dashboard
/// and the replay show.
#[derive(Clone)]
pub struct LogRouter {
    inner: Arc<RouterInner>,
}

#[derive(Default)]
struct RouterInner {
    capture: AtomicBool,
    pane: Mutex<VecDeque<LogLine>>,
    alerts: Mutex<AlertLog>,
    warnings: AtomicU64,
    errors: AtomicU64,
    next_seq: AtomicU64,
}

#[derive(Default)]
struct AlertLog {
    head: Vec<LogLine>,
    tail: VecDeque<LogLine>,
    omitted: u64,
}

impl LogRouter {
    /// A router no subscriber writes to.
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::default(),
        }
    }

    #[must_use]
    pub fn totals(&self) -> LogTotals {
        LogTotals {
            warnings: self.inner.warnings.load(Ordering::Relaxed),
            errors: self.inner.errors.load(Ordering::Relaxed),
        }
    }

    /// On: console lines go to the pane instead. Warnings and errors reach the alerts either way.
    pub fn set_capture(&self, on: bool) {
        self.inner.capture.store(on, Ordering::Relaxed);
    }

    #[must_use]
    pub fn capturing(&self) -> bool {
        self.inner.capture.load(Ordering::Relaxed)
    }

    pub(crate) fn pane_len(&self) -> usize {
        lock(&self.inner.pane).len()
    }

    /// Up to `rows` pane lines, oldest first, ending `back` lines before the newest.
    pub(crate) fn pane_window(&self, back: usize, rows: usize) -> Vec<LogLine> {
        let pane = lock(&self.inner.pane);
        let end = pane.len().saturating_sub(back);
        pane.range(end.saturating_sub(rows)..end).cloned().collect()
    }

    #[must_use]
    pub fn alerts(&self) -> Alerts {
        let a = lock(&self.inner.alerts);
        Alerts {
            head: a.head.clone(),
            tail: a.tail.iter().cloned().collect(),
            omitted: a.omitted,
        }
    }
}

impl RouterInner {
    fn line(&self, level: Level, text: &str) -> LogLine {
        LogLine {
            seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
            level,
            text: text.to_owned(),
        }
    }

    fn push_pane(&self, line: LogLine) {
        let mut pane = lock(&self.pane);
        pane.push_back(line);
        if pane.len() > PANE_CAP {
            pane.pop_front();
        }
    }

    fn push_alert(&self, line: LogLine) {
        let mut a = lock(&self.alerts);
        if a.head.len() < ALERT_HEAD {
            a.head.push(line);
            return;
        }
        a.tail.push_back(line);
        if a.tail.len() > ALERT_TAIL {
            a.tail.pop_front();
            a.omitted += 1;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ring {
    Pane,
    Alerts,
}

struct RingWriter {
    inner: Arc<RouterInner>,
    ring: Ring,
}

impl RingWriter {
    fn line(&self, level: Level) -> RingLine<'_> {
        RingLine {
            inner: &self.inner,
            ring: self.ring,
            level,
            buf: Vec::new(),
        }
    }
}

impl<'a> MakeWriter<'a> for RingWriter {
    type Writer = RingLine<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        self.line(Level::INFO)
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        self.line(*meta.level())
    }
}

/// Buffers one formatted event and files it when dropped.
struct RingLine<'a> {
    inner: &'a RouterInner,
    ring: Ring,
    level: Level,
    buf: Vec<u8>,
}

impl io::Write for RingLine<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for RingLine<'_> {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        if self.ring == Ring::Alerts {
            match self.level {
                Level::ERROR => self.inner.errors.fetch_add(1, Ordering::Relaxed),
                _ => self.inner.warnings.fetch_add(1, Ordering::Relaxed),
            };
        }
        let Some(_writing) = Reentry::enter() else {
            return;
        };
        let text = String::from_utf8_lossy(&self.buf);
        let text = text.strip_suffix('\n').unwrap_or(&text);
        debug_assert!(!text.contains('\n'), "{text:?}");
        let line = self.inner.line(self.level, text);
        match self.ring {
            Ring::Pane => self.inner.push_pane(line),
            Ring::Alerts => self.inner.push_alert(line),
        }
    }
}

thread_local! {
    static IN_LOG_WRITE: Cell<bool> = const { Cell::new(false) };
}

/// Set while a ring write holds its lock: an event raised from inside one (a panic hook logging
/// a panic in the write) is dropped instead of deadlocking on the same mutex.
struct Reentry;

impl Reentry {
    fn enter() -> Option<Self> {
        if IN_LOG_WRITE.with(|w| w.replace(true)) {
            None
        } else {
            Some(Self)
        }
    }
}

impl Drop for Reentry {
    fn drop(&mut self) {
        IN_LOG_WRITE.with(|w| w.set(false));
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Buf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            lock(&self.0).extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct Rig {
        console: Buf,
        router: LogRouter,
        dispatch: tracing::Dispatch,
    }

    impl Rig {
        fn new(directives: &str) -> Self {
            Self::with(LogSetup {
                directives: directives.into(),
                stderr_ansi: false,
                timestamps: false,
                file: None,
            })
        }

        fn with(setup: LogSetup) -> Self {
            crate::nfs::probe::scripted::share_callsite_interest();
            let console = Buf::default();
            let writer = console.clone();
            let (subscriber, router) = build(setup, BoxMakeWriter::new(move || writer.clone()));
            Self {
                console,
                router,
                dispatch: tracing::Dispatch::new(subscriber),
            }
        }

        fn run(&self, f: impl FnOnce()) {
            tracing::dispatcher::with_default(&self.dispatch, f);
        }

        fn console(&self) -> String {
            String::from_utf8(lock(&self.console.0).clone()).unwrap()
        }

        fn pane(&self) -> Vec<String> {
            texts(&self.router.pane_window(0, PANE_CAP))
        }
    }

    fn texts(lines: &[LogLine]) -> Vec<String> {
        lines.iter().map(|l| l.text.clone()).collect()
    }

    #[derive(Debug, thiserror::Error)]
    #[error("outer\u{202e}")]
    struct Outer(#[source] io::Error);

    #[test]
    fn hostile_values_are_escaped_in_every_output() {
        const LINE: &str = concat!(
            r"two\x0alines\u{202e} file=a\x1b[8mb\x07 dbg=",
            r#""q\r" err=outer\u{202e} err.sources=[inner\x1b[2J]"#
        );
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("run.log");
        let rig = Rig::with(LogSetup {
            directives: "info".into(),
            stderr_ansi: false,
            timestamps: false,
            file: Some(File::create(&log).unwrap()),
        });
        let event = || {
            let err = Outer(io::Error::other("inner\x1b[2J"));
            tracing::warn!(
                file = %"a\x1b[8mb\x07",
                dbg = ?"q\r",
                err = &err as &(dyn std::error::Error + 'static),
                "two\nlines\u{202e}"
            );
        };
        rig.run(event);
        rig.router.set_capture(true);
        rig.run(event);

        assert_eq!(rig.console(), format!(" WARN {LINE}\n"));
        assert_eq!(rig.pane(), [LINE]);
        assert_eq!(texts(&rig.router.alerts().head), [LINE, LINE]);
        let text = std::fs::read_to_string(&log).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        for line in text.lines() {
            let (stamp, rest) = line.split_once(' ').unwrap();
            assert!(stamp.starts_with("20") && stamp.ends_with('Z'), "{line}");
            assert_eq!(rest, format!(" WARN {}: {LINE}", module_path!()));
        }
    }

    #[test]
    fn a_colored_console_emits_only_its_own_escapes() {
        let console = |value: &str| {
            let rig = Rig::with(LogSetup {
                directives: "info".into(),
                stderr_ansi: true,
                timestamps: false,
                file: None,
            });
            rig.run(|| tracing::warn!(file = %value, "x"));
            rig.console()
        };
        let (benign, hostile) = (console("VALUE"), console("\x1b[8m"));
        assert!(benign.contains('\x1b'), "{benign:?}");
        assert_eq!(hostile, benign.replace("VALUE", r"\x1b[8m"));
    }

    #[test]
    fn console_lines_move_to_the_pane_while_the_dashboard_captures() {
        let rig = Rig::new("info");
        rig.run(|| tracing::info!("before"));
        rig.router.set_capture(true);
        rig.run(|| {
            tracing::error!("during");
            tracing::debug!("filtered");
        });
        rig.router.set_capture(false);
        rig.run(|| tracing::info!("after"));
        assert_eq!(rig.console(), " INFO before\n INFO after\n");
        let pane = rig.router.pane_window(0, 10);
        assert_eq!(texts(&pane), ["during"]);
        assert_eq!(pane[0].level, Level::ERROR);
    }

    #[test]
    fn warnings_are_counted_and_kept_even_when_logs_are_off() {
        let rig = Rig::new("off");
        rig.run(|| {
            tracing::error!("w0");
            for i in 1..50 {
                tracing::warn!("w{i}");
            }
            tracing::info!("not an alert");
        });
        let a = rig.router.alerts();
        let range = |r: std::ops::Range<usize>| r.map(|i| format!("w{i}")).collect::<Vec<_>>();
        assert_eq!(texts(&a.head), range(0..10));
        assert_eq!(a.omitted, 20);
        assert_eq!(texts(&a.tail), range(30..50));
        let totals = LogTotals {
            warnings: 49,
            errors: 1,
        };
        assert_eq!(rig.router.totals(), totals);
        assert_eq!((rig.console(), rig.pane()), (String::new(), vec![]));
    }

    #[test]
    fn the_pane_keeps_the_newest_lines_and_pages_back() {
        let rig = Rig::new("info");
        rig.router.set_capture(true);
        rig.run(|| {
            for i in 0..PANE_CAP + 5 {
                tracing::info!("l{i}");
            }
        });
        assert_eq!(rig.router.pane_len(), PANE_CAP);
        for (back, rows, want) in [
            (0, 2, vec!["l1003", "l1004"]),
            (3, 2, vec!["l1000", "l1001"]),
            (PANE_CAP - 1, 5, vec!["l5"]),
            (PANE_CAP + 10, 5, vec![]),
        ] {
            let page = texts(&rig.router.pane_window(back, rows));
            assert_eq!(page, want, "{rows} rows, {back} back");
        }
    }

    #[test]
    fn an_event_raised_inside_a_log_write_is_counted_but_not_stored() {
        let rig = Rig::new("info");
        rig.router.set_capture(true);
        rig.run(|| {
            let writing = Reentry::enter().expect("not inside a write");
            tracing::warn!("nested");
            drop(writing);
            tracing::warn!("after");
        });
        assert_eq!(rig.pane(), ["after"]);
        assert_eq!(texts(&rig.router.alerts().head), ["after"]);
        assert_eq!(rig.router.totals().warnings, 2);
    }
}
