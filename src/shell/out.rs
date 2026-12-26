//! The shell's only path to stdout and stderr. Text is escaped here, at the terminal boundary;
//! one writer thread does every blocking write, so a stalled pipe or a terminal stopped with ^S
//! never blocks a command.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::io::{self, IsTerminal, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::core::Triage;
use crate::core::display::{escape, escape_bytes, is_unsafe_char, sanitize, sanitize_multiline};
use crate::core::term::{Colors, paint, triage_ansi};
use crate::shell::error::ShellError;

/// Queued bytes above which [`Out::writable`] makes producers wait.
pub(crate) const HIGH_WATER: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stream {
    Stdout,
    Stderr,
}

#[derive(Clone, Copy)]
pub(crate) enum Style {
    Plain,
    Heading,
    /// A command or flag, as typed.
    Literal,
    Triage(Triage),
}

impl Style {
    fn ansi(self) -> anstyle::Style {
        match self {
            Self::Plain => anstyle::Style::new(),
            Self::Heading => anstyle::Style::new().bold(),
            Self::Literal => anstyle::AnsiColor::Cyan.on_default(),
            Self::Triage(t) => triage_ansi(t),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Text<'a> {
    /// Escaped with `core::display::escape`.
    Raw(&'a str),
    /// Already escaped (`FileName::to_escaped()`, `NfsExport.path`, a sanitized string);
    /// written as is, never escaped twice.
    Safe(&'a str),
}

impl<'a> Text<'a> {
    fn render(self) -> Cow<'a, str> {
        match self {
            Self::Raw(s) => escape(s),
            Self::Safe(s) => {
                debug_assert!(
                    !s.contains(is_unsafe_char),
                    "Text::Safe holds an unsafe char: {s:?}"
                );
                Cow::Borrowed(s)
            }
        }
    }
}

pub(crate) struct Seg<'a>(pub Text<'a>, pub Style);

struct Queue {
    items: VecDeque<(Stream, Vec<u8>)>,
    /// Bytes queued or being written.
    pending: usize,
    broken: bool,
    closed: bool,
}

struct Shared {
    q: Mutex<Queue>,
    cv: Condvar,
    drained: Notify,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.q.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Handle {
    shared: Arc<Shared>,
    color: bool,
    /// Stderr is a terminal, so a status line can be redrawn in place.
    progress: bool,
    #[cfg(test)]
    bufs: Option<(test_support::SharedBuf, test_support::SharedBuf)>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.cv.notify_all();
    }
}

#[derive(Clone)]
pub(crate) struct Out(Arc<Handle>);

type Sink = Box<dyn Write + Send>;

impl Out {
    pub(crate) fn term() -> Result<Self, ShellError> {
        let mut out = Self::spawn(
            Box::new(io::stdout()),
            Box::new(io::stderr()),
            Colors::detect().stdout,
        )
        .map_err(|e| ShellError::Terminal(format!("cannot start the output thread: {e}")))?;
        if let Some(h) = Arc::get_mut(&mut out.0) {
            h.progress = io::stderr().is_terminal();
        }
        Ok(out)
    }

    /// For work whose output nobody sees (completion queries).
    pub(crate) fn discard() -> Result<Self, ShellError> {
        Self::spawn(Box::new(io::sink()), Box::new(io::sink()), false)
            .map_err(|e| ShellError::Terminal(format!("cannot start the output thread: {e}")))
    }

    fn spawn(stdout: Sink, stderr: Sink, color: bool) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            q: Mutex::new(Queue {
                items: VecDeque::new(),
                pending: 0,
                broken: false,
                closed: false,
            }),
            cv: Condvar::new(),
            drained: Notify::new(),
        });
        let writer = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("shell-out".into())
            .spawn(move || write_loop(&writer, stdout, stderr))?;
        Ok(Self(Arc::new(Handle {
            shared,
            color,
            progress: false,
            #[cfg(test)]
            bufs: None,
        })))
    }

    fn push(&self, stream: Stream, bytes: Vec<u8>) {
        let shared = &self.0.shared;
        let mut q = shared.lock();
        if stream == Stream::Stdout && q.broken {
            return;
        }
        q.pending += bytes.len();
        q.items.push_back((stream, bytes));
        drop(q);
        shared.cv.notify_all();
    }

    fn push_line(&self, stream: Stream, mut text: String) {
        text.push('\n');
        self.push(stream, text.into_bytes());
    }

    /// A stdout data line: names, paths, link targets, export strings.
    pub(crate) fn line(&self, text: Text<'_>) {
        self.push_line(Stream::Stdout, text.render().into_owned());
    }

    /// A stdout line of segments, each escaped per its `Text`; ANSI only when colour is on.
    pub(crate) fn styled(&self, segs: &[Seg<'_>]) {
        let mut s = String::new();
        for Seg(text, style) in segs {
            s.push_str(&paint(&text.render(), style.ansi(), self.0.color));
        }
        self.push_line(Stream::Stdout, s);
    }

    /// Multi-line stdout text (help, finding context): `\n` and `\t` kept, every other unsafe
    /// char escaped.
    pub(crate) fn block(&self, text: &str) {
        self.push_line(Stream::Stdout, sanitize_multiline(text).into_owned());
    }

    /// One stderr line of prose; a newline in it is escaped, never printed.
    pub(crate) fn error(&self, text: &str) {
        self.push_line(Stream::Stderr, format!("error: {}", sanitize(text)));
    }

    pub(crate) fn warn(&self, text: &str) {
        self.push_line(Stream::Stderr, format!("warning: {}", sanitize(text)));
    }

    /// One stderr line about how a command ran (not its data).
    pub(crate) fn note(&self, text: &str) {
        self.push_line(Stream::Stderr, sanitize(text).into_owned());
    }

    pub(crate) fn shows_progress(&self) -> bool {
        self.0.progress
    }

    /// Redraws the one transient status line on stderr; nothing unless stderr is a terminal.
    pub(crate) fn progress(&self, text: &str) {
        if self.0.progress {
            self.push(
                Stream::Stderr,
                format!("\r{}\x1b[K", sanitize(text)).into_bytes(),
            );
        }
    }

    pub(crate) fn clear_progress(&self) {
        if self.0.progress {
            self.push(Stream::Stderr, b"\r\x1b[K".to_vec());
        }
    }

    /// Bytes exactly as given (`cat -r` only).
    pub(crate) fn raw(&self, bytes: &[u8]) {
        self.push(Stream::Stdout, bytes.to_vec());
    }

    /// Waits while more than [`HIGH_WATER`] bytes are queued. Producers of unbounded output
    /// call it once per chunk or entry; it is also where they notice cancellation.
    pub(crate) async fn writable(&self, cancel: &CancellationToken) -> Result<(), ShellError> {
        let shared = &self.0.shared;
        loop {
            if cancel.is_cancelled() {
                return Err(ShellError::Cancelled);
            }
            let drained = shared.drained.notified();
            tokio::pin!(drained);
            drained.as_mut().enable();
            {
                let q = shared.lock();
                if q.broken {
                    return Err(ShellError::Terminal("standard output is closed".into()));
                }
                if q.pending <= HIGH_WATER {
                    return Ok(());
                }
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ShellError::Cancelled),
                () = drained => {}
            }
        }
    }

    /// Writing to stdout failed (EPIPE): later stdout output is dropped.
    pub(crate) fn broken(&self) -> bool {
        self.0.shared.lock().broken
    }

    pub(crate) fn flush(&self, limit: Duration) {
        let shared = &self.0.shared;
        let deadline = Instant::now() + limit;
        let mut q = shared.lock();
        while q.pending > 0 {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return;
            };
            q = shared
                .cv
                .wait_timeout(q, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

fn write_loop(shared: &Shared, mut stdout: Sink, mut stderr: Sink) {
    loop {
        let (batch, mut broken) = {
            let mut q = shared.lock();
            while q.items.is_empty() {
                if q.closed {
                    return;
                }
                q = shared.cv.wait(q).unwrap_or_else(PoisonError::into_inner);
            }
            (std::mem::take(&mut q.items), q.broken)
        };
        let mut written = 0;
        let (mut out_dirty, mut err_dirty) = (false, false);
        for (stream, bytes) in batch {
            written += bytes.len();
            match stream {
                Stream::Stdout if broken => {}
                Stream::Stdout => {
                    broken = stdout.write_all(&bytes).is_err();
                    out_dirty = !broken;
                }
                Stream::Stderr => {
                    let _ = stderr.write_all(&bytes);
                    err_dirty = true;
                }
            }
        }
        if out_dirty {
            broken = stdout.flush().is_err();
        }
        if err_dirty {
            let _ = stderr.flush();
        }
        let mut q = shared.lock();
        q.pending -= written;
        q.broken |= broken;
        if q.broken {
            q.items.retain(|(s, _)| *s == Stream::Stderr);
            q.pending = q.items.iter().map(|(_, b)| b.len()).sum();
        }
        let below = q.pending <= HIGH_WATER;
        drop(q);
        shared.cv.notify_all();
        if below || broken {
            shared.drained.notify_waiters();
        }
    }
}

/// Streams file content for `cat`: keeps `\n`, `\t` and CRLF, keeps `\` literal, escapes a
/// lone CR and every other unsafe char, and invalid bytes as `\xNN`. A UTF-8 sequence (or a
/// CR) split across chunks is carried to the next one. Display only.
#[derive(Default)]
pub(crate) struct TextEscaper {
    tail: Vec<u8>,
}

impl TextEscaper {
    pub(crate) fn push(&mut self, bytes: &[u8]) -> String {
        let mut buf = std::mem::take(&mut self.tail);
        buf.extend_from_slice(bytes);
        let mut out = String::with_capacity(buf.len());
        let mut rest = buf.as_slice();
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    let text = s.strip_suffix('\r').unwrap_or(s);
                    push_text(&mut out, text);
                    self.tail = rest[text.len()..].to_vec();
                    return out;
                }
                Err(e) => {
                    let (valid, after) = rest.split_at(e.valid_up_to());
                    if let Ok(s) = std::str::from_utf8(valid) {
                        push_text(&mut out, s);
                    }
                    let Some(bad) = e.error_len() else {
                        self.tail = after.to_vec();
                        return out;
                    };
                    out.push_str(&escape_bytes(&after[..bad]));
                    rest = &after[bad..];
                }
            }
        }
    }

    pub(crate) fn finish(self) -> String {
        match std::str::from_utf8(&self.tail) {
            Ok(s) => {
                let mut out = String::new();
                push_text(&mut out, s);
                out
            }
            Err(_) => escape_bytes(&self.tail).into_owned(),
        }
    }
}

fn push_text(out: &mut String, s: &str) {
    for (i, part) in s.split("\r\n").enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        out.push_str(&sanitize_multiline(part));
    }
}

#[cfg(test)]
impl Out {
    pub(crate) fn buffer() -> Self {
        Self::buffer_with_color(false)
    }

    pub(crate) fn buffer_with_color(color: bool) -> Self {
        let (o, e) = (
            test_support::SharedBuf::default(),
            test_support::SharedBuf::default(),
        );
        let mut out = Self::spawn(Box::new(o.clone()), Box::new(e.clone()), color).unwrap();
        Arc::get_mut(&mut out.0).unwrap().bufs = Some((o, e));
        out
    }

    pub(crate) fn buffer_with_progress() -> Self {
        let mut out = Self::buffer();
        Arc::get_mut(&mut out.0).unwrap().progress = true;
        out
    }

    pub(crate) fn stalled() -> (Self, test_support::StallGate) {
        let gate = test_support::StallGate::default();
        let out = Self::spawn(
            Box::new(test_support::Stalled(gate.clone())),
            Box::new(io::sink()),
            false,
        )
        .unwrap();
        (out, gate)
    }

    pub(crate) fn closed_stdout() -> Self {
        let err = test_support::SharedBuf::default();
        let mut out =
            Self::spawn(Box::new(test_support::Closed), Box::new(err.clone()), false).unwrap();
        Arc::get_mut(&mut out.0).unwrap().bufs = Some((test_support::SharedBuf::default(), err));
        out
    }

    /// (stdout as text, stderr, stdout bytes).
    pub(crate) fn take(&self) -> (String, String, Vec<u8>) {
        self.flush(Duration::from_secs(10));
        let (o, e) = self.0.bufs.as_ref().expect("a buffer Out");
        let out = o.take();
        (
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&e.take()).into_owned(),
            out,
        )
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::io::{self, Write};
    use std::sync::{Arc, Condvar, Mutex, PoisonError};

    #[derive(Clone, Default)]
    pub(crate) struct SharedBuf(pub Arc<Mutex<Vec<u8>>>);

    impl SharedBuf {
        pub(crate) fn take(&self) -> Vec<u8> {
            std::mem::take(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    impl Write for SharedBuf {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Holds the writer thread inside its first stdout write until opened (or dropped).
    #[derive(Clone, Default)]
    pub(crate) struct StallGate(Arc<(Mutex<bool>, Condvar)>);

    impl StallGate {
        pub(crate) fn open(&self) {
            *self.0.0.lock().unwrap_or_else(PoisonError::into_inner) = true;
            self.0.1.notify_all();
        }

        fn wait(&self) {
            let mut open = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
            while !*open {
                open = self.0.1.wait(open).unwrap_or_else(PoisonError::into_inner);
            }
        }
    }

    pub(crate) struct Stalled(pub StallGate);

    impl Write for Stalled {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.wait();
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Stdout that fails every write, like a closed pipe.
    pub(crate) struct Closed;

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
