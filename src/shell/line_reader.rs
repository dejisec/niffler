//! The line editor on a thread of its own, so the async side keeps serving completion queries,
//! signals and output while a prompt is up. History is appended after every line.

use std::io::{self, IsTerminal};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc as std_mpsc;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use rustyline::completion::{Completer, Pair};
use rustyline::config::{Behavior, CompletionType, Config};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::{FileHistory, History};
use rustyline::validate::Validator;
use rustyline::{Context, Editor, Helper};
use tokio::sync::mpsc;

use crate::core::fs::{CheckError, CreateMode, OwnerPolicy, create_private};
use crate::shell::completion::{self, CompletionEnv, QueryKind, RemoteName};
use crate::shell::error::ShellError;

/// How long past the async side's own deadline the editor waits for a remote answer.
const QUERY_SLACK: Duration = Duration::from_millis(200);
/// Most local entries offered for one directory.
const MAX_LOCAL_NAMES: usize = 4096;
const BRACKETED_PASTE_OFF: &[u8] = b"\x1b[?2004l";

pub(crate) enum ReaderEvent {
    Line(String),
    Interrupted,
    Eof,
    Failed(String),
    HistoryWarning(String),
}

/// Answered by the REPL from the session.
pub(crate) struct CompletionQuery {
    pub kind: QueryKind,
    pub reply: std_mpsc::SyncSender<Vec<RemoteName>>,
}

pub(crate) struct ReaderConfig {
    pub history: Option<PathBuf>,
    pub completion_timeout: Duration,
}

struct ReadRequest {
    prompt: String,
    local_dir: PathBuf,
}

pub(crate) struct LineReader {
    req: std_mpsc::Sender<ReadRequest>,
    pub events: mpsc::UnboundedReceiver<ReaderEvent>,
    pub queries: mpsc::UnboundedReceiver<CompletionQuery>,
    /// Why the history file could not be loaded (other than not existing yet).
    pub load_warning: Option<String>,
}

/// What the reader thread drives: rustyline's editor, or a scripted one in tests.
pub(crate) trait LineEditor {
    fn readline(&mut self, prompt: &str, local_dir: &Path) -> rustyline::Result<String>;
    fn history(&mut self) -> &mut FileHistory;
}

impl LineEditor for Editor<ShellHelper, FileHistory> {
    fn readline(&mut self, prompt: &str, local_dir: &Path) -> rustyline::Result<String> {
        if let Some(h) = self.helper_mut() {
            local_dir.clone_into(&mut h.env.local_dir);
        }
        Editor::readline(self, prompt)
    }

    fn history(&mut self) -> &mut FileHistory {
        self.history_mut()
    }
}

fn editor_config() -> Config {
    Config::builder()
        .auto_add_history(false)
        .history_ignore_space(true)
        .completion_type(CompletionType::List)
        .behavior(Behavior::PreferTerm)
        .bracketed_paste(true)
        .build()
}

impl LineReader {
    pub(crate) fn spawn(cfg: ReaderConfig) -> Result<Self, ShellError> {
        Self::spawn_with(cfg, |helper| {
            let config = editor_config();
            let history = FileHistory::with_config(&config);
            let mut ed = Editor::with_history(config, history)?;
            ed.set_helper(Some(helper));
            Ok(ed)
        })
    }

    /// Starts the thread with the editor `make` builds there; returns once the history is
    /// loaded, so a load warning prints before the first prompt.
    pub(crate) fn spawn_with<E, F>(cfg: ReaderConfig, make: F) -> Result<Self, ShellError>
    where
        E: LineEditor,
        F: FnOnce(ShellHelper) -> rustyline::Result<E> + Send + 'static,
    {
        let (req_tx, req_rx) = std_mpsc::channel();
        let (ev_tx, events) = mpsc::unbounded_channel();
        let (q_tx, queries) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        let helper = ShellHelper {
            env: ReaderEnv {
                queries: q_tx,
                wait: cfg.completion_timeout + QUERY_SLACK,
                local_dir: PathBuf::new(),
            },
        };
        let history = cfg.history;
        std::thread::Builder::new()
            .name("shell-readline".into())
            .spawn(move || {
                let failed = ev_tx.clone();
                let ran = catch_unwind(AssertUnwindSafe(move || {
                    let ed = match make(helper) {
                        Ok(ed) => ed,
                        Err(e) => {
                            let _ =
                                ready_tx.send(Err(format!("cannot start the line editor: {e}")));
                            return;
                        }
                    };
                    reader_main(ed, history, &req_rx, &ev_tx, &ready_tx);
                }));
                if let Err(panic) = ran {
                    let _ = failed.send(ReaderEvent::Failed(format!(
                        "line reader panicked: {}",
                        panic_message(&*panic)
                    )));
                }
            })
            .map_err(|e| ShellError::Terminal(format!("cannot start the line reader: {e}")))?;
        let load_warning = ready_rx
            .recv()
            .map_err(|_| ShellError::Terminal("the line reader stopped while starting".into()))?
            .map_err(ShellError::Terminal)?;
        Ok(Self {
            req: req_tx,
            events,
            queries,
            load_warning,
        })
    }

    /// Asks for the next line; its outcome arrives on `events`.
    pub(crate) fn read(&self, prompt: String, local_dir: PathBuf) -> Result<(), ShellError> {
        self.req
            .send(ReadRequest { prompt, local_dir })
            .map_err(|_| ShellError::Terminal("line reader stopped".into()))
    }
}

fn panic_message(p: &(dyn std::any::Any + Send)) -> &str {
    p.downcast_ref::<&str>()
        .copied()
        .or_else(|| p.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown cause")
}

fn reader_main<E: LineEditor>(
    mut ed: E,
    history: Option<PathBuf>,
    req: &std_mpsc::Receiver<ReadRequest>,
    events: &mpsc::UnboundedSender<ReaderEvent>,
    ready: &std_mpsc::SyncSender<Result<Option<String>, String>>,
) {
    let load_warning = history.as_deref().and_then(|p| match ed.history().load(p) {
        Ok(()) => None,
        Err(ReadlineError::Io(e)) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => Some(format!("cannot load history from {}: {e}", p.display())),
    });
    if ready.send(Ok(load_warning)).is_err() {
        return;
    }
    let mut warned = false;
    while let Ok(r) = req.recv() {
        let ev = match ed.readline(&r.prompt, &r.local_dir) {
            Ok(line) => {
                if let Some(p) = &history
                    && let Err(e) = remember(ed.history(), &line, p, OwnerPolicy::current())
                    && !std::mem::replace(&mut warned, true)
                {
                    let w = format!("cannot append to history file {}: {e}", p.display());
                    let _ = events.send(ReaderEvent::HistoryWarning(w));
                }
                ReaderEvent::Line(line)
            }
            Err(ReadlineError::Interrupted) => ReaderEvent::Interrupted,
            Err(ReadlineError::Eof) => ReaderEvent::Eof,
            Err(e) => ReaderEvent::Failed(e.to_string()),
        };
        let last = matches!(ev, ReaderEvent::Failed(_));
        if events.send(ev).is_err() || last {
            return;
        }
    }
}

/// Adds the line and appends it to the file at once; `FileHistory` merges with what other
/// shells appended and keeps the file 0600. It would leave a new file to root under sudo, so a
/// missing one is created here.
fn remember(
    h: &mut FileHistory,
    line: &str,
    path: &Path,
    owner: OwnerPolicy,
) -> rustyline::Result<()> {
    if !h.add(line)? {
        return Ok(());
    }
    if let Err(e) = create_private(path, CreateMode::New, owner)
        && !matches!(&e, CheckError::Io(e) if e.kind() == io::ErrorKind::AlreadyExists)
    {
        return Err(io::Error::other(e).into());
    }
    h.append(path)
}

struct ReaderEnv {
    queries: mpsc::UnboundedSender<CompletionQuery>,
    wait: Duration,
    local_dir: PathBuf,
}

impl CompletionEnv for ReaderEnv {
    fn remote(&self, kind: QueryKind) -> Vec<RemoteName> {
        let (reply, answer) = std_mpsc::sync_channel(1);
        if self.queries.send(CompletionQuery { kind, reply }).is_err() {
            return Vec::new();
        }
        answer.recv_timeout(self.wait).unwrap_or_default()
    }

    fn local(&self, dir: &str) -> Vec<RemoteName> {
        local_names(&self.local_dir, dir)
    }
}

/// Entries of `dir` (`~/…`, absolute, or relative to `base`), following symlinks for the
/// directory mark. Names that are not UTF-8 cannot be typed, so they are not offered.
fn local_names(base: &Path, dir: &str) -> Vec<RemoteName> {
    let path = match dir.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => match std::env::var_os("HOME") {
            Some(home) => PathBuf::from(home).join(rest.trim_start_matches('/')),
            None => return Vec::new(),
        },
        _ => base.join(dir),
    };
    let Ok(entries) = std::fs::read_dir(&path) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .take(MAX_LOCAL_NAMES)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let is_dir = std::fs::metadata(e.path()).is_ok_and(|m| m.is_dir());
            Some(RemoteName { name, is_dir })
        })
        .collect()
}

pub(crate) struct ShellHelper {
    env: ReaderEnv,
}

impl ShellHelper {
    /// The engine behind a panic guard: a bug in it costs the candidates, not the session.
    fn candidates(&self, line: &str, pos: usize) -> (usize, Vec<Pair>) {
        guarded_complete(line, pos, &self.env)
    }
}

pub(crate) fn guarded_complete(
    line: &str,
    pos: usize,
    env: &dyn CompletionEnv,
) -> (usize, Vec<Pair>) {
    catch_unwind(AssertUnwindSafe(|| completion::complete(line, pos, env))).unwrap_or_else(|p| {
        tracing::debug!("completion panicked: {}", panic_message(&*p));
        (pos, Vec::new())
    })
}

impl Completer for ShellHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        Ok(self.candidates(line, pos))
    }
}
impl Hinter for ShellHelper {
    type Hint = String;
}
impl Highlighter for ShellHelper {}
impl Validator for ShellHelper {}
impl Helper for ShellHelper {}

/// The terminal state from before the editor ran, for [`emergency_restore`].
static SAVED: Mutex<Option<libc::termios>> = Mutex::new(None);

/// Puts the terminal back as the shell found it when dropped: bracketed paste off and the
/// termios captured at start, whichever way the REPL ends.
pub(crate) struct TermGuard {
    saved: Option<libc::termios>,
    tty_out: bool,
}

impl TermGuard {
    pub(crate) fn capture() -> Self {
        let saved = stdin_termios();
        *SAVED.lock().unwrap_or_else(PoisonError::into_inner) = saved;
        Self {
            saved,
            tty_out: io::stdout().is_terminal(),
        }
    }
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        restore(self.saved.as_ref(), self.tty_out);
        *SAVED.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

fn stdin_termios() -> Option<libc::termios> {
    if !io::stdin().is_terminal() {
        return None;
    }
    // SAFETY: a zeroed termios is a valid out-buffer for tcgetattr.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: fd 0 is open and `t` is a valid termios.
    (unsafe { libc::tcgetattr(libc::STDIN_FILENO, &raw mut t) } == 0).then_some(t)
}

/// Raw writes: the stdout lock may be held by a writer stalled on the terminal.
fn restore(saved: Option<&libc::termios>, tty_out: bool) {
    if tty_out {
        // SAFETY: writing a static buffer to fd 1; a short or failed write is ignored.
        let _ = unsafe {
            libc::write(
                libc::STDOUT_FILENO,
                BRACKETED_PASTE_OFF.as_ptr().cast(),
                BRACKETED_PASTE_OFF.len(),
            )
        };
    }
    if let Some(t) = saved {
        // SAFETY: `t` came from tcgetattr on the same descriptor.
        let _ = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, t) };
    }
}

/// Restores what [`TermGuard`] captured, if one is live. Idempotent.
pub(crate) fn emergency_restore() {
    let saved = *SAVED.lock().unwrap_or_else(PoisonError::into_inner);
    if saved.is_some() {
        restore(saved.as_ref(), io::stdout().is_terminal());
    }
}

#[cfg(test)]
pub(crate) mod scripted {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use super::*;

    pub(crate) enum Step {
        Line(&'static str),
        Interrupt,
        Fail,
        Panic,
        /// Completes the line at its end, records the replacements, then returns it.
        Complete(&'static str),
        /// Never returns, like a prompt nobody answers.
        Block,
    }

    #[derive(Default)]
    struct Log {
        prompts: Vec<String>,
        completions: Vec<Vec<String>>,
    }

    #[derive(Clone, Default)]
    pub(crate) struct Seen(Arc<Mutex<Log>>);

    impl Seen {
        pub(crate) fn prompts(&self) -> Vec<String> {
            self.0.lock().unwrap().prompts.clone()
        }

        pub(crate) fn completions(&self) -> Vec<Vec<String>> {
            self.0.lock().unwrap().completions.clone()
        }
    }

    struct Scripted {
        steps: VecDeque<Step>,
        history: FileHistory,
        helper: ShellHelper,
        seen: Seen,
    }

    impl LineEditor for Scripted {
        fn readline(&mut self, prompt: &str, local_dir: &Path) -> rustyline::Result<String> {
            self.seen.0.lock().unwrap().prompts.push(prompt.to_owned());
            local_dir.clone_into(&mut self.helper.env.local_dir);
            match self.steps.pop_front() {
                Some(Step::Line(l)) => Ok(l.to_owned()),
                Some(Step::Interrupt) => Err(ReadlineError::Interrupted),
                Some(Step::Fail) => Err(ReadlineError::Io(io::Error::other("tty gone"))),
                Some(Step::Panic) => panic!("scripted panic"),
                Some(Step::Complete(line)) => {
                    let (_, pairs) = self.helper.candidates(line, line.len());
                    let shown = pairs.into_iter().map(|p| p.replacement).collect();
                    self.seen.0.lock().unwrap().completions.push(shown);
                    Ok(line.to_owned())
                }
                Some(Step::Block) => loop {
                    std::thread::park();
                },
                None => Err(ReadlineError::Eof),
            }
        }

        fn history(&mut self) -> &mut FileHistory {
            &mut self.history
        }
    }

    pub(crate) fn reader(
        steps: Vec<Step>,
        history: Option<PathBuf>,
    ) -> Result<(LineReader, Seen), ShellError> {
        let seen = Seen::default();
        let watch = seen.clone();
        let cfg = ReaderConfig {
            history,
            completion_timeout: Duration::from_secs(5),
        };
        let reader = LineReader::spawn_with(cfg, move |helper| {
            Ok(Scripted {
                steps: steps.into(),
                history: FileHistory::with_config(&editor_config()),
                helper,
                seen: watch,
            })
        })?;
        Ok((reader, seen))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, symlink};

    use super::*;

    fn history() -> FileHistory {
        FileHistory::with_config(&editor_config())
    }

    #[test]
    fn a_new_history_file_goes_to_the_sudo_user() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history");
        let owner = OwnerPolicy {
            euid: 0,
            sudo: Some((4242, 4242)),
        };
        let mut h = history();
        remember(&mut h, " secret", &path, owner).unwrap();
        assert!(!path.exists(), "nothing to save yet");

        let first = remember(&mut h, "first", &path, owner);
        // Without root the refused fchown shows that the hand-over is attempted.
        assert_eq!(first.is_ok(), crate::sys::is_root(), "{first:?}");
        remember(&mut h, "second", &path, owner).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, "#V2\nfirst\nsecond\n");
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        if crate::sys::is_root() {
            assert_eq!((meta.uid(), meta.gid()), (4242, 4242));
        }
    }

    #[test]
    fn a_symlinked_history_file_still_works() {
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real"), dir.path().join("history"));
        std::fs::write(&real, "#V2\nold\n").unwrap();
        symlink(&real, &link).unwrap();
        remember(&mut history(), "new", &link, OwnerPolicy::current()).unwrap();
        assert!(link.is_symlink());
        let text = std::fs::read_to_string(&real).unwrap();
        assert_eq!(text, "#V2\nold\nnew\n");
    }
}
