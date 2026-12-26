//! The interactive loop: waits on the line reader while answering its completion queries and
//! watching for a terminate, then runs each statement of a line through `exec`.

use std::time::{Duration, Instant};

use crate::core::display::escape;
use crate::shell::command::parse;
use crate::shell::error::{Flow, ParseError, ShellError};
use crate::shell::exec::{Exec, exec};
use crate::shell::lex::split_statements;
use crate::shell::line_reader::{LineReader, ReaderConfig, ReaderEvent, TermGuard};
use crate::shell::out::Out;
use crate::shell::session::Session;
use crate::shell::{ShellControl, ShellExit};

/// How long the prompt waits for the previous command's output to reach the terminal.
const PROMPT_FLUSH: Duration = Duration::from_secs(5);
/// Longest prompt; longer ones keep their end.
const PROMPT_MAX: usize = 60;

pub(crate) async fn run(
    sh: &mut Session,
    out: &Out,
    ctl: &mut ShellControl,
) -> Result<ShellExit, ShellError> {
    let _term = TermGuard::capture();
    let shell = &sh.config().shell;
    let reader = LineReader::spawn(ReaderConfig {
        history: shell.history_path(),
        completion_timeout: Duration::from_millis(shell.completion_timeout_ms),
    })?;
    out.note(&greeting(sh));
    run_with(sh, out, ctl, reader).await
}

pub(crate) fn greeting(sh: &Session) -> String {
    let id = sh.identity();
    let place = match (sh.target(), sh.mounted()) {
        (Some(t), Some(m)) => format!(
            "{}:{} mounted over NFS{} as uid {} gid {}",
            escape(&t.label),
            m.export(),
            m.version().as_str(),
            id.uid,
            id.gid
        ),
        (Some(t), None) => format!(
            "{}, nothing mounted (exports, mount <export>)",
            escape(&t.label)
        ),
        (None, _) => "No server chosen (open <host>)".into(),
    };
    format!("{place}. help lists commands, Ctrl-D leaves.")
}

enum LineEnd {
    Continue,
    Quit,
    Terminated,
}

pub(crate) async fn run_with(
    sh: &mut Session,
    out: &Out,
    ctl: &mut ShellControl,
    mut reader: LineReader,
) -> Result<ShellExit, ShellError> {
    if let Some(w) = reader.load_warning.take() {
        out.warn(&w);
    }
    let quiet = Out::discard()?;
    loop {
        out.flush(PROMPT_FLUSH);
        reader.read(prompt(sh), sh.local_dir().to_path_buf())?;
        let ev = loop {
            tokio::select! {
                biased;
                () = ctl.terminate.cancelled() => return Ok(ShellExit::Interrupted),
                Some(q) = reader.queries.recv() => sh.complete_query(q, &quiet).await,
                ev = reader.events.recv() => match ev {
                    Some(ReaderEvent::HistoryWarning(w)) => out.warn(&w),
                    ev => break ev,
                },
            }
        };
        match ev {
            Some(ReaderEvent::Line(line)) => match run_line(sh, out, ctl, &line).await {
                LineEnd::Continue => {}
                LineEnd::Quit => return Ok(ShellExit::Ok),
                LineEnd::Terminated => return Ok(ShellExit::Interrupted),
            },
            Some(ReaderEvent::Interrupted) => {}
            Some(ReaderEvent::Eof) => return Ok(ShellExit::Ok),
            Some(ReaderEvent::Failed(e)) => return Err(ShellError::Terminal(e)),
            Some(ReaderEvent::HistoryWarning(_)) | None => {
                return Err(ShellError::Terminal("line reader stopped".into()));
            }
        }
    }
}

/// The first statement that fails stops the rest of the line.
async fn run_line(sh: &mut Session, out: &Out, ctl: &mut ShellControl, line: &str) -> LineEnd {
    let since = Instant::now();
    let stmts = match split_statements(line) {
        Ok(stmts) => stmts,
        Err(e) => {
            out.error(&ParseError::from(e).to_string());
            return LineEnd::Continue;
        }
    };
    for stmt in &stmts {
        let cmd = match parse(stmt) {
            Ok(cmd) => cmd,
            Err(e) => {
                out.error(&e.to_string());
                break;
            }
        };
        let stop = match exec(sh, cmd, out, ctl, since).await {
            Exec::Done(Ok(Flow::Quit)) => return LineEnd::Quit,
            Exec::Done(Ok(Flow::Continue)) => false,
            Exec::Done(Err(ShellError::Cancelled)) => {
                out.note("interrupted");
                true
            }
            Exec::Done(Err(e)) => {
                out.error(&e.to_string());
                true
            }
            Exec::Aborted => {
                out.error("aborted");
                true
            }
        };
        if ctl.terminate.is_cancelled() {
            return LineEnd::Terminated;
        }
        if stop {
            break;
        }
    }
    LineEnd::Continue
}

/// `niffler host:export cwd> `, `niffler host> ` or `niffler> `; escaped, and cut on the
/// left to [`PROMPT_MAX`] chars.
pub(crate) fn prompt(sh: &Session) -> String {
    let place = match (sh.target(), sh.mounted()) {
        (Some(t), Some(m)) => format!(
            "{}:{} {}",
            escape(&t.label),
            m.export(),
            m.cwd().node().path.display()
        ),
        (Some(t), None) => escape(&t.label).into_owned(),
        (None, _) => return "niffler> ".into(),
    };
    keep_end(format!("niffler {place}> "), PROMPT_MAX)
}

fn keep_end(s: String, max: usize) -> String {
    let n = s.chars().count();
    if n <= max {
        return s;
    }
    let tail: String = s.chars().skip(n - (max - 1)).collect();
    format!("…{tail}")
}
