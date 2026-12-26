//! Non-interactive scripts (`-c` or piped stdin): parsed whole before anything runs, stopped at
//! the first failure unless `--keep-going`.

use std::io::Read;
use std::time::Instant;

use crate::shell::command::{Command, parse};
use crate::shell::config::ScriptSource;
use crate::shell::error::{Flow, ParseError, ShellError};
use crate::shell::exec::{Exec, exec};
use crate::shell::lex::split_statements;
use crate::shell::out::Out;
use crate::shell::session::Session;
use crate::shell::{ShellControl, ShellExit};

pub(crate) const MAX_STDIN_SCRIPT: u64 = 1 << 20;

pub(crate) struct ScriptStmt {
    pub text: String,
    pub cmd: Command,
}

pub(crate) async fn read_source(src: ScriptSource) -> Result<String, ShellError> {
    match src {
        ScriptSource::Inline(s) => Ok(s),
        ScriptSource::Stdin => tokio::task::spawn_blocking(read_stdin)
            .await
            .map_err(|e| ShellError::Terminal(format!("stdin reader failed: {e}")))?,
    }
}

fn read_stdin() -> Result<String, ShellError> {
    let mut buf = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_STDIN_SCRIPT + 1)
        .read_to_end(&mut buf)
        .map_err(|e| ShellError::Terminal(format!("cannot read the script from stdin: {e}")))?;
    if buf.len() as u64 > MAX_STDIN_SCRIPT {
        return Err(ShellError::Usage(format!(
            "the script on stdin is larger than {} MiB",
            MAX_STDIN_SCRIPT >> 20
        )));
    }
    String::from_utf8(buf)
        .map_err(|e| ShellError::Usage(format!("the script on stdin is not UTF-8: {e}")))
}

/// Every statement, or every parse error (one per line, `line N: …`).
pub(crate) fn parse_script(src: &str) -> Result<Vec<ScriptStmt>, ShellError> {
    let stmts = split_statements(src).map_err(ParseError::from)?;
    let mut parsed = Vec::with_capacity(stmts.len());
    let mut errors = Vec::new();
    for stmt in &stmts {
        match parse(stmt) {
            Ok(cmd) => parsed.push(ScriptStmt {
                text: src[stmt.span.clone()].to_string(),
                cmd,
            }),
            Err(e) => {
                let line = src[..stmt.span.start].matches('\n').count() + 1;
                errors.push(format!("line {line}: {e}"));
            }
        }
    }
    if errors.is_empty() {
        Ok(parsed)
    } else {
        Err(ParseError(errors.join("\n")).into())
    }
}

/// Runs statements in order; errors go to stderr as `error: [i] <statement>: <message>`. An
/// interrupt or terminate received since the script started ends it before the next one, and
/// so does a closed stdout, which commands that only print do not notice.
pub(crate) async fn run_script(
    sh: &mut Session,
    stmts: Vec<ScriptStmt>,
    out: &Out,
    ctl: &mut ShellControl,
    keep_going: bool,
) -> ShellExit {
    let started = Instant::now();
    let mut failed = false;
    for (i, stmt) in stmts.into_iter().enumerate() {
        if ctl.terminate.is_cancelled() || interrupted_since(ctl, started) {
            return ShellExit::Interrupted;
        }
        if out.broken() {
            out.error(&format!(
                "[{}] {}: standard output is closed",
                i + 1,
                stmt.text
            ));
            failed = true;
            break;
        }
        let (failure, stopped) = match exec(sh, stmt.cmd, out, ctl, Instant::now()).await {
            Exec::Done(Ok(Flow::Quit)) => break,
            Exec::Done(Ok(Flow::Continue)) => continue,
            Exec::Done(Err(e)) => (e.to_string(), e.is_cancelled()),
            Exec::Aborted => ("aborted".into(), true),
        };
        out.error(&format!("[{}] {}: {failure}", i + 1, stmt.text));
        if stopped || ctl.terminate.is_cancelled() {
            return ShellExit::Interrupted;
        }
        failed = true;
        if !keep_going || out.broken() {
            break;
        }
    }
    if failed {
        ShellExit::CommandsFailed
    } else {
        ShellExit::Ok
    }
}

/// Drains the interrupts queued so far; true if one arrived at or after `since`.
fn interrupted_since(ctl: &mut ShellControl, since: Instant) -> bool {
    let mut hit = false;
    while let Ok(t) = ctl.interrupts.try_recv() {
        hit |= t >= since;
    }
    hit
}
