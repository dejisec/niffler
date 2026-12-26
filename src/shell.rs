mod cleanup;
mod cmd;
mod command;
mod completion;
mod config;
mod error;
mod exec;
mod format;
mod lex;
mod line_reader;
mod local;
mod out;
mod path;
mod record;
mod remote_io;
mod repl;
mod script;
mod session;
mod spec;
#[cfg(test)]
mod testing;

use std::io::IsTerminal;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::store::ScanOutcome;

pub use config::{ScriptSource, ShellConfig};
pub use error::{ParseError, ShellError};

/// How the binary's signal handlers reach a running shell; the library installs none.
pub struct ShellControl {
    /// One per SIGINT, stamped when it arrived: the first stops the running command, a
    /// second drops it.
    pub interrupts: mpsc::UnboundedReceiver<Instant>,
    /// SIGTERM or SIGHUP: stop the running command and end the session.
    pub terminate: CancellationToken,
}

impl ShellControl {
    /// A control nothing feeds but the returned sender and the caller's own `terminate`.
    #[must_use]
    pub fn detached() -> (Self, mpsc::UnboundedSender<Instant>) {
        let (tx, interrupts) = mpsc::unbounded_channel();
        let ctl = Self {
            interrupts,
            terminate: CancellationToken::new(),
        };
        (ctl, tx)
    }
}

/// Puts the terminal back as the interactive shell found it (termios, bracketed paste off).
/// For a forced exit, which skips the shell's own restore; idempotent, and a no-op when no
/// prompt is up.
pub fn emergency_restore() {
    line_reader::emergency_restore();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellExit {
    Ok,
    CommandsFailed,
    Interrupted,
}

impl ShellExit {
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::Ok => 0,
            Self::CommandsFailed => 1,
            Self::Interrupted => 130,
        }
    }
}

/// In table order, aliases excluded; the wiki's command table is checked against it.
#[doc(hidden)]
pub fn command_names() -> impl Iterator<Item = &'static str> {
    spec::COMMANDS.iter().map(|s| s.name)
}

/// How long the end of a run waits for queued output.
const FLUSH_LIMIT: Duration = Duration::from_secs(2);

/// The configuration is validated and a script parsed whole before any network activity;
/// explicit rules load then too, so a bad set exits 2 early. A failed `--export` mount ends a
/// script before its first statement.
pub async fn run(cfg: ShellConfig, mut ctl: ShellControl) -> Result<ShellExit, ShellError> {
    cfg.validate()?;
    let source = match cfg.script.clone() {
        Some(src) => Some(src),
        None if !std::io::stdin().is_terminal() => Some(ScriptSource::Stdin),
        None => None,
    };
    let stmts = match source {
        Some(src) => Some(script::parse_script(&script::read_source(src).await?)?),
        None => None,
    };

    let cfg = Arc::new(cfg);
    let mut session = session::Session::new(Arc::clone(&cfg))?;
    if cfg.rules_explicit {
        session.rules().await?;
    }
    session.preflight().await?;

    let out = out::Out::term()?;
    let started = startup(&mut session, &cfg, &out, &mut ctl).await;
    if let Err(e) = &started {
        out.error(&e.to_string());
    }

    let result = match (stmts, started) {
        (Some(_), Err(e)) if e.is_cancelled() => Ok(ShellExit::Interrupted),
        (Some(_), Err(_)) => Ok(ShellExit::CommandsFailed),
        (Some(stmts), Ok(())) => {
            let keep_going = cfg.keep_going;
            Ok(script::run_script(&mut session, stmts, &out, &mut ctl, keep_going).await)
        }
        (None, _) => repl::run(&mut session, &out, &mut ctl).await,
    };
    let finished = session.shutdown(outcome(&result)).await;
    out.flush(FLUSH_LIMIT);
    let exit = result?;
    finished?;
    Ok(exit)
}

/// How the session's scan row ends: an interrupted script or a terminate is `interrupted`;
/// failed statements still complete the session.
fn outcome(result: &Result<ShellExit, ShellError>) -> ScanOutcome {
    match result {
        Ok(ShellExit::Interrupted) => ScanOutcome::Interrupted,
        Ok(ShellExit::Ok | ShellExit::CommandsFailed) => ScanOutcome::Completed,
        Err(e) => ScanOutcome::Failed(e.to_string()),
    }
}

/// `-t`/`-e`: the same transitions as `open` and `mount`, without their output lines, and
/// cancellable like a command. A dropped one is `Cancelled`.
async fn startup(
    sh: &mut session::Session,
    cfg: &ShellConfig,
    out: &out::Out,
    ctl: &mut ShellControl,
) -> Result<(), ShellError> {
    let Some(target) = &cfg.target else {
        return Ok(());
    };
    let cancel = CancellationToken::new();
    let cx = cmd::Cx {
        out: out.clone(),
        cancel: cancel.clone(),
    };
    let opened = async {
        sh.open(&cx, target).await?;
        if let Some(export) = &cfg.export {
            sh.mount_export(&cx, export).await?;
        }
        Ok(())
    };
    exec::drive(opened, &cancel, ctl, out, Instant::now())
        .await
        .unwrap_or(Err(ShellError::Cancelled))
}

#[cfg(test)]
mod tests;
