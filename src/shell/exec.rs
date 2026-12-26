//! Running one command under the operator's control: the first ^C cancels it, a second one
//! (or [`GRACE`] after the first) drops it, and what it left registered is cleaned up after.

use std::future::Future;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::shell::ShellControl;
use crate::shell::cmd::{Cx, dispatch};
use crate::shell::command::Command;
use crate::shell::error::{Flow, ShellError};
use crate::shell::out::Out;
use crate::shell::session::Session;

/// How long a cancelled command may take to stop before it is dropped.
pub(crate) const GRACE: Duration = Duration::from_secs(3);

pub(crate) enum Exec {
    Done(Result<Flow, ShellError>),
    /// Dropped mid-flight by a second interrupt or after [`GRACE`].
    Aborted,
}

/// `since` is when the operator asked for the command: interrupts stamped earlier were meant
/// for something before it.
pub(crate) async fn exec(
    sh: &mut Session,
    cmd: Command,
    out: &Out,
    ctl: &mut ShellControl,
    since: Instant,
) -> Exec {
    let cancel = CancellationToken::new();
    let cx = Cx {
        out: out.clone(),
        cancel: cancel.clone(),
    };
    let res = drive(dispatch(sh, cmd, &cx), &cancel, ctl, out, since).await;
    let exec = match res {
        Some(r) => Exec::Done(r),
        None => {
            sh.after_abort();
            Exec::Aborted
        }
    };
    if sh.has_pending() {
        sh.run_cleanups(out, ctl).await;
    }
    exec
}

/// `None` when `fut` was dropped.
pub(crate) async fn drive<F: Future>(
    fut: F,
    cancel: &CancellationToken,
    ctl: &mut ShellControl,
    out: &Out,
    since: Instant,
) -> Option<F::Output> {
    tokio::pin!(fut);
    let far = tokio::time::Instant::now() + Duration::from_secs(365 * 86_400);
    let mut abort_at: Option<tokio::time::Instant> = None;
    loop {
        // Signals first, so a second ^C already queued aborts even a command that could stop.
        // A disabled branch's expression is still evaluated, so the sleep has no precondition.
        tokio::select! {
            biased;
            Some(t) = ctl.interrupts.recv() => {
                if t < since {
                    continue;
                }
                if cancel.is_cancelled() {
                    return None;
                }
                cancel.cancel();
                out.note("^C — stopping (press ^C again to abort)");
                abort_at = Some(tokio::time::Instant::now() + GRACE);
            }
            () = ctl.terminate.cancelled(), if !cancel.is_cancelled() => {
                cancel.cancel();
                abort_at = Some(tokio::time::Instant::now() + GRACE);
            }
            r = &mut fut => return Some(r),
            () = tokio::time::sleep_until(abort_at.unwrap_or(far)) => return None,
        }
    }
}

/// Resolves once an interrupt stamped at or after `since` arrives; never if none can.
pub(crate) async fn interrupted(ctl: &mut ShellControl, since: Instant) {
    while let Some(t) = ctl.interrupts.recv().await {
        if t >= since {
            return;
        }
    }
    std::future::pending().await
}
