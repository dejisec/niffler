use std::io::Write;
use std::time::Instant;

use niffler::shell::ShellControl;
use niffler::shutdown::{Shutdown, ShutdownStage};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sig {
    Interrupt,
    Terminate,
    Hangup,
    Quit,
}

impl Sig {
    fn name(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
            Self::Hangup => "SIGHUP",
            Self::Quit => "SIGQUIT",
        }
    }
}

pub struct SignalHub {
    int: Signal,
    term: Signal,
    hup: Signal,
    quit: Signal,
}

impl SignalHub {
    /// Needs a running runtime.
    pub fn install() -> std::io::Result<Self> {
        Ok(Self {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
            hup: signal(SignalKind::hangup())?,
            quit: signal(SignalKind::quit())?,
        })
    }

    async fn recv(&mut self) -> Option<Sig> {
        tokio::select! {
            s = self.int.recv() => s.map(|()| Sig::Interrupt),
            s = self.term.recv() => s.map(|()| Sig::Terminate),
            s = self.hup.recv() => s.map(|()| Sig::Hangup),
            s = self.quit.recv() => s.map(|()| Sig::Quit),
        }
    }

    pub fn spawn_forwarder(mut self, mut f: impl FnMut(Sig) + Send + 'static) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(sig) = self.recv().await {
                f(sig);
            }
        })
    }

    /// The first stop request (a signal or a dashboard key) is graceful; a second one,
    /// whoever makes it, calls `on_force`. SIGHUP never counts.
    pub fn spawn_shutdown(
        mut self,
        shutdown: Shutdown,
        on_force: impl FnOnce() + Send + 'static,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    sig = self.recv() => {
                        let Some(sig) = sig else { return };
                        if sig == Sig::Hangup {
                            if !shutdown.hang_up() {
                                continue;
                            }
                        } else if shutdown.request() == ShutdownStage::Force {
                            break;
                        }
                        tracing::warn!(
                            "{}: stopping after in-flight work (a second Ctrl-C or SIGTERM forces exit)",
                            sig.name()
                        );
                    }
                    () = shutdown.forced() => break,
                }
            }
            on_force();
        })
    }
}

/// Scan and serve: graceful on the first stop request, `force_exit` on a second one; SIGHUP never
/// counts. When the handlers cannot be registered the default dispositions stay, and a forcing
/// dashboard key still exits through `force_exit`.
pub fn install_shutdown(shutdown: &Shutdown) -> JoinHandle<()> {
    match SignalHub::install() {
        Ok(hub) => {
            tracing::debug!("signal handlers installed");
            hub.spawn_shutdown(shutdown.clone(), || force_exit())
        }
        Err(e) => {
            tracing::warn!("cannot install signal handlers ({e}); Ctrl-C will not stop cleanly");
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                shutdown.forced().await;
                force_exit();
            })
        }
    }
}

/// The shell's policy: SIGINT stops the running command (a second one drops it); the first
/// SIGTERM, SIGHUP or SIGQUIT ends the session, a second one restores the terminal and
/// forces exit; SIGHUP never counts. Without handlers the default dispositions stay.
pub fn spawn_shell() -> ShellControl {
    let (mut ctl, interrupts) = ShellControl::detached();
    let stop = Shutdown::new();
    ctl.terminate = stop.token();
    match SignalHub::install() {
        Ok(hub) => {
            hub.spawn_forwarder(move |sig| match sig {
                Sig::Interrupt => {
                    let _ = interrupts.send(Instant::now());
                }
                Sig::Terminate | Sig::Hangup | Sig::Quit => {
                    if ends_shell_now(&stop, sig) {
                        niffler::shell::emergency_restore();
                        force_exit();
                    }
                }
            });
        }
        Err(e) => tracing::warn!("cannot install signal handlers ({e}); Ctrl-C will end the shell"),
    }
    ctl
}

fn ends_shell_now(stop: &Shutdown, sig: Sig) -> bool {
    if sig == Sig::Hangup {
        stop.hang_up();
        return false;
    }
    stop.request() == ShutdownStage::Force
}

/// The only exit that skips main's teardown: the terminal is restored first.
pub fn force_exit() -> ! {
    niffler::tui::restore_terminal();
    let _ = writeln!(std::io::stderr().lock(), "niffler: forced exit");
    std::process::exit(130)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// Real signals are left to the end-to-end tests: one raised here would reach every test.
    #[tokio::test(start_paused = true)]
    async fn the_second_dashboard_key_forces_the_exit_and_ends_the_hub() {
        let (tx, mut forced) = tokio::sync::mpsc::unbounded_channel();
        let shutdown = Shutdown::new();
        let hub = SignalHub::install()
            .unwrap()
            .spawn_shutdown(shutdown.clone(), move || tx.send(()).unwrap());
        assert_eq!(shutdown.request(), ShutdownStage::Graceful);
        // Paused time only advances once the hub is idle.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(forced.try_recv().is_err(), "the first key must not force");
        assert_eq!(shutdown.request(), ShutdownStage::Force);
        hub.await.unwrap();
        assert_eq!(forced.recv().await, Some(()));
    }

    #[test]
    fn a_second_signal_forces_the_shell_out_and_hangups_do_not_count() {
        use Sig::{Hangup, Quit, Terminate};
        let cases: [(&[Sig], bool); 8] = [
            (&[Terminate, Terminate], true),
            (&[Terminate, Quit], true),
            (&[Hangup, Hangup], false),
            (&[Terminate, Hangup], false),
            (&[Hangup, Terminate], false),
            (&[Hangup, Quit], false),
            (&[Hangup, Terminate, Terminate], true),
            (&[Terminate, Hangup, Quit], true),
        ];
        for (signals, forced) in cases {
            let stop = Shutdown::new();
            let (last, earlier) = signals.split_last().unwrap();
            for sig in earlier {
                assert!(!ends_shell_now(&stop, *sig), "{signals:?}");
                assert!(stop.is_requested(), "{signals:?}");
            }
            assert_eq!(ends_shell_now(&stop, *last), forced, "{signals:?}");
        }
    }
}
