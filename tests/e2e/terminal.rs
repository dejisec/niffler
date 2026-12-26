use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::process::Stdio;
use std::thread;

use niffler::store::ScanStatus;
use niffler::testkit::failpoint::{FAILPOINT_VAR, PIDFILE_VAR};

use crate::pty::{self, ALT_OFF, ALT_ON, Session, plain};
use crate::shell::SilentProxy;
use crate::support::{SECRET, Sandbox, each, mode_of, recorded};

const RUNNING: &str = "^Z suspend";
const DONE: &str = "q/Enter to exit";
const QUIT_ARMED: &str = "Press q again";
const STOPPING: &str = "Stopping\u{2026}";
const CURSOR_ON: &str = "\x1b[?25h";
const PASTE_ON: &str = "\x1b[?2004h";
const PASTE_OFF: &str = "\x1b[?2004l";
const HOSTILE: &str = "a\x1b]0;pwn\x07b.env";

/// What was printed after the dashboard gave the terminal back.
#[track_caller]
fn after_restore(s: &Session) -> String {
    let raw = s.raw();
    let on = raw.find(ALT_ON);
    let off = raw.rfind(ALT_OFF);
    assert!(on.is_some() && on < off, "not left: {}", s.dump());
    let rest = &raw[off.unwrap_or(0)..];
    assert!(rest.contains(CURSOR_ON), "cursor hidden: {}", s.dump());
    assert!(s.is_restored(), "line discipline changed: {}", s.dump());
    plain(rest)
}

fn dashboard(sandbox: &Sandbox, failpoints: &str) -> Session {
    let mut cmd = sandbox.niffler(["scan", "-i", &sandbox.arg("data")]);
    cmd.env(FAILPOINT_VAR, failpoints);
    Session::spawn(cmd)
}

#[test]
fn the_dashboard_gives_the_terminal_back_however_the_scan_ends_and_needs_a_whole_one() {
    type Case = (
        &'static str,
        &'static str,
        fn(&mut Session),
        i32,
        &'static [&'static str],
    );
    let cases: [Case; 11] = [
        (
            "a key after the end",
            "",
            |s| {
                s.wait_screen(DONE);
                assert!(s.is_raw());
                s.send("q");
            },
            0,
            &["Scan complete", r"a\x1b]0;pwn\x07b.env"],
        ),
        (
            "a signal after the end",
            "",
            |s| {
                s.wait_screen(DONE);
                s.signal(libc::SIGTERM);
            },
            0,
            &["Scan complete"],
        ),
        (
            "a resize, then q twice",
            "stall",
            |s| {
                s.wait_screen(RUNNING);
                s.resize(100, 30);
                s.wait_line(29, RUNNING);
                s.send("q");
                s.wait_screen(QUIT_ARMED);
                s.send("q");
            },
            130,
            &["Scan interrupted"],
        ),
        (
            "a resize after half a key, then Ctrl-C",
            "stall",
            |s| {
                s.wait_screen(RUNNING);
                s.send("\x1b[");
                s.wait_taken();
                s.resize(100, 30);
                s.wait_line(29, RUNNING);
                s.send("\x03");
            },
            130,
            &["Scan interrupted"],
        ),
        (
            "a paste, then q twice",
            "stall",
            |s| {
                s.wait_screen(RUNNING);
                s.send(&"x".repeat(5000));
                s.send("q");
                s.wait_screen(QUIT_ARMED);
                s.send("q");
            },
            130,
            &["Scan interrupted"],
        ),
        (
            "a second Ctrl-C",
            "stall_hard",
            |s| {
                s.wait_screen(RUNNING);
                s.send("\x03");
                s.wait_screen(STOPPING);
                s.send("\x03");
            },
            130,
            &["niffler: forced exit"],
        ),
        (
            "a second signal",
            "stall_hard",
            |s| {
                s.wait_screen(RUNNING);
                s.signal(libc::SIGTERM);
                s.wait_screen(STOPPING);
                s.signal(libc::SIGTERM);
            },
            130,
            &["niffler: forced exit"],
        ),
        (
            "a second request after a hangup",
            "stall_hard",
            |s| {
                s.wait_screen(RUNNING);
                s.signal(libc::SIGHUP);
                s.wait_screen(STOPPING);
                s.signal(libc::SIGTERM);
                s.send("\x03");
            },
            130,
            &["niffler: forced exit"],
        ),
        (
            "an error",
            "error_main",
            |_| {},
            1,
            &["error: failpoint error_main"],
        ),
        (
            "a panic",
            "panic_main",
            |_| {},
            101,
            &[
                "Warnings and errors during the scan",
                "panic at",
                "failpoint panic_main",
            ],
        ),
        (
            "a panic in a task, then q twice",
            "stall,panic_worker",
            |s| {
                s.wait_screen("panic at");
                s.send("q");
                s.wait_screen(QUIT_ARMED);
                assert!(!s.raw().contains(ALT_OFF), "closed by it: {}", s.dump());
                s.send("q");
            },
            130,
            &[
                "Warnings and errors during the scan",
                "failpoint panic_worker",
            ],
        ),
    ];
    if !pty::available() {
        return;
    }
    each(
        &cases,
        |c| c.0.to_owned(),
        |&(_, failpoints, drive, code, says)| {
            let sandbox = Sandbox::new(&[(HOSTILE, SECRET)]);
            let mut s = dashboard(&sandbox, failpoints);
            drive(&mut s);
            s.expect_exit(code);
            let after = after_restore(&s);
            for text in says {
                assert!(after.contains(text), "no {text:?}: {}", s.dump());
            }
            assert!(!s.raw().contains("\x1b]0;"), "{}", s.dump());
        },
    );
    redirected_stdout_gets_no_dashboard();
}

/// Finding lines on a pipe, and nothing drawn on the terminal that stderr still is.
fn redirected_stdout_gets_no_dashboard() {
    let sandbox = Sandbox::new(&[(HOSTILE, SECRET)]);
    let cmd = sandbox.niffler(["scan", "-i", &sandbox.arg("data")]);
    let mut s = Session::spawn_with(cmd, None, Some(Stdio::piped()));
    let mut stdout = s.child.stdout.take().expect("a pipe");
    let lines = thread::spawn(move || {
        let mut text = String::new();
        stdout.read_to_string(&mut text).map(|_| text)
    });
    s.expect_exit(0);
    let lines = lines.join().unwrap().unwrap();
    assert_eq!(lines.lines().count(), 2, "{lines}");
    assert!(!s.raw().contains(ALT_ON), "{}", s.dump());
    assert!(s.is_restored(), "{}", s.dump());
}

#[test]
fn ctrl_l_redraws_without_asking_the_terminal_anything() {
    if !pty::available() {
        return;
    }
    let sandbox = Sandbox::new(&[]);
    let mut cmd = sandbox.niffler(["scan", "--display", "tui", "-i", &sandbox.arg("data")]);
    cmd.env(FAILPOINT_VAR, "stall");
    let mut s = Session::spawn_with(cmd, None, Some(Stdio::piped()));
    let mut stdout = s.child.stdout.take().expect("a pipe");
    let printed = thread::spawn(move || {
        let mut text = String::new();
        stdout.read_to_string(&mut text).map(|_| text)
    });
    s.wait_screen(RUNNING);
    s.send("\x0c");
    s.wait("the screen again", |s| s.raw().matches(ALT_ON).count() == 2);
    s.wait_screen(RUNNING);
    s.send("q");
    s.wait_screen(QUIT_ARMED);
    s.send("q");
    s.expect_exit(130);
    after_restore(&s);
    let asked = [printed.join().unwrap().unwrap(), s.raw()];
    assert!(asked.iter().all(|t| !t.contains("\x1b[6n")), "{asked:?}");
}

#[test]
fn the_dashboard_takes_keys_when_the_targets_are_piped_in() {
    if !pty::available() {
        return;
    }
    let sandbox = Sandbox::new(&[]);
    let hosts = File::open(sandbox.write("work/hosts", b"127.0.0.1\n")).unwrap();
    let mut cmd = sandbox.niffler(["scan", "-T", "-"]);
    cmd.env(FAILPOINT_VAR, "stall");
    let mut s = Session::spawn_with(cmd, Some(hosts.into()), None);
    s.wait_screen(RUNNING);
    assert!(s.is_raw(), "{}", s.dump());
    s.send("q");
    s.wait_screen(QUIT_ARMED);
    s.send("q");
    s.expect_exit(130);
    let after = after_restore(&s);
    assert!(after.contains("Scan interrupted"), "{}", s.dump());
}

/// Kills a grandchild the session leader does not take along.
struct Stray(PathBuf);

impl Drop for Stray {
    fn drop(&mut self) {
        let pid = std::fs::read_to_string(&self.0).ok();
        if let Some(pid) = pid.and_then(|p| p.trim().parse().ok())
            && thread::panicking()
        {
            // SAFETY: kill has no memory preconditions; the pid is the scan this test started.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

/// Under an interactive bash, since a session leader's own group cannot be stopped.
/// `--noediting` keeps bash from changing the line discipline itself.
#[test]
fn ctrl_z_hands_the_terminal_to_the_shell_and_fg_takes_it_back() {
    if !PathBuf::from("/bin/bash").exists() {
        pty::skip("/bin/bash is absent");
        return;
    }
    if !pty::available() {
        return;
    }
    let sandbox = Sandbox::new(&[("a.env", SECRET)]);
    let pidfile = sandbox.path("work/pid");
    let mut bash = sandbox.command("/bin/bash");
    bash.args(["--norc", "--noprofile", "--noediting", "-i"])
        .env("PS1", "$ ")
        .env("BASH_SILENCE_DEPRECATION_WARNING", "1")
        .env(FAILPOINT_VAR, "stall")
        .env(PIDFILE_VAR, &pidfile);
    let _stray = Stray(pidfile);
    let mut s = Session::spawn(bash);
    s.wait_text("$ ");
    let (binary, data) = (env!("CARGO_BIN_EXE_niffler"), sandbox.arg("data"));
    s.send(&format!("'{binary}' scan -i '{data}'\n"));
    s.wait_screen(RUNNING);

    // What is typed right behind Ctrl+Z is not acted on after `fg`.
    s.send("\x1aqq");
    s.wait("bash to say Stopped", |s| {
        let raw = s.raw();
        raw.rfind(ALT_OFF)
            .is_some_and(|off| plain(&raw[off..]).contains("Stopped"))
    });
    after_restore(&s);
    s.send("bg\n");
    s.send("echo in the $((1 + 1))nd plane\n");
    s.wait_text("in the 2nd plane");
    let in_background = s.raw().len();

    s.send("fg\n");
    s.wait("the dashboard again", |s| {
        s.raw().matches(ALT_ON).count() == 2
    });
    assert!(s.raw().rfind(ALT_ON) >= Some(in_background), "{}", s.dump());
    s.wait_screen(RUNNING);
    s.send("q");
    s.wait_screen(QUIT_ARMED);
    s.send("q");
    s.wait("bash's prompt", |s| {
        let raw = s.raw();
        raw.rfind(ALT_OFF) > raw.rfind(ALT_ON) && plain(&raw).ends_with("$ ")
    });
    after_restore(&s);
    s.send("echo status=$?\n");
    s.wait_text("status=130");
    s.send("exit\n");
    s.exit();
}

/// The kernel signals only the session leader, so a scan under a shell that ignores the signal has
/// to notice by itself. A forced exit has the same code but leaves the scan recorded as running.
#[test]
fn a_scan_that_loses_its_terminal_stops_gracefully_with_or_without_a_signal() {
    if !pty::available() {
        return;
    }
    // An interactive shell passes the hangup on to its jobs, on top of the kernel's, and sends a
    // stopped job a SIGTERM as well.
    let cases: [(&str, bool, &str, &[libc::c_int]); 5] = [
        ("as the session leader", false, "", &[]),
        ("not signalled", true, "", &[]),
        ("halfway through a key", true, "\x1b[", &[]),
        ("signalled again", false, "", &[libc::SIGHUP]),
        (
            "signalled again and told to end",
            false,
            "",
            &[libc::SIGHUP, libc::SIGTERM],
        ),
    ];
    each(
        &cases,
        |c| c.0.to_owned(),
        |&(_, wrapped, typed, signals)| {
            let sandbox = Sandbox::new(&[("a.env", SECRET)]);
            let args = ["scan", "-i", &sandbox.arg("data")];
            let mut cmd = if wrapped {
                let mut sh = sandbox.command("/bin/sh");
                let script = r#"trap "" HUP; "$0" "$@"; exit $?"#;
                sh.args(["-c", script, env!("CARGO_BIN_EXE_niffler")])
                    .args(args);
                sh
            } else {
                sandbox.niffler(args)
            };
            let pidfile = sandbox.path("work/pid");
            let hold = if signals.is_empty() {
                "stall"
            } else {
                "stall_ten"
            };
            cmd.env(FAILPOINT_VAR, hold).env(PIDFILE_VAR, &pidfile);
            let _stray = Stray(pidfile);
            let mut s = Session::spawn(cmd);
            s.wait_screen(RUNNING);
            s.send(typed);
            s.wait_taken();
            if let [first, rest @ ..] = signals {
                s.signal(*first);
                s.wait_screen(STOPPING);
                for sig in rest {
                    s.signal(*sig);
                }
            }
            s.hang_up();
            if !signals.is_empty() {
                s.signal_until_exit(libc::SIGHUP);
            }
            s.expect_exit(130);
            let (scan, _) = recorded(&sandbox.path("work/niffler.db"));
            assert_eq!(scan.status, ScanStatus::Interrupted, "{scan:?}");
        },
    );
}

fn wait_prompt(s: &Session, prompt: &str, n: usize) {
    s.wait(&format!("prompt {n}"), |s| {
        s.text().matches(prompt).count() >= n
    });
}

#[test]
fn the_prompt_survives_ctrl_c_runs_a_paste_on_enter_and_keeps_a_private_history() {
    if !pty::available() {
        return;
    }
    let sandbox = Sandbox::new(&[]);
    let mut s = Session::spawn(sandbox.niffler(["shell"]));
    wait_prompt(&s, "niffler> ", 1);
    assert!(s.is_raw(), "{}", s.dump());
    s.send("half a line\x03");
    wait_prompt(&s, "niffler> ", 2);
    // A terminal marks a paste only when asked to.
    assert!(s.raw().contains(PASTE_ON), "{}", s.dump());
    s.send("\x1b[200~version\rlpwd\x1b[201~");
    s.wait_text("lpwd");
    let version = "nfs version: auto";
    assert!(
        !s.text().contains(version),
        "ran before Enter: {}",
        s.dump()
    );
    s.send("\r");
    s.wait_text(&sandbox.arg("work"));
    s.send("quit\r");
    s.expect_exit(0);
    assert_eq!(s.text().matches(version).count(), 1, "{}", s.dump());
    assert!(s.is_restored(), "{}", s.dump());
    let history = sandbox.path("home/.niffler_history");
    let lines = std::fs::read_to_string(&history).unwrap();
    assert!(lines.ends_with("\nversion\\nlpwd\nquit\n"), "{lines:?}");
    assert!(!lines.contains("half"), "{lines:?}");
    assert_eq!(mode_of(&history), 0o600);
}

#[test]
fn ctrl_c_stops_a_hung_command_and_keeps_the_shell() {
    if !pty::available() {
        return;
    }
    let (sandbox, proxy) = (Sandbox::new(&[]), SilentProxy::start());
    let mut s = Session::spawn(sandbox.niffler(proxy.args()));
    let prompt = "niffler 10.0.0.1> ";
    wait_prompt(&s, prompt, 1);
    s.send("exports\r");
    let _held = proxy.accept(|| s.dump());
    s.send("\x03");
    wait_prompt(&s, prompt, 2);
    let text = s.text();
    let stopping = text.find("stopping (press ^C again to abort)");
    let interrupted = text.find("\ninterrupted");
    assert!(stopping.is_some() && stopping < interrupted, "{}", s.dump());
    s.send("version\r");
    s.wait_text("nfs version: auto");
    s.send("quit\r");
    s.expect_exit(0);
    assert!(s.is_restored(), "{}", s.dump());
}

#[test]
fn a_signal_at_the_prompt_ends_the_shell_and_restores_the_terminal() {
    if !pty::available() {
        return;
    }
    let sandbox = Sandbox::new(&[]);
    let ended = |s: &mut Session| {
        s.expect_exit(130);
        let raw = s.raw();
        assert!(raw.rfind(PASTE_ON) < raw.rfind(PASTE_OFF), "{}", s.dump());
        assert!(s.is_restored(), "{}", s.dump());
        s.text().contains("niffler: forced exit")
    };
    let mut s = Session::spawn(sandbox.niffler(["shell"]));
    wait_prompt(&s, "niffler> ", 1);
    s.signal(libc::SIGTERM);
    assert!(!ended(&mut s), "{}", s.dump());

    // A completion that waits for a hung server holds up the end while the prompt is still open.
    sandbox.write(
        "work/slow.toml",
        b"[shell]\ncompletion_timeout_ms = 10000\n",
    );
    let proxy = SilentProxy::start();
    let mut args = proxy.args();
    args.extend(["--config", "slow.toml"].map(str::to_owned));
    let mut s = Session::spawn(sandbox.niffler(args));
    wait_prompt(&s, "niffler 10.0.0.1> ", 1);
    s.send("mount /\t");
    let _held = proxy.accept(|| s.dump());
    assert!(s.is_raw(), "{}", s.dump());
    s.signal_until_exit(libc::SIGTERM);
    assert!(ended(&mut s), "{}", s.dump());
}
