use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::shell::exec::{Exec, GRACE, drive};
use crate::shell::line_reader::scripted::{self, Step};
use crate::shell::out::{Out, Text};
use crate::shell::repl::run_with;
use crate::shell::script::{parse_script, run_script};
use crate::shell::testing::{HOST, interrupted, mounted, ops, run, session, until};
use crate::shell::{ShellControl, ShellError, ShellExit, outcome};
use crate::store::ScanOutcome;

const STOPPING: &str = "^C \u{2014} stopping (press ^C again to abort)\n";
const NOT_MOUNTED: &str = "nothing mounted (use `mount <export>`)";

fn server() -> FakeServer {
    let fake = FakeServer::new();
    fake.host(HOST)
        .export("/e")
        .squash(Squash::None)
        .dir("/sub", Meta::dir(0o755))
        .file("/sub/a.env", b"x", Meta::file(0o644))
        .file("/sub/my notes", b"y", Meta::file(0o644))
        .file("/f", b"body\n", Meta::file(0o644));
    fake
}

#[tokio::test]
async fn a_script_runs_only_if_all_of_it_parses_and_stops_at_the_first_failure() {
    let e = parse_script("mkdir x\nfrob\n\nuid +1; ls; bogus\x1b").err();
    let e = e.unwrap();
    assert!(e.is_usage());
    assert_eq!(
        e.to_string(),
        "line 2: unknown command: frob (try help)\n\
         line 4: uid must be a plain number, got +1; usage: uid <n> | uid auto [on|off]\n\
         line 4: unknown command: bogus\\x1b (try help)"
    );
    let e = parse_script("mkdir x\ncat 'y").err().unwrap();
    assert!(e.is_usage());
    assert_eq!(e.to_string(), "unterminated ' quote starting at column 5");

    let cases = [
        (
            "stops",
            "mount /e; cat f\ncat no; mkdir new",
            false,
            ShellExit::CommandsFailed,
            "mounted /e (NFSv3)\nbody\n",
            "error: [3] cat no: lookup /no: not found\n",
            false,
        ),
        (
            "quits",
            "version; quit; mount /e; mkdir new",
            true,
            ShellExit::Ok,
            "nfs version: auto\n",
            "",
            false,
        ),
        (
            "failed before quitting",
            "ls; mount /e; mkdir new; quit",
            true,
            ShellExit::CommandsFailed,
            "mounted /e (NFSv3)\ncreated directory new\n",
            "error: [1] ls: nothing mounted (use `mount <export>`)\n",
            true,
        ),
    ];
    for (case, src, keep_going, exit, out, err, made) in cases {
        let fake = server();
        let mut s = session(&fake, 0);
        run(&mut s, "open 10.0.0.1").await.unwrap();
        let sink = Out::buffer();
        let ctl = &mut ShellControl::detached().0;
        let stmts = parse_script(src).unwrap();
        let got = run_script(&mut s, stmts, &sink, ctl, keep_going).await;
        let (stdout, stderr, _) = sink.take();
        assert_eq!((got, &*stdout, &*stderr), (exit, out, err), "{case}");
        assert_eq!(fake.exists(HOST, "/e", b"/new"), made, "{case}");
    }

    let fake = server();
    let mut s = mounted(&fake, 0).await;
    let pipe = Out::closed_stdout();
    pipe.line(Text::Raw("into a closed pipe"));
    pipe.flush(Duration::from_secs(60));
    let stmts = parse_script("version; mkdir new").unwrap();
    let ctl = &mut ShellControl::detached().0;
    let exit = run_script(&mut s, stmts, &pipe, ctl, true).await;
    assert_eq!(exit, ShellExit::CommandsFailed);
    let closed = "error: [1] version: standard output is closed\n";
    assert_eq!(pipe.take().1, closed);
    assert!(!fake.exists(HOST, "/e", b"/new"), "went on without a pipe");
}

#[tokio::test(start_paused = true)]
async fn an_interrupt_or_terminate_ends_a_script() {
    #[derive(Clone, Copy, PartialEq)]
    enum When {
        BeforeIt,
        BetweenStatements,
        InTheHungOne,
    }
    let named = "error: [1] cat f: interrupted\n";
    for (case, when, terminate, exit, out, err) in [
        (
            "an old ^C",
            When::BeforeIt,
            false,
            ShellExit::Ok,
            "body\nnfs version: auto (mounted v3)\n",
            String::new(),
        ),
        (
            "^C between statements",
            When::BetweenStatements,
            false,
            ShellExit::Interrupted,
            "",
            String::new(),
        ),
        (
            "^C in a statement",
            When::InTheHungOne,
            false,
            ShellExit::Interrupted,
            "",
            format!("{STOPPING}{named}"),
        ),
        (
            "terminate first",
            When::BeforeIt,
            true,
            ShellExit::Interrupted,
            "",
            String::new(),
        ),
        (
            "terminate in a statement",
            When::InTheHungOne,
            true,
            ShellExit::Interrupted,
            "",
            named.into(),
        ),
    ] {
        let fake = server();
        let mut s = mounted(&fake, 0).await;
        let (mut ctl, interrupts) = ShellControl::detached();
        let stop = ctl.terminate.clone();
        let signal = |at: Instant| {
            if terminate {
                stop.cancel();
            } else {
                interrupts.send(at).unwrap();
            }
        };
        let now = Instant::now();
        match when {
            When::BeforeIt => signal(now.checked_sub(Duration::from_secs(1)).unwrap()),
            When::BetweenStatements => signal(now + Duration::from_secs(3600)),
            When::InTheHungOne => {
                fake.fault(Fault::on(FaultOp::Read).action(FaultAction::Hang));
            }
        }
        let sink = Out::buffer();
        let stmts = parse_script("cat f; version").unwrap();
        // Going on after a failure must not mean going on after a stop.
        let script = run_script(&mut s, stmts, &sink, &mut ctl, true);
        let later = async {
            if when == When::InTheHungOne {
                until(case, || ops(&fake, FaultOp::Read) == 1).await;
                signal(Instant::now());
            }
        };
        let (got, ()) = tokio::join!(script, later);
        let (stdout, stderr, _) = sink.take();
        assert_eq!((got, &*stdout, &*stderr), (exit, out, &*err), "{case}");
    }
}

#[tokio::test]
async fn a_session_runs_line_by_line_until_it_ends() {
    let not_mounted = format!("error: {NOT_MOUNTED}\n");
    let cases = [
        (
            "quit",
            vec![
                Step::Line("version; open 10.0.0.1"),
                Step::Line("mount /e; cd sub"),
                Step::Line("quit; version"),
            ],
            Ok(ShellExit::Ok),
            "nfs version: auto\nhost 10.0.0.1 (10.0.0.1)\nmounted /e (NFSv3)\n/sub\n",
            String::new(),
            vec![
                "niffler> ",
                "niffler 10.0.0.1> ",
                "niffler 10.0.0.1:/e /sub> ",
            ],
        ),
        (
            "a failure costs the rest of its line, end of input ends the session",
            vec![
                Step::Line("cat x; lpwd"),
                Step::Line("frob; lpwd"),
                Step::Line("lpwd; ls 'x"),
                Step::Interrupt,
                Step::Line(""),
                Step::Line("version"),
            ],
            Ok(ShellExit::Ok),
            "nfs version: auto\n",
            format!(
                "{not_mounted}error: unknown command: frob (try help)\n\
                 error: unterminated ' quote starting at column 10\n"
            ),
            vec!["niffler> "; 7],
        ),
        (
            "the terminal is gone",
            vec![Step::Fail, Step::Line("version")],
            Err("tty gone"),
            "",
            String::new(),
            vec!["niffler> "],
        ),
        (
            "the editor panics",
            vec![Step::Line("version"), Step::Panic],
            Err("line reader panicked: scripted panic"),
            "nfs version: auto\n",
            String::new(),
            vec!["niffler> "; 2],
        ),
    ];
    for (case, steps, want, out, err, prompts) in cases {
        let mut s = session(&server(), 0);
        let (reader, seen) = scripted::reader(steps, None).unwrap();
        let sink = Out::buffer();
        let ctl = &mut ShellControl::detached().0;
        let end = run_with(&mut s, &sink, ctl, reader).await;
        // A session that broke off must not look like a complete scan in the database.
        let failed = matches!(outcome(&end), ScanOutcome::Failed(_));
        assert_eq!(failed, want.is_err(), "{case}");
        let end = match &end {
            Ok(exit) => Ok(*exit),
            Err(ShellError::Terminal(m)) => Err(m.as_str()),
            Err(e) => panic!("{case}: {e}"),
        };
        assert_eq!(end, want, "{case}");
        let (stdout, stderr, _) = sink.take();
        assert_eq!((&*stdout, &*stderr), (out, &*err), "{case}");
        assert_eq!(seen.prompts(), prompts, "{case}");
    }

    let mut s = mounted(&server(), 0).await;
    let local = tempfile::tempdir().unwrap();
    std::fs::create_dir(local.path().join("keys")).unwrap();
    std::os::unix::fs::symlink("keys", local.path().join("kept")).unwrap();
    std::fs::write(local.path().join("key.pem"), b"").unwrap();
    s.set_local_dir(local.path().to_owned());
    let tabs = ["cat sub/", "mount /", "put k", "lcd k"].map(Step::Complete);
    let (reader, seen) = scripted::reader(tabs.into(), None).unwrap();
    let ctl = &mut ShellControl::detached().0;
    let end = run_with(&mut s, &Out::buffer(), ctl, reader).await;
    assert_eq!(end.unwrap(), ShellExit::Ok);
    assert_eq!(
        seen.completions(),
        [
            &["sub/a.env ", "'sub/my notes' "][..],
            &["/e "],
            &["kept/", "key.pem ", "keys/"],
            &["kept/", "keys/"],
        ],
        "answered while the prompt is up"
    );
}

#[tokio::test]
async fn history_is_private_and_its_problems_are_only_warnings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history");
    std::fs::write(&path, "#V2\nold\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let typed = ["version", " version # secret", "version; frob"].map(Step::Line);
    let steps = typed.into_iter().chain([Step::Block]).collect();
    let (reader, seen) = scripted::reader(steps, Some(path.clone())).unwrap();
    let mut s = session(&FakeServer::new(), 0);
    let ctl = &mut ShellControl::detached().0;
    let stop = ctl.terminate.clone();
    let look = async {
        until("the last prompt", || seen.prompts().len() == 4).await;
        let text = std::fs::read_to_string(&path).unwrap();
        stop.cancel();
        text
    };
    let sink = Out::buffer();
    let (end, text) = tokio::join!(run_with(&mut s, &sink, ctl, reader), look);
    assert_eq!(end.unwrap(), ShellExit::Interrupted, "terminated");
    assert_eq!(text, "#V2\nold\nversion\nversion; frob\n", "kept at once");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let garbage = dir.path().join("garbage");
    std::fs::write(&garbage, b"#V2\n\xff\xfe\n").unwrap();
    for (case, path, want) in [
        (
            "a directory",
            dir.path().to_owned(),
            &[
                "cannot load history from ",
                "cannot append to history file ",
            ][..],
        ),
        (
            "not text",
            garbage,
            &[
                "cannot load history from ",
                "cannot append to history file ",
            ],
        ),
    ] {
        let steps = vec![Step::Line("version"), Step::Line("version")];
        let (reader, _) = scripted::reader(steps, Some(path)).unwrap();
        let sink = Out::buffer();
        let ctl = &mut ShellControl::detached().0;
        let end = run_with(&mut s, &sink, ctl, reader).await;
        assert_eq!(end.unwrap(), ShellExit::Ok, "{case}");
        let (out, err, _) = sink.take();
        assert_eq!(out, "nfs version: auto\n".repeat(2), "{case}");
        let warned: Vec<&str> = err.lines().collect();
        assert_eq!(warned.len(), want.len(), "{case}: {err}");
        for (got, want) in warned.iter().zip(want) {
            assert!(
                got.starts_with(&format!("warning: {want}")),
                "{case}: {got}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_interrupt_cancels_and_the_second_or_the_grace_time_drops() {
    struct Case {
        name: &'static str,
        /// Seconds after the command was asked for.
        presses: &'static [i64],
        terminate: bool,
        /// How long the command runs, and goes on after a cancel.
        runs: Duration,
        lingers: Duration,
        finishes: bool,
        cancelled: bool,
        after: Duration,
    }
    let day = Duration::from_secs(86_400);
    let quiet = Case {
        name: "nobody interrupts",
        presses: &[],
        terminate: false,
        runs: 30 * day,
        lingers: day,
        finishes: true,
        cancelled: false,
        after: 30 * day,
    };
    let stopped = |name, presses| Case {
        name,
        presses,
        finishes: false,
        cancelled: true,
        after: GRACE,
        ..quiet
    };
    let cases = [
        Case {
            name: "a press from before the command",
            presses: &[-1],
            ..quiet
        },
        Case {
            lingers: GRACE / 2,
            finishes: true,
            after: GRACE / 2,
            ..stopped("stops when asked", &[0])
        },
        stopped("does not stop", &[1]),
        Case {
            after: Duration::ZERO,
            ..stopped("a second press", &[1, 2])
        },
        Case {
            terminate: true,
            ..stopped("terminate", &[])
        },
        quiet,
    ];
    for c in cases {
        let (mut ctl, interrupts) = ShellControl::detached();
        let since = Instant::now() + Duration::from_secs(10);
        for s in c.presses {
            let at = since + Duration::from_secs(10) - Duration::from_secs((10 - s) as u64);
            interrupts.send(at).unwrap();
        }
        if c.terminate {
            ctl.terminate.cancel();
        }
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let command = async move {
            tokio::select! {
                () = token.cancelled() => tokio::time::sleep(c.lingers).await,
                () = tokio::time::sleep(c.runs) => {}
            }
        };
        let out = Out::buffer();
        let started = tokio::time::Instant::now();
        let done = drive(command, &cancel, &mut ctl, &out, since).await;
        assert_eq!(done.is_some(), c.finishes, "{}", c.name);
        assert_eq!(cancel.is_cancelled(), c.cancelled, "{}", c.name);
        assert_eq!(started.elapsed(), c.after, "{}", c.name);
        let note = if c.cancelled && !c.terminate {
            STOPPING
        } else {
            ""
        };
        assert_eq!(out.take().1, note, "{}", c.name);
    }
}

#[tokio::test(start_paused = true)]
async fn a_command_that_hangs_is_stopped_and_the_shell_goes_on() {
    let hang = |op| Fault::on(op).action(FaultAction::Hang);
    for (line, op) in [
        ("cat f", FaultOp::Read),
        ("ls", FaultOp::ReadDir),
        ("get f", FaultOp::Read),
        ("df", FaultOp::Fsstat),
        ("exports", FaultOp::ExportList),
        ("mount /e", FaultOp::Mount),
        ("uid 7", FaultOp::Getattr),
        ("rm f", FaultOp::Remove),
        ("find .", FaultOp::ReadDir),
        ("harvest", FaultOp::ReadDir),
    ] {
        let fake = server();
        let mut s = mounted(&fake, 0).await;
        let local = tempfile::tempdir().unwrap();
        s.set_local_dir(local.path().to_owned());
        let before = ops(&fake, op);
        fake.fault(hang(op).times(1));
        let out = Out::buffer();
        let got = || ops(&fake, op) > before;
        let end = interrupted(&mut s, line, &out, 1, got).await;
        assert!(
            matches!(end, Exec::Done(Err(ShellError::Cancelled))),
            "{line}"
        );
        assert_eq!(out.take().1, STOPPING, "{line}");
        assert_eq!(run(&mut s, "cat f").await.unwrap(), "body", "{line}");
        assert_eq!(
            fake.stats().ops_after_cancel,
            0,
            "{line}: connection reused"
        );
        assert_eq!(s.identity().uid, 0, "{line}");
    }

    for (line, op, tries, secs, want) in [
        ("cat f", FaultOp::Read, 2, 240, "read timed out after 120 s"),
        (
            "ls",
            FaultOp::ReadDir,
            2,
            600,
            "list /: directory listing timed out after 300s",
        ),
        (
            "exports",
            FaultOp::ExportList,
            1,
            70,
            "exports timed out after 70 s",
        ),
        (
            "rm f",
            FaultOp::Remove,
            1,
            120,
            "rm /f: rm timed out after 120s (connection lost: the operation may or may not have been applied)",
        ),
    ] {
        let fake = server();
        let mut s = mounted(&fake, 0).await;
        fake.fault(hang(op));
        let before = ops(&fake, op);
        let started = tokio::time::Instant::now();
        let e = run(&mut s, line).await.unwrap_err().to_string();
        assert_eq!((started.elapsed().as_secs(), &*e), (secs, want), "{line}");
        let sent = ops(&fake, op) - before;
        assert_eq!(sent, tries, "{line}");
        fake.clear_faults();
        assert_eq!(run(&mut s, "cat f").await.unwrap(), "body", "{line}");
        assert_eq!(fake.stats().ops_after_poison, 0, "{line}");
    }

    let fake = server();
    fake.host(HOST)
        .export("/e")
        .file("/huge", &vec![b'x'; 2 << 20], Meta::file(0o644));
    let mut s = mounted(&fake, 0).await;
    let (stalled, gate) = Out::stalled();
    let reading = || ops(&fake, FaultOp::Read) == 2;
    let end = interrupted(&mut s, "cat -m 0 huge", &stalled, 1, reading).await;
    assert!(matches!(end, Exec::Done(Err(ShellError::Cancelled))));
    assert_eq!(ops(&fake, FaultOp::Read), 2, "read on without a reader");
    gate.open();
    stalled.writable(&CancellationToken::new()).await.unwrap();
}
