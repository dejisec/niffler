use std::io::Write;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::Stdio;

use crate::support::{Proc, Run, Sandbox, each, wait_for};

/// A SOCKS proxy that accepts and never answers, a stand-in for a server that hangs.
pub struct SilentProxy(TcpListener);

impl SilentProxy {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("non-blocking");
        Self(listener)
    }

    /// Arguments of a shell on a host behind it.
    pub fn args(&self) -> Vec<String> {
        let proxy = self.0.local_addr().expect("an address").to_string();
        [
            "shell",
            "-t",
            "10.0.0.1",
            "--connect-timeout",
            "600",
            "--proxy",
            &proxy,
        ]
        .map(str::to_owned)
        .to_vec()
    }

    /// Waits until a command hangs on the proxy; it does for as long as the result lives.
    pub fn accept(&self, seen: impl Fn() -> String) -> TcpStream {
        let accepted = || self.0.accept().ok().map(|(conn, _)| conn);
        wait_for("a command to reach the proxy", accepted, seen)
    }
}

fn piped(sandbox: &Sandbox, args: &[&str], script: &[u8]) -> Run {
    let (reader, mut writer) = UnixStream::pair().unwrap();
    let mut cmd = sandbox.niffler([&["shell"], args].concat());
    cmd.stdin(Stdio::from(OwnedFd::from(reader)));
    let shell = Proc::spawn(cmd);
    writer.write_all(script).unwrap();
    writer.shutdown(Shutdown::Write).unwrap();
    shell.finish()
}

#[test]
fn a_script_runs_alike_from_the_command_line_and_from_stdin() {
    let sandbox = Sandbox::new(&[]);
    // A scan's config file: its mode, scope and uid_cycle are not the shell's.
    sandbox.write(
        "work/scan.toml",
        b"mode = \"recon\"\n[scope]\nlocal_paths = [\"/tmp\"]\n[auth]\nuid = 7\nuid_cycle = true\n",
    );
    let unmounted = "cat x: nothing mounted (use `mount <export>`)\n";
    let second = format!("error: [2] {unmounted}");
    let pwd = format!("{}\n", sandbox.arg("work"));
    let version = "nfs version: auto\n";
    let both = format!("{version}{pwd}");
    for (args, script, code, stdout, stderr) in [
        ("", "version; lpwd", 0, &*both, ""),
        (
            "",
            "version\n# a comment\ncat x\nlpwd\n",
            1,
            version,
            &*second,
        ),
        ("--keep-going", "version; cat x; lpwd", 1, &both, &second),
        ("", "version; quit; lpwd", 0, version, ""),
        (
            "",
            "version\nfrob\nlpwd; chmod +1 f",
            2,
            "",
            "error: line 2: unknown command: frob (try help)\nline 3: mode must be",
        ),
        ("--config scan.toml", "whoami", 0, "uid=7 ", ""),
        ("--rpc-timeout 60", "version", 0, version, ""),
        ("-e /x", "version", 2, "", "error: "),
        ("-r no-rules", "version", 2, "", "error: "),
        (
            "-t 127.0.0.1 -e /x --proxy 127.0.0.1:1",
            "version",
            1,
            "",
            "error: ",
        ),
    ] {
        let args: Vec<&str> = args.split_whitespace().collect();
        let inline = sandbox.run([&["shell"], &args[..], &["-c", script]].concat());
        for run in [inline, piped(&sandbox, &args, script.as_bytes())] {
            let run = run.expect(code);
            let whole = stdout.ends_with('\n') || stdout.is_empty();
            let same = if whole {
                run.stdout == stdout
            } else {
                run.stdout.starts_with(stdout)
            };
            assert!(same, "{args:?} {script:?}, wanted {stdout:?}: {run}");
            let whole = stderr.ends_with('\n') || stderr.is_empty();
            let same = if whole {
                run.stderr == stderr
            } else {
                run.stderr.starts_with(stderr)
            };
            assert!(same, "{args:?} {script:?}, wanted {stderr:?}: {run}");
        }
    }
    let long = [&b"version\n#"[..], &vec![b'x'; 1 << 20]].concat();
    for (script, says) in [
        (&long[..], "larger than 1 MiB"),
        (b"version\n\xff\n", "not UTF-8"),
    ] {
        let run = piped(&sandbox, &[], script).expect_error(2, says);
        assert_eq!(run.stdout, "", "{run}");
    }
    let history = sandbox.path("home/.niffler_history");
    assert!(!history.exists(), "a script leaves no history");
}

#[test]
fn a_signal_ends_a_script_whose_server_hangs() {
    let cases = [
        ("SIGINT", libc::SIGINT),
        ("SIGTERM", libc::SIGTERM),
        ("SIGHUP", libc::SIGHUP),
        ("SIGQUIT", libc::SIGQUIT),
    ];
    each(
        &cases,
        |c| c.0.to_owned(),
        |&(_, signal)| {
            let (sandbox, proxy) = (Sandbox::new(&[]), SilentProxy::start());
            let script = ["-c", "exports; version", "--keep-going"].map(str::to_owned);
            let args = [&proxy.args()[..], &script].concat();
            let shell = Proc::spawn(sandbox.niffler(args));
            let _held = proxy.accept(|| shell.stderr());
            shell.signal(signal);
            let run = shell.finish().expect_error(130, "error: [1] exports: ");
            assert_eq!(run.stdout, "", "{run}");
            let noted = run.stderr.contains("stopping (press ^C again to abort)");
            assert_eq!(noted, signal == libc::SIGINT, "{run}");
        },
    );
}
