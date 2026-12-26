use std::collections::BTreeSet;
use std::io::Write;
use std::net::TcpListener;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;

use niffler::config::NifflerConfig;
use niffler::core::inventory::{CheckStatus, HostOutcome, MisconfigKind, MountStatus};
use niffler::core::{ServerPath, Triage};
use niffler::nfs::NfsError;
use niffler::nfs::fake::{FakeServer, Meta, Squash};
use niffler::output::NullObserver;
use niffler::pipeline::{RunStatus, prepare};
use niffler::store::testing::{finding, seed_scan};
use niffler::store::{ScanKind, ScanStatus, Scope, Store, WalkState};
use niffler::testkit::failpoint::FAILPOINT_VAR;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::project::documented_exit_codes;
use crate::support::{
    GUARD, Proc, Run, SECRET, Sandbox, block_on, closed_output, each, mode_of, printed, recorded,
    side_files, wait_for,
};

#[test]
fn a_scan_stores_every_finding_and_prints_each_as_one_safe_line() {
    let sandbox = Sandbox::new(&[
        ("evil\x1b]0;pwn\x07name.env", SECRET),
        (
            "app/two.env",
            b"DB_PASSWORD=MyS3cur3P@ss\r\nPASSWORD=\x1b[2JhunTer2hunTer2\n",
        ),
        ("plain.txt", b"nothing here\n"),
    ]);
    let log = sandbox.write("work/run.log", b"earlier run\n");
    let run = sandbox.scan(&["--log-file", "run.log"]).expect(0);

    let db = sandbox.path("work/niffler.db");
    let (scan, found) = recorded(&db);
    assert_eq!(scan.status, ScanStatus::Completed, "{run}");
    assert_eq!(printed(&run.stdout), found, "{run}");
    let data = sandbox.arg("data");
    let below_data: BTreeSet<&str> = found
        .iter()
        .map(|f| f.split_once(&*data).unwrap_or_else(|| panic!("{f}")).1)
        .collect();
    let want = [
        "/app/two.env [CredentialPatterns]",
        "/app/two.env [EnvFiles]",
        r"/evil\x1b]0;pwn\x07name.env [CredentialPatterns]",
        r"/evil\x1b]0;pwn\x07name.env [EnvFiles]",
    ];
    assert_eq!(below_data, BTreeSet::from(want), "{run}");
    let raw = |c: char| c.is_control() && c != '\n';
    assert!(!run.stdout.contains(raw), "{:?}", run.stdout);
    assert!(!run.stderr.contains(raw), "{:?}", run.stderr);

    let infos = |text: &str| text.lines().filter(|l| l.contains(" INFO ")).count();
    let logged = std::fs::read_to_string(&log).unwrap();
    assert!(logged.starts_with("earlier run\n"), "{logged}");
    assert!(infos(&logged) > 0, "{logged}");
    assert_eq!(infos(&logged), infos(&run.stderr), "{logged}\n{run}");
    for private in [&log, &db] {
        assert_eq!(mode_of(private), 0o600, "{}", private.display());
    }
    assert_eq!(side_files(&db), [""; 0], "{run}");

    for (filter, seen) in [("debug", "DEBUG "), ("niffler=loud", "ignoring RUST_LOG")] {
        let mut cmd = sandbox.niffler(["export", "-f", "csv"]);
        cmd.env("RUST_LOG", filter);
        let run = Proc::spawn(cmd).finish().expect_error(0, seen);
        assert!(run.stdout.contains("two.env"), "{run}");
    }
}

#[test]
fn every_exit_status_is_as_documented() {
    let sandbox = Sandbox::new(&[("a.env", SECRET)]);
    sandbox.scan(&[]).expect(0);
    sandbox.write("work/red.toml", b"[output]\nfail_on = \"red\"\n");
    sandbox.write("work/typo.toml", b"[scanner]\nbogus = 1\n");
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let data = sandbox.arg("data");
    let local = |db: &str, extra: &[&str]| {
        let scan = ["scan", "--plain", "-i", &data, "-d", db];
        [&scan, extra]
            .concat()
            .into_iter()
            .map(str::to_owned)
            .collect()
    };
    let of = |args: &str| args.split(' ').map(str::to_owned).collect();
    let cases: Vec<(&str, Vec<String>, i32, &str)> = vec![
        ("findings", local("1.db", &[]), 0, "Scan complete"),
        (
            "fail-on",
            local("2.db", &["--fail-on", "red"]),
            3,
            "--fail-on red",
        ),
        (
            "fail-on, nothing so bad",
            local("3.db", &["--fail-on", "black"]),
            0,
            "",
        ),
        (
            "fail-on of the file",
            local("4.db", &["-c", "red.toml"]),
            3,
            "--fail-on red",
        ),
        (
            "fail-on turned off",
            local("5.db", &["-c", "red.toml", "--fail-on", "none"]),
            0,
            "",
        ),
        (
            "no place for the database",
            local("no/x.db", &[]),
            1,
            "/no does not exist",
        ),
        (
            "no place for the log",
            local("7.db", &["--log-file", "no/x.log"]),
            2,
            "cannot open log file no/x.log",
        ),
        (
            "no place for the export",
            of("export -f csv -o no/x.csv"),
            2,
            "cannot open output file no/x.csv",
        ),
        (
            "a dashboard without a terminal",
            of(&format!("scan --display tui -i {data} -d 8.db")),
            0,
            "dashboard unavailable",
        ),
        ("no targets", of("scan"), 2, "no targets"),
        (
            "an unknown key",
            of("scan -c typo.toml"),
            2,
            "unknown field `bogus`",
        ),
        (
            "no rules",
            local("6.db", &["-r", "no"]),
            2,
            "cannot load rules",
        ),
        (
            "no such scan",
            of("export -f csv --scan 99"),
            2,
            "scan 99 not found",
        ),
        (
            "raw json",
            of("export -f json --raw"),
            2,
            "--raw applies only to -f csv",
        ),
        (
            "a rule of misconfigurations",
            of("export -f csv --table misconfigs --rule X"),
            2,
            "--rule applies only to",
        ),
        (
            "a taken port",
            of(&format!("serve --port {port}")),
            1,
            "cannot listen on",
        ),
        (
            "a remote bind",
            of("serve --port 0 --bind 0.0.0.0"),
            2,
            "--allow-remote",
        ),
        (
            "a remote bind without a token",
            of("serve --port 0 --no-auth --allow-remote"),
            2,
            "--no-auth cannot be combined with --allow-remote",
        ),
        ("a failed command", of("shell -c pwd"), 1, "nothing mounted"),
        (
            "an unknown command",
            of("shell -c frob"),
            2,
            "unknown command: frob",
        ),
    ];
    each(
        &cases,
        |c| c.0.to_owned(),
        |(_, args, code, message)| {
            let run = sandbox.run(args).expect_error(*code, message);
            assert!(!run.stderr.contains('\x1b'), "{run}");
            if *code == 2 {
                assert_eq!(run.stdout, "", "{run}");
            }
        },
    );
    let mut codes: BTreeSet<i32> = cases.iter().map(|c| c.2).collect();
    codes.insert(130);
    if let Some(documented) = documented_exit_codes() {
        assert_eq!(documented, codes);
    }
}

#[test]
fn a_generated_config_drives_a_scan_and_its_paths_start_at_the_file() {
    let sandbox = Sandbox::new(&[("a.env", SECRET)]);
    let data = sandbox.arg("data");
    let generated = sandbox.run([
        "scan",
        "--print-config",
        "-i",
        &data,
        "-d",
        "of-template.db",
        "--fail-on",
        "red",
    ]);
    let template = generated.expect(0).stdout;
    sandbox.write("conf/generated.toml", template.as_bytes());
    sandbox.write(
        "conf/relative.toml",
        b"[scope]\nlocal_paths = [\"../data\"]\n[output]\ndb_path = \"beside.db\"\n",
    );
    sandbox.write(
        "conf/default.toml",
        b"[scope]\nlocal_paths = [\"../data\"]\n",
    );
    for (config, code, db) in [
        ("generated", 3, "work/of-template.db"),
        ("relative", 0, "conf/beside.db"),
        ("default", 0, "work/niffler.db"),
    ] {
        let file = format!("../conf/{config}.toml");
        assert!(!sandbox.path(db).exists(), "{config}");
        let run = sandbox.run(["scan", "--plain", "-c", &file]).expect(code);
        let (_, found) = recorded(&sandbox.path(db));
        assert_eq!(found.len(), 2, "{config}: {run}");
        assert_eq!(printed(&run.stdout), found, "{config}: {run}");
    }

    // Refused before any packet, so the target given beside the file is the one that counts.
    let args = "scan --plain -c ../conf/generated.toml -t 127.0.0.1 -x 127.0.0.1 -d none.db";
    let run = sandbox.run(args.split(' '));
    run.expect_error(2, "all targets were excluded");
}

#[test]
fn a_local_tree_deeper_than_the_open_file_limit_is_walked_to_the_bottom() {
    let deep = format!("{}a.env", "d/".repeat(100));
    let sandbox = Sandbox::new(&[(&deep, SECRET)]);
    let mut sh = sandbox.command("/bin/sh");
    sh.args(["-c", r#"ulimit -n 64 && exec "$0" "$@""#])
        .arg(env!("CARGO_BIN_EXE_niffler"))
        .args(["scan", "--max-depth", "200", "-i", &sandbox.arg("data")]);
    let run = Proc::spawn(sh).finish().expect(0);
    assert!(run.stdout.contains(&deep), "{run}");
}

/// Needs two processes: SQLite counts locks per process, which hides a lost one.
#[test]
fn a_scan_that_ends_leaves_the_wal_to_other_processes() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let sandbox = Sandbox::new(&[("a.env", SECRET)]);
    let cases = [
        ("scan", 0o600),
        ("scan", 0o644),
        ("serve", 0o600),
        ("serve", 0o644),
    ];
    let name = |(held_by, mode): &(&str, u32)| format!("{held_by} {mode:o}");
    each(&cases, name, |&(held_by, mode)| {
        let name = format!("{held_by}-{mode:o}.db");
        sandbox.scan(&["-d", &name]).expect(0);
        let db = sandbox.path(&format!("work/{name}"));
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(mode)).unwrap();
        let wal = || std::fs::metadata(format!("{}-wal", db.display())).map(|m| m.ino());
        block_on(async {
            let held = match held_by {
                "scan" => Store::open_rw(&db).await,
                _ => Store::open_existing(&db).await,
            }
            .unwrap();
            let before = wal().expect("a WAL while the store is open");
            sandbox.scan(&["-d", &name]).expect(0);
            assert_eq!(wal().ok(), Some(before), "the WAL was replaced");
            let late = finding("late-host", "/e", "late.env", "Late", Triage::Red);
            seed_scan(&held, ScanKind::Scan, &[late]).await.unwrap();
            let export = sandbox.run(["export", "-f", "csv", "-d", &name]).expect(0);
            assert!(export.stdout.contains("late.env"), "{export}");
            held.close().await;
        });
        assert_eq!(side_files(&db), [""; 0]);
    });
}

/// Enough work for a minute with one task: the scan is always stopped in the middle.
fn endless(sandbox: &Sandbox) -> Proc {
    const FILES: usize = 500;
    const SIZE: usize = 4 << 20;
    let mut text = SECRET.to_vec();
    while text.len() < SIZE {
        text.extend_from_slice(b"lorem ipsum dolor sit amet, consectetur 12345\n");
    }
    let first = sandbox.write("data/first.env", &text);
    for i in 1..FILES {
        std::fs::hard_link(&first, sandbox.path(&format!("data/{i}.env"))).unwrap();
    }
    let data = sandbox.arg("data");
    let size = SIZE.to_string();
    let args = "scan --plain --scanner-tasks 1 --max-scan-size";
    let args = args.split(' ').chain([&*size, "-i", &data]);
    let scan = Proc::spawn(sandbox.niffler(args));
    scan.wait_stdout("[CredentialPatterns]");
    scan
}

fn stopped_gracefully(signal: libc::c_int, name: &str) {
    let sandbox = Sandbox::new(&[]);
    let scan = endless(&sandbox);
    scan.signal(signal);
    let run = scan.finish().expect_error(130, "Scan interrupted");
    let note = format!("{name}: stopping after in-flight work");
    assert!(run.stderr.contains(&note), "{run}");
    let (scan, found) = recorded(&sandbox.path("work/niffler.db"));
    assert_eq!(scan.status, ScanStatus::Interrupted, "{run}");
    assert!(!found.is_empty(), "{run}");
    assert_eq!(printed(&run.stdout), found, "{run}");
}

fn forced_by_the_second() {
    let sandbox = Sandbox::new(&[]);
    let mut cmd = sandbox.niffler(["scan", "--plain", "-i", &sandbox.arg("data")]);
    cmd.env(FAILPOINT_VAR, "stall_hard");
    let scan = Proc::spawn(cmd);
    scan.wait_stderr("recording into");
    scan.signal(libc::SIGTERM);
    scan.wait_stderr("SIGTERM: stopping after in-flight work");
    scan.signal(libc::SIGINT);
    scan.finish().expect_error(130, "niffler: forced exit");
}

/// While the target list is still being read from a terminal or pipe that never ends.
fn stopped_while_starting() {
    let sandbox = Sandbox::new(&[]);
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(b"192.0.2.1\n").unwrap();
    let mut cmd = sandbox.niffler(["scan", "--plain", "--fail-on", "green", "-T", "-"]);
    cmd.stdin(reader.try_clone().unwrap());
    let scan = Proc::spawn(cmd);
    let unread = || {
        let mut n: libc::c_int = 0;
        // SAFETY: FIONREAD writes one int, and the descriptor is open.
        let rc = unsafe { libc::ioctl(reader.as_raw_fd(), libc::FIONREAD, &mut n) };
        assert_eq!(rc, 0, "FIONREAD");
        n
    };
    let read = || (unread() == 0).then_some(());
    wait_for("the target list to be read", read, || scan.stderr());
    scan.signal(libc::SIGINT);
    let run = scan.finish().expect(130);
    assert!(!run.stderr.contains("Scan "), "{run}");
}

#[test]
fn a_stop_signal_ends_a_scan_with_what_it_found_and_a_second_one_at_once() {
    type Case = (&'static str, fn());
    let cases: [Case; 6] = [
        ("SIGINT", || stopped_gracefully(libc::SIGINT, "SIGINT")),
        ("SIGTERM", || stopped_gracefully(libc::SIGTERM, "SIGTERM")),
        ("SIGHUP", || stopped_gracefully(libc::SIGHUP, "SIGHUP")),
        ("SIGQUIT", || stopped_gracefully(libc::SIGQUIT, "SIGQUIT")),
        ("a second signal", forced_by_the_second),
        ("while starting", stopped_while_starting),
    ];
    each(&cases, |c| c.0.to_owned(), |c| c.1());
}

#[test]
fn a_reader_that_leaves_fails_nothing_and_loses_only_lines() {
    let files: Vec<String> = (0..5).map(|i| format!("{i}.env")).collect();
    let files: Vec<(&str, &[u8])> = files.iter().map(|f| (f.as_str(), SECRET)).collect();
    let sandbox = Sandbox::new(&files);
    let data = sandbox.arg("data");
    let run = |args: &[&str], out: Option<OwnedFd>, err: Option<OwnedFd>| -> Run {
        let run = Proc::spawn_with(sandbox.niffler(args), out, err)
            .finish()
            .expect(0);
        assert!(!run.stderr.contains("panic"), "{run}");
        run
    };
    for (db, out, err) in [
        ("out.db", Some(closed_output()), None),
        ("err.db", None, Some(closed_output())),
        ("both.db", Some(closed_output()), Some(closed_output())),
    ] {
        let (out_open, err_open) = (out.is_none(), err.is_none());
        let run = run(&["scan", "-v", "--plain", "-i", &data, "-d", db], out, err);
        let (scan, found) = recorded(&sandbox.path(&format!("work/{db}")));
        assert_eq!(scan.status, ScanStatus::Completed, "{run}");
        assert_eq!(found.len(), 10, "{run}");
        if out_open {
            assert_eq!(printed(&run.stdout), found, "{run}");
        } else if err_open {
            assert!(run.stderr.contains("10 not printed"), "{run}");
        }
    }
    run(&["scan", "--print-config"], Some(closed_output()), None);
    let run = run(
        &["export", "--db", "err.db", "-f", "jsonl"],
        Some(closed_output()),
        None,
    );
    assert_eq!(run.stderr, "", "{run}");
}

/// The only place where discovery, walk, scan and database meet over NFS: the server is the
/// in-process fake, so the scan runs through the library and the binary reads its database.
#[test]
fn an_nfs_server_is_scanned_from_discovery_to_the_exported_findings() {
    const HOST: &str = "192.0.2.1";
    let sandbox = Sandbox::new(&[]);
    let db = sandbox.path("work/niffler.db");
    let fake = FakeServer::new();
    let open = fake.host(HOST).export("/srv");
    open.squash(Squash::None)
        .file("/app/.env", SECRET, Meta::file(0o600).owner(1000, 1000))
        .dir("/private", Meta::dir(0o700))
        .file("/app/plain.txt", b"nothing here\n", Meta::file(0o644))
        .raw_file("/", b"\xff\x1b[2J.env", SECRET, Meta::file(0o644));
    let denied = NfsError::MountRefused("access denied".into());
    fake.host(HOST).export("/secret").mount_error(denied);

    let mut config = NifflerConfig::default();
    config.scope.targets = vec![HOST.into()];
    config.output.db_path.clone_from(&db);
    let report = block_on(async {
        let prepared = prepare(config).await.expect("prepare");
        let prepared = prepared.with_connectors(fake.factory());
        let scan =
            niffler::pipeline::run(prepared, CancellationToken::new(), Arc::new(NullObserver));
        tokio::time::timeout(GUARD, scan)
            .await
            .expect("the scan hung")
    });
    assert_eq!(report.status, RunStatus::Completed, "{report:?}");
    assert!(report.stats.files_accounted(), "{report:?}");

    let (scan, found) = recorded(&db);
    assert_eq!(scan.status, ScanStatus::Completed);
    let want = [
        "192.0.2.1:/srv/\\xff\\x1b[2J.env [CredentialPatterns]",
        "192.0.2.1:/srv/\\xff\\x1b[2J.env [EnvFiles]",
        "192.0.2.1:/srv/app/.env [CredentialPatterns]",
        "192.0.2.1:/srv/app/.env [EnvFiles]",
    ];
    assert_eq!(found, want);
    assert_eq!(scan.finding_count, 4, "{scan:?}");
    assert_eq!(scan.totals.files_read, 3, "{scan:?}");

    let (hosts, exports) = block_on(async {
        let store = Store::open_ro(&db).await.unwrap();
        let scope = Scope::Scan(scan.id);
        let hosts = store.host_records(scope).await.unwrap();
        let exports = store.host_topology(scope, HOST, 10).await.unwrap();
        store.close().await;
        (hosts, exports)
    });
    let [(_, host)] = &hosts[..] else {
        panic!("not one host: {hosts:?}");
    };
    assert_eq!(&*host.host, HOST);
    assert_eq!(host.outcome, HostOutcome::Exports { count: 2 });
    let exports: Vec<_> = exports
        .iter()
        .map(|e| {
            let mount = e.export.discovery.as_ref().map(|d| &d.mount);
            let denied = matches!(mount, Some(MountStatus::Denied { .. }));
            let walk = e.export.walk.as_ref().map(|w| w.0);
            (e.export.export.as_str(), denied, walk, e.finding_count)
        })
        .collect();
    let want = [
        ("/secret", true, Some(WalkState::NotWalked), 0),
        ("/srv", false, Some(WalkState::Complete), 4),
    ];
    assert_eq!(exports, want);

    let export = |extra: &[&str]| -> Vec<Value> {
        let run = sandbox
            .run([&["export", "-f", "json"], extra].concat())
            .expect(0);
        serde_json::from_str(&run.stdout).unwrap_or_else(|e| panic!("{e}: {run}"))
    };
    let field = |row: &Value, key: &str| row[key].as_str().unwrap_or_default().to_owned();
    let mut rows: Vec<String> = export(&["--host", HOST])
        .iter()
        .map(|r| {
            format!(
                "{}:{} [{}]",
                field(r, "host"),
                field(r, "path"),
                field(r, "rule")
            )
        })
        .collect();
    rows.sort();
    assert_eq!(rows, found);
    let checks = export(&["--table", "misconfigs", "-b", "red"]);
    let [check] = &checks[..] else {
        panic!("not one misconfiguration: {checks:?}");
    };
    assert_eq!(
        field(check, "export"),
        ServerPath::from_raw_str("/srv").as_str()
    );
    assert_eq!(field(check, "kind"), MisconfigKind::NoRootSquash.as_str());
    assert_eq!(field(check, "status"), CheckStatus::Confirmed.as_str());
}
