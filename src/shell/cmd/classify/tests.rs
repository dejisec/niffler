use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::config::NifflerConfig;
use crate::core::{MountStatus, ServerPath};
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::nfs::{NfsVersion, NodeKind};
use crate::pipeline;
use crate::scanner::keys::tests::UNENCRYPTED_ED25519_KEY;
use crate::shell::cmd::{Cx, dispatch};
use crate::shell::out::Out;
use crate::shell::script::{parse_script, run_script};
use crate::shell::testing::{
    DOTENV, HOST, config, cx, dialogue, exec, freeze, mounted, mounted_with, ops, parse_line, run,
    say, until,
};
use crate::shell::{ShellControl, ShellExit, outcome};
use crate::store::{
    FindingQuery, PageRequest, ScanKind, ScanOutcome, ScanRecord, ScanStatus, Scope, Store,
    WalkState,
};

const SECRET: &[u8] = b"aws_secret_access_key = wJalrXUtnFEMIK7MDENGbPxRfiCYzQ3sJk8LmN2p\n";

/// A home-like tree with something for every kind of rule.
fn tree() -> FakeServer {
    let mut big = SECRET.to_vec();
    big.resize(5 << 20, b'.');
    let file = Meta::file(0o644);
    let fake = FakeServer::new();
    fake.host(HOST)
        .export("/e")
        .squash(Squash::None)
        .file("/app/.env", DOTENV, file)
        .file("/app/plain.txt", b"nothing here\n", file)
        .file("/app/big.log", &big, file)
        .file("/app/.git/config", b"[core]\n", file)
        .file("/app/node_modules/pkg/.env", DOTENV, file)
        .file(
            "/home/k/.ssh/id_ed25519",
            UNENCRYPTED_ED25519_KEY.as_bytes(),
            file.owner(1000, 1000),
        )
        .file(
            "/home/u/.ssh/id_rsa",
            b"not shown\n",
            Meta::file(0o600).owner(5, 5),
        )
        .dir("/priv", Meta::dir(0o700).owner(5, 5))
        .file("/priv/.env", DOTENV, file.owner(5, 5));
    fake
}

fn recording(db: &Path) -> NifflerConfig {
    let mut c = config(1000);
    c.output.db_path = db.to_owned();
    c
}

/// How many findings in files below `dir` were printed.
fn shown(out: &str, dir: &str) -> u64 {
    let below = format!("  {dir}");
    out.lines().filter(|l| l.contains(&below)).count() as u64
}

async fn only_scan(db: &Path) -> (Store, ScanRecord) {
    let store = Store::open_ro(db).await.unwrap();
    let mut scans = store.scans(None).await.unwrap();
    assert_eq!(scans.len(), 1);
    (store, scans.remove(0))
}

type Row = (String, String, String, String, String, Option<String>);

/// (export, path, rule, triage, matched pattern, evidence) of every finding in `db`.
async fn recorded(db: &Path) -> BTreeSet<Row> {
    let (store, scan) = only_scan(db).await;
    assert_eq!(scan.status, ScanStatus::Completed);
    let page = PageRequest {
        page: 1,
        per_page: 1000,
    };
    let found = store.find_page(&FindingQuery::default(), page).await;
    let rows = found.unwrap().rows;
    assert_eq!(rows.len() as u64, scan.finding_count);
    let row = |f: crate::core::Finding| {
        (
            f.file.export.to_string(),
            f.file.path.to_string(),
            f.rule,
            f.triage.label().to_owned(),
            f.matched_pattern,
            f.evidence.map(|e| e.context),
        )
    };
    rows.into_iter().map(|r| row(r.finding)).collect()
}

#[tokio::test]
async fn a_recorded_scan_holds_what_the_pipeline_would_find() {
    let fake = tree();
    fake.host(HOST)
        .export("/e")
        .file(
            "/Backup Files/passwords.kdbx",
            b"\x03\xd9\xa2\x9a",
            Meta::file(0o644),
        )
        .alias_dir("/app/again", "/app");
    let work = tempfile::tempdir().unwrap();
    let cfg = |db: &Path| {
        let mut c = recording(db);
        c.auth.uid_cycle = true;
        c.shell.auto_cycle = true;
        c.scope.targets = vec![HOST.into()];
        c
    };

    let piped = work.path().join("pipeline.db");
    let export = pipeline::ExportMsg::new(HOST, ServerPath::from_raw_str("/e"), NfsVersion::V3);
    let p = pipeline::prepare(cfg(&piped)).await.unwrap();
    let p = p
        .with_connectors(fake.factory())
        .with_discovered(vec![export]);
    let quiet = Arc::new(crate::output::NullObserver);
    let report = pipeline::run(p, CancellationToken::new(), quiet).await;
    assert_eq!(report.status, pipeline::RunStatus::Completed);
    let want = recorded(&piped).await;
    for path in [
        "/e/priv/.env",
        "/e/home/u/.ssh/id_rsa",
        "/e/app/big.log",
        "/e/Backup Files/passwords.kdbx",
    ] {
        assert!(want.iter().any(|f| f.1 == path), "{path}: {want:#?}");
    }

    let shelled = work.path().join("shell.db");
    let mut s = mounted_with(&fake, cfg(&shelled)).await;
    let out = run(&mut s, "scan -rv").await.unwrap();
    s.shutdown(ScanOutcome::Completed).await.unwrap();
    assert_eq!(recorded(&shelled).await, want);
    assert_eq!(shown(&out, "/"), want.len() as u64, "{out}");
    let key = "    [OpenSSH ssh-ed25519 private key, unencrypted]\n";
    assert!(out.contains(key), "{out}");
}

#[tokio::test(start_paused = true)]
async fn scan_and_find_keep_to_their_limits_and_name_what_they_missed() {
    let fake = tree();
    let file = Meta::file(0o644);
    let e = fake.host(HOST).export("/e");
    e.file("/loop/.env", DOTENV, file)
        .alias_dir("/loop/back", "/loop")
        .file("/top.txt", b"x", file)
        .symlink("/link", b"/etc/shadow", file)
        .special("/dev/fifo", NodeKind::Fifo, file);
    for i in 0..7 {
        e.dir(&format!("/closed/{i}"), Meta::dir(0o700));
    }
    for i in 0..300 {
        e.dir(&format!("/many/d{i:03}"), Meta::dir(0o755));
    }
    // One connection: a walk that held it while waiting for a read would wait for ever.
    let mut c = config(1000);
    c.nfs.max_connections_per_host = 1;
    let mut s = mounted_with(&fake, c).await;
    let read1 = "scanned 1 file(s): 1 read, 0 name-only, 0 discarded, 0 unreadable\n";
    let rest = "0 pruned by rules, 0 cycles skipped, 0 entries skipped";
    dialogue(
        &mut s,
        &[
            ("scan app/plain.txt", &format!("{read1}0 finding(s)")),
            ("scan gone", "error: lookup /gone: not found"),
            ("scan dev/fifo", "error: /dev/fifo: not a regular file"),
            ("scan priv", "error: cannot walk /priv: permission denied"),
            ("find x priv", "error: cannot walk /priv: permission denied"),
            ("find x top.txt", "error: /top.txt: not a directory"),
            (
                "scan --max-depth 0 home",
                &format!(
                    "scanned 0 file(s): 0 read, 0 name-only, 0 discarded, 0 unreadable\n\
                     walked 1 dir(s): 0 denied, 0 failed, {rest}, 2 not entered (max depth)\n\
                     0 finding(s)"
                ),
            ),
            (
                "find -t f . dev",
                "no matches; walked 1 dir(s) (0 denied, 0 failed)",
            ),
            (
                "find . dev",
                "/dev/fifo\n1 match(es); walked 1 dir(s) (0 denied, 0 failed)",
            ),
            (
                "find -t f k app/.git",
                "no matches; walked 1 dir(s) (0 denied, 0 failed)",
            ),
            (
                "find -t d s home/k",
                "/home/k/.ssh/\n1 match(es); walked 2 dir(s) (0 denied, 0 failed)",
            ),
            // Nothing is pruned, and a name is matched without its path.
            (
                "find config app",
                "/app/.git/config\n1 match(es); walked 4 dir(s) (0 denied, 0 failed)",
            ),
            (
                "find '^/app/n' app",
                "no matches; walked 4 dir(s) (0 denied, 0 failed)",
            ),
            (
                "find -p '^/app/n.*v$' app",
                "/app/node_modules/pkg/.env\n1 match(es); walked 4 dir(s) (0 denied, 0 failed)",
            ),
        ],
    )
    .await;
    let (out, err, _) = exec(&mut s, "scan closed").await;
    assert!(out.contains(": 7 denied, 0 failed, "), "{out}");
    let named: BTreeSet<&str> = err.lines().collect();
    let name = |i| format!("warning: cannot list /closed/{i}: permission denied");
    assert_eq!((0..7).filter(|i| named.contains(&*name(*i))).count(), 5);
    let more = "\nwarning: 2 more directories could not be listed\n";
    assert!(named.len() == 6 && err.ends_with(more), "{err}");
    let bad = say(&mut s, "find '('").await;
    assert!(bad.starts_with("error: invalid regex: "), "{bad}");
    let links = run(&mut s, "find -t l .").await.unwrap();
    assert!(links.starts_with("/link@\n1 match(es); "), "{links}");
    let many = run(&mut s, "find -t d '^d' many").await.unwrap();
    assert!(many.ends_with("\n300 match(es); walked 301 dir(s) (0 denied, 0 failed)"));

    let app = run(&mut s, "scan app").await.unwrap();
    assert!(app.contains("  /app/big.log  [CloudKeyPatterns] "), "{app}");
    assert!(app.contains("\nscanned 4 file(s): 4 read (1 truncated at 1.0 MiB), "));
    assert!(app.contains(" 1 pruned by rules, "), "{app}");
    assert!(!app.contains("node_modules"), "{app}");
    let looped = run(&mut s, "scan loop").await.unwrap();
    assert!(looped.contains(read1), "{looped}");
    assert!(looped.contains(", 1 cycle skipped, "), "{looped}");
    let few = run(&mut s, "scan --max-files 3").await.unwrap();
    assert!(few.contains("scanned 3 file(s)"), "{few}");
    let stopped = "finding(s)  [walk stopped early: file budget (3) reached]";
    assert!(few.ends_with(stopped), "{few}");
    // A key that cannot be read is still worth its name.
    let key = run(&mut s, "scan home/u").await.unwrap();
    assert_eq!(shown(&key, "/home/u/.ssh/id_rsa  ["), 1, "{key}");
    assert!(key.contains(", 1 unreadable (1 denied)\n"), "{key}");
    let (all, err, r) = exec(&mut s, "scan").await;
    r.unwrap();
    assert!(err.contains("warning: cannot list /priv: permission denied\n"));
    assert!(all.contains(": 8 denied, 0 failed, ") && !all.contains("/priv/"));
    assert_eq!(fake.stats().connects, 1);

    // Colour is all a terminal gets on top.
    let cx = Cx {
        out: Out::buffer_with_color(true),
        ..cx()
    };
    let plain = run(&mut s, "scan app/.env").await.unwrap();
    let cmd = parse_line("scan app/.env").unwrap();
    dispatch(&mut s, cmd, &cx).await.unwrap();
    let coloured = cx.out.take().0;
    let codes = regex::Regex::new("\x1b\\[[0-9;]*m").unwrap();
    assert!(codes.is_match(&coloured), "{coloured:?}");
    assert_eq!(codes.replace_all(&coloured, ""), plain + "\n");

    // Below a handle, paths start at the handle.
    run(&mut s, "cd loop").await.unwrap();
    let hex = run(&mut s, "handle").await.unwrap();
    run(&mut s, &format!("handle {hex}")).await.unwrap();
    let at = run(&mut s, "pwd").await.unwrap();
    for line in ["scan", "scan .env", "find env"] {
        let out = run(&mut s, line).await.unwrap();
        assert!(out.contains(&format!("{at}/.env")), "{line}: {out}");
    }
}

#[tokio::test]
async fn recording_commands_extend_one_scan_of_the_session() {
    let fake = tree();
    let e = fake.host(HOST).export("/e");
    for i in 0..150 {
        e.file(&format!("/many/d{i:03}/.env"), DOTENV, Meta::file(0o644));
    }
    fake.host("10.0.0.2")
        .export("/other")
        .file("/.env", DOTENV, Meta::file(0o644));
    let work = tempfile::tempdir().unwrap();
    let db = work.path().join("n.db");
    let mut s = mounted_with(&fake, recording(&db)).await;

    run(&mut s, "cd app").await.unwrap();
    let hex = run(&mut s, "handle").await.unwrap();
    run(&mut s, &format!("handle {hex}")).await.unwrap();
    let no_path = "error: findings below a handle have no export path to record; cd from the \
                   export root";
    dialogue(&mut s, &[("scan -r", no_path), ("snaffle .env", no_path)]).await;
    run(&mut s, "scan").await.unwrap();
    run(&mut s, "cd /").await.unwrap();
    assert!(!db.exists(), "nothing was recorded yet");
    let status = run(&mut s, "status").await.unwrap();
    assert!(status.ends_with("not recording"), "{status}");

    let one = run(&mut s, "snaffle app/.env").await.unwrap();
    let words: Vec<&str> = one.split(' ').collect();
    let n: u64 = words[1].parse().unwrap();
    assert_eq!(one, format!("recorded {n} finding(s) from app/.env"));
    let again = format!("{one}, {n} already recorded in this scan");
    dialogue(
        &mut s,
        &[
            ("snaffle app/.env", &again),
            ("snaffle app/plain.txt", "no findings in app/plain.txt"),
            ("snaffle gone", "error: lookup /gone: not found"),
            (
                "snaffle home/u/.ssh/id_rsa",
                "recorded 1 finding(s) from home/u/.ssh/id_rsa (content unreadable: permission \
                 denied after 1 identities: permission denied)",
            ),
        ],
    )
    .await;
    let many = run(&mut s, "scan -r many").await.unwrap();
    let batch = shown(&many, "/many/");
    assert_eq!(batch, 150 * n, "{many}");
    assert!(batch > super::RECORD_BATCH as u64);
    assert!(many.ends_with(&format!("\n{batch} finding(s), recorded")));
    let elsewhere = ["open 10.0.0.2", "mount /other", "snaffle /"];
    for line in elsewhere {
        run(&mut s, line).await.unwrap();
    }
    let total = n + 1 + batch + n;
    let status = run(&mut s, "status").await.unwrap();
    let counted = format!("scan #1, {total} recorded ({total} new)");
    assert!(status.ends_with(&counted), "{status}");
    s.shutdown(ScanOutcome::Completed).await.unwrap();

    let (store, scan) = only_scan(&db).await;
    assert_eq!(scan.kind, ScanKind::Shell);
    assert_eq!(scan.status, ScanStatus::Completed);
    assert_eq!(scan.targets, [HOST, "10.0.0.2"]);
    assert_eq!(scan.finding_count, total);
    let t = &scan.totals;
    assert_eq!((t.files_seen, t.files_read, t.errors), (155, 154, 1));
    assert_eq!((t.hosts_probed, t.exports_found), (2, 2));
    for (host, export) in [(HOST, "/e"), ("10.0.0.2", "/other")] {
        let topo = store.host_topology(Scope::All, host, 0).await.unwrap();
        assert_eq!(topo.len(), 1, "{host}");
        let found = &topo[0].export;
        assert_eq!(found.export.as_str(), export);
        let export = found.discovery.as_ref().unwrap();
        assert!(matches!(export.mount, MountStatus::Mounted { .. }));
        assert_eq!(
            (export.version, export.queued),
            (Some(NfsVersion::V3), false)
        );
        let walk = found.walk.as_ref().map(|w| w.0);
        assert_eq!(walk, Some(WalkState::NotWalked), "{host}");
    }

    // A database that cannot be opened costs the command, not the session.
    let mut s = mounted_with(&fake, recording(work.path())).await;
    let e = say(&mut s, "snaffle app/.env").await;
    assert!(e.starts_with("error: "), "{e}");
    let said = say(&mut s, "scan -r app").await;
    assert!(said.contains(" finding(s)\nerror: "), "{said}");
    run(&mut s, "ls").await.unwrap();
    s.shutdown(ScanOutcome::Completed).await.unwrap();
}

#[tokio::test]
async fn an_interrupted_scan_records_what_it_found() {
    let clock = freeze();
    let fake = FakeServer::new();
    let e = fake.host(HOST).export("/e");
    e.file("/app/a/.env", DOTENV, Meta::file(0o644))
        .file("/app/b/.env", DOTENV, Meta::file(0o644));
    let work = tempfile::tempdir().unwrap();
    let db = work.path().join("n.db");
    let mut s = mounted_with(&fake, recording(&db)).await;
    let hang = Fault::on(FaultOp::Read)
        .path("/app/b/.env")
        .action(FaultAction::Hang);
    fake.fault(hang.clone());
    let out = Out::buffer();
    let (mut ctl, interrupts) = ShellControl::detached();
    let printed = RefCell::new(String::new());
    let found_a = || {
        printed.borrow_mut().push_str(&out.take().0);
        shown(&printed.borrow(), "/app/a/.env") > 0 && ops(&fake, FaultOp::Read) == 2
    };
    let press = async {
        until("findings in the first file", found_a).await;
        interrupts.send(Instant::now()).unwrap();
    };
    let stmts = parse_script("scan -r app; mkdir new").unwrap();
    let script = run_script(&mut s, stmts, &out, &mut ctl, false);
    let (exit, ()) = tokio::join!(script, press);
    assert_eq!(exit, ShellExit::Interrupted);
    let printed = printed.into_inner() + &out.take().0;
    let n = shown(&printed, "/app/a/.env");
    assert!(
        printed.contains("\nscanned 1 file(s): 1 read, "),
        "{printed}"
    );
    let summary = format!("\n{n} finding(s), recorded  [interrupted]\n");
    assert!(printed.ends_with(&summary), "{printed}");
    fake.release_hangs();
    s.shutdown(outcome(&Ok(exit))).await.unwrap();
    let (_, scan) = only_scan(&db).await;
    assert_eq!(scan.status, ScanStatus::Interrupted);
    assert_eq!((scan.finding_count, scan.totals.files_seen), (n, 1));
    drop(clock);

    // On a terminal the count so far is shown, and gone before the summary.
    let mut s = mounted(&fake, 1000).await;
    fake.fault(hang);
    let out = Out::buffer_with_progress();
    let press = async {
        tokio::time::sleep(Duration::from_millis(2500)).await;
        interrupts.send(Instant::now()).unwrap();
    };
    let stmts = parse_script("scan app").unwrap();
    let script = run_script(&mut s, stmts, &out, &mut ctl, false);
    let (exit, ()) = tokio::join!(script, press);
    assert_eq!(exit, ShellExit::Interrupted);
    let (stdout, stderr, _) = out.take();
    assert!(stdout.ends_with(" finding(s)  [interrupted]\n"), "{stdout}");
    let line = format!("\rscanning… 1 files, 3 dirs, {n} findings\x1b[K");
    assert_eq!(stderr.matches(&line).count(), 2, "{stderr:?}");
    let last = stderr.rfind("\r\x1b[K").unwrap();
    assert!(!stderr[last..].contains("scanning"), "{stderr:?}");
}
