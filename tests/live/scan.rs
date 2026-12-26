use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use niffler::core::Triage;
use niffler::store::{ScanStatus, Store};
use niffler::testkit::lab::{self, ANON_ID, Lab};

use crate::support::{
    HANG_GUARD, Running, VERSIONS, as_nobody, findings, niffler, nobody_dir, run, text, work_dir,
};

fn scan(target: &str, version: &str, db: &Path) -> Command {
    let mut cmd = niffler();
    cmd.args([
        "scan",
        "--plain",
        "-t",
        target,
        "--nfs-version",
        version,
        "-d",
    ])
    .arg(db);
    cmd
}

#[tokio::test]
#[ignore = "lab"]
async fn a_scan_reports_the_seeded_secrets_each_as_one_safe_line() {
    let lab = Lab::from_env();
    let work = work_dir();
    let db = work.path().join("niffler.db");
    let out = run(&mut scan(&lab.hostname, "3", &db), 0);
    let found = findings(&db).await;

    let secure = format!("{}/secret.env", lab::SECURE);
    let at = |relative: &str| format!("{}/{relative}", lab::FIXTURES);
    for (path, triage) in [
        (at("secrets/.env"), Triage::Red),
        (at("secrets/id_ed25519"), Triage::Black),
        (at("secrets/known_hosts"), Triage::Yellow),
        (at("secrets/README"), Triage::Green),
        (secure, Triage::Red),
    ] {
        let triages: BTreeSet<Triage> = found
            .get(&path)
            .into_iter()
            .flatten()
            .map(|(_, triage)| *triage)
            .collect();
        assert_eq!(triages, BTreeSet::from([triage]), "{path}");
    }
    for relative in [
        "home/alice/.ssh/id_ed25519",
        "home/devin/.env",
        "locked/secret.txt",
        "utf16/creds.txt",
        "wide/zz.env",
        "nested/inner.env",
        "links/a.env",
        "links/b.env",
        "shell/.git/config",
    ] {
        assert!(found.contains_key(&at(relative)), "{relative} is missing");
    }
    // Clean, discarded, or deeper than `max_depth`.
    for hidden in ["/secrets/app.log", "/node_modules/", "/deep.env"] {
        let shown: Vec<_> = found.keys().filter(|p| p.contains(hidden)).collect();
        assert!(shown.is_empty(), "{shown:?}");
    }

    let printed = String::from_utf8(out.stdout).expect("UTF-8");
    for c in ['\x1b', '\x07', '\r', '\u{202e}'] {
        assert!(!printed.contains(c), "raw {c:?}");
    }
    let (misconfigs, lines): (Vec<&str>, Vec<&str>) =
        printed.lines().partition(|l| l.contains("  [misconfig:"));
    let filed: usize = found.values().map(BTreeSet::len).sum();
    assert_eq!(lines.len(), filed);
    for line in lines.iter().chain(&misconfigs) {
        let known = ["BLACK ", "RED ", "YELLOW ", "GREEN "];
        assert!(known.iter().any(|w| line.starts_with(w)), "{line}");
        assert!(line.contains(&format!(" {}:/", lab.hostname)), "{line}");
    }
    let open = format!("{}  [misconfig:no_root_squash ", lab::RW);
    assert!(
        misconfigs.iter().any(|l| l.contains(&open)),
        "{misconfigs:?}"
    );
    for name in [r"esc\x1b[31mred.env", r"x\x0a# Owned.env"] {
        assert!(printed.contains(&at(&format!("names/{name}"))), "{name}");
    }
}

/// Without reserved ports `SECURE` refuses the mount, so forced NFSv4 also walks its root,
/// which leads through every export again.
#[tokio::test]
#[ignore = "lab"]
async fn an_ordinary_user_finds_the_same_over_both_versions() {
    let floor = std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start").unwrap();
    assert_eq!(floor.trim(), "1024", "anyone may bind reserved ports here");
    let lab = Lab::from_env();
    let work = nobody_dir();
    let mut results = Vec::new();
    for version in ["3", "4"].iter().take(VERSIONS.len()) {
        let db = work.path().join(format!("v{version}.db"));
        let out = run(
            &mut as_nobody(&scan(&lab.host.to_string(), version, &db)),
            0,
        );
        let log = text(&out.stderr);
        assert!(log.contains("using unprivileged source ports"), "{log}");
        assert!(log.contains(lab::SECURE), "the refusal is not told: {log}");
        let found = findings(&db).await;
        assert!(found.keys().all(|p| !p.starts_with(lab::SECURE)));
        assert!(found.len() > 100, "{} files", found.len());
        results.push(found);
    }
    let first = &results[0];
    for other in &results[1..] {
        let differ: Vec<_> = first
            .iter()
            .filter(|(p, hits)| other.get(*p) != Some(hits))
            .chain(other.iter().filter(|(p, _)| !first.contains_key(*p)))
            .collect();
        assert!(differ.is_empty(), "{differ:#?}");
    }
}

#[tokio::test]
#[ignore = "lab"]
async fn an_interrupt_ends_a_scan_with_its_calls_in_flight() {
    let lab = Lab::from_env();
    for version in ["3", "4"].iter().take(VERSIONS.len()) {
        let work = work_dir();
        let db = work.path().join("niffler.db");
        let mut child = Running::start(
            scan(&lab.host.to_string(), version, &db)
                .args(["--privileged-port", "never", "--scanner-tasks", "1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null()),
        );
        let deadline = Instant::now() + HANG_GUARD;
        loop {
            assert!(!child.has_ended(), "v{version}: ended before the interrupt");
            assert!(Instant::now() < deadline, "v{version}: found nothing");
            if db.exists()
                && let Ok(store) = Store::open_ro(&db).await
                && let Ok(Some(scan)) = store.latest_scan().await
                && scan.finding_count > 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let pid = libc::pid_t::try_from(child.pid()).unwrap();
        // SAFETY: kill has no memory preconditions; the pid is our own child.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
        assert_eq!(child.exit_code(), Some(130), "v{version}");
        let store = Store::open_ro(&db).await.unwrap();
        let scan = store.latest_scan().await.unwrap().expect("a scan");
        assert_eq!(scan.status, ScanStatus::Interrupted, "v{version}");
    }
}

/// Handing the database over takes root, which only this suite has.
#[test]
#[ignore = "lab"]
fn a_scan_under_sudo_leaves_its_database_to_the_user() {
    let lab = Lab::from_env();
    let work = nobody_dir();
    let id = ANON_ID.to_string();
    let mut cmd = niffler();
    cmd.args(["scan", "--plain", "-m", "recon", "-t"])
        .arg(lab.host.to_string())
        .current_dir(work.path())
        .env("SUDO_UID", &id)
        .env("SUDO_GID", &id);
    run(&mut cmd, 0);
    let db = std::fs::metadata(work.path().join("niffler.db")).unwrap();
    assert_eq!(
        (db.uid(), db.gid(), db.mode() & 0o777),
        (ANON_ID, ANON_ID, 0o600)
    );

    let mut scan = niffler();
    scan.args(["scan", "--plain", "-t"])
        .arg(format!("{}:{}", lab.host, lab::NESTED))
        .current_dir(work.path());
    run(&mut as_nobody(&scan), 0);
    let mut export = niffler();
    export
        .args(["export", "-f", "csv"])
        .current_dir(work.path());
    let csv = text(&run(&mut as_nobody(&export), 0).stdout);
    assert!(csv.contains("inner.env"), "{csv}");
}
