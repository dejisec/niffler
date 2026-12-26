use tokio::time::Instant;

use super::*;
use crate::classifier::RuleSet;
use crate::nfs::fake::{Fault, FaultAction, FaultOp, Meta};
use crate::nfs::{NfsError, Rejection};
use crate::pipeline::StatsSnapshot;
use crate::pipeline::conn::HostState;
use crate::scanner::testing::{E, H, Lab, config, findings, found, queued, rules};

const F: Meta = Meta::file(0o644);

/// `EnvBackup` is reported only for a file whose content proved nothing better.
fn env_rules() -> Arc<RuleSet> {
    rules(
        r#"
[[rules]]
name = "EnvName"
scope = "FileEnumeration"
match_location = "FileExtension"
match_type = "Exact"
patterns = ["env"]
action = "Snaffle"
triage = "Yellow"

[[rules]]
name = "EnvBackup"
scope = "FileEnumeration"
match_location = "FileExtension"
match_type = "Exact"
patterns = ["env", "key"]
action = "Snaffle"
triage = "Red"
report = "IfUnscanned"

[[rules]]
name = "WorldWritable"
scope = "FileEnumeration"
match_location = "FileMode"
match_type = "Regex"
patterns = ['[2367]$']
action = "Snaffle"
triage = "Yellow"

[[rules]]
name = "Images"
scope = "FileEnumeration"
match_location = "FileExtension"
match_type = "Exact"
patterns = ["jpg"]
action = "Discard"

[[rules]]
name = "Secret"
scope = "ContentsEnumeration"
match_location = "FileContentAsString"
match_type = "Contains"
patterns = ["SECRET"]
action = "Snaffle"
triage = "Red"
"#,
    )
}

/// The counter each file ends in, for `files` files.
fn ended(s: &StatsSnapshot, files: u64) -> Vec<(&'static str, u64)> {
    use Counter as C;
    let all = [
        C::FilesDiscarded,
        C::FilesNameOnly,
        C::FilesContentScanned,
        C::FilesDenied,
        C::FilesVanished,
        C::FilesFailed,
        C::FilesTimedOut,
        C::FilesHostUnavailable,
    ];
    let ended: Vec<_> = all
        .iter()
        .map(|c| (c.name(), s.get(*c)))
        .filter(|(_, n)| *n > 0)
        .collect();
    assert_eq!(
        ended.iter().map(|(_, n)| n).sum::<u64>(),
        files,
        "{ended:?}"
    );
    ended
}

fn env_files(lab: &Lab, n: usize) -> Vec<FileJob> {
    (0..n)
        .map(|i| {
            let name = format!("/f{i}.env");
            lab.put(&name, b"SECRET", F);
            lab.job(&name)
        })
        .collect()
}

/// What a scan reports for `env_files` it could not read.
fn unread_names(n: usize) -> Vec<String> {
    (0..n)
        .flat_map(|i| ["EnvBackup", "EnvName"].map(|rule| format!("/srv/f{i}.env {rule}")))
        .collect()
}

fn lost() -> FaultAction {
    FaultAction::Error(NfsError::ConnectionLost("down".into()))
}

#[tokio::test(start_paused = true)]
async fn every_file_ends_in_one_counter_and_an_unread_file_keeps_its_name_findings() {
    type Prepare = fn(&Lab);
    /// What, body, server, final counter, rules reported.
    type Case<'a> = (&'a str, &'a [u8], Prepare, &'a str, &'a [&'a str]);
    fn on_read(lab: &Lab, a: FaultAction) {
        lab.fake
            .fault(Fault::on(FaultOp::Read).path("/f.env").action(a));
    }
    let none: Prepare = |_| {};
    let unread = &["EnvBackup", "EnvName"][..];
    let plain = b"SECRET";
    let utf16: Vec<u8> = "\u{feff}a SECRET\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let cases: [Case<'_>; 13] = [
        (
            "read",
            plain,
            none,
            "files_content_scanned",
            &["EnvName", "Secret"],
        ),
        (
            "read, clean",
            b"x",
            none,
            "files_content_scanned",
            &["EnvName"],
        ),
        ("empty", b"", none, "files_content_scanned", &["EnvName"]),
        (
            "cut before the secret",
            b"12345678 SECRET",
            none,
            "files_content_scanned",
            unread,
        ),
        (
            "cut after the secret",
            b"SECRET 1234567",
            none,
            "files_content_scanned",
            &["EnvName", "Secret"],
        ),
        (
            "utf-16",
            &utf16[..],
            none,
            "files_content_scanned",
            &["EnvName", "Secret"],
        ),
        (
            "binary",
            b"\0\x01\x02\xffSECR",
            none,
            "files_content_scanned",
            unread,
        ),
        (
            "denied",
            plain,
            |l| on_read(l, FaultAction::Error(NfsError::PermissionDenied)),
            "files_denied",
            unread,
        ),
        (
            "vanished",
            plain,
            |l| on_read(l, FaultAction::Error(NfsError::StaleHandle)),
            "files_vanished",
            unread,
        ),
        (
            "rejected",
            plain,
            |l| {
                let e = NfsError::Rejected(Rejection::Server("x".into()));
                on_read(l, FaultAction::Error(e));
            },
            "files_failed",
            unread,
        ),
        (
            "hung",
            plain,
            |l| on_read(l, FaultAction::Hang),
            "files_timed_out",
            unread,
        ),
        (
            "panic",
            plain,
            |l| on_read(l, FaultAction::Panic),
            "files_failed",
            unread,
        ),
        (
            "symlink",
            plain,
            |l| {
                let e = l.fake.host(H).export(E);
                e.symlink("/f.env", b"z.txt", Meta::file(0o777));
            },
            "files_name_only",
            unread,
        ),
    ];
    for (what, body, prepare, counter, rules) in cases {
        let mut cfg = config();
        cfg.scanner.max_scan_size = 64;
        if what.starts_with("cut") {
            cfg.scanner.max_scan_size = 8;
        }
        cfg.scanner.task_timeout_secs = 5;
        let lab = Lab::new(cfg);
        lab.put("/f.env", body, F);
        lab.put("/z.txt", b"SECRET", F);
        prepare(&lab);
        let start = Instant::now();
        let jobs = vec![lab.job("/f.env"), lab.job("/z.txt")];
        let got = lab.scan(&env_rules(), jobs).await;
        let mut want: Vec<_> = rules.iter().map(|r| format!("/srv/f.env {r}")).collect();
        want.push("/srv/z.txt Secret".into());
        assert_eq!(got, want, "{what}");
        let s = lab.stats.snapshot();
        let counters = if counter == "files_content_scanned" {
            vec![(counter, 2)]
        } else {
            let mut both = vec![(counter, 1), ("files_content_scanned", 1)];
            both.sort_unstable_by_key(|(c, _)| {
                *c != "files_name_only" && *c != "files_content_scanned"
            });
            both
        };
        assert_eq!(ended(&s, 2), counters, "{what}");
        assert_eq!(s.findings_emitted, got.len() as u64, "{what}");
        let read = if counter == "files_content_scanned" {
            body.len().min(lab.cfg.scanner.max_scan_size as usize)
        } else {
            0
        };
        assert_eq!(s.bytes_read, read as u64 + 6, "{what}");
        let kinds = (s.files_truncated, s.files_utf16, s.files_binary, s.panics);
        let is = |k: &str| u64::from(what.starts_with(k));
        assert_eq!(
            kinds,
            (is("cut"), is("utf-16"), is("binary"), is("panic")),
            "{what}"
        );
        let took = if what == "hung" { 5 } else { 0 };
        assert_eq!(start.elapsed(), Duration::from_secs(took), "{what}");
    }

    let mut cfg = config();
    cfg.scanner.tasks = 1;
    cfg.nfs.max_connections_per_host = 1;
    let lab = Lab::new(cfg);
    let jobs = env_files(&lab, 3);
    let panics = Fault::on(FaultOp::Read).action(FaultAction::Panic);
    lab.fake.fault(panics);
    let rules = env_rules();
    let got = tokio::time::timeout(Duration::from_secs(60), lab.scan(&rules, jobs))
        .await
        .expect("a panicked read gives its host slot back");
    assert_eq!(got, unread_names(3));
    let s = lab.stats.snapshot();
    assert_eq!(ended(&s, 3), [("files_failed", 3)]);
    assert_eq!(s.panics, 3);
}

#[tokio::test(start_paused = true)]
async fn files_that_need_no_reading_never_cause_a_connection() {
    for (what, mode, names, counter, rules) in [
        (
            "discarded",
            OperatingMode::Scan,
            ["/a.jpg", "/b.jpg"],
            "files_discarded",
            &[][..],
        ),
        (
            "enumerating",
            OperatingMode::Enumerate,
            ["/a.env", "/b.txt"],
            "files_name_only",
            &["/srv/a.env EnvBackup", "/srv/a.env EnvName"],
        ),
    ] {
        let mut cfg = config();
        cfg.mode = mode;
        let lab = Lab::new(cfg);
        for name in names {
            lab.put(name, b"SECRET", F);
        }
        let got = lab
            .scan(&env_rules(), names.map(|n| lab.job(n)).into())
            .await;
        assert_eq!(got, rules, "{what}");
        assert_eq!(ended(&lab.stats.snapshot(), 2), [(counter, 2)], "{what}");
        assert_eq!(lab.fake.stats().ops, [].into(), "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn reads_wait_out_a_cooldown_without_spending_their_own_time_or_retries() {
    let mut cfg = config();
    cfg.health.min_samples = 1;
    cfg.health.cooldown_secs = 600;
    cfg.scanner.task_timeout_secs = 300;
    cfg.scanner.retries = 0;
    let lab = Lab::new(cfg);
    let jobs = env_files(&lab, 5);
    let down = Fault::on(FaultOp::Connect).action(lost());
    lab.fake.fault(down.times(1));
    let start = Instant::now();
    let got = lab.scan(&env_rules(), jobs).await;
    assert_eq!(start.elapsed(), Duration::from_secs(600));
    assert_eq!(got.iter().filter(|f| f.ends_with(" Secret")).count(), 5);
    let s = lab.stats.snapshot();
    assert_eq!(ended(&s, 5), [("files_content_scanned", 5)]);
    assert_eq!(s.host_cooldowns, 1);
}

#[tokio::test(start_paused = true)]
async fn a_host_that_never_recovers_cannot_hold_its_files_forever() {
    let mut cfg = config();
    cfg.health.min_samples = 1;
    cfg.health.cooldown_secs = 1;
    let lab = Lab::new(cfg);
    let jobs = env_files(&lab, 1);
    lab.fake.fault(Fault::on(FaultOp::Read).action(lost()));
    let rules = env_rules();
    let run = lab.scan(&rules, jobs);
    let got = tokio::time::timeout(Duration::from_secs(7 * 86_400), run)
        .await
        .expect("a file that trips its host every time runs out of tries");
    assert_eq!(got, ["/srv/f0.env EnvBackup", "/srv/f0.env EnvName"]);
    assert_eq!(ended(&lab.stats.snapshot(), 1), [("files_failed", 1)]);

    let mut cfg = config();
    cfg.health.min_samples = 1;
    cfg.health.max_down_secs = 60;
    let lab = Lab::new(cfg);
    let jobs = env_files(&lab, 4);
    lab.fake.fault(Fault::on(FaultOp::Connect).action(lost()));
    let got = lab.scan(&env_rules(), jobs).await;
    assert_eq!(lab.conns.host(H).state(), HostState::Unavailable);
    assert_eq!(got.len(), 8, "{got:?}");
    assert_eq!(
        ended(&lab.stats.snapshot(), 4),
        [("files_host_unavailable", 4)]
    );
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_scan_still_reports_the_names_of_files_it_will_not_read() {
    let mut cfg = config();
    cfg.scanner.tasks = 1;
    cfg.health.min_samples = 1;
    let lab = Lab::new(cfg.clone());
    let mut jobs = env_files(&lab, 6);
    let hang = || Fault::on(FaultOp::Read).action(FaultAction::Hang);
    lab.fake.fault(hang());
    let later = jobs.split_off(3);
    let (sink, rx) = crate::output::channel(64, Arc::default());
    let cancel = CancellationToken::new();
    let (tx, files) = mpsc::channel(16);
    for job in jobs {
        tx.send(job).await.unwrap();
    }
    let scan = tokio::spawn(run(lab.env(env_rules(), sink, cancel.clone()), files));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let start = Instant::now();
    for job in later {
        tx.try_send(job).unwrap();
    }
    cancel.cancel();
    scan.await.unwrap().unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO, "the hung read is dropped");
    let got = found(&findings(rx).await);
    for i in 0..6 {
        for rule in ["EnvBackup", "EnvName"] {
            let want = format!("/srv/f{i}.env {rule}");
            assert_eq!(got.iter().filter(|f| **f == want).count(), 1, "{want}");
        }
    }

    // The dispatcher waits on a full sink while the first read fails and is put off until the
    // host is back; the cancel comes before it is queued again.
    let lab = Lab::new(cfg);
    lab.put("/k.key", b"SECRET", F);
    let mut jobs = vec![lab.job("/k.key")];
    jobs.extend(env_files(&lab, 2));
    lab.fake.fault(hang().times(1));
    let (sink, rx) = crate::output::channel(1, Arc::default());
    let cancel = CancellationToken::new();
    let env = lab.env(env_rules(), sink, cancel.clone());
    let scan = tokio::spawn(run(env, queued(jobs)));
    tokio::time::sleep(Duration::from_secs(1)).await;
    lab.fake.release_hangs();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(lab.conns.host(H).trips(), 1);
    cancel.cancel();
    let got = found(&findings(rx).await);
    scan.await.unwrap().unwrap();
    let want = [
        "/srv/f0.env EnvBackup",
        "/srv/f0.env EnvName",
        "/srv/f1.env EnvBackup",
        "/srv/f1.env EnvName",
        "/srv/k.key EnvBackup",
    ];
    assert_eq!(got, want);

    // A finding is waiting for the full sink when the cancel comes.
    let cases: [(&str, OperatingMode, Option<FaultOp>); 3] = [
        ("enumerating", OperatingMode::Enumerate, None),
        ("host given up", OperatingMode::Scan, Some(FaultOp::Connect)),
        ("panic", OperatingMode::Scan, Some(FaultOp::Read)),
    ];
    for (what, mode, fault) in cases {
        let mut cfg = config();
        cfg.mode = mode;
        cfg.scanner.tasks = 1;
        cfg.nfs.max_connections_per_host = 1;
        cfg.health.min_samples = 1;
        cfg.health.max_down_secs = 60;
        let lab = Lab::new(cfg);
        let jobs = env_files(&lab, 3);
        match fault {
            Some(FaultOp::Connect) => {
                lab.fake.fault(Fault::on(FaultOp::Connect).action(lost()));
                lab.scan(&env_rules(), env_files(&lab, 1)).await;
                assert_eq!(lab.conns.host(H).state(), HostState::Unavailable);
            }
            Some(op) => {
                lab.fake.fault(Fault::on(op).action(FaultAction::Panic));
            }
            None => {}
        }
        let (sink, rx) = crate::output::channel(1, Arc::default());
        let cancel = CancellationToken::new();
        let env = lab.env(env_rules(), sink, cancel.clone());
        let scan = tokio::spawn(run(env, queued(jobs)));
        tokio::time::sleep(Duration::from_secs(1)).await;
        cancel.cancel();
        assert_eq!(found(&findings(rx).await), unread_names(3), "{what}");
        scan.await.unwrap().unwrap();
    }

    // Nothing takes the findings: the scan still ends once the flush window closes.
    let lab = Lab::new(config());
    let jobs = env_files(&lab, 2);
    let (sink, _held) = crate::output::channel(1, Arc::default());
    let cancel = CancellationToken::new();
    let scan = tokio::spawn(run(
        lab.env(env_rules(), sink, cancel.clone()),
        queued(jobs),
    ));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let start = Instant::now();
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(60), scan)
        .await
        .expect("a full sink does not hold up the end")
        .unwrap()
        .unwrap();
    assert_eq!(start.elapsed(), CANCEL_FLUSH);
}
