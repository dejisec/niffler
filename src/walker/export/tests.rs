use std::sync::Arc;

use tokio::sync::mpsc;

use super::{DirFailure, SubtreeRoot, WalkNotice, WalkTap, walk_export, walk_subtree};
use crate::classifier::RuleSet;
use crate::core::{ServerPath, WalkStatus};
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta};
use crate::nfs::{NfsError, NfsVersion, NodeKind, Rejection};
use crate::pipeline::{ConnKey, ExportCtx, ExportId};
use crate::walker::testing::{H, Setup, msg, secs};

const F: Meta = Meta::file(0o644);

const NO_MODULES: &str = r#"
[[rules]]
name = "Modules"
scope = "DirectoryEnumeration"
match_location = "FileName"
match_type = "Exact"
patterns = ["node_modules"]
action = "Discard"
"#;

fn tap(bound: usize, entries: bool) -> (WalkTap, mpsc::Receiver<WalkNotice>) {
    let (tx, rx) = mpsc::channel(bound);
    (WalkTap { tx, entries }, rx)
}

fn text(n: &WalkNotice) -> String {
    match n {
        WalkNotice::Entry { path, attrs } => format!("{path} {:?}", attrs.file_type),
        WalkNotice::DirFailed { path, failure } => match failure {
            DirFailure::Denied => format!("{path} denied"),
            DirFailure::Vanished => format!("{path} vanished"),
            DirFailure::Failed(e) => format!("{path} failed: {e}"),
        },
    }
}

#[tokio::test(start_paused = true)]
async fn the_shell_hears_of_every_directory_special_file_and_failure_below_its_start() {
    let rejected = NfsError::Rejected(Rejection::Server("nfsstat3 10006".into()));
    let failures = [
        format!("/srv/top/bad failed: {rejected}"),
        "/srv/top/gone vanished".to_owned(),
        "/srv/top/private denied".to_owned(),
    ];
    let entries = [
        "/srv/top/a Directory",
        "/srv/top/bad Directory",
        "/srv/top/fifo Fifo",
        "/srv/top/gone Directory",
        "/srv/top/node_modules Directory",
        "/srv/top/private Directory",
    ];
    let mut reports = Vec::new();
    for tapped in [None, Some(false), Some(true)] {
        let fake = FakeServer::new();
        fake.host(H)
            .export("/srv")
            .file("/top/a/x.txt", b"", F)
            .file("/top/node_modules/m.txt", b"", F)
            .special("/top/fifo", NodeKind::Fifo, F)
            .symlink("/top/link", b"a/x.txt", F)
            .dir("/top/private", Meta::dir(0).owner(1000, 1000))
            .dir("/top/gone", Meta::dir(0o755))
            .dir("/top/bad", Meta::dir(0o755))
            .file("/outside/y.txt", b"", F);
        for (path, e) in [
            ("/top/gone", NfsError::StaleHandle),
            ("/top/bad", rejected.clone()),
        ] {
            let on = Fault::on(FaultOp::ReadDir).path(path);
            fake.fault(on.action(FaultAction::Error(e)));
        }
        let mut s = Setup::new(&fake);
        s.rules = Arc::new(RuleSet::from_toml("t", NO_MODULES).unwrap());
        let (t, mut notices) = tap(64, tapped == Some(true));
        let (files_tx, mut files) = mpsc::channel(64);
        let (sink, _events) = crate::output::channel(64, Arc::default());
        let env = s.env(files_tx, sink, tapped.map(|_| t));
        let host = env.conns.host(H);
        let ctx = Arc::new(ExportCtx::nfs(
            ExportId(0),
            &msg("/srv"),
            host.clone(),
            &env.creds,
        ));
        let creds = Arc::clone(&env.creds.primary);
        let key = ConnKey {
            export: ctx.export.clone(),
            version: NfsVersion::V3,
            creds: Arc::clone(&creds),
        };
        let mut lease = env.conns.lease(&host, key).await.unwrap();
        let srv = lease.root().clone();
        let (fh, attrs) = lease
            .call(|o| Box::pin(o.lookup(&srv, b"top")))
            .await
            .unwrap();
        drop(lease);
        let root = SubtreeRoot {
            fh,
            path: ServerPath::from_raw_str("/srv/top"),
            attrs,
            creds,
        };
        let report = walk_subtree(env, ctx, root).await.unwrap();
        let mut paths = Vec::new();
        while let Some(job) = files.recv().await {
            paths.push(job.path.to_string());
        }
        paths.sort_unstable();
        assert_eq!(paths, ["/srv/top/a/x.txt", "/srv/top/link"], "{tapped:?}");
        let mut heard = Vec::new();
        while let Ok(n) = notices.try_recv() {
            heard.push(text(&n));
        }
        heard.sort_unstable();
        let mut want = Vec::new();
        if tapped.is_some() {
            want.extend(failures.iter().cloned());
        }
        if tapped == Some(true) {
            want.extend(entries.map(str::to_owned));
        }
        want.sort_unstable();
        assert_eq!(heard, want, "{tapped:?}");
        reports.push((report.status, report.counts, s.stats.snapshot()));
    }
    assert_eq!(reports[0].0, WalkStatus::Partial);
    assert_eq!(reports[0], reports[1], "listening changes nothing");
    assert_eq!(reports[0], reports[2], "listening changes nothing");
}

/// The listener uses the host's only connection for every notice, as the shell does to read a
/// file, so a walker that kept it while the channel is full would deadlock.
#[tokio::test(start_paused = true)]
async fn a_full_tap_neither_holds_the_only_connection_nor_outlives_the_walk() {
    for (what, stop) in [
        ("drained", None),
        ("cancelled", Some(5)),
        ("timed out", Some(10)),
    ] {
        let fake = FakeServer::new();
        let e = fake.host(H).export("/srv");
        for i in 0..8 {
            e.file(&format!("/d{i}/f"), b"", F);
        }
        let mut s = Setup::new(&fake);
        s.cfg.nfs.max_connections_per_host = 1;
        s.cfg.walker.max_export_secs = 10;
        let (t, mut notices) = tap(1, true);
        let (files_tx, _files) = mpsc::channel(64);
        let (sink, _events) = crate::output::channel(64, Arc::default());
        let env = s.env(files_tx, sink, Some(t));
        let host = env.conns.host(H);
        let creds = &env.creds;
        let ctx = Arc::new(ExportCtx::nfs(
            ExportId(0),
            &msg("/srv"),
            host.clone(),
            creds,
        ));
        let key = ConnKey {
            export: ctx.export.clone(),
            version: NfsVersion::V3,
            creds: Arc::clone(&creds.primary),
        };
        let conns = env.conns.clone();
        let start = tokio::time::Instant::now();
        let walk = tokio::spawn(walk_export(env, ctx));
        if stop.is_none() {
            let mut heard = 0;
            while notices.recv().await.is_some() {
                let mut lease = conns.lease(&host, key.clone()).await.unwrap();
                let fh = lease.root().clone();
                lease.call(|o| Box::pin(o.getattr(&fh))).await.unwrap();
                heard += 1;
            }
            assert_eq!(heard, 8, "{what}");
        } else if what == "cancelled" {
            tokio::time::sleep(secs(5)).await;
            s.cancel.cancel();
        }
        let report = walk.await.unwrap().unwrap();
        assert_eq!(start.elapsed(), secs(stop.unwrap_or(0)), "{what}");
        let status = match what {
            "drained" => WalkStatus::Complete,
            "cancelled" => WalkStatus::Cancelled,
            _ => WalkStatus::Partial,
        };
        assert_eq!(report.status, status, "{what}");
        assert_eq!(
            report.counts.budget_exhausted,
            what == "timed out",
            "{what}"
        );
    }
}
