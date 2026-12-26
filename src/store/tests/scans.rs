use std::task::Poll;
use std::time::Duration;

use chrono::{TimeZone, Utc};
use rusqlite::params;

use super::*;
use crate::core::{
    CheckStatus, DiscoveryEvent, ExportRecord, ExportSource, ExportWalkReport, HostOutcome,
    HostRecord, MisconfigKind, MisconfigRecord, MountStatus, NfsVersion, ServerPath, ShareFlag,
    SkipReason, WalkCounts, WalkFailure, WalkStatus,
};

#[tokio::test]
async fn a_finding_seen_again_keeps_its_identity_and_annotations() {
    let (_dir, store) = temp_store().await;
    let old = with_evidence(red("a"), "old alphatoken k=SECRET", "SECRET");
    let mut new = with_evidence(red("a"), "new betatoken k=SECRET", "SECRET");
    new.triage = Triage::Yellow;
    new.meta = None;

    let first = store.begin_scan(start(ScanKind::Scan)).await.unwrap();
    let counts = first.record(std::slice::from_ref(&old)).await.unwrap();
    assert_eq!((counts.new, counts.new_in_scan, counts.repeats), (1, 0, 0));
    let id = all(&store).await[0].id;
    store.set_starred(vec![id], true).await.unwrap();
    store.set_reviewed(vec![id], true).await.unwrap();
    store.set_note(id, Some("look".into())).await.unwrap();
    let black = Some(Triage::Black);
    store.set_triage_override(vec![id], black).await.unwrap();

    let second = store.begin_scan(start(ScanKind::Scan)).await.unwrap();
    let both = [new.clone(), new.clone()];
    let counts = second.record(&both).await.unwrap();
    assert_eq!((counts.new, counts.new_in_scan, counts.repeats), (0, 1, 1));
    let counts = second.record(&both[..1]).await.unwrap();
    assert_eq!((counts.new, counts.new_in_scan, counts.repeats), (0, 0, 1));

    let rows = all(&store).await;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.id, id);
    assert_eq!((row.first_scan, row.last_scan), (first.id(), second.id()));
    let kept = Annotation {
        starred: true,
        reviewed: true,
        notes: Some("look".into()),
    };
    assert_eq!(row.annotation, kept);
    assert_eq!(row.triage_override, black);
    assert_eq!(row.finding.triage, Triage::Yellow, "the latest verdict");
    assert_eq!(row.finding.context(), new.context());
    assert_eq!(row.finding.meta, None);
    assert_eq!(search(&store, "betatoken").await.len(), 1);
    assert_eq!(search(&store, "alphatoken").await.len(), 0);
    check_index(&store);
    for (rec, new) in [(first, 1), (second, 0)] {
        let scan = finish(&rec, ScanOutcome::Completed).await;
        assert_eq!((scan.finding_count, scan.new_finding_count), (1, new));
    }

    let mut other_rule = old.clone();
    other_rule.rule = "r2".into();
    let others = [
        finding("h2", "/e", "a", "r", Triage::Red),
        finding("h", "/e2", "a", "r", Triage::Red),
        other_rule,
    ];
    assert_eq!(seed(&store, &others).await.new_finding_count, 3);
}

#[tokio::test]
async fn changed_evidence_reopens_a_reviewed_finding_once() {
    let content = |context: &str, matched: &str| with_evidence(red("a"), context, matched);
    let name_only = |size: u64, mtime: i64| {
        let mut f = red("a");
        f.evidence = None;
        let meta = f.meta.as_mut().unwrap();
        meta.size = size;
        meta.mtime = Utc.timestamp_opt(mtime, 0).single();
        f
    };
    for (what, before, after, reopened) in [
        (
            "another match",
            content("k=A;", "A"),
            content("k=B;", "B"),
            true,
        ),
        (
            "text around it",
            content("k=A;", "A"),
            content("j=A.", "A"),
            false,
        ),
        ("size", name_only(1, 1), name_only(2, 1), true),
        ("mtime", name_only(1, 1), name_only(1, 2), true),
        ("nothing", name_only(1, 1), name_only(1, 1), false),
    ] {
        let (_dir, store) = temp_store().await;
        seed(&store, &[before]).await;
        let id = all(&store).await[0].id;
        store.set_starred(vec![id], true).await.unwrap();
        store.set_reviewed(vec![id], true).await.unwrap();
        let rec = store.begin_scan(start(ScanKind::Scan)).await.unwrap();
        rec.record(std::slice::from_ref(&after)).await.unwrap();
        let row = store.finding(id).await.unwrap();
        assert_eq!(row.annotation.reviewed, !reopened, "{what}");
        assert_eq!(row.evidence_changed_at.is_some(), reopened, "{what}");
        assert!(row.annotation.starred, "{what}");

        store.set_reviewed(vec![id], true).await.unwrap();
        rec.record(&[after]).await.unwrap();
        let row = store.finding(id).await.unwrap();
        assert!(row.annotation.reviewed, "{what}: a repeat undid a review");
    }
}

#[tokio::test]
async fn a_batch_that_fails_leaves_nothing_behind() {
    let (_dir, store) = temp_store().await;
    let rec = store.begin_scan(start(ScanKind::Scan)).await.unwrap();
    rec.record(&[red("a")]).await.unwrap();
    raw(&store)
        .execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON findings WHEN new.path = '/e/bad'
             BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
        )
        .unwrap();
    let batch = RecordBatch {
        findings: [red("a"), red("b"), red("bad"), red("c")].into(),
        discovery: vec![DiscoveryEvent::Export(export("/e"))],
        walks: Vec::new(),
    };
    let err = rec.record_batch(batch.clone()).await.unwrap_err();
    assert!(err.to_string().contains("disk full"), "{err}");
    let count = |table| number(&store, &format!("SELECT count(*) FROM {table}"));
    assert_eq!(names(&all(&store).await), ["a"]);
    assert_eq!((count("finding_scans"), count("exports")), (1, 0));
    check_index(&store);

    raw(&store).execute_batch("DROP TRIGGER full").unwrap();
    rec.record_batch(batch).await.unwrap();
    assert_eq!(names(&all(&store).await), ["a", "b", "bad", "c"]);
    assert_eq!((count("finding_scans"), count("exports")), (4, 1));
}

fn export(path: &str) -> ExportRecord {
    ExportRecord {
        host: "h".into(),
        addr: Some("10.0.0.5".parse().unwrap()),
        export: ServerPath::from_raw_str(path),
        version: Some(NfsVersion::V3),
        source: ExportSource::MountList,
        groups: Some(vec!["*".into(), "10.0.0.0/8".into()]),
        share_flags: vec![ShareFlag {
            rule: "world".into(),
            triage: Triage::Yellow,
        }],
        skip: None,
        mount: MountStatus::Mounted {
            root_uid: Some(0),
            root_gid: Some(0),
            root_mode: Some(0o755),
        },
        harvested: vec![(1000, 1000), (0, 0)],
        queued: true,
    }
}

fn walk(path: &str, status: WalkStatus, counts: WalkCounts) -> ExportWalkReport {
    ExportWalkReport {
        host: "h".into(),
        export: ServerPath::from_raw_str(path),
        status,
        counts,
    }
}

/// Every variant of everything discovery and the walker report.
#[tokio::test]
async fn the_inventory_reads_back_whatever_arrives_first() {
    use WalkFailure::{Denied, ExportFatal, HostUnavailable, Unreachable};
    let exports = [
        export("/a"),
        ExportRecord {
            addr: None,
            version: Some(NfsVersion::V4),
            source: ExportSource::V4PseudoRoot,
            groups: None,
            share_flags: Vec::new(),
            skip: Some(SkipReason::Discarded { rule: "x".into() }),
            mount: MountStatus::NotAttempted,
            harvested: Vec::new(),
            queued: false,
            ..export("/b")
        },
        ExportRecord {
            version: None,
            source: ExportSource::Explicit,
            groups: Some(Vec::new()),
            skip: Some(SkipReason::NotWalkable { note: "n".into() }),
            mount: MountStatus::Denied { detail: "d".into() },
            ..export("/c")
        },
        ExportRecord {
            mount: MountStatus::Failed { detail: "f".into() },
            ..export("/d")
        },
        // Unknown attributes of a root must not read as uid 0, mode 0000.
        ExportRecord {
            mount: MountStatus::Mounted {
                root_uid: None,
                root_gid: None,
                root_mode: None,
            },
            ..export("/e")
        },
        export("/f"),
        export("/g"),
        export("/h"),
    ];
    let counts = WalkCounts {
        dirs: 1,
        files: 2,
        dirs_denied: 3,
        dirs_failed: 4,
        dirs_vanished: 5,
        dirs_truncated: 6,
        depth_truncated: 7,
        skipped_cycle: 8,
        skipped_nested: 9,
        budget_exhausted: true,
    };
    let srv = || ServerPath::from_raw_str("/srv");
    let failed = WalkStatus::Failed;
    let none = WalkCounts::default();
    let walks = [
        (
            "/a",
            WalkStatus::Complete,
            counts,
            WalkState::Complete,
            None,
        ),
        ("/b", WalkStatus::Partial, none, WalkState::Partial, None),
        (
            "/c",
            WalkStatus::Covered { by: srv() },
            none,
            WalkState::Covered,
            Some("/srv"),
        ),
        ("/d", failed(Denied), none, WalkState::Denied, None),
        (
            "/e",
            failed(Unreachable),
            none,
            WalkState::Unreachable,
            None,
        ),
        (
            "/f",
            failed(HostUnavailable),
            none,
            WalkState::HostUnavailable,
            None,
        ),
        (
            "/g",
            failed(ExportFatal("m".into())),
            none,
            WalkState::Failed,
            Some("m"),
        ),
        (
            "/h",
            WalkStatus::Cancelled,
            none,
            WalkState::Cancelled,
            None,
        ),
    ];
    let hosts: Vec<HostRecord> = [
        HostOutcome::Exports { count: 2 },
        HostOutcome::NoExports,
        HostOutcome::ListingFailed { detail: "a".into() },
        HostOutcome::Unsupported { detail: "b".into() },
        HostOutcome::ResolveFailed { detail: "c".into() },
    ]
    .into_iter()
    .enumerate()
    .map(|(i, outcome)| HostRecord {
        host: format!("h{i}").into(),
        addr: (i == 0).then(|| "2001:db8::1".parse().unwrap()),
        portmap: "111".into(),
        nfs_port: "2049".into(),
        outcome,
    })
    .collect();
    let mut checks = Vec::new();
    for kind in [
        MisconfigKind::NoRootSquash,
        MisconfigKind::InsecurePort,
        MisconfigKind::SubtreeEscape,
        MisconfigKind::WorldExport,
    ] {
        for (path, status) in [
            ("/a", CheckStatus::Confirmed),
            ("/b", CheckStatus::Indicated),
            ("/c", CheckStatus::NotDetected),
            ("/d", CheckStatus::Inconclusive),
            ("/e", CheckStatus::NotApplicable),
        ] {
            checks.push(MisconfigRecord {
                host: "h".into(),
                export: ServerPath::from_raw_str(path),
                kind,
                status,
                evidence: "ev\u{1b}".into(),
            });
        }
    }
    let discovery = RecordBatch {
        discovery: hosts
            .iter()
            .cloned()
            .map(DiscoveryEvent::Host)
            .chain(exports.iter().cloned().map(DiscoveryEvent::Export))
            .chain(checks.iter().cloned().map(DiscoveryEvent::Misconfig))
            .collect(),
        ..RecordBatch::default()
    };
    let walked = RecordBatch {
        walks: walks
            .iter()
            .map(|(path, status, counts, ..)| walk(path, status.clone(), *counts))
            .collect(),
        ..RecordBatch::default()
    };
    // The records have no `PartialEq`; their debug form shows every field.
    let same = |got: &dyn std::fmt::Debug, want: &dyn std::fmt::Debug, what: &str| {
        assert_eq!(format!("{got:?}"), format!("{want:?}"), "{what}");
    };
    for (order, batches) in [
        ("discovery first", [&discovery, &walked]),
        ("walks first", [&walked, &discovery]),
    ] {
        let (_dir, store) = temp_store().await;
        let rec = store.begin_scan(start(ScanKind::Recon)).await.unwrap();
        for batch in batches {
            rec.record_batch(batch.clone()).await.unwrap();
        }
        let scope = Scope::Scan(rec.id());
        let topo = store.host_topology(scope, "h", 5).await.unwrap();
        assert_eq!(topo.len(), exports.len(), "{order}");
        for (t, (want, (path, _, counts, state, detail))) in
            topo.iter().zip(exports.iter().zip(&walks))
        {
            let what = format!("{order}, {path}");
            assert_eq!(t.export.export.as_str(), *path, "{what}");
            same(&t.export.discovery, &Some(want), &what);
            let walk = (*state, detail.map(str::to_owned), *counts);
            assert_eq!(t.export.walk, Some(walk), "{what}");
        }
        let got = store.host_records(scope).await.unwrap();
        let got: Vec<_> = got.into_iter().map(|(_, h)| h).collect();
        same(&got, &hosts, order);

        let got = store.misconfigs(scope, None).await.unwrap();
        assert_eq!(got.len(), checks.len(), "{order}");
        for want in &checks {
            let what = format!("{order}, {:?} {:?}", want.kind, want.status);
            let got = got
                .iter()
                .find(|m| (m.record.kind, m.record.status) == (want.kind, want.status))
                .unwrap_or_else(|| panic!("{what} is missing"));
            same(&got.record, want, &what);
            assert_eq!(got.triage, want.triage(), "{what}");
        }
    }
}

#[tokio::test]
async fn finishing_a_scan_records_its_totals_and_settles_every_export() {
    use WalkState::{Cancelled, Denied, NotWalked, Unknown};
    let totals = ScanTotals {
        hosts_probed: 1,
        exports_found: 2,
        files_seen: u64::MAX,
        files_read: 4,
        errors: 5,
        findings_dropped: 6,
    };
    let failed = || ScanOutcome::Failed("boom".into());
    for (kind, outcome, status, error, queued) in [
        (
            ScanKind::Scan,
            ScanOutcome::Completed,
            ScanStatus::Completed,
            None,
            Unknown,
        ),
        (
            ScanKind::Scan,
            ScanOutcome::Interrupted,
            ScanStatus::Interrupted,
            None,
            Cancelled,
        ),
        (
            ScanKind::Scan,
            failed(),
            ScanStatus::Failed,
            Some("boom"),
            Unknown,
        ),
        (
            ScanKind::Recon,
            ScanOutcome::Completed,
            ScanStatus::Completed,
            None,
            NotWalked,
        ),
    ] {
        let what = format!("{kind:?}, {status:?}");
        let (_dir, store) = temp_store().await;
        let rec = store.begin_scan(start(kind)).await.unwrap();
        for target in ["h", "h", "@/x, \"y\".txt"] {
            rec.add_target(target).await.unwrap();
        }
        let skipped = ExportRecord {
            queued: false,
            ..export("/skipped")
        };
        let batch = RecordBatch {
            findings: [red("a")].into(),
            discovery: vec![
                DiscoveryEvent::Export(export("/queued")),
                DiscoveryEvent::Export(skipped),
            ],
            walks: vec![walk(
                "/walked",
                WalkStatus::Failed(WalkFailure::Denied),
                WalkCounts::default(),
            )],
        };
        rec.record_batch(batch).await.unwrap();
        let stats = serde_json::json!({"x": 2});
        let done = rec.finish(outcome, totals, stats.clone()).await.unwrap();
        assert_eq!((done.kind, done.status), (kind, status), "{what}");
        assert_eq!(done.error.as_deref(), error, "{what}");
        assert_eq!(done.targets, ["t", "h", "@/x, \"y\".txt"], "{what}");
        assert_eq!(done.settings, serde_json::json!({"k": 1}), "{what}");
        assert_eq!(done.stats, stats, "{what}");
        let stored = ScanTotals {
            files_seen: i64::MAX as u64,
            ..totals
        };
        assert_eq!(done.totals, stored, "{what}");
        assert_eq!(done.finding_count, 1, "{what}");
        assert_eq!(number(&store, "SELECT findings_written FROM scans"), 1);
        assert!(done.finished_at.is_some(), "{what}");
        let topo = store.host_topology(Scope::All, "h", 1).await.unwrap();
        let states: Vec<_> = topo
            .iter()
            .filter_map(|t| Some((t.export.export.as_str(), t.export.walk.as_ref()?.0)))
            .collect();
        assert_eq!(
            states,
            [
                ("/queued", queued),
                ("/skipped", NotWalked),
                ("/walked", Denied)
            ],
            "{what}"
        );

        let again = finish(&rec, ScanOutcome::Failed("late".into())).await;
        assert_eq!((again.status, again.totals), (status, stored), "{what}");
    }
}

#[tokio::test]
async fn a_crashed_scan_is_swept_when_the_next_one_starts_and_a_live_one_never() {
    let (_dir, store) = temp_store().await;
    let quiet = store.begin_scan(start(ScanKind::Shell)).await.unwrap();
    let batch = RecordBatch {
        findings: [red("a")].into(),
        discovery: vec![DiscoveryEvent::Export(export("/e"))],
        walks: Vec::new(),
    };
    quiet.record_batch(batch).await.unwrap();
    let db = raw(&store);
    db.execute("UPDATE scans SET heartbeat_at = started_at - 9999", [])
        .unwrap();
    // No system gives out this pid, and pid 1 always runs.
    let (gone, init) = (i64::from(i32::MAX), 1);
    let owners = [
        ("its process is gone", "", gone, 1, true),
        (
            "its pid is ours now",
            "",
            i64::from(std::process::id()),
            1,
            true,
        ),
        ("runs as another user", "", init, 1, false),
        ("other host", "elsewhere", gone, 1, false),
        ("other pid namespace", "ns", gone, 1, false),
        ("pid 0", "", 0, 1, false),
        ("pid -1", "", -1, 1, false),
        ("no pid at all", "", 1 << 40, 1, false),
    ];
    let mut scans = Vec::new();
    for (what, other, pid, nonce, dead) in owners {
        // A copy of the live scan, with its finding and export, under another owner.
        let id: i64 = db
            .query_row(
                "INSERT INTO scans (kind, started_at, heartbeat_at, owner_host, owner_ns, \
                 owner_pid, owner_nonce, niffler_version) \
                 SELECT 'scan', 5, 7, iif(?1 = 'elsewhere', ?1, owner_host), \
                 iif(?1 = 'ns', ?1, owner_ns), ?2, ?3, 'test' FROM scans WHERE id = ?4 \
                 RETURNING id",
                params![other, pid, nonce, quiet.id()],
                |r| r.get(0),
            )
            .unwrap();
        db.execute(
            "INSERT INTO finding_scans SELECT ?1, id, 0 FROM findings",
            [id],
        )
        .unwrap();
        db.execute(
            "INSERT INTO exports (scan_id, host, export, queued) VALUES (?1, 'h', '/e', 1)",
            [id],
        )
        .unwrap();
        scans.push((what, ScanId(id), pid, dead));
    }

    let next = Store::open_rw(store.path()).await.unwrap();
    let record = next.scan(quiet.id()).await.unwrap();
    assert_eq!(record.status, ScanStatus::Running, "ours, however quiet");
    assert!(record.stale);
    for (what, id, pid, dead) in scans {
        let s = next.scan(id).await.unwrap();
        let topo = next.host_topology(Scope::Scan(id), "h", 0).await.unwrap();
        let walk = topo[0].export.walk.as_ref().map(|w| w.0);
        let written = number(
            &next,
            &format!("SELECT findings_written FROM scans WHERE id = {id}"),
        );
        if dead {
            assert_eq!(
                (s.status, s.swept),
                (ScanStatus::Interrupted, true),
                "{what}"
            );
            let why = format!("process {pid} exited without finishing");
            assert_eq!(s.error, Some(why), "{what}");
            assert_eq!(s.finished_at.map(|t| t.timestamp()), Some(7), "{what}");
            assert_eq!((walk, written), (Some(WalkState::Cancelled), 1), "{what}");
        } else {
            assert_eq!((s.status, s.swept), (ScanStatus::Running, false), "{what}");
            assert_eq!((walk, written), (None, 0), "{what}");
        }
    }

    // Swept by mistake, it still records its own end.
    db.execute(
        "UPDATE scans SET status = 'interrupted', swept = 1 WHERE id = ?1",
        [quiet.id()],
    )
    .unwrap();
    let done = finish(&quiet, ScanOutcome::Completed).await;
    assert_eq!(done.status, ScanStatus::Completed);
}

#[tokio::test]
async fn a_scan_nobody_waits_for_is_not_recorded() {
    let (_dir, store) = temp_store().await;
    let lock = raw(&store);
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    {
        let mut begun = std::pin::pin!(store.begin_scan(start(ScanKind::Shell)));
        let first = std::future::poll_fn(|cx| Poll::Ready(begun.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "the database is locked");
    }
    lock.execute_batch("ROLLBACK").unwrap();
    // Written after the abandoned one, on the same thread.
    store.begin_scan(start(ScanKind::Scan)).await.unwrap();
    assert_eq!(number(&store, "SELECT count(*) FROM scans"), 1);
}

#[tokio::test(start_paused = true)]
async fn a_scan_keeps_a_heartbeat_until_its_last_recorder_is_gone() {
    let (_dir, store) = temp_store().await;
    let rec = store.begin_scan(start(ScanKind::Shell)).await.unwrap();
    let db = raw(&store);
    let stop = || db.execute("UPDATE scans SET heartbeat_at = 0", []).unwrap();
    let beat = || -> i64 {
        db.query_row("SELECT heartbeat_at FROM scans", [], |r| r.get(0))
            .unwrap()
    };
    // Every write goes through one connection, so an earlier heartbeat is done after this one.
    let settle = || async {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        store.write(|_| Ok(())).await.unwrap();
    };
    let last = rec.clone();
    drop(rec);
    settle().await;
    stop();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while beat() == 0 {
        assert!(std::time::Instant::now() < deadline, "no heartbeat");
        tokio::time::advance(HEARTBEAT_EVERY).await;
        settle().await;
    }

    drop(last);
    settle().await;
    stop();
    tokio::time::advance(HEARTBEAT_EVERY * 3).await;
    settle().await;
    assert_eq!(beat(), 0);
}
