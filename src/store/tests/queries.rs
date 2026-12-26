use chrono::{DateTime, TimeZone, Utc};
use rusqlite::params;
use tokio_stream::StreamExt;

use super::*;
use crate::core::{
    CheckStatus, DiscoveryEvent, ExportRecord, ExportSource, ExportWalkReport, FileRef,
    HostOutcome, HostRecord, MisconfigKind, MisconfigRecord, MountStatus, ServerPath, WalkCounts,
    WalkStatus,
};

fn at(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).single().unwrap()
}

/// Six findings, `f c a e b d` by id, with ties under most keys. A second scan saw `f` again,
/// with other evidence. The user made `c` black, starred `a` and reviewed `b`.
async fn library() -> (tempfile::TempDir, Store, [ScanId; 2]) {
    use Triage::{Black, Green, Red, Yellow};
    let (dir, store) = temp_store().await;
    let findings = [
        ("f", "b", "/e", "r1", Red, Some((10, Some(5))), 1000),
        ("c", "a", "/e", "r2", Green, Some((10, None)), 1001),
        ("a", "b", "/e", "r1", Red, Some((30, Some(5))), 1002),
        ("e", "c", "/x", "r3", Yellow, None, 1000),
        ("b", "a", "/e", "r2", Black, Some((20, Some(9))), 1001),
        ("d", "c", "/e", "r1", Green, Some((30, Some(1))), 1002),
    ]
    .map(|(name, host, export, rule, triage, meta, found)| {
        let mut f = finding(host, export, name, rule, triage);
        f.found_at = at(found);
        let stat = f.meta.take();
        f.meta = meta.zip(stat).map(|((size, mtime), mut stat)| {
            stat.size = size;
            stat.mtime = mtime.map(at);
            stat
        });
        f
    });
    let first = seed(&store, &findings).await.id;
    let mut again = with_evidence(findings[0].clone(), "k=changed", "changed");
    again.found_at = at(2000);
    let second = seed(&store, &[again]).await.id;
    let id = |n: i64| vec![FindingId(n)];
    store.set_triage_override(id(2), Some(Black)).await.unwrap();
    store.set_starred(id(3), true).await.unwrap();
    store.set_reviewed(id(5), true).await.unwrap();
    (dir, store, [first, second])
}

#[tokio::test]
async fn every_order_is_total_and_its_pages_are_disjoint() {
    let (_dir, store, _) = library().await;
    // Unknown sizes and times come last both ways; ties go by id.
    for (key, asc, desc) in [
        (SortKey::Severity, "defacb", "bcafed"),
        (SortKey::Modified, "dfabce", "bafdec"),
        (SortKey::FirstSeen, "fecbad", "dabcef"),
        (SortKey::LastSeen, "ecbadf", "fdabce"),
        (SortKey::Host, "cbfaed", "deafbc"),
        (SortKey::Rule, "fadcbe", "ebcdaf"),
        (SortKey::Size, "fcbade", "dabcfe"),
        (SortKey::Path, "abcdfe", "efdcba"),
    ] {
        for (dir, want) in [(SortDir::Asc, asc), (SortDir::Desc, desc)] {
            let q = FindingQuery {
                sort: key,
                dir,
                ..FindingQuery::default()
            };
            assert_eq!(
                names(&find(&store, q.clone()).await).concat(),
                want,
                "{key:?} {dir:?}"
            );
            let mut paged = String::new();
            for page in 1..=2 {
                let req = PageRequest { page, per_page: 4 };
                let page = store.find_page(&q, req).await.unwrap();
                paged += &names(&page.rows).concat();
            }
            assert_eq!(paged, want, "{key:?} {dir:?} in pages of 4");
        }
    }

    let nobody = Some("nobody".to_owned());
    for (page, per_page, host, want) in [
        (0, 4, None, (1, 4, 2, 4, 6)),
        (u64::MAX, 4, None, (2, 4, 2, 2, 6)),
        (3, 0, None, (3, 1, 6, 1, 6)),
        (1, u32::MAX, None, (1, 1000, 1, 6, 6)),
        (9, 10, nobody, (1, 10, 1, 0, 0)),
    ] {
        let q = FindingQuery {
            host,
            ..FindingQuery::default()
        };
        let p = store.find_page(&q, PageRequest { page, per_page });
        let p = p.await.unwrap();
        let got = (p.page, p.per_page, p.total_pages, p.rows.len(), p.total);
        assert_eq!(got, want, "page {page} of {per_page}");
    }
}

#[tokio::test]
async fn filters_combine_and_pages_streams_and_facets_agree() {
    let (_dir, store, [first, second]) = library().await;
    let q = FindingQuery::default;
    let text = |s: &str| Some(s.to_owned());
    let ids = |ids: &[i64]| Some(ids.iter().copied().map(FindingId).collect());
    let show = |show| FindingQuery { show, ..q() };
    let red = Some(Triage::Red);
    for (what, query, want, hosts, rules) in [
        ("everything", q(), "abcdfe", "abc", "r1r2r3"),
        (
            "first scan",
            FindingQuery {
                scope: Scope::Scan(first),
                ..q()
            },
            "abcdfe",
            "abc",
            "r1r2r3",
        ),
        (
            "second scan",
            FindingQuery {
                scope: Scope::Scan(second),
                ..q()
            },
            "f",
            "b",
            "r1",
        ),
        (
            "no such scan",
            FindingQuery {
                scope: Scope::Scan(ScanId(9)),
                ..q()
            },
            "",
            "",
            "",
        ),
        (
            "black",
            FindingQuery {
                triage: Some(Triage::Black),
                ..q()
            },
            "bc",
            "a",
            "r2",
        ),
        (
            "green",
            FindingQuery {
                triage: Some(Triage::Green),
                ..q()
            },
            "d",
            "c",
            "r1",
        ),
        (
            "red and worse",
            FindingQuery {
                min_triage: red,
                ..q()
            },
            "abcf",
            "ab",
            "r1r2",
        ),
        // Each facet leaves out its own filter, so it lists the alternatives.
        (
            "host",
            FindingQuery {
                host: text("a"),
                ..q()
            },
            "bc",
            "abc",
            "r2",
        ),
        (
            "rule",
            FindingQuery {
                rule: text("r1"),
                ..q()
            },
            "adf",
            "bc",
            "r1r2r3",
        ),
        (
            "export",
            FindingQuery {
                export: text("/x"),
                ..q()
            },
            "e",
            "c",
            "r3",
        ),
        ("starred", show(ShowFilter::Starred), "a", "b", "r1"),
        ("reviewed", show(ShowFilter::Reviewed), "b", "a", "r2"),
        (
            "unreviewed",
            show(ShowFilter::Unreviewed),
            "acdfe",
            "abc",
            "r1r2r3",
        ),
        ("changed", show(ShowFilter::EvidenceChanged), "f", "b", "r1"),
        (
            "ids",
            FindingQuery {
                ids: ids(&[1, 3, 3, 999]),
                ..q()
            },
            "af",
            "b",
            "r1",
        ),
        (
            "no ids",
            FindingQuery {
                ids: ids(&[]),
                ..q()
            },
            "",
            "",
            "",
        ),
        (
            "all at once",
            FindingQuery {
                scope: Scope::Scan(first),
                min_triage: red,
                host: text("b"),
                export: text("/e"),
                rule: text("r1"),
                text: text("secret"),
                show: ShowFilter::Unreviewed,
                ids: ids(&[1, 2, 3, 4]),
                ..q()
            },
            "a",
            "b",
            "r1",
        ),
        (
            "SQL in a host",
            FindingQuery {
                host: text("a' OR '1'='1"),
                ..q()
            },
            "",
            "abc",
            "",
        ),
        (
            "wildcard host",
            FindingQuery {
                host: text("%"),
                ..q()
            },
            "",
            "abc",
            "",
        ),
        (
            "wildcard rule",
            FindingQuery {
                rule: text("r_"),
                ..q()
            },
            "",
            "",
            "r1r2r3",
        ),
    ] {
        let query = FindingQuery {
            sort: SortKey::Path,
            dir: SortDir::Asc,
            ..query
        };
        let req = PageRequest {
            page: 1,
            per_page: 100,
        };
        let page = store.find_page(&query, req).await.unwrap();
        assert_eq!(names(&page.rows).concat(), want, "{what}");
        assert_eq!(page.total, want.len() as u64, "{what}");

        let facets = store.facets(&query).await.unwrap();
        assert_eq!(facets.hosts.concat(), hosts, "{what}: hosts");
        assert_eq!(facets.rules.concat(), rules, "{what}: rules");

        let stream = store.stream_findings(query, StreamOptions::default()).await;
        let stream = stream.unwrap();
        let mut counts = SeverityCounts::default();
        for row in &page.rows {
            counts.add(row.effective_triage(), 1);
        }
        assert_eq!(stream.header.counts, counts, "{what}: stream header");
        assert_eq!(stream.header.total, page.total, "{what}: stream header");
        let rows: Result<Vec<_>, _> = stream.rows.collect().await;
        assert_eq!(names(&rows.unwrap()).concat(), want, "{what}: stream");
    }
}

#[tokio::test]
async fn a_search_takes_every_text_literally() {
    let (_dir, store) = temp_store().await;
    let hit = |rel: &str, rule: &str, context: &str| {
        let mut f = with_evidence(finding("h", "/srv", rel, rule, Triage::Red), context, "");
        f.matched_pattern = "patternsource".into();
        f
    };
    let findings = [
        hit("1/.env", "EnvFile", "DB_PASSWORD=hunter2 for prod"),
        hit("2/id_rsa", "SSHKey", "BEGIN OPENSSH PRIVATE KEY"),
        hit("3/100%_done", "Misc", "x\0nul \u{1b}[31mcolour 日本語"),
    ];
    // Findable while the scan still runs.
    let scan = store.begin_scan(start(ScanKind::Scan)).await.unwrap();
    scan.record(&findings).await.unwrap();
    for (text, want) in [
        ("", "123"),
        (" \t\n", "123"),
        ("hunter2", "1"),
        ("HUNT", "1"),
        ("unter", ""),
        ("prod  hunter2", "1"),
        ("hunt prod", ""),
        ("hunter2 missing", ""),
        ("srv", "123"),
        ("id_rsa", "2"),
        ("sshkey", "2"),
        ("patternsource", ""),
        ("日本", "3"),
        // FTS5 syntax.
        ("\"", ""),
        ("\"\"\"", ""),
        ("*", ""),
        ("-", ""),
        (")", ""),
        ("NEAR(", ""),
        ("NEAR(hunter2 prod)", ""),
        ("hunter2 OR id_rsa", ""),
        ("NOT hunter2", ""),
        ("hunter2 AND prod", ""),
        ("rule:SSHKey", ""),
        ("{path rule}:SSHKey", ""),
        ("hunter2*", "1"),
        ("^hunter2", "1"),
        ("\"hunter2", "1"),
        ("hunter2\" OR \"id_rsa", ""),
        // SQL and LIKE.
        ("'; DROP TABLE findings; --", ""),
        ("%", ""),
        ("_", ""),
        ("hunter_", "1"),
        ("100%", "3"),
        // Control characters.
        ("\u{1b}[31mcolour", "3"),
        ("\u{7f}", ""),
        ("nul", "3"),
        ("\0", ""),
        ("hunter2\0", "1"),
        ("hunter2\0x", ""),
        ("x\0nul", "3"),
    ] {
        let got = search(&store, text).await;
        let got: String = names(&got).iter().map(|n| &n[..1]).collect();
        assert_eq!(got, want, "{text:?}");
    }
    check_index(&store);
}

#[tokio::test]
async fn names_that_are_not_utf8_stay_distinct_and_can_be_found() {
    let (_dir, store) = temp_store().await;
    let at = |export: &[u8], name: &[u8]| {
        let mut f = red("x");
        f.file = FileRef::from_export_relative("h", ServerPath::from_bytes(export), name);
        f
    };
    let findings = [
        at(b"/e\xff", b"a\xff"),
        at(b"/e\xff", b"a\xfe"),
        at(b"/e\xfe", b"a\xff"),
        at(b"/e\xff", br"a\xff"),
    ];
    assert_eq!(seed(&store, &findings).await.new_finding_count, 4);
    let q = FindingQuery {
        export: Some(r"/e\xff".into()),
        sort: SortKey::Path,
        dir: SortDir::Asc,
        ..FindingQuery::default()
    };
    let paths = |rows: Vec<StoredFinding>| -> Vec<Vec<u8>> {
        let bytes = |r: &StoredFinding| r.finding.file.path.to_bytes();
        rows.iter().map(bytes).collect()
    };
    assert_eq!(
        paths(find(&store, q).await),
        [
            b"/e\xff/a\\xff".to_vec(),
            b"/e\xff/a\xfe".to_vec(),
            b"/e\xff/a\xff".to_vec(),
        ]
    );
    assert_eq!(paths(search(&store, r"a\xfe").await), [b"/e\xff/a\xfe"]);
}

/// Values no scan writes, as in a damaged file or one edited by hand.
#[tokio::test]
async fn a_damaged_row_is_shown_as_far_as_it_can_be_read() {
    let (_dir, store) = temp_store().await;
    seed(
        &store,
        &[red("a"), with_evidence(red("b"), "é and more", "and")],
    )
    .await;
    raw(&store)
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE findings SET file_size = -1, file_mode = 4294967295, file_uid = -1,
                 file_gid = 4294967296, file_mtime = 9223372036854775807,
                 first_seen = -9223372036854775808, last_seen = 9223372036854775807,
                 evidence_changed_at = -9223372036854775808,
                 path = '/a' || char(27) || 'b', export = '/e\\q',
                 rule = CAST(X'2F66FF' AS TEXT), host = CAST(X'68FF' AS TEXT),
                 match_start = 1000, match_end = 2000, triage = 7, triage_override = 9
                 WHERE id = 1;
             UPDATE findings SET match_start = 1, match_end = 2 WHERE id = 2;",
        )
        .unwrap();
    let id = FindingId(1);
    let q = || FindingQuery {
        ids: Some(vec![id]),
        ..FindingQuery::default()
    };
    let stream = store.stream_findings(q(), StreamOptions::default()).await;
    let recent = store.recent_findings(Scope::All, 1).await.unwrap();
    for (how, row) in [
        ("by id", store.finding(id).await.unwrap()),
        ("page", find(&store, q()).await.remove(0)),
        (
            "stream",
            stream.unwrap().rows.next().await.unwrap().unwrap(),
        ),
        ("recent", recent[0].clone()),
    ] {
        let f = &row.finding;
        let meta = f.meta.unwrap();
        assert_eq!((meta.size, meta.mode), (0, 0o7777), "{how}");
        assert_eq!((meta.uid, meta.gid), (u32::MAX, u32::MAX), "{how}");
        assert_eq!(meta.mtime, None, "{how}");
        assert_eq!(row.first_seen, DateTime::<Utc>::MIN_UTC, "{how}");
        let latest = DateTime::<Utc>::MAX_UTC.timestamp();
        assert_eq!(row.last_seen.timestamp(), latest, "{how}");
        assert_eq!(row.evidence_changed_at, None, "{how}");
        assert_eq!(f.file.path.as_str(), r"/a\x1bb", "{how}");
        assert_eq!(f.file.export.as_str(), r"/e\\q", "{how}");
        assert_eq!(
            (f.rule.as_str(), f.file.host.as_str()),
            ("/f\u{fffd}", "h\u{fffd}")
        );
        assert_eq!(f.evidence.as_ref().unwrap().span, None, "{how}");
        assert_eq!(
            (f.triage, row.triage_override),
            (Triage::Black, None),
            "{how}"
        );
    }
    let split_character = store.finding(FindingId(2)).await.unwrap();
    assert_eq!(split_character.finding.evidence.unwrap().span, None);

    let err = store.finding(FindingId(999)).await.unwrap_err();
    assert!(
        matches!(err, StoreError::FindingNotFound(FindingId(999))),
        "{err}"
    );
    raw(&store).execute_batch("DROP TABLE annotations").unwrap();
    let req = PageRequest {
        page: 1,
        per_page: 1,
    };
    let page = store.find_page(&q(), req).await;
    assert!(
        page.is_err(),
        "a damaged table is an error, not an empty page"
    );
}

fn check(export: &str, status: CheckStatus, evidence: &str) -> DiscoveryEvent {
    DiscoveryEvent::Misconfig(MisconfigRecord {
        host: "h".into(),
        export: ServerPath::from_raw_str(export),
        kind: MisconfigKind::NoRootSquash,
        status,
        evidence: evidence.into(),
    })
}

#[tokio::test]
async fn totals_count_a_scan_or_everything() {
    let (_dir, store, [first, second]) = library().await;
    let recon = store.begin_scan(start(ScanKind::Recon)).await.unwrap();
    let batch = RecordBatch {
        discovery: vec![
            DiscoveryEvent::Host(HostRecord {
                host: "listed".into(),
                addr: None,
                portmap: "111".into(),
                nfs_port: "2049".into(),
                outcome: HostOutcome::NoExports,
            }),
            check("/e", CheckStatus::Confirmed, "e"),
            check("/x", CheckStatus::NotDetected, "e"),
        ],
        walks: vec![ExportWalkReport {
            host: "walked".into(),
            export: ServerPath::from_raw_str("/x"),
            status: WalkStatus::Complete,
            counts: WalkCounts::default(),
        }],
        ..RecordBatch::default()
    };
    recon.record_batch(batch).await.unwrap();

    let recon = recon.id();
    // Scope; black, red, yellow, green; misconfigs; scans; each host with findings and exports.
    for (scope, [black, red, yellow, green], misconfigs, scans, hosts) in [
        (
            Scope::All,
            [2, 2, 1, 1],
            1,
            3,
            "a2/1 b2/1 c2/2 listed0/0 walked0/1",
        ),
        (Scope::Scan(first), [2, 2, 1, 1], 0, 1, "a2/1 b2/1 c2/2"),
        (Scope::Scan(second), [0, 1, 0, 0], 0, 1, "b1/1"),
        (Scope::Scan(recon), [0; 4], 1, 1, "listed0/0 walked0/1"),
    ] {
        let severity = SeverityCounts {
            black,
            red,
            yellow,
            green,
        };
        let show = |hosts: Vec<HostCount>| {
            let one = |h: &HostCount| format!("{}{}/{}", h.host, h.findings, h.exports);
            hosts.iter().map(one).collect::<Vec<_>>().join(" ")
        };
        let sum = store.summary(scope).await.unwrap();
        assert_eq!(sum.severity, severity, "{scope:?}");
        assert_eq!(sum.findings, severity.total(), "{scope:?}");
        assert_eq!(sum.scans, scans, "{scope:?}");
        assert_eq!(sum.misconfigs.red, misconfigs, "{scope:?}");
        assert_eq!(sum.misconfigs.total(), misconfigs, "{scope:?}");
        assert_eq!(store.severity_counts(scope).await.unwrap(), severity);
        let checks = store.misconfig_counts(scope).await.unwrap();
        assert_eq!(checks, sum.misconfigs, "{scope:?}");
        assert_eq!(show(store.hosts(scope).await.unwrap()), hosts, "{scope:?}");
        assert_eq!(sum.hosts, hosts.split(' ').count() as u64, "{scope:?}");
        let top = show(store.top_hosts(scope, 2).await.unwrap());
        let with_findings: Vec<_> = hosts.split(' ').filter(|h| !h.contains("0/")).collect();
        let want = with_findings[..with_findings.len().min(2)].join(" ");
        assert_eq!(top, want, "{scope:?}: top 2");
    }
    let recent = store.recent_findings(Scope::All, 3).await.unwrap();
    assert_eq!(names(&recent), ["f", "d", "a"]);
}

#[tokio::test]
async fn a_host_shows_each_export_as_last_seen_with_its_worst_findings() {
    let (_dir, store) = temp_store().await;
    let export = |path: &str, detail: &str| {
        DiscoveryEvent::Export(ExportRecord {
            host: "h".into(),
            addr: None,
            export: ServerPath::from_raw_str(path),
            version: None,
            source: ExportSource::Explicit,
            groups: None,
            share_flags: Vec::new(),
            skip: None,
            mount: MountStatus::Denied {
                detail: detail.into(),
            },
            harvested: Vec::new(),
            queued: false,
        })
    };
    let hit = |export: &str, rel: &str, triage| finding("h", export, rel, "r", triage);
    let old = store.begin_scan(start(ScanKind::Scan)).await.unwrap();
    let batch = RecordBatch {
        findings: [
            hit("/one", "a", Triage::Green),
            hit("/one", "b", Triage::Black),
            hit("/one", "c", Triage::Red),
            hit("/one", "d", Triage::Black),
            hit("/two", "e", Triage::Red),
            finding("other", "/one", "x", "r", Triage::Black),
        ]
        .into(),
        discovery: vec![
            export("/two", "old"),
            check("/two", CheckStatus::Indicated, "old"),
            export("/three", "old"),
            check("/three", CheckStatus::Confirmed, "old"),
        ],
        walks: Vec::new(),
    };
    old.record_batch(batch).await.unwrap();
    let new = store.begin_scan(start(ScanKind::Scan)).await.unwrap();
    let batch = RecordBatch {
        discovery: vec![
            export("/two", "new"),
            check("/two", CheckStatus::Confirmed, "new"),
        ],
        ..RecordBatch::default()
    };
    new.record_batch(batch).await.unwrap();

    let (two_old, two_new) = ("/two 1 [e] old [old]", "[] new [new]");
    let three = "/three 0 [] old [old]";
    let one = "/one 4 [b d] - []";
    for (scope, want) in [
        (Scope::All, vec![one, three, "/two 1 [e] new [new]"]),
        (Scope::Scan(old.id()), vec![one, three, two_old]),
        (Scope::Scan(new.id()), vec![&format!("/two 0 {two_new}")]),
    ] {
        let topo = store.host_topology(scope, "h", 2).await.unwrap();
        let got: Vec<String> = topo
            .iter()
            .map(|t| {
                let detail = match t.export.discovery.as_ref().map(|d| &d.mount) {
                    Some(MountStatus::Denied { detail }) => detail,
                    _ => "-",
                };
                let checks: Vec<_> = t.misconfigs.iter().map(|m| &*m.record.evidence).collect();
                format!(
                    "{} {} [{}] {detail} [{}]",
                    t.export.export.as_str(),
                    t.finding_count,
                    names(&t.top).join(" "),
                    checks.join(" ")
                )
            })
            .collect();
        assert_eq!(got, want, "{scope:?}");
    }

    for (scope, min, want) in [
        (Scope::All, None, vec!["/three old", "/two new"]),
        (Scope::Scan(old.id()), None, vec!["/three old", "/two old"]),
        (Scope::Scan(old.id()), Some(Triage::Red), vec!["/three old"]),
    ] {
        let got = store.misconfigs(scope, min).await.unwrap();
        let got: Vec<_> = got
            .iter()
            .map(|m| format!("{} {}", m.record.export.as_str(), m.record.evidence))
            .collect();
        assert_eq!(got, want, "{scope:?} {min:?}");
    }
}

#[tokio::test]
async fn all_scans_show_an_export_as_last_walked() {
    let (_dir, store) = temp_store().await;
    let record = async |kind, path: &str, detail: &str, walked: bool, end: bool| {
        let rec = store.begin_scan(start(kind)).await.unwrap();
        let export = ServerPath::from_raw_str(path);
        let mut batch = RecordBatch {
            discovery: vec![DiscoveryEvent::Export(ExportRecord {
                host: "h".into(),
                addr: None,
                export: export.clone(),
                version: None,
                source: ExportSource::Explicit,
                groups: None,
                share_flags: Vec::new(),
                skip: None,
                mount: MountStatus::Denied {
                    detail: detail.into(),
                },
                harvested: Vec::new(),
                queued: true,
            })],
            ..RecordBatch::default()
        };
        if kind != ScanKind::Shell {
            batch
                .discovery
                .push(check(path, CheckStatus::Confirmed, detail));
        }
        if walked {
            batch.walks.push(ExportWalkReport {
                host: "h".into(),
                export,
                status: WalkStatus::Partial,
                counts: WalkCounts::default(),
            });
        }
        rec.record_batch(batch).await.unwrap();
        if end {
            rec.finish(
                ScanOutcome::Completed,
                ScanTotals::default(),
                serde_json::json!({}),
            )
            .await
            .unwrap();
        }
    };
    use ScanKind::{Enumerate, Recon, Scan, Shell};
    record(Scan, "/walked", "old", true, true).await;
    record(Enumerate, "/walked", "new", true, true).await;
    record(Scan, "/walked", "live", false, false).await;
    record(Recon, "/walked", "recon", false, true).await;
    record(Shell, "/walked", "shell", false, true).await;
    record(Recon, "/seen", "recon", false, true).await;
    record(Shell, "/seen", "shell", false, true).await;
    record(Shell, "/typed", "shell", false, true).await;
    record(Scan, "/started", "live", false, false).await;
    record(Shell, "/started", "shell", false, true).await;

    let show = |e: &ExportRow| {
        let detail = match e.discovery.as_ref().map(|d| &d.mount) {
            Some(MountStatus::Denied { detail }) => detail,
            _ => "-",
        };
        format!("{} {detail}", e.export.as_str())
    };
    let topo = store.host_topology(Scope::All, "h", 1).await.unwrap();
    let got: Vec<_> = topo.iter().map(|t| show(&t.export)).collect();
    let want = [
        "/seen recon",
        "/started live",
        "/typed shell",
        "/walked new",
    ];
    assert_eq!(got, want);
    let checks: Vec<_> = topo
        .iter()
        .flat_map(|t| t.misconfigs.iter().map(|m| &*m.record.evidence))
        .collect();
    assert_eq!(checks, ["recon", "live", "recon"], "each check as last run");

    for scope in [Scope::All, Scope::Scan(ScanId(1)), Scope::Scan(ScanId(8))] {
        let topo = store.host_topology(scope, "h", 1).await.unwrap();
        let of_host: Vec<_> = topo.iter().map(|t| show(&t.export)).collect();
        let all = store.exports(scope).await.unwrap();
        assert_eq!(
            all.iter().map(show).collect::<Vec<_>>(),
            of_host,
            "{scope:?}"
        );
    }
}

/// A later recon run, shell session or running scan never hides the results of a finished one.
#[tokio::test]
async fn the_default_scope_is_the_newest_finished_scan() {
    let (_dir, store) = temp_store().await;
    let latest = |what: &'static str, want: Option<ScanId>| {
        let store = store.clone();
        async move {
            let got = store.latest_scan().await.unwrap().map(|s| s.id);
            assert_eq!(got, want, "{what}");
            let scope = store.resolve_scope(ScanSelector::Latest).await.unwrap();
            assert_eq!(scope, want.map_or(Scope::All, Scope::Scan), "{what}");
        }
    };
    let finished = |kind| {
        let store = store.clone();
        async move { seed_scan(&store, kind, &[]).await.unwrap().id }
    };
    latest("nothing", None).await;
    let shell = finished(ScanKind::Shell).await;
    latest("only a shell session", Some(shell)).await;
    let recon = finished(ScanKind::Recon).await;
    latest("recon before shell", Some(recon)).await;
    let running = store.begin_scan(start(ScanKind::Scan)).await.unwrap();
    latest("a running scan before recon", Some(running.id())).await;
    let full = finished(ScanKind::Scan).await;
    let live = store.begin_scan(start(ScanKind::Scan)).await.unwrap();
    finished(ScanKind::Recon).await;
    finished(ScanKind::Shell).await;
    latest("newer recon, shell and running", Some(full)).await;
    let enumerate = finished(ScanKind::Enumerate).await;
    latest("enumerate", Some(enumerate)).await;

    let all = store.scan_briefs(9).await.unwrap();
    let ids: Vec<_> = all.iter().map(|b| b.id.0).collect();
    assert_eq!(ids, [8, 7, 6, 5, 4, 3, 2, 1], "newest first");
    let records = store.scans(None).await.unwrap();
    let brief = |s: &ScanRecord| (s.id, s.kind, s.status, s.stale, s.finished_at);
    let records: Vec<_> = records.iter().map(brief).collect();
    let all: Vec<_> = all
        .iter()
        .map(|b| (b.id, b.kind, b.status, b.stale, b.finished_at))
        .collect();
    assert_eq!(records, all);
    assert_eq!(store.scans(Some(3)).await.unwrap().len(), 3);
    assert_eq!(store.scan_briefs(3).await.unwrap().len(), 3);

    let limit = i64::try_from(STALE_AFTER.as_secs()).unwrap();
    for (quiet, stale) in [(limit - 60, false), (limit + 60, true)] {
        raw(&store)
            .execute(
                "UPDATE scans SET heartbeat_at = unixepoch() - ?1, \
                 started_at = unixepoch() + 9 WHERE id = ?2",
                params![quiet, live.id()],
            )
            .unwrap();
        let want = if stale { live.id() } else { enumerate };
        latest("a newer scan, quiet for a while", Some(want)).await;
        assert_eq!(
            store.scan(live.id()).await.unwrap().stale,
            stale,
            "{quiet} s"
        );
        let brief = &store.scan_briefs(1).await.unwrap()[0];
        assert_eq!((brief.id, brief.stale), (live.id(), stale), "{quiet} s");
    }

    for (text, want) in [
        ("latest", Some(ScanSelector::Latest)),
        ("ALL", Some(ScanSelector::All)),
        ("42", Some(ScanSelector::Id(ScanId(42)))),
        ("x", None),
        ("", None),
    ] {
        assert_eq!(text.parse().ok(), want, "{text:?}");
    }
    let by_id = store.resolve_scope(ScanSelector::Id(full)).await.unwrap();
    assert_eq!(by_id, Scope::Scan(full));
    let missing = store.resolve_scope(ScanSelector::Id(ScanId(42))).await;
    assert!(matches!(missing, Err(StoreError::ScanNotFound(ScanId(42)))));
}

#[tokio::test]
async fn annotations_change_only_what_exists_and_say_how_much() {
    let (_dir, store) = temp_store().await;
    seed(&store, &[red("a"), red("b")]).await;
    let (a, b, missing) = (FindingId(1), FindingId(2), FindingId(999));
    let twice = || vec![a, missing, a];
    let green = Some(Triage::Green);
    for (what, applied, want) in [
        ("star", store.set_starred(twice(), true).await, (1, 1)),
        ("star again", store.set_starred(twice(), true).await, (1, 0)),
        (
            "unstar the unstarred",
            store.set_starred(vec![b], false).await,
            (1, 0),
        ),
        (
            "review both",
            store.set_reviewed(vec![a, b], true).await,
            (2, 2),
        ),
        ("unreview", store.set_reviewed(vec![b], false).await, (1, 1)),
        (
            "override",
            store.set_triage_override(twice(), green).await,
            (1, 1),
        ),
        (
            "override both",
            store.set_triage_override(vec![a, b], green).await,
            (2, 1),
        ),
        (
            "back to the verdict",
            store.set_triage_override(vec![b], None).await,
            (1, 1),
        ),
        ("none", store.set_starred(vec![missing], true).await, (0, 0)),
    ] {
        let applied = applied.unwrap();
        assert_eq!((applied.matched, applied.changed), want, "{what}");
    }
    let row = store.finding(a).await.unwrap();
    assert_eq!(row.triage_override, green);
    assert_eq!(row.finding.triage, Triage::Red, "the verdict stays");
    assert!(row.annotation.starred && row.annotation.reviewed);
    let row = store.finding(b).await.unwrap();
    assert_eq!(
        (row.triage_override, row.annotation),
        (None, Annotation::default())
    );

    for (note, want) in [
        (Some(" n\n"), Some(" n\n")),
        (Some(" \t"), None),
        (None, None),
    ] {
        let note = note.map(str::to_owned);
        assert!(store.set_note(a, note.clone()).await.unwrap());
        let row = store.finding(a).await.unwrap();
        assert_eq!(row.annotation.notes.as_deref(), want, "{note:?}");
    }
    assert!(!store.set_note(missing, Some("x".into())).await.unwrap());
}
