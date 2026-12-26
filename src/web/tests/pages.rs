use super::support::{
    TestApp, app_links, attrs, basic, elements, export_record, finding, param, row_ids, texts,
    visible,
};
use crate::core::{
    CheckStatus, DiscoveryEvent, ExportRecord, ExportWalkReport, HostOutcome, HostRecord,
    MisconfigKind, MountStatus, ServerPath, ShareFlag, SkipReason, Triage, WalkCounts, WalkFailure,
    WalkStatus,
};
use crate::store::{RecordBatch, ScanOutcome};
use crate::web::view::share;

#[tokio::test]
async fn the_findings_table_follows_its_query() {
    let app = TestApp::seeded().await;
    app.post("/api/findings/bulk", "ids=2,6&action=star").await;
    app.post("/api/findings/bulk", "ids=6&action=review").await;
    for (query, want) in [
        ("", &[4, 1, 6, 2, 3, 5][..]),
        (
            "triage=&host=&export=&rule=&q=&sort=&dir=&show=&page=&per_page=",
            &[4, 1, 6, 2, 3, 5],
        ),
        (
            "sort=bogus&dir=sideways&show=nope&unknown=1",
            &[4, 1, 6, 2, 3, 5],
        ),
        ("dir=asc", &[5, 3, 2, 6, 1, 4]),
        ("sort=size", &[1, 2, 3, 4, 5, 6]),
        ("sort=file_size&dir=asc", &[6, 5, 4, 3, 2, 1]),
        ("triage=BLACK", &[4, 1]),
        ("host=+10.0.0.1+", &[1, 2, 3]),
        ("export=/exports/www", &[4, 6, 5]),
        ("rule=Config", &[6, 3]),
        ("q=wp.php", &[6]),
        ("show=starred", &[6, 2]),
        ("show=unreviewed&triage=red", &[2]),
        ("sort=size&per_page=4&page=2", &[5, 6]),
        ("sort=size&per_page=4&page=18446744073709551615", &[5, 6]),
        ("sort=size&per_page=0&page=0", &[1]),
        ("host=nowhere", &[]),
    ] {
        let page = app.html(&format!("/findings?{query}")).await;
        let fragment = app.html(&format!("/api/findings?{query}")).await;
        assert!(
            page.contains("<html") && !fragment.contains("<html"),
            "{query}"
        );
        for html in [&page, &fragment] {
            let mut got = row_ids(html);
            let mut want = want.to_vec();
            if !query.contains("sort=") && !query.contains("dir=") {
                got.sort_unstable();
                want.sort_unstable();
            }
            assert_eq!(got, want, "{query}");
        }
        for (key, value) in [("host", "nowhere"), ("rule", "Config"), ("triage", "BLACK")] {
            if !query.contains(&format!("{key}={value}")) {
                continue;
            }
            let kept = elements(&page).into_iter().any(|e| {
                e.attr("selected").is_some()
                    && e.attr("value")
                        .is_some_and(|v| v.eq_ignore_ascii_case(value))
            });
            assert!(kept, "{query}: the form keeps {key}");
        }
    }
    let page = app.html("/findings?sort=size&dir=asc&per_page=4").await;
    let sorted: Vec<String> = elements(&page)
        .iter()
        .filter(|e| e.attr("aria-sort").is_some_and(|s| s != "none"))
        .map(|e| e.attr("aria-sort").unwrap().to_owned())
        .collect();
    assert_eq!(sorted, ["ascending"]);
    assert!(visible(&page).contains("of 6 "), "the total");
}

#[tokio::test]
async fn every_page_counts_the_findings_of_the_chosen_scan() {
    let app = TestApp::seeded().await;
    let second = [
        basic().remove(0),
        finding("10.0.0.3", "/n", "a", "R", Triage::Red),
        finding("10.0.0.3", "/n", "b", "R", Triage::Yellow),
    ];
    app.seed(&second).await;
    for (scan, tiers, shares, hosts) in [
        (
            "1",
            ["2", "2", "1", "1"],
            &["33%", "33%", "17%", "17%"][..],
            &["3", "3"][..],
        ),
        (
            "2",
            ["1", "1", "1", "0"],
            &["34%", "33%", "33%"],
            &["2", "1"],
        ),
        (
            "all",
            ["2", "3", "2", "1"],
            &["25%", "38%", "25%", "12%"],
            &["3", "3", "2"],
        ),
    ] {
        let html = app.html(&format!("/dashboard?scan={scan}")).await;
        assert_eq!(texts(&html, "stat-number"), tiers, "{scan}");
        let bar: Vec<String> = elements(&html)
            .iter()
            .filter(|e| e.attr("class").is_some_and(|c| c.starts_with("seg-")))
            .map(|e| e.text.trim().to_owned())
            .collect();
        assert_eq!(bar, shares, "{scan}");
        assert_eq!(texts(&html, "host-count"), hosts, "{scan}");
        let total: usize = hosts.iter().map(|h| h.parse::<usize>().unwrap()).sum();
        assert_eq!(texts(&html, "sc-findings"), [total.to_string()], "{scan}");
        for (link, tier) in app_links(&html)
            .iter()
            .filter(|l| l.contains("triage="))
            .zip(tiers)
        {
            let rows = row_ids(&app.html(link).await).len();
            assert_eq!(rows.to_string(), tier, "{link}");
        }
        let listed: Vec<String> = texts(
            &app.html(&format!("/hosts?scan={scan}")).await,
            "host-group-count",
        )
        .iter()
        .map(|t| t.split(' ').next().unwrap().to_owned())
        .collect();
        assert_eq!(listed, hosts, "{scan}");
    }
    app.sql()
        .execute_batch("UPDATE scans SET status = 'running', finished_at = NULL, heartbeat_at = 0 WHERE id = 2")
        .unwrap();
    let html = app.html("/scans").await;
    assert_eq!(
        texts(&html, "scan-status"),
        ["running (stale)", "completed"]
    );
    let counts: Vec<String> = elements(&html)
        .iter()
        .filter(|e| {
            e.attr("href")
                .is_some_and(|h| h.starts_with("/findings?") && e.has_class("scan-link"))
        })
        .map(|e| e.text.clone())
        .collect();
    assert_eq!(counts, ["3", "6"]);
}

#[tokio::test]
async fn a_host_lists_its_exports_with_their_problems_and_worst_findings() {
    let app = TestApp::new().await;
    let checks = [
        (MisconfigKind::NoRootSquash, CheckStatus::Confirmed),
        (MisconfigKind::SubtreeEscape, CheckStatus::Inconclusive),
    ];
    let mut found: Vec<_> = (0..24)
        .map(|i| finding("h", "/big", &format!("f{i}"), "R", Triage::Green))
        .collect();
    found.push(finding("h", "/big", "worst", "R", Triage::Black));
    found.push(finding("other", "/big", "x", "R", Triage::Black));
    for f in [found, vec![]] {
        app.seed_export(("h", "/big"), &["h"], &["10.0.0.0/8", "lab"], &checks, f)
            .await;
    }
    app.seed(&[finding("h", "/small", "one", "R", Triage::Red)])
        .await;
    for (scan, exports, badges, rows) in [
        ("1", &["25 findings"][..], 1, 20),
        ("2", &["0 findings"], 1, 0),
        ("3", &["1 finding"], 0, 1),
        ("all", &["25 findings", "1 finding"], 1, 21),
    ] {
        let html = app
            .html(&format!("/api/host-exports?host=h&scan={scan}"))
            .await;
        let counts: Vec<String> = texts(&html, "export-count")
            .into_iter()
            .filter(|t| t.contains("finding"))
            .collect();
        assert_eq!(counts, exports, "{scan}");
        let named = vec!["no_root_squash confirmed"; badges];
        assert_eq!(texts(&html, "misconfig-badge"), named, "{scan}");
        assert_eq!(texts(&html, "badge").len(), rows, "{scan}");
        if rows >= 20 {
            assert_eq!(texts(&html, "badge")[0], "Black", "{scan}: the worst first");
            let all = app_links(&html);
            assert_eq!(all.len(), 1, "{scan}");
            assert_eq!(param(&all[0], "export").as_deref(), Some("/big"), "{scan}");
            assert_eq!(row_ids(&app.html(&all[0]).await).len(), 25, "{scan}");
        }
        if badges > 0 {
            assert_eq!(
                texts(&html, "export-meta"),
                ["v3", "10.0.0.0/8, lab"],
                "{scan}"
            );
        }
    }
    let none = app.html("/api/host-exports?host=nobody&scan=all").await;
    assert!(attrs(&none, "class").contains(&"empty-state".to_owned()));
}

/// Label, class and title of every badge of this class.
fn badges(html: &str, class: &str) -> Vec<(String, String, String)> {
    elements(html)
        .iter()
        .filter(|e| e.has_class(class))
        .map(|e| {
            let classes = e.attr("class").unwrap();
            let own = classes.rsplit(' ').next().unwrap();
            (
                e.text.trim().to_owned(),
                own.rsplit('-').next().unwrap().to_owned(),
                e.attr("title").unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn an_export_shows_how_its_walk_ended() {
    use ScanOutcome::{Completed, Interrupted};
    let app = TestApp::new().await;
    let base = || export_record("h", "/x");
    let queued = || ExportRecord {
        queued: true,
        ..base()
    };
    let mount = |mount| ExportRecord { mount, ..base() };
    let denied = || MountStatus::Denied {
        detail: r"no\way".into(),
    };
    let failed = || MountStatus::Failed {
        detail: "timed out".into(),
    };
    let skip = |skip| ExportRecord {
        skip: Some(skip),
        ..mount(failed())
    };
    let walk = |status| Some((status, WalkCounts::default()));
    let gaps = WalkCounts {
        dirs_denied: 2,
        dirs_failed: 1,
        dirs_truncated: 3,
        depth_truncated: 4,
        dirs_vanished: 5,
        budget_exhausted: true,
        ..WalkCounts::default()
    };
    let outer = ServerPath::from_bytes(b"/a\nb");
    let discarded = SkipReason::Discarded {
        rule: "SkipBackups".into(),
    };
    let covered = SkipReason::NotWalkable {
        note: "walked from /".into(),
    };
    let rows = [
        (
            "complete",
            Some(queued()),
            walk(WalkStatus::Complete),
            Some(Completed),
            None,
        ),
        (
            "partial",
            Some(queued()),
            Some((WalkStatus::Partial, gaps)),
            Some(Completed),
            Some((
                "partial",
                "interrupted",
                "directories: 2 denied \u{b7} 1 failed \u{b7} 3 incomplete \u{b7} \
                 4 at depth limit \u{b7} a walk limit was reached",
            )),
        ),
        (
            "covered",
            Some(queued()),
            walk(WalkStatus::Covered { by: outer }),
            Some(Completed),
            Some(("covered", "none", r"walked as part of /a\x0ab")),
        ),
        (
            "denied",
            Some(queued()),
            walk(WalkStatus::Failed(WalkFailure::Denied)),
            Some(Completed),
            Some((
                "denied",
                "failed",
                "permission denied for every identity tried",
            )),
        ),
        (
            "unreachable",
            Some(queued()),
            walk(WalkStatus::Failed(WalkFailure::Unreachable)),
            Some(Completed),
            Some(("unreachable", "failed", "")),
        ),
        (
            "host unavailable",
            Some(queued()),
            walk(WalkStatus::Failed(WalkFailure::HostUnavailable)),
            Some(Completed),
            Some(("host unavailable", "failed", "")),
        ),
        (
            "failed, never listed by discovery",
            None,
            walk(WalkStatus::Failed(WalkFailure::ExportFatal(
                r"stale \ handle".into(),
            ))),
            Some(Completed),
            Some(("failed", "failed", r"stale \\ handle")),
        ),
        (
            "cancelled",
            Some(queued()),
            walk(WalkStatus::Cancelled),
            Some(Interrupted),
            Some((
                "cancelled",
                "interrupted",
                "the scan stopped before the walk ended",
            )),
        ),
        (
            "interrupted before its report",
            Some(queued()),
            None,
            Some(Interrupted),
            Some((
                "cancelled",
                "interrupted",
                "the scan stopped before the walk ended",
            )),
        ),
        (
            "no report",
            Some(queued()),
            None,
            Some(Completed),
            Some(("outcome unknown", "interrupted", "")),
        ),
        (
            "discarded by a rule, mount failed",
            Some(skip(discarded.clone())),
            None,
            Some(Completed),
            Some(("skipped", "none", "rule SkipBackups")),
        ),
        (
            "skipped in a running scan",
            Some(skip(covered)),
            None,
            None,
            Some(("skipped", "none", "walked from /")),
        ),
        (
            "mount denied",
            Some(mount(denied())),
            None,
            Some(Completed),
            Some(("denied at mount", "failed", r"no\\way")),
        ),
        (
            "mount denied in a running scan",
            Some(mount(denied())),
            None,
            None,
            Some(("denied at mount", "failed", r"no\\way")),
        ),
        (
            "mount failed",
            Some(mount(failed())),
            None,
            Some(Completed),
            Some(("mount failed", "failed", "timed out")),
        ),
        (
            "mount failed, the walker retries",
            Some(ExportRecord {
                queued: true,
                ..mount(failed())
            }),
            None,
            None,
            Some(("not finished", "interrupted", "")),
        ),
        (
            "queued in a running scan",
            Some(queued()),
            None,
            None,
            Some(("not finished", "interrupted", "")),
        ),
        (
            "neither queued nor failed",
            Some(base()),
            None,
            Some(Completed),
            Some(("not walked", "none", "")),
        ),
        ("only findings", None, None, Some(Completed), None),
    ];
    for (case, export, walk, end, want) in rows {
        let batch = RecordBatch {
            findings: [finding("h", "/x", "f", "R", Triage::Red)].into(),
            discovery: export.into_iter().map(DiscoveryEvent::Export).collect(),
            walks: walk
                .into_iter()
                .map(|(status, counts)| ExportWalkReport {
                    host: "h".into(),
                    export: ServerPath::from_raw_str("/x"),
                    status,
                    counts,
                })
                .collect(),
        };
        let id = app.seed_batch(&["h"], batch, end).await.0;
        let own = |l: &str, c: &str, t: &str| (l.to_owned(), c.to_owned(), t.to_owned());
        let fragment = app
            .html(&format!("/api/host-exports?host=h&scan={id}"))
            .await;
        let shown: Vec<_> = want.iter().map(|&(l, c, t)| own(l, c, t)).collect();
        assert_eq!(badges(&fragment, "scan-status"), shown, "{case}");
        let page = app.html(&format!("/hosts?scan={id}")).await;
        let total: Vec<_> = want
            .iter()
            .map(|&(l, c, _)| own(&format!("1 {l}"), c, ""))
            .collect();
        assert_eq!(badges(&page, "scan-status"), total, "{case}: the host");
    }
}

#[tokio::test]
async fn a_host_counts_its_exports_by_outcome() {
    let app = TestApp::new().await;
    let export = |path: &str, mount| {
        DiscoveryEvent::Export(ExportRecord {
            mount,
            ..export_record("h", path)
        })
    };
    let denied = || MountStatus::Denied {
        detail: String::new(),
    };
    let report = |path: &str, status| ExportWalkReport {
        host: "h".into(),
        export: ServerPath::from_raw_str(path),
        status,
        counts: WalkCounts::default(),
    };
    let batch = RecordBatch {
        discovery: vec![
            export("/idle", MountStatus::NotAttempted),
            export("/a", denied()),
            export("/b", denied()),
        ],
        walks: vec![
            report("/c", WalkStatus::Partial),
            report("/d", WalkStatus::Complete),
        ],
        ..RecordBatch::default()
    };
    app.seed_batch(&["h"], batch, Some(ScanOutcome::Completed))
        .await;
    let labels = texts(&app.html("/hosts").await, "scan-status");
    assert_eq!(labels, ["2 denied at mount", "1 partial", "1 not walked"]);
}

#[tokio::test]
async fn a_host_that_was_not_listed_says_so() {
    let app = TestApp::new().await;
    let detail = || "it broke".to_owned();
    for (outcome, want) in [
        (
            HostOutcome::ListingFailed { detail: detail() },
            Some(("listing failed", "failed")),
        ),
        (
            HostOutcome::Unsupported { detail: detail() },
            Some(("unsupported", "interrupted")),
        ),
        (
            HostOutcome::ResolveFailed { detail: detail() },
            Some(("not resolved", "failed")),
        ),
        (HostOutcome::NoExports, None),
        (HostOutcome::Exports { count: 1 }, None),
    ] {
        let record = HostRecord {
            host: "h".into(),
            addr: None,
            portmap: "open".into(),
            nfs_port: "open".into(),
            outcome,
        };
        let batch = RecordBatch {
            discovery: vec![DiscoveryEvent::Host(record)],
            ..RecordBatch::default()
        };
        let id = app
            .seed_batch(&["h"], batch, Some(ScanOutcome::Completed))
            .await
            .0;
        let want: Vec<_> = want
            .iter()
            .map(|&(l, c)| (l.to_owned(), c.to_owned(), detail()))
            .collect();
        for scan in [id.to_string(), "all".to_owned()] {
            let page = app.html(&format!("/hosts?scan={scan}")).await;
            assert_eq!(badges(&page, "scan-status"), want, "scan={scan}");
        }
    }
}

#[tokio::test]
async fn checks_and_flags_are_badges_coloured_by_severity() {
    use CheckStatus::{Confirmed, Indicated};
    use MisconfigKind::{InsecurePort, NoRootSquash, SubtreeEscape, WorldExport};
    let app = TestApp::new().await;
    for (checks, want) in [
        (
            &[
                (WorldExport, Indicated),
                (InsecurePort, Indicated),
                (NoRootSquash, Confirmed),
            ][..],
            &[
                ("no_root_squash confirmed", "red"),
                ("world_export indicated", "yellow"),
            ][..],
        ),
        (
            &[(NoRootSquash, Indicated), (SubtreeEscape, Confirmed)],
            &[
                ("subtree_escape confirmed", "red"),
                ("no_root_squash indicated", "yellow"),
            ],
        ),
    ] {
        let id = app
            .seed_export(("h", "/x"), &["h"], &["proof"], checks, vec![])
            .await
            .0;
        let html = app
            .html(&format!("/api/host-exports?host=h&scan={id}"))
            .await;
        let want: Vec<_> = want
            .iter()
            .map(|&(l, c)| (l.to_owned(), c.to_owned(), "proof".to_owned()))
            .collect();
        assert_eq!(badges(&html, "misconfig-badge"), want);
    }
    let flag = |rule: &str, triage| ShareFlag {
        rule: rule.into(),
        triage,
    };
    let export = ExportRecord {
        share_flags: vec![
            flag("BackupShare", Triage::Green),
            flag("HomeShare", Triage::Black),
        ],
        ..export_record("h", "/x")
    };
    let batch = RecordBatch {
        discovery: vec![DiscoveryEvent::Export(export)],
        ..RecordBatch::default()
    };
    app.seed_batch(&["h"], batch, Some(ScanOutcome::Completed))
        .await;
    let html = app.html("/api/host-exports?host=h").await;
    let title = |t: &str| format!("flagged by an export rule ({t})");
    assert_eq!(
        badges(&html, "flag-badge"),
        [
            ("HomeShare".to_owned(), "black".to_owned(), title("Black")),
            ("BackupShare".to_owned(), "green".to_owned(), title("Green")),
        ]
    );
}

#[tokio::test]
async fn the_pager_offers_only_pages_that_exist() {
    let app = TestApp::seeded().await;
    for (page, want) in [
        (1, [("prev", false), ("next", true)]),
        (2, [("prev", true), ("next", true)]),
        (3, [("prev", true), ("next", false)]),
    ] {
        let html = app.html(&format!("/findings?per_page=2&page={page}")).await;
        let pager: Vec<_> = elements(&html)
            .into_iter()
            .filter(|e| e.has_class("pagination-btn"))
            .collect();
        assert_eq!(pager.len(), want.len(), "{page}");
        for (e, (rel, enabled)) in pager.iter().zip(want) {
            let what = format!("page {page}: {e:?}");
            assert_eq!(e.attr("href").is_some(), enabled, "{what}");
            assert_eq!(e.attr("rel"), enabled.then_some(rel), "{what}");
            // What the stylesheet dims; a span is never `:disabled`.
            assert_eq!(
                e.attr("aria-disabled"),
                (!enabled).then_some("true"),
                "{what}"
            );
            assert_eq!(e.attr("role"), (!enabled).then_some("link"), "{what}");
        }
    }
}

#[tokio::test]
async fn wide_tables_scroll_in_their_own_box() {
    let app = TestApp::seeded().await;
    for uri in ["/findings", "/scans"] {
        let html = app.html(uri).await;
        let all = elements(&html);
        let at = all.iter().position(|e| e.has_class("data-table")).unwrap();
        assert!(all[at - 1].has_class("table-scroll"), "{uri}");
    }
}

#[test]
fn a_bar_shows_every_count_but_zero() {
    for (n, max, want) in [
        (0, 0, 0),
        (0, 9, 0),
        (1, u64::MAX, 1),
        (1, 1000, 1),
        (1, 2, 50),
        (999, 1000, 99),
        (7, 7, 100),
        (9, 7, 100),
        (u64::MAX, u64::MAX, 100),
    ] {
        assert_eq!(share(n, max), want, "{n} of {max}");
    }
}

#[tokio::test]
async fn an_empty_findings_table_says_why() {
    let app = TestApp::new().await;
    let why = async |app: &TestApp, query: &str| {
        let html = app.html(&format!("/findings?{query}")).await;
        assert!(visible(&html).contains("No results"), "{query}");
        texts(&html, "empty-state")
    };
    for query in ["", "scan=all", "q=x"] {
        assert_eq!(why(&app, query).await, ["No scans yet"], "{query}");
    }
    app.seed(&[]).await;
    for (query, want) in [
        ("", "No findings in this scan"),
        ("scan=1", "No findings in this scan"),
        ("scan=all", "No findings in any scan"),
        ("triage=red", "No findings match your filters"),
        ("host=h", "No findings match your filters"),
        ("export=/e", "No findings match your filters"),
        ("rule=r", "No findings match your filters"),
        ("q=x", "No findings match your filters"),
        ("show=starred", "No findings match your filters"),
    ] {
        assert_eq!(why(&app, query).await, [want], "{query}");
    }
}

#[tokio::test]
async fn a_count_of_one_is_singular() {
    let app = TestApp::new().await;
    let f = vec![finding("h", "/e", "f", "R", Triage::Red)];
    app.seed_export(("h", "/e"), &["h"], &[], &[], f).await;
    let html = app.html("/dashboard?scan=all").await;
    for want in ["1 scan", "1 host", "1 unique finding"] {
        let text = visible(&html);
        assert!(text.contains(want), "{want}");
        assert!(!text.contains(&format!("{want}s")), "{want}s");
    }
    app.sql()
        .execute_batch("UPDATE scans SET hosts_probed = 1, exports_found = 1")
        .unwrap();
    let html = app.html("/dashboard?scan=1").await;
    for want in ["1 host", "1 export", "1 finding"] {
        let text = visible(&html);
        assert!(text.contains(want), "{want}");
        assert!(!text.contains(&format!("{want}s")), "{want}s");
    }
    app.seed(&basic()).await;
    let html = app.html("/dashboard?scan=all").await;
    for want in ["2 scans", "3 hosts", "7 unique findings"] {
        assert!(visible(&html).contains(want), "{want}");
    }
}

#[tokio::test]
async fn every_page_can_be_found_around_without_seeing_it() {
    let app = TestApp::seeded().await;
    for page in ["dashboard", "findings", "hosts", "scans"] {
        let html = app.html(&format!("/{page}")).await;
        let all = elements(&html);
        let first = all.iter().find(|e| e.tag == "a").unwrap();
        assert_eq!(first.attr("href"), Some("#main"), "{page}");
        assert!(
            all.iter()
                .any(|e| e.tag == "main" && e.attr("id") == Some("main")),
            "{page}"
        );
        let current: Vec<_> = all
            .iter()
            .filter(|e| e.attr("aria-current") == Some("page"))
            .map(|e| e.text.trim().to_lowercase())
            .collect();
        assert_eq!(current, [page]);
    }
    let titles = |html: &str| -> Vec<String> {
        let titles = elements(html).into_iter().filter(|e| e.tag == "h2");
        titles.map(|e| e.text.trim().to_owned()).collect()
    };
    assert_eq!(
        titles(&app.html("/dashboard").await),
        [
            "Scan #1",
            "Severity Distribution",
            "Top Hosts",
            "Recent Findings"
        ]
    );
    assert_eq!(
        titles(&app.html("/api/findings/1").await),
        ["Match Details", "File Metadata"]
    );
}

#[tokio::test]
async fn a_control_keeps_its_id_when_it_is_replaced() {
    // htmx gives the focus back to the element with the same id.
    let app = TestApp::seeded().await;
    let ids = |html: &str| attrs(html, "id");
    let query = "export=/exports/www&per_page=1&page=2";
    for path in ["/findings", "/api/findings"] {
        let got = ids(&app.html(&format!("{path}?{query}")).await);
        for id in [
            "page-prev",
            "page-next",
            "chip-clear",
            "show-all",
            "show-unreviewed",
        ] {
            assert!(got.iter().any(|g| g == id), "{path}: {id}");
        }
    }
    let table = ids(&app.html("/findings").await);
    for (id, form) in [("star", "starred=true"), ("review", "reviewed=true")] {
        let button = app.post(&format!("/api/findings/2/{id}"), form).await;
        let id = format!("{id}-2");
        assert_eq!(ids(&button.body), [id.as_str()]);
        assert!(table.contains(&id));
    }
}

#[tokio::test]
async fn an_overridden_severity_is_marked_in_the_table() {
    let app = TestApp::seeded().await;
    app.post(
        "/api/findings/bulk",
        "ids=2&action=triage&bulk_triage=green",
    )
    .await;
    let html = app.html("/findings").await;
    assert_eq!(texts(&html, "override-mark"), ["*"]);
    assert_eq!(visible(&html).matches("set by an operator").count(), 1);
}
