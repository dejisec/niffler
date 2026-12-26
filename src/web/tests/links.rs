use std::collections::BTreeSet;

use axum::http::Method;

use super::support::{
    TestApp, app_links, attrs, auth_cookie, basic, elements, finding, param, request, row_ids,
    seed_hostile, texts,
};
use crate::core::Triage;
use crate::store::testing::seed_scan;
use crate::store::{ScanKind, ScanStart};
use crate::web::state::{FindingsState, decode};

fn count(text: &str) -> usize {
    text.split(' ').next().unwrap().parse().unwrap()
}

/// A finding's detail is the same in every scan.
fn is_detail(link: &str) -> bool {
    link.starts_with("/api/findings/")
}

#[tokio::test]
async fn a_link_with_hostile_values_finds_what_it_was_made_from() {
    let app = TestApp::new().await;
    seed_hostile(&app).await;
    let long = format!("/{}", "\u{1b}".repeat(4095));
    let many: Vec<_> = [
        ("fe80::1%eth0", "/a b&c#d%25+?"),
        ("padded", "/srv/x "),
        ("long", long.as_str()),
    ]
    .iter()
    .flat_map(|(host, export)| {
        (0..25).map(move |i| finding(host, export, &format!("f{i}"), "R", Triage::Red))
    })
    .collect();
    app.seed(&many).await;
    let html = app.html("/hosts?scan=all").await;
    let hosts = elements(&html);
    let links = hosts.iter().filter(|e| e.has_class("host-group-count"));
    let drills = hosts.iter().filter(|e| e.attr("hx-get").is_some());
    let mut seen = 0;
    for (link, drill) in links.zip(drills) {
        let found = row_ids(&app.html(link.attr("href").unwrap()).await).len();
        assert_eq!(found, count(&link.text), "{link:?}");
        let exports = app.html(drill.attr("hx-get").unwrap()).await;
        let listed: usize = texts(&exports, "export-count")
            .iter()
            .filter(|t| t.ends_with("finding") || t.ends_with("findings"))
            .map(|t| count(t))
            .sum();
        assert_eq!(listed, found, "{drill:?}");
        for all in app_links(&exports) {
            let rows = app.html(&all).await;
            assert_eq!(row_ids(&rows).len(), 25, "{all}");
            assert_eq!(texts(&rows, "chip-clear").len(), 1, "{all}");
        }
        seen += 1;
    }
    assert_eq!(seen, 13);

    let evil = "a+b&c#d%25 \u{e9}\"<\u{202e}=;";
    let padded = format!(" {evil} ");
    for sort in [
        "severity",
        "rule",
        "host",
        "path",
        "size",
        "modified",
        "first_seen",
        "last_seen",
    ] {
        for show in ["all", "starred", "reviewed", "unreviewed", "changed"] {
            for dir in ["asc", "desc"] {
                let sent = serde_urlencoded::to_string([
                    ("scan", "2"),
                    ("triage", "red"),
                    ("host", evil),
                    ("export", &padded),
                    ("rule", evil),
                    ("q", evil),
                    ("sort", sort),
                    ("dir", dir),
                    ("show", show),
                    ("page", "3"),
                    ("per_page", "20"),
                ])
                .unwrap();
                let state = |q: &str| FindingsState::parse(decode(Some(q)).unwrap()).unwrap();
                let first = state(&sent);
                assert_eq!((first.q.as_deref(), first.page), (Some(evil), 3));
                assert_eq!(first.export.as_deref(), Some(padded.as_str()));
                assert_eq!(state(&first.query_string()), first, "{sent}");
            }
        }
    }

    let cookie = auth_cookie();
    let uri = "/api/findings?q=f&sort=size&dir=asc&per_page=10&page=2&host=fe80::1%25eth0";
    for (history, name, other) in [
        ("push", "hx-push-url", "hx-replace-url"),
        ("", "hx-replace-url", "hx-push-url"),
    ] {
        let headers = [("cookie", cookie.as_str()), ("x-niffler-history", history)];
        let r = app.send(request(&Method::GET, uri, &headers, "")).await;
        assert!(!r.headers.contains_key(other), "{history:?}");
        let page = app.html(r.header(name)).await;
        assert_eq!(
            row_ids(&page),
            row_ids(&r.body),
            "the address bar shows the same rows"
        );
        assert_eq!(row_ids(&page).len(), 10);
        let (prev, next) = (attrs(&page, "href"), "page=3");
        let next = prev.iter().find(|h| h.contains(next)).expect("a next page");
        assert_eq!(row_ids(&app.html(next).await).len(), 5, "{next}");
    }
}

#[tokio::test]
async fn pages_open_on_the_latest_finished_scan_and_their_links_stay_on_it() {
    const PAGES: [&str; 4] = ["/dashboard", "/findings", "/hosts", "/scans"];
    let app = TestApp::seeded().await;
    seed_scan(&app.store, ScanKind::Recon, &[]).await.unwrap();
    let live = app
        .store
        .begin_scan(ScanStart {
            kind: ScanKind::Scan,
            targets: vec!["t".to_owned()],
            settings: serde_json::json!({}),
        })
        .await
        .unwrap();
    live.record(&[finding("live", "/e", "f", "R", Triage::Red)])
        .await
        .unwrap();
    for page in &PAGES[..3] {
        let newer: Vec<String> = app_links(&app.html(page).await)
            .into_iter()
            .filter(|l| !is_detail(l) && param(l, "scan").as_deref() != Some("1"))
            .collect();
        assert_eq!(newer, [format!("{page}?scan=3"), format!("{page}?scan=2")]);
        let chosen = app.html(&format!("{page}?scan=1")).await;
        for link in app_links(&chosen).iter().filter(|l| !is_detail(l)) {
            assert_eq!(param(link, "scan").as_deref(), Some("1"), "{page}: {link}");
        }
    }
    app.seed(&basic()[..1]).await;

    let mut todo: Vec<String> = PAGES.iter().map(|p| format!("{p}?scan=1")).collect();
    let mut seen = BTreeSet::new();
    while let Some(uri) = todo.pop() {
        if !seen.insert(uri.clone()) {
            continue;
        }
        let r = app.get(&uri).await;
        assert_eq!(r.status, 200, "{uri}: {}", r.body);
        if uri.starts_with("/api/export/") {
            continue;
        }
        let selected: Vec<String> = elements(&r.body)
            .iter()
            .filter(|e| e.tag == "option" && e.attr("selected").is_some())
            .filter_map(|e| e.attr("value").map(str::to_owned))
            .collect();
        if PAGES[..3].iter().any(|p| uri.starts_with(p)) {
            assert_eq!(selected[0], "1", "{uri}");
        }
        for link in app_links(&r.body) {
            let kept = param(&link, "scan").as_deref() == Some("1");
            let other_scan = uri.starts_with("/scans");
            assert!(
                kept || other_scan || is_detail(&link),
                "{uri} links to {link}"
            );
            if kept || is_detail(&link) {
                todo.push(link);
            }
        }
    }
    assert!(seen.len() > 30, "{seen:?}");
    for page in &PAGES[..3] {
        let links = app_links(&app.html(page).await);
        assert!(
            links
                .iter()
                .all(|l| is_detail(l) || param(l, "scan").as_deref() == Some("4")),
            "{page} moves on to the new scan: {links:?}"
        );
    }
    for (uri, to) in [
        ("/", "/dashboard"),
        ("/?scan=3", "/dashboard?scan=3"),
        ("/?scan=ALL", "/dashboard?scan=all"),
        ("/?scan_id=7&x=//evil", "/dashboard?scan=7"),
    ] {
        assert_eq!(app.get(uri).await.header("location"), to, "{uri}");
    }
}
