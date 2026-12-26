use axum::http::Method;

use super::support::{ROUTES, TestApp, Verdict, attrs, auth_cookie, elements, request, texts};
use crate::core::Triage;

fn toast(reply: &super::support::Reply) -> String {
    let trigger: serde_json::Value = serde_json::from_str(reply.header("hx-trigger")).unwrap();
    assert_eq!(trigger["niffler:reload"], true);
    trigger["niffler:toast"]["message"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn a_star_review_or_note_changes_that_finding_only() {
    let app = TestApp::seeded().await;
    let mut want = app.verdicts().await;
    for (field, value) in [
        ("starred", "true"),
        ("starred", "true"),
        ("reviewed", "true"),
        ("starred", "false"),
        ("reviewed", "true"),
        ("reviewed", "false"),
        ("starred", " true "),
    ] {
        let on = value.trim() == "true";
        let path = if field == "starred" { "star" } else { "review" };
        let uri = format!("/api/findings/3/{path}");
        let form = format!("{field}={value}");
        let r = app.post(&uri, &form).await;
        assert_eq!(r.status, 200, "{form}: {}", r.body);
        if field == "starred" {
            want[2].1 = on;
        } else {
            want[2].2 = on;
        }
        assert_eq!(app.verdicts().await, want, "{form}");
        assert_eq!(attrs(&r.body, "hx-post"), [uri], "{form}");
        assert_eq!(attrs(&r.body, "aria-pressed"), [on.to_string()], "{form}");
        let next = format!(r#"{{"{field}":"{}"}}"#, !on);
        assert_eq!(attrs(&r.body, "hx-vals"), [next], "{form}");
    }
    let longest = "\u{e9}".repeat(16_384);
    for (form, note) in [
        (
            "note=+check+%26%0Athis%00+".to_owned(),
            Some("check &\nthis\0"),
        ),
        (format!("note={longest}"), Some(longest.as_str())),
        ("note=+%0A+".to_owned(), None),
        ("note=x".to_owned(), Some("x")),
        (String::from("other=x"), None),
    ] {
        let r = app.post("/api/findings/3/note", &form).await;
        assert_eq!(r.status, 200, "{form:.40}");
        want[2].3 = note.map(str::to_owned);
        assert_eq!(app.verdicts().await, want, "{form:.40}");
        let detail = app.html("/api/findings/3").await;
        let shown = elements(&detail);
        let shown = shown.iter().find(|e| e.tag == "textarea").unwrap();
        let note = note.unwrap_or_default().replace('\0', r"\x00");
        assert_eq!(shown.text, note, "{form:.40}");
    }
}

#[tokio::test]
async fn a_write_succeeds_whatever_encoding_the_client_accepts() {
    let app = TestApp::seeded().await;
    let cookie = auth_cookie();
    for (accept, encoding) in [
        (None, None),
        (Some("gzip, deflate, br"), Some("gzip")),
        (Some("identity;q=0, gzip"), Some("gzip")),
        (Some("identity;q=0"), None),
        (Some("*;q=0"), None),
        (Some("identity, *;q=0.5"), None),
        (Some("gzip;q=0.5, Identity; q=0.0"), Some("gzip")),
        (Some("br, *;q=0, identity;q=0, gzip;q=0"), None),
    ] {
        let mut headers = vec![
            ("cookie", cookie.as_str()),
            ("hx-request", "true"),
            ("sec-fetch-site", "same-origin"),
        ];
        headers.extend(accept.map(|a| ("accept-encoding", a)));
        let post = request(
            &Method::POST,
            "/api/findings/3/star",
            &headers,
            "starred=true",
        );
        assert_eq!(app.send(post).await.status, 200, "{accept:?}");
        let page = app
            .send(request(&Method::GET, "/findings", &headers, ""))
            .await;
        let got = page.headers.get("content-encoding");
        assert_eq!(got.map(|v| v.to_str().unwrap()), encoding, "{accept:?}");
    }
}

#[tokio::test]
async fn a_bulk_action_changes_the_selected_findings_only() {
    let app = TestApp::seeded().await;
    let mut want = app.verdicts().await;
    let own: Vec<Triage> = want.iter().map(|v| v.4).collect();
    for (form, ids, message) in [
        (
            "ids=1,2,5&action=star",
            &[1, 2, 5][..],
            "Starred 3 findings",
        ),
        ("ids=2&action=unstar", &[2], "Unstarred 1 finding"),
        (
            "ids=3,+4,4,&action=review",
            &[3, 4],
            "Marked 2 findings reviewed",
        ),
        (
            "ids=4,998,999&action=unreview",
            &[4],
            "Marked 1 finding unreviewed (2 no longer exist)",
        ),
        (
            "ids=2,5&action=triage&bulk_triage=black",
            &[2, 5],
            "Set severity to Black for 2 findings",
        ),
        (
            "ids=5&action=clear_triage&bulk_triage=red",
            &[5],
            "Restored the classifier severity of 1 finding",
        ),
    ] {
        let r = app.post("/api/findings/bulk", form).await;
        assert_eq!(r.status, 204, "{form}: {}", r.body);
        assert_eq!(toast(&r), message, "{form}");
        for (v, own) in want
            .iter_mut()
            .zip(&own)
            .filter(|(v, _)| ids.contains(&v.0))
        {
            match form.split('&').nth(1).unwrap() {
                "action=star" => v.1 = true,
                "action=unstar" => v.1 = false,
                "action=review" => v.2 = true,
                "action=unreview" => v.2 = false,
                "action=triage" => v.4 = Triage::Black,
                _ => v.4 = *own,
            }
        }
        assert_eq!(app.verdicts().await, want, "{form}");
    }
    let detail = app.html("/api/findings/2").await;
    assert_eq!(
        super::support::texts(&detail, "badge"),
        ["Black", "Red"],
        "the operator's verdict, then the classifier's"
    );

    let most: Vec<String> = (1..=1000).map(|i| i.to_string()).collect();
    let form = format!("ids={}&action=star", most.join(","));
    let r = app.post("/api/findings/bulk", &form).await;
    assert_eq!(toast(&r), "Starred 6 findings (994 no longer exist)");
}

#[tokio::test]
async fn a_bad_request_is_refused_and_changes_nothing() {
    let app = TestApp::seeded().await;
    let before = app.verdicts().await;
    let ids = |n: usize| (1..=n).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let over = |key: &str, max: usize| format!("{key}={}", "x".repeat(max + 1));
    let mut reads: Vec<(String, u16)> = Vec::new();
    for page in ["/dashboard", "/findings", "/hosts", "/scans"]
        .into_iter()
        .chain(["/api/findings", "/api/export/csv"])
    {
        reads.push((format!("{page}?scan=999"), 404));
        for bad in ["x", "0", "-1", "1.5", "1&scan=1", "%2F%2Fevil.example"] {
            reads.push((format!("{page}?scan={bad}"), 400));
        }
    }
    for uri in ["/findings", "/api/findings", "/api/export/csv"] {
        for bad in [
            "triage=purple".to_owned(),
            "page=abc".to_owned(),
            "page=18446744073709551616".to_owned(),
            "per_page=-1".to_owned(),
            over("q", 512),
            over("host", 1024),
            over("export", 16_384),
            over("rule", 1024),
        ] {
            reads.push((format!("{uri}?{bad}"), 400));
        }
        reads.push((format!("{uri}?q={}", "%C3%A9".repeat(512)), 200));
        reads.push((format!("{uri}?q=a%00b"), 200));
    }
    reads.extend([
        ("/?scan=%2F%2Fevil.example".to_owned(), 400),
        ("/api/findings/999".to_owned(), 404),
        ("/api/findings/x".to_owned(), 400),
        ("/api/host-exports".to_owned(), 400),
        ("/api/host-exports?host=".to_owned(), 400),
        (format!("/api/host-exports?{}", over("host", 1024)), 400),
        ("/api/host-exports?host=h&scan=999".to_owned(), 404),
        ("/api/export/xml".to_owned(), 404),
        ("/api/export/csv?ids=".to_owned(), 400),
        ("/api/export/csv?ids=1,x".to_owned(), 400),
        (format!("/api/export/csv?ids={}", ids(10_000)), 200),
        (format!("/api/export/csv?ids={}", ids(10_001)), 422),
    ]);
    for (uri, status) in reads {
        for method in [Method::GET, Method::HEAD] {
            let r = app.call(&method, &uri, "").await;
            assert_eq!(r.status.as_u16(), status, "{method} {uri:.80}");
        }
    }

    for (path, form, status) in [
        ("1/star", String::new(), 400),
        ("1/star", "starred=yes".to_owned(), 400),
        ("1/star", "starred=true&starred=true".to_owned(), 400),
        ("1/review", "starred=true".to_owned(), 400),
        ("999/star", "starred=true".to_owned(), 404),
        ("999/review", "reviewed=true".to_owned(), 404),
        ("999/note", "note=x".to_owned(), 404),
        ("x/star", "starred=true".to_owned(), 400),
        ("1/note", over("note", 16_384), 413),
        ("1/note", over("note", 256 * 1024), 413),
        ("bulk", "action=star".to_owned(), 400),
        ("bulk", "ids=+,,&action=star".to_owned(), 400),
        ("bulk", "ids=1,abc&action=star".to_owned(), 400),
        ("bulk", "ids=1,-2&action=star".to_owned(), 400),
        ("bulk", "ids=998,999&action=star".to_owned(), 404),
        ("bulk", "ids=1".to_owned(), 422),
        ("bulk", "ids=1&action=explode".to_owned(), 422),
        ("bulk", "ids=1&action=triage".to_owned(), 422),
        ("bulk", "ids=1&action=triage&bulk_triage=x".to_owned(), 422),
        ("bulk", format!("ids={}&action=star", ids(1001)), 422),
    ] {
        let r = app.post(&format!("/api/findings/{path}"), &form).await;
        assert_eq!(r.status.as_u16(), status, "{path} {form:.60}: {}", r.body);
        assert!(!r.headers.contains_key("hx-trigger"), "{path} {form:.60}");
    }
    assert_eq!(app.verdicts().await, before);
}

async fn assert_offers_and_accepts_no_change(app: &TestApp, before: &[Verdict]) {
    for (_, method, uri, form) in &ROUTES {
        let r = app.call(method, uri, form).await;
        if *method == Method::POST {
            assert!(
                matches!(r.status.as_u16(), 404 | 405),
                "{uri}: {}",
                r.status
            );
        } else {
            assert!(!r.status.is_client_error(), "{uri}: {}", r.status);
        }
    }
    assert_eq!(app.verdicts().await, before);
    for (uri, html) in app.documents().await {
        assert!(attrs(&html, "hx-post").is_empty(), "{uri}");
        assert!(
            !elements(&html).iter().any(|e| e.tag == "textarea"),
            "{uri}"
        );
    }
    let hint = texts(&app.html("/findings").await, "kbd-hint").concat();
    assert!(hint.ends_with("e expand"), "{hint}");
    let detail = app.html("/api/findings/1").await;
    assert_eq!(texts(&detail, "detail-note"), ["kept"]);
}

#[tokio::test]
async fn a_read_only_server_offers_and_accepts_no_change() {
    for read_only in [true, false] {
        let app = TestApp::seeded().await;
        app.post("/api/findings/1/note", "note=kept").await;
        app.post("/api/findings/1/star", "starred=true").await;
        let before = app.verdicts().await;
        let hint = texts(&app.html("/findings").await, "kbd-hint").concat();
        assert!(hint.ends_with("s star \u{b7} u reviewed"), "{hint}");
        let app = if read_only {
            app.read_only().await
        } else if crate::sys::is_root() {
            eprintln!("skipped: root may write every file");
            continue;
        } else {
            app.unwritable().await
        };
        assert_offers_and_accepts_no_change(&app, &before).await;
    }
}

#[tokio::test]
async fn a_database_failure_is_reported_without_details() {
    let app = TestApp::seeded().await.impatient().await;
    let lock = app.sql();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    for (_, method, uri, form) in &ROUTES {
        let r = app.call(method, uri, form).await;
        if *method == Method::POST {
            assert_eq!(r.status, 503, "{uri}");
            assert_eq!(r.header("retry-after"), "1", "{uri}");
            assert!(r.body.starts_with("database is busy"), "{uri}: {}", r.body);
        } else {
            assert!(!r.status.is_server_error(), "{uri} only reads");
        }
    }
    lock.execute_batch("ROLLBACK").unwrap();

    app.sql()
        .execute_batch("ALTER TABLE scans RENAME TO gone1; ALTER TABLE findings RENAME TO gone2;")
        .unwrap();
    let skip = |uri: &str| uri == "/" || uri.starts_with("/static/");
    for (_, method, uri, form) in ROUTES.iter().filter(|r| !skip(r.2)) {
        let r = app.call(method, uri, form).await;
        assert_eq!(r.status, 500, "{method} {uri}");
        let mime = if uri.starts_with("/api/") {
            "text/plain"
        } else {
            "text/html"
        };
        assert!(r.header("content-type").starts_with(mime), "{method} {uri}");
        let body = r.body.to_lowercase();
        assert!(body.contains("see server log"), "{method} {uri}: {body}");
        for detail in ["gone", "no such", "sql", "t.db"] {
            assert!(!body.contains(detail), "{method} {uri}: {body}");
        }
    }
}
