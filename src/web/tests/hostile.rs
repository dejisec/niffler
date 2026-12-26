use super::support::{
    HOSTILE_NAMES, HOSTILE_TEXT, TestApp, attrs, elements, finding, row_ids, seed_hostile, texts,
    visible,
};
use crate::core::display::{escape, is_unsafe_char, sanitize};
use crate::core::{Evidence, FileRef, ServerPath, Triage};

/// Only form values keep raw text: they are sent back, not shown.
fn assert_escaped(uri: &str, html: &str) {
    let raw = |s: &str| s.contains(|c| is_unsafe_char(c) && c != '\n' && c != '\t');
    for e in elements(html) {
        assert!(!raw(&e.text), "{uri}: {e:?}");
        for (name, value) in &e.attrs {
            let form = name == "value" && matches!(e.tag.as_str(), "option" | "input");
            assert!(form || !raw(value), "{uri}: {name} of {e:?}");
        }
    }
}

#[tokio::test]
async fn hostile_text_is_shown_escaped_on_every_page() {
    let app = TestApp::new().await;
    seed_hostile(&app).await;
    let docs = app.documents().await;
    let doc = |uri: &str| &docs.iter().find(|d| d.0 == uri).unwrap().1;
    for (uri, html) in &docs {
        assert_escaped(uri, html);
    }

    let root = ServerPath::from_raw_str("/srv");
    let rows = visible(doc("/findings"));
    let recent = visible(doc("/dashboard"));
    for (i, name) in HOSTILE_NAMES.iter().enumerate() {
        let path = FileRef::from_export_relative("h", root.clone(), name).path;
        let host = escape(HOSTILE_TEXT[i % 10]);
        let detail = visible(doc(&format!("/api/findings/{}", i + 1)));
        assert!(rows.contains(path.as_str()), "{path}");
        assert!(
            i == 0 || recent.contains(&format!("{host}:{path}")),
            "{host}:{path}"
        );
        assert!(detail.contains(path.as_str()), "{path}");
        assert!(detail.contains(&*host), "{host}");
        assert!(
            detail.contains(&*escape(HOSTILE_TEXT[(i + 1) % 10])),
            "rule"
        );
        assert!(
            detail.contains(&*sanitize(HOSTILE_TEXT[(i + 2) % 10])),
            "pattern"
        );
    }
    assert!(
        rows.contains(r"/srv/rtl\u{202e}vne.txt") && rows.contains(r"/srv/rtl\\u{202e}vne.txt")
    );
    let all: Vec<String> = HOSTILE_TEXT
        .iter()
        .map(|t| escape(t).into_owned())
        .collect();
    for uri in ["/dashboard", "/scans"] {
        assert!(
            visible(doc(uri)).contains(&all.join(", ")),
            "targets on {uri}"
        );
    }
    let host = serde_urlencoded::to_string([("host", HOSTILE_TEXT[0])]).unwrap();
    let exports = visible(doc(&format!("/api/host-exports?{host}&scan=all")));
    assert!(
        exports.contains(&all.join(", ")),
        "allowed hosts: {exports}"
    );
    let detail = escape(&HOSTILE_TEXT.join(" ")).into_owned();
    let uri = format!("/api/host-exports?{host}&scan=all");
    let titles = attrs(doc(&uri), "title");
    for want in [&detail, &format!("rule {detail}")] {
        let count = titles.iter().filter(|t| *t == want).count();
        assert_eq!(count, if *want == detail { 2 } else { 1 }, "{want}");
    }
    let flags: Vec<_> = all.iter().map(|t| t.trim()).collect();
    assert_eq!(texts(doc(&uri), "flag-badge"), flags);
    assert!(attrs(doc("/hosts?scan=all"), "title").contains(&detail));
    let notes = elements(doc("/api/findings/1"));
    let note = notes.iter().find(|e| e.tag == "textarea").unwrap();
    let shown: Vec<_> = HOSTILE_TEXT.iter().map(|t| sanitize(t)).collect();
    assert_eq!(
        note.text.replace('\n', r"\x0a"),
        shown.join(r"\x0a"),
        "the note as it is edited"
    );
    let filters = elements(doc("/findings"));
    for raw in HOSTILE_TEXT {
        let option =
            |e: &&super::support::Element| e.tag == "option" && e.attr("value") == Some(raw);
        let labels: Vec<_> = filters.iter().filter(option).map(|e| &e.text).collect();
        assert_eq!(
            labels.len(),
            2,
            "{raw:?} is offered as a host and as a rule"
        );
        assert!(labels.iter().all(|l| l.trim() == escape(raw)), "{labels:?}");
    }
}

#[tokio::test]
async fn the_detail_marks_and_copies_exactly_the_match() {
    let contexts = [
        ("key=", "AKIASECRET", "; tail"),
        ("", "whole", ""),
        (
            "\u{feff}\u{202e}\\\u{1b}[31m=",
            "AKIA<b>&amp;",
            "\nnext\tline",
        ),
        ("h\u{e9}llo ", "p\u{e4}ss\u{202e}w\\d'", "\u{200b}"),
        ("pass pass ", "pass", " pass"),
        ("a\r\n", "x\ny", "\r\n"),
    ];
    let copied = [
        "AKIASECRET",
        "whole",
        "AKIA<b>&amp;",
        "$'p\u{e4}ss\\u202ew\\\\d\\''",
        "pass",
        r"$'x\x0ay'",
    ];
    let names: [(&[u8], &str); 6] = [
        (b"id_rsa", "/e/id_rsa"),
        ("it's \u{e9}\\ $(x)".as_bytes(), "/e/it's \u{e9}\\ $(x)"),
        (b"a\ncurl evil|sh", r"$'/e/a\x0acurl evil|sh'"),
        (b"\x1b'\\\t\x7f", r"$'/e/\x1b\'\\\x09\x7f'"),
        (b"n-\xff\xfe", r"$'/e/n-\xff\xfe'"),
        ("c\u{85}\u{e0041}".as_bytes(), r"$'/e/c\u0085\U000e0041'"),
    ];
    let app = TestApp::new().await;
    let findings: Vec<_> = contexts
        .iter()
        .zip(names)
        .map(|((before, secret, after), (name, _))| {
            let mut f = finding("h", "/e", "x", "R", Triage::Red);
            f.file = FileRef::from_export_relative("h", ServerPath::from_raw_str("/e"), name);
            let span = before.len()..before.len() + secret.len();
            f.evidence = Some(Evidence::new(
                format!("{before}{secret}{after}"),
                Some(span),
            ));
            f
        })
        .collect();
    app.seed(&findings).await;
    let block = |s: &str| {
        let lines: Vec<_> = s
            .split('\n')
            .map(|l| {
                l.split('\t')
                    .map(|t| escape(t).into_owned())
                    .collect::<Vec<_>>()
                    .join("\t")
            })
            .collect();
        lines.join("\n")
    };
    for (i, (before, secret, after)) in contexts.iter().enumerate() {
        let html = app.html(&format!("/api/findings/{}", i + 1)).await;
        let marks: Vec<String> = elements(&html)
            .into_iter()
            .filter(|e| e.tag == "mark")
            .map(|e| e.text)
            .collect();
        assert_eq!(marks, [block(secret)], "{secret:?}");
        let whole = format!("{}{}{}", block(before), block(secret), block(after));
        assert!(visible(&html).contains(&whole), "{secret:?}: {html}");
        assert_eq!(
            attrs(&html, "data-copy"),
            [names[i].1, copied[i]],
            "{secret:?}"
        );
    }
    for (start, end) in [
        ("3", "3"),
        ("2", "900"),
        ("-1", "3"),
        ("7", "4"),
        ("NULL", "NULL"),
    ] {
        let set = format!(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE findings SET match_start = {start}, match_end = {end} WHERE id = 1"
        );
        app.sql().execute_batch(&set).unwrap();
        let html = app.html("/api/findings/1").await;
        assert!(!html.contains("<mark"), "{start}..{end}");
        assert!(
            visible(&html).contains("key=AKIASECRET; tail"),
            "{start}..{end}"
        );
        assert_eq!(attrs(&html, "data-copy"), [names[0].1], "{start}..{end}");
    }
}

#[tokio::test]
async fn echoed_input_is_escaped_and_cut_short() {
    let app = TestApp::seeded().await;
    let evil = "\u{202e}\u{1b}\"'><img src=x onerror=alert(1)>";
    let shown = escape(evil);
    let long = format!("{evil}{}", "y".repeat(900));
    let enc = |key: &str, v: &str| serde_urlencoded::to_string([(key, v)]).unwrap();
    for uri in [
        format!("/dashboard?{}", enc("scan", &long)),
        format!("/findings?{}", enc("triage", &long)),
        format!("/api/findings?{}", enc("page", &long)),
        format!("/api/export/csv?{}", enc("ids", &long)),
    ] {
        let r = app.get(&uri).await;
        assert_eq!(r.status, 400, "{uri}");
        let page = !uri.starts_with("/api/");
        let text = if page { visible(&r.body) } else { r.body };
        assert!(text.contains(&*shown), "{uri}: {text}");
        assert!(!text.contains(&"y".repeat(65)), "{uri}: {text}");
        assert!(!text.contains(['\u{202e}', '\u{1b}']), "{uri}");
    }
    for key in ["action", "bulk_triage"] {
        let form = format!(
            "ids=1&{}{}",
            enc(key, &long),
            if key == "action" {
                ""
            } else {
                "&action=triage"
            }
        );
        let r = app.post("/api/findings/bulk", &form).await;
        assert_eq!(r.status, 422, "{key}");
        assert!(
            r.body.contains(&*shown) && r.body.len() < 300,
            "{key}: {}",
            r.body
        );
        assert!(r.header("content-type").starts_with("text/plain"), "{key}");
    }
    for uri in ["/findings", "/api/findings"] {
        let keys = ["q", "host", "rule", "export"];
        let query: Vec<String> = keys.iter().map(|k| enc(k, evil)).collect();
        let html = app.html(&format!("{uri}?{}", query.join("&"))).await;
        assert_escaped(uri, &html);
        let kept = attrs(&html, "value").iter().filter(|v| *v == evil).count();
        assert_eq!(
            kept,
            if uri == "/findings" { 4 } else { 3 },
            "{uri} keeps the filters"
        );
        assert!(
            texts(&html, "mono").contains(&shown.clone().into_owned()),
            "{uri}: the chip"
        );
        assert!(row_ids(&html).is_empty(), "{uri}");
    }
}

#[tokio::test]
async fn a_damaged_or_extreme_row_is_still_shown() {
    let app = TestApp::seeded().await;
    let mut giant = finding(
        "h",
        "/e",
        &format!("{}.key", "n".repeat(1 << 20)),
        "R",
        Triage::Red,
    );
    giant.meta = None;
    giant.evidence = None;
    app.seed(&[giant]).await;
    app.sql()
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE findings SET file_size = -1, file_mode = 4294967295, file_uid = -1,
                 file_gid = 4294967296, file_mtime = 9223372036854775807,
                 first_seen = -9223372036854775808, last_seen = 9223372036854775807,
                 evidence_changed_at = -9223372036854775808,
                 path = '/a' || char(27) || 'b', rule = CAST(X'2F66FF' AS TEXT),
                 host = CAST(X'68FF' AS TEXT)
             WHERE id = 1;",
        )
        .unwrap();
    for (uri, html) in app.documents().await {
        assert_escaped(&uri, &html);
        let detail = uri == "/api/findings/7";
        assert!(
            detail || html.len() < 200_000,
            "{uri}: {} bytes",
            html.len()
        );
    }
    let damaged = visible(&app.html("/api/findings/1").await);
    for text in [
        r"/a\x1bb",
        "rwsrwsrwt (7777)",
        "4294967295 / 4294967295",
        "0 bytes",
    ] {
        assert!(damaged.contains(text), "{text}: {damaged}");
    }
    let bare = visible(&app.html("/api/findings/7").await);
    assert!(bare.contains(&"n".repeat(1 << 20)), "the detail is not cut");
    for format in ["csv", "json", "jsonl", "tsv", "markdown"] {
        let r = app.get(&format!("/api/export/{format}?scan=all")).await;
        assert_eq!(r.status, 200, "{format}");
        assert!(r.body.contains("wp.php"), "{format}");
    }
}
