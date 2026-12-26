use std::collections::{BTreeMap, BTreeSet};

use axum::body::Body;
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use regex::Regex;

use super::support::{
    HOST, ROUTES, Reply, TestApp, attrs, auth_cookie, elements, request, seed_hostile,
};
use crate::nfs::probe::scripted::{Logs, share_callsite_interest};
use crate::web::security::{SecurityConfig, TEST_COOKIE, TEST_TOKEN, Token};
use crate::web::{AuthMode, ServeOptions};

const METHODS: [Method; 7] = [
    Method::GET,
    Method::HEAD,
    Method::OPTIONS,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
];

#[tokio::test]
async fn every_route_but_the_assets_needs_the_token() {
    let app = TestApp::seeded().await;
    let routes = app.router_text();
    let routes = routes.split("fallback_router").next().unwrap();
    let served: BTreeSet<String> = Regex::new(r#"RouteId\(\d+\): "([^"]+)""#)
        .unwrap()
        .captures_iter(routes)
        .map(|c| c[1].to_owned())
        .collect();
    let listed: BTreeSet<String> = ROUTES.iter().map(|r| r.0.to_owned()).collect();
    assert_eq!(served, listed, "ROUTES must list every route of the router");

    let before = app.verdicts().await;
    let unknown = ("", Method::GET, "/nope", "");
    for (_, _, uri, form) in ROUTES.iter().chain([&unknown]) {
        let public = uri.starts_with("/static/");
        for method in &METHODS {
            let r = app
                .send(request(method, uri, &[("hx-request", "true")], form))
                .await;
            assert_eq!(
                r.status == StatusCode::UNAUTHORIZED,
                !public,
                "{method} {uri}"
            );
            if !public {
                assert_eq!(r.header("www-authenticate"), "Bearer", "{method} {uri}");
            }
        }
    }
    assert_eq!(app.verdicts().await, before);

    for (_, right, uri, form) in &ROUTES {
        for method in &METHODS {
            let status = app.call(method, uri, form).await.status;
            if method == right || (*right == Method::GET && *method == Method::HEAD) {
                assert!(
                    status.is_success() || status.is_redirection(),
                    "{method} {uri}: {status}"
                );
            } else {
                assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {uri}");
            }
        }
    }
}

/// Query, headers, and whether they sign in.
type Presented = (String, Vec<(&'static str, String)>, bool);

#[tokio::test]
async fn only_the_exact_token_signs_in_however_it_is_presented() {
    let app = TestApp::seeded().await;
    let near = [
        String::new(),
        TEST_TOKEN[1..].to_owned(),
        format!("{TEST_TOKEN}x"),
        TEST_TOKEN.to_uppercase(),
        format!("{}X", &TEST_TOKEN[..TEST_TOKEN.len() - 1]),
        format!("X{}", &TEST_TOKEN[1..]),
        format!("{TEST_TOKEN},{TEST_TOKEN}"),
    ];
    let mine = auth_cookie();
    let mut cases: Vec<Presented> = vec![
        (format!("?token={TEST_TOKEN}"), vec![], true),
        (
            format!("?token={TEST_TOKEN}&token={TEST_TOKEN}"),
            vec![],
            true,
        ),
        (
            String::new(),
            vec![("cookie", format!("a=b; {mine};c=d"))],
            true,
        ),
        (
            String::new(),
            vec![("cookie", "a=b".into()), ("cookie", mine.clone())],
            true,
        ),
        (
            String::new(),
            vec![("authorization", format!("bearer {TEST_TOKEN}"))],
            true,
        ),
        (String::new(), vec![], false),
        (
            String::new(),
            vec![("authorization", format!("Basic {TEST_TOKEN}"))],
            false,
        ),
        (
            String::new(),
            vec![("authorization", TEST_TOKEN.into())],
            false,
        ),
        (
            String::new(),
            vec![("cookie", format!("niffler_other={TEST_TOKEN}"))],
            false,
        ),
        (
            String::new(),
            vec![("cookie", format!("x{TEST_COOKIE}={TEST_TOKEN}"))],
            false,
        ),
        (
            format!("?token={TEST_TOKEN}&token=wrong"),
            vec![("cookie", mine.clone())],
            false,
        ),
        ("?token=wrong".into(), vec![("cookie", mine.clone())], false),
        (
            String::new(),
            vec![("authorization", "Bearer wrong".into()), ("cookie", mine)],
            false,
        ),
    ];
    for bad in near {
        cases.push((format!("?token={bad}"), vec![], false));
        cases.push((
            String::new(),
            vec![("authorization", format!("Bearer {bad}"))],
            false,
        ));
        cases.push((
            String::new(),
            vec![("cookie", format!("{TEST_COOKIE}={bad}"))],
            false,
        ));
    }
    for (query, headers, ok) in cases {
        let what = format!("{query} {headers:?}");
        let uri = format!("/dashboard{query}");
        let headers: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let r = app.send(request(&Method::GET, &uri, &headers, "")).await;
        assert_eq!(r.status, if ok { 200 } else { 401 }, "{what}");
        assert_eq!(
            r.headers.contains_key(header::SET_COOKIE),
            ok && !query.is_empty(),
            "{what}: a cookie comes only from a valid link"
        );
    }

    let uri = format!("/api/findings/1/star?token={TEST_TOKEN}");
    let r = app.post(&uri, "starred=true").await;
    assert_eq!(r.status, 401, "a link never authorizes a write");
    assert!(!app.verdicts().await[0].1);
}

#[tokio::test]
async fn the_sign_in_link_sets_a_strict_cookie_and_opens_only_known_pages() {
    let app = TestApp::seeded().await;
    for (path, query, target) in [
        ("/", "", "/"),
        ("/dashboard", "", "/dashboard"),
        ("/hosts", "scan=3", "/hosts?scan=3"),
        ("/scans", "", "/scans"),
        (
            "/findings",
            "scan=1&q=a+b%26c%22%3E%3B",
            "/findings?scan=1&q=a+b%26c%22%3E%3B",
        ),
        ("//evil.example/", "", "/"),
        ("//evil.example/findings", "scan=2", "/?scan=2"),
        ("/\\evil.example/", "", "/"),
        ("/%5Cevil.example/", "", "/"),
        ("/findings/../x", "", "/"),
        ("/api/export/csv", "", "/"),
        ("/api/findings/1", "", "/"),
    ] {
        let uri = format!("{path}?token={TEST_TOKEN}&{query}");
        for method in [Method::GET, Method::HEAD] {
            let r = app.send(request(&method, &uri, &[], "")).await;
            assert_eq!(r.status, 200, "{method} {uri}");
            assert_eq!(
                r.header("set-cookie"),
                format!("{TEST_COOKIE}={TEST_TOKEN}; Path=/; HttpOnly; SameSite=Strict"),
                "{method} {uri}"
            );
            if method == Method::HEAD {
                continue;
            }
            let refresh: Vec<String> = elements(&r.body)
                .iter()
                .filter(|e| e.attr("http-equiv") == Some("refresh"))
                .map(|e| e.attr("content").unwrap().to_owned())
                .collect();
            assert_eq!(refresh, [format!("0; url={target}")], "{uri}");
            assert!(attrs(&r.body, "href").contains(&target.to_owned()), "{uri}");
            assert!(!r.body.contains(TEST_TOKEN), "{uri}");
        }
    }
}

#[tokio::test]
async fn the_token_appears_in_no_page_header_or_log() {
    share_callsite_interest();
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let app = TestApp::seeded().await;
    let assert_clean = |what: &str, r: &Reply| {
        assert!(!r.body.contains(TEST_TOKEN), "{what}");
        for (name, value) in r.headers.iter().filter(|(n, _)| *n != header::SET_COOKIE) {
            let value = String::from_utf8_lossy(value.as_bytes());
            assert!(!value.contains(TEST_TOKEN), "{what}: {name}");
        }
    };
    for (_, method, uri, form) in &ROUTES {
        assert_clean(uri, &app.call(method, uri, form).await);
    }
    for (uri, body) in app.documents().await {
        assert!(!body.contains(TEST_TOKEN), "{uri}");
    }
    let bearer = format!("Bearer {TEST_TOKEN}");
    let link = format!("/findings?token={TEST_TOKEN}");
    let bad = format!("{link}&token=0ther-s3cret");
    for (what, uri, headers) in [
        ("link", link.as_str(), vec![]),
        ("mixed link", bad.as_str(), vec![]),
        ("bearer", "/hosts", vec![("authorization", bearer.as_str())]),
        ("twice", "/", vec![("host", "evil"), ("cookie", &bearer)]),
    ] {
        assert_clean(
            what,
            &app.send(request(&Method::GET, uri, &headers, "")).await,
        );
    }
    let evil = Request::get(&link)
        .header(header::HOST, "evil.example")
        .body(Body::empty())
        .unwrap();
    assert_clean("wrong host", &app.send(evil).await);
    app.sql()
        .execute_batch("ALTER TABLE findings RENAME TO gone")
        .unwrap();
    assert_clean("failure", &app.get("/findings").await);

    let log = logs.text();
    assert!(
        log.contains("path=/findings"),
        "requests are logged: {log:.500}"
    );
    for secret in [TEST_TOKEN, "0ther-s3cret", "token="] {
        assert!(!log.contains(secret), "{secret} is in the log");
    }
    let options = ServeOptions {
        db: "x.db".into(),
        bind: "127.0.0.1".parse().unwrap(),
        port: 0,
        allow_remote: false,
        allowed_hosts: vec![],
        auth: AuthMode::Token(TEST_TOKEN.to_owned()),
        read_only: false,
    };
    assert!(!format!("{options:?}").contains(TEST_TOKEN));
}

#[tokio::test]
async fn a_request_must_name_exactly_one_allowed_host() {
    let allowed = ["Kali.Local.".to_owned(), "docker_web_1".to_owned()];
    let token = Token::from_validated(TEST_TOKEN.to_owned());
    let app = TestApp::seeded()
        .await
        .secured_by(SecurityConfig::new(Some(token), &allowed).unwrap());
    let bearer = format!("Bearer {TEST_TOKEN}");
    let to = |uri: &str, hosts: &[&[u8]]| {
        let mut b = Request::get(uri).header(header::AUTHORIZATION, &bearer);
        for h in hosts {
            b = b.header(header::HOST, HeaderValue::from_bytes(h).unwrap());
        }
        b.body(Body::empty()).unwrap()
    };
    for host in [
        "localhost",
        "LocalHost:9999",
        "localhost.:80",
        "localhost:",
        "127.0.0.1:8080",
        "10.1.2.3",
        "[::1]:8080",
        "[fe80::1]",
        "kali.local:1",
        "KALI.LOCAL.",
        "docker_web_1:8080",
    ] {
        for uri in ["/dashboard", "/static/css/niffler.css"] {
            let r = app.send(to(uri, &[host.as_bytes()])).await;
            assert_eq!(r.status, 200, "{host} {uri}");
        }
    }
    for host in [
        "evil.example",
        "evil.example:8080",
        "localhost.evil.example",
        "127.0.0.1.evil.example",
        "evil.example:127.0.0.1",
        "kali.local.evil",
        "xkali.local",
        "docker-web-1",
        "[localhost]:8080",
        "[::1",
        "[::1]x",
        "::1",
        "0x7f.1",
        "2130706433",
        "localhost:+80",
        "localhost:80:80",
        "localhost:99999",
        "localhost@evil.example",
        "ev\u{202e}il.example",
        ":8080",
        "",
    ] {
        for uri in ["/dashboard", "/static/css/niffler.css"] {
            let r = app.send(to(uri, &[host.as_bytes()])).await;
            assert_eq!(r.status, 421, "{host} {uri}");
            assert!(!r.body.contains('\u{202e}'), "{host}: raw in {}", r.body);
        }
    }
    let r = app.send(to("/dashboard", &[&[b'a'; 5000]])).await;
    assert!(r.status == 421 && r.body.len() < 1000, "{}", r.body.len());
    for (what, uri, hosts, status) in [
        ("none", "/dashboard", vec![], 400),
        (
            "two",
            "/dashboard",
            vec![HOST.as_bytes(), HOST.as_bytes()],
            400,
        ),
        ("bad URI", "http://evil.example/dashboard", vec![], 421),
        ("good URI", "http://127.0.0.1/dashboard", vec![], 200),
    ] {
        assert_eq!(app.send(to(uri, &hosts)).await.status, status, "{what}");
    }
}

#[tokio::test]
async fn a_write_must_come_from_this_very_site() {
    let own = format!("http://{HOST}");
    let hx = ("hx-request", "true");
    let refused: [&[(&str, &str)]; 11] = [
        &[],
        &[("origin", &own), ("sec-fetch-site", "same-origin")],
        &[("hx-request", "false")],
        &[hx, ("origin", "http://evil.example")],
        &[hx, ("origin", "null")],
        &[hx, ("origin", "https://127.0.0.1:8080")],
        &[hx, ("origin", "http://127.0.0.1:3000")],
        &[hx, ("origin", "http://127.0.0.1")],
        &[hx, ("origin", "http://127.0.0.1:8080.evil.example")],
        &[hx, ("sec-fetch-site", "cross-site")],
        &[hx, ("origin", &own), ("sec-fetch-site", "same-site")],
    ];
    let accepted: [&[(&str, &str)]; 4] = [
        &[hx],
        &[hx, ("sec-fetch-site", "none")],
        &[hx, ("origin", &own)],
        &[hx, ("origin", &own), ("sec-fetch-site", "same-origin")],
    ];
    let cookie = auth_cookie();
    let open = SecurityConfig::for_tests().without_token();
    for (mode, app) in [
        ("token", TestApp::seeded().await),
        ("no token", TestApp::seeded().await.secured_by(open)),
    ] {
        let before = app.verdicts().await;
        let writes = || ROUTES.iter().filter(|r| r.1 == Method::POST);
        let send = |uri: &'static str, form: &'static str, headers: &[(&str, &str)]| {
            let mut all = vec![("cookie", cookie.as_str())];
            all.extend(headers);
            app.send(request(&Method::POST, uri, &all, form))
        };
        for (_, _, uri, form) in writes() {
            for headers in refused {
                let r = send(uri, form, headers).await;
                assert_eq!(r.status, 403, "{mode}: {uri} {headers:?}");
            }
        }
        assert_eq!(app.verdicts().await, before, "{mode}");
        for (_, _, uri, form) in writes() {
            for headers in accepted {
                let r = send(uri, form, headers).await;
                assert!(r.status.is_success(), "{mode}: {uri} {headers:?}");
            }
        }
        assert_ne!(app.verdicts().await, before, "{mode}");
    }

    let app = TestApp::seeded().await;
    let bearer = format!("Bearer {TEST_TOKEN}");
    let script = [
        ("authorization", bearer.as_str()),
        ("sec-fetch-site", "cross-site"),
    ];
    let r = app
        .send(request(
            &Method::POST,
            "/api/findings/1/star",
            &script,
            "starred=true",
        ))
        .await;
    assert_eq!(r.status, 200, "a browser never adds a bearer token itself");
}

#[tokio::test]
async fn every_kind_of_response_carries_the_security_headers() {
    let app = TestApp::seeded().await;
    let anon =
        |uri: &str, headers: &[(&str, &str)]| app.send(request(&Method::GET, uri, headers, ""));
    let css = attrs(&app.html("/dashboard").await, "href")
        .into_iter()
        .find(|h| h.starts_with("/static/"))
        .unwrap();
    let etag = app.get(&css).await.header("etag").to_owned();
    let big = "n".repeat(300 * 1024);
    let mut seen = vec![
        (
            "landing",
            200,
            anon(&format!("/?token={TEST_TOKEN}"), &[]).await,
        ),
        ("sign-in", 401, anon("/", &[]).await),
        ("two hosts", 400, anon("/", &[("host", HOST)]).await),
        ("blocked", 403, {
            let cookie = auth_cookie();
            let headers = [("cookie", cookie.as_str())];
            app.send(request(
                &Method::POST,
                "/api/findings/bulk",
                &headers,
                "x=1",
            ))
            .await
        }),
        ("redirect", 303, app.get("/").await),
        ("page", 200, app.get("/dashboard").await),
        ("fragment", 200, app.get("/api/findings").await),
        ("export", 200, app.get("/api/export/json").await),
        (
            "write",
            204,
            app.post("/api/findings/bulk", "ids=1&action=star").await,
        ),
        ("missing page", 404, app.get("/nope").await),
        ("wrong method", 405, app.post("/hosts", "").await),
        (
            "too large",
            413,
            app.post("/api/findings/1/note", &big).await,
        ),
        ("versioned asset", 200, app.get(&css).await),
        (
            "same asset",
            304,
            anon(&css, &[("if-none-match", &etag)]).await,
        ),
        (
            "other version",
            200,
            app.get("/static/css/niffler.css?v=0").await,
        ),
        ("missing asset", 404, app.get("/static/../Cargo.toml").await),
    ];
    app.sql()
        .execute_batch("ALTER TABLE findings RENAME TO gone")
        .unwrap();
    seen.push(("failure", 500, app.get("/api/findings").await));
    for (what, status, r) in &seen {
        assert_eq!(r.status, *status, "{what}: {:.200}", r.body);
        for (name, value) in [
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cross-origin-resource-policy", "same-origin"),
            (
                "cache-control",
                match *what {
                    "versioned asset" | "same asset" => "public, max-age=31536000, immutable",
                    "other version" => "no-cache",
                    _ => "no-store",
                },
            ),
        ] {
            assert_eq!(r.header(name), value, "{what}: {name}");
        }
        let csp: BTreeMap<&str, &str> = r
            .header("content-security-policy")
            .split(';')
            .filter_map(|d| d.trim().split_once(' '))
            .collect();
        for (directive, sources) in [
            ("default-src", "'none'"),
            ("script-src", "'self'"),
            ("style-src", "'self'"),
            ("connect-src", "'self'"),
            ("form-action", "'self'"),
            ("frame-ancestors", "'none'"),
            ("base-uri", "'none'"),
        ] {
            assert_eq!(csp.get(directive), Some(&sources), "{what}: {directive}");
        }
    }
}

#[tokio::test]
async fn no_page_contains_what_the_csp_blocks_or_an_asset_that_is_missing() {
    let hostile = TestApp::new().await;
    seed_hostile(&hostile).await;
    let read_only = TestApp::seeded().await.read_only().await;
    let mut assets: BTreeMap<String, String> = BTreeMap::new();
    for (name, app) in [
        ("empty", TestApp::new().await),
        ("filled", TestApp::seeded().await),
        ("hostile", hostile),
        ("read-only", read_only),
    ] {
        for (uri, html) in app.documents().await {
            let what = format!("{name} {uri}");
            let mut ids = BTreeSet::new();
            for e in elements(&html) {
                assert_inert(&what, &e);
                if let Some(id) = e.attr("id") {
                    assert!(ids.insert(id.to_owned()), "{what}: two #{id}");
                }
                for a in ["href", "src"] {
                    if let Some(url) = e.attr(a).filter(|u| u.starts_with("/static/")) {
                        assets.insert(url.to_owned(), e.tag.clone());
                    }
                }
            }
        }
    }
    let app = TestApp::new().await;
    assert_eq!(assets.len(), 4, "{assets:?}");
    let urls = Regex::new(r#"url\(["']?([^"')]+)"#).unwrap();
    for (url, tag) in assets {
        let r = app.get(&url).await;
        assert_eq!(r.status, 200, "{url}");
        let mime = if tag == "link" {
            "text/css"
        } else {
            "application/javascript"
        };
        assert!(r.header("content-type").starts_with(mime), "{url}");
        assert!(
            r.header("cache-control").contains("immutable"),
            "{url} names the version it serves"
        );
        for font in urls.captures_iter(&r.body).filter(|_| tag == "link") {
            let r = app.get(&font[1]).await;
            assert_eq!(r.status, 200, "{url}: {}", &font[1]);
            assert_eq!(r.header("content-type"), "font/woff2", "{}", &font[1]);
        }
    }
}

/// Nothing that runs script, loads from elsewhere or needs an inline style.
fn assert_inert(what: &str, e: &super::support::Element) {
    const TAGS: &str = " a bdi body button code div fieldset form h1 h2 head html input label legend \
        link main mark meta nav noscript option p script select span table tbody td textarea th \
        thead title tr ul li ";
    assert!(
        e.tag.is_empty() || TAGS.contains(&format!(" {} ", e.tag)),
        "{what}: <{}>",
        e.tag
    );
    if e.tag == "script" {
        assert!(
            e.attr("src").is_some() && e.text.trim().is_empty(),
            "{what}: {e:?}"
        );
    }
    for (name, value) in &e.attrs {
        assert!(!name.starts_with("on"), "{what}: {e:?}");
        assert!(name != "style" && name != "hx-on", "{what}: {e:?}");
        let local = value.starts_with('/') && !value.starts_with("//") && !value.starts_with("/\\");
        match name.as_str() {
            "src" | "action" | "formaction" | "hx-get" | "hx-post" => {
                assert!(local, "{what}: {e:?}");
            }
            "href" => {
                let icon =
                    e.attr("rel") == Some("icon") && value.starts_with("data:image/svg+xml,");
                assert!(local || icon || value == "#main", "{what}: {e:?}");
            }
            "hx-vals" => assert!(value.starts_with('{'), "{what}: {e:?}"),
            _ => {}
        }
    }
}
