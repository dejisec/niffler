use axum::body::{Body, BodyDataStream};
use axum::http::Method;
use regex::Regex;
use tokio_stream::StreamExt;

use super::support::{TestApp, auth_cookie, basic, finding, request};
use crate::core::Triage;
use crate::store::testing::rows_streamed;

const FORMATS: [(&str, &str, &str); 5] = [
    ("csv", "text/csv; charset=utf-8", "csv"),
    ("json", "application/json; charset=utf-8", "json"),
    ("jsonl", "application/x-ndjson; charset=utf-8", "jsonl"),
    ("tsv", "text/tab-separated-values; charset=utf-8", "tsv"),
    ("markdown", "text/markdown; charset=utf-8", "md"),
];

async fn open(app: &TestApp, uri: &str) -> Result<BodyDataStream, u16> {
    let cookie = auth_cookie();
    let req = request(&Method::GET, uri, &[("cookie", cookie.as_str())], "");
    let resp: axum::http::Response<Body> = app.respond(req).await;
    match resp.status().as_u16() {
        200 => Ok(resp.into_body().into_data_stream()),
        status => Err(status),
    }
}

/// The body's length, and how it failed when it did not end cleanly.
async fn drain(body: &mut BodyDataStream) -> (usize, Option<String>) {
    let mut len = 0;
    while let Some(chunk) = body.next().await {
        match chunk {
            Ok(b) => len += b.len(),
            Err(e) => {
                assert!(body.next().await.is_none(), "nothing follows the failure");
                return (len, Some(e.to_string()));
            }
        }
    }
    (len, None)
}

#[tokio::test]
async fn a_download_is_named_after_and_holds_exactly_what_was_chosen() {
    let app = TestApp::seeded().await;
    let mut later = basic().split_off(4);
    later.push(finding("10.0.0.3", "/new", "f", "=1+1", Triage::Red));
    app.seed(&later).await;
    let empty = TestApp::new().await;
    for (app, query, scope, want) in [
        (&app, "", "scan-2", &[5, 6, 7][..]),
        (&app, "?scan=1", "scan-1", &[1, 2, 3, 4, 5, 6]),
        (&app, "?scan=all", "all", &[1, 2, 3, 4, 5, 6, 7]),
        (&app, "?scan=1&triage=black&host=10.0.0.2", "scan-1", &[4]),
        (
            &app,
            "?scan=1&page=2&per_page=1&host=&q=",
            "scan-1",
            &[1, 2, 3, 4, 5, 6],
        ),
        (
            &app,
            "?ids=1,7,1,999&scan=1&triage=green",
            "selected",
            &[1, 7],
        ),
        (&empty, "", "all", &[]),
    ] {
        for (format, mime, ext) in FORMATS {
            let uri = format!("/api/export/{format}{query}");
            let read = rows_streamed(&app.store);
            let head = app.call(&Method::HEAD, &uri, "").await;
            assert_eq!(rows_streamed(&app.store), read, "HEAD {uri} reads no rows");
            assert_eq!(head.body, "", "HEAD {uri}");
            let get = app.get(&uri).await;
            let name =
                format!(r#"^attachment; filename="niffler-{scope}-\d{{8}}T\d{{4}}Z\.{ext}"$"#);
            for r in [&head, &get] {
                assert_eq!(r.status, 200, "{uri}");
                assert_eq!(r.header("content-type"), mime, "{uri}");
                let disposition = r.header("content-disposition");
                assert!(
                    Regex::new(&name).unwrap().is_match(disposition),
                    "{uri}: {disposition}"
                );
            }
            if format == "json" {
                let rows: Vec<serde_json::Value> = serde_json::from_str(&get.body).unwrap();
                let mut ids: Vec<i64> = rows.iter().map(|r| r["id"].as_i64().unwrap()).collect();
                ids.sort_unstable();
                assert_eq!(ids, want, "{uri}");
            }
        }
    }
    let csv = app.get("/api/export/csv?ids=7&raw=true").await.body;
    assert!(csv.contains(",'=1+1,"), "downloads are never raw: {csv}");
}

#[tokio::test]
async fn two_exports_run_at_once_and_each_gives_its_place_back_when_it_ends() {
    const CSV: &str = "/api/export/csv?sort=path&dir=asc";
    let many: Vec<_> = (0..3000)
        .map(|i| finding("h", "/e", &format!("f{i:04}"), "R", Triage::Red))
        .collect();
    let app = TestApp::new().await;
    app.seed(&many).await;
    let full = "every place is taken";

    let mut first = open(&app, CSV).await.unwrap();
    let second = open(&app, CSV).await.unwrap();
    assert_eq!(open(&app, CSV).await.err(), Some(429), "{full}");
    let r = app.get(CSV).await;
    assert_eq!(
        (r.status.as_u16(), r.header("content-disposition")),
        (429, "")
    );
    assert_eq!(app.call(&Method::HEAD, CSV, "").await.status, 200);
    assert_eq!(app.get("/findings").await.status, 200);

    let (len, failure) = drain(&mut first).await;
    assert!(len > 100_000 && failure.is_none(), "{len} {failure:?}");
    let third = open(&app, CSV).await.expect("the first one finished");
    assert_eq!(open(&app, CSV).await.err(), Some(429), "{full}");
    drop(second);
    let fourth = open(&app, CSV).await.expect("the second client went away");
    assert_eq!(open(&app, CSV).await.err(), Some(429), "{full}");
    drop((third, fourth));

    let damage = |drop: &str, id: u32| {
        app.sql()
            .execute_batch(&format!(
                "DROP {drop} annotations;
                 CREATE VIEW annotations AS SELECT id AS finding_id, 0 AS reviewed, NULL AS notes,
                     CASE WHEN id >= {id} THEN 'x' ELSE 0 END AS starred FROM findings;"
            ))
            .unwrap();
    };
    damage("TABLE", 2900);
    for _ in 0..3 {
        let mut body = open(&app, CSV).await.expect("the first rows are fine");
        let (len, failure) = drain(&mut body).await;
        assert!(
            len > 0 && failure.is_some(),
            "{len}: a cut file must not look whole"
        );
    }
    damage("VIEW", 1);
    for (format, ..) in FORMATS {
        let r = app.get(&format!("/api/export/{format}")).await;
        assert_eq!(r.status, 500, "{format}");
        assert_eq!(r.header("content-disposition"), "", "{format}");
    }
    assert_eq!(app.state.exports.available_permits(), 2);
}

#[tokio::test]
async fn shutdown_cuts_running_exports_and_refuses_new_ones() {
    let app = TestApp::seeded().await;
    let mut running = open(&app, "/api/export/csv").await.unwrap();
    app.state.shutdown.cancel();
    let (len, failure) = drain(&mut running).await;
    assert_eq!(len, 0);
    assert!(failure.is_some(), "a cut file must not look whole");
    assert_eq!(open(&app, "/api/export/csv").await.err(), Some(503));
    assert_eq!(app.state.exports.available_permits(), 2);
    assert_eq!(app.get("/findings").await.status, 200);
}
