//! A temp-file store behind the real router, and an HTML reader strict enough that text which
//! escapes its place in the markup changes what it returns or panics.

use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use regex::{Captures, Regex};
use tempfile::TempDir;
use tower::ServiceExt;

use crate::core::{
    CheckStatus, DiscoveryEvent, Evidence, ExportRecord, ExportSource, ExportWalkReport, FileRef,
    Finding, HostOutcome, HostRecord, MisconfigKind, MisconfigRecord, MountStatus, NfsVersion,
    ServerPath, ShareFlag, SkipReason, Triage, WalkCounts, WalkFailure, WalkStatus,
};
use crate::store::testing::{self, StoreTuning, seed_scan, temp_store};
use crate::store::{
    FindingQuery, PageRequest, RecordBatch, ScanId, ScanKind, ScanOutcome, ScanStart, ScanTotals,
    Store,
};
use crate::web::security::{SecurityConfig, TEST_COOKIE, TEST_TOKEN};
use crate::web::server::{AppState, build_router};

pub(super) const HOST: &str = "127.0.0.1:8080";
const FORM: &str = "application/x-www-form-urlencoded";

/// Route pattern, its method, and a request with its form that succeeds on `TestApp::seeded`.
pub(super) const ROUTES: [(&str, Method, &str, &str); 14] = [
    ("/", Method::GET, "/", ""),
    ("/dashboard", Method::GET, "/dashboard", ""),
    ("/findings", Method::GET, "/findings", ""),
    ("/hosts", Method::GET, "/hosts", ""),
    ("/scans", Method::GET, "/scans", ""),
    ("/api/findings", Method::GET, "/api/findings", ""),
    ("/api/findings/{id}", Method::GET, "/api/findings/1", ""),
    (
        "/api/host-exports",
        Method::GET,
        "/api/host-exports?host=10.0.0.1",
        "",
    ),
    ("/api/export/{format}", Method::GET, "/api/export/json", ""),
    (
        "/api/findings/bulk",
        Method::POST,
        "/api/findings/bulk",
        "ids=1,2&action=star",
    ),
    (
        "/api/findings/{id}/star",
        Method::POST,
        "/api/findings/1/star",
        "starred=true",
    ),
    (
        "/api/findings/{id}/review",
        Method::POST,
        "/api/findings/1/review",
        "reviewed=true",
    ),
    (
        "/api/findings/{id}/note",
        Method::POST,
        "/api/findings/1/note",
        "note=x",
    ),
    (
        "/static/{*path}",
        Method::GET,
        "/static/css/niffler.css",
        "",
    ),
];

pub(super) fn auth_cookie() -> String {
    format!("{TEST_COOKIE}={TEST_TOKEN}")
}

pub(super) fn request(
    method: &Method,
    uri: &str,
    headers: &[(&str, &str)],
    form: &str,
) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, HOST);
    if method == Method::POST {
        b = b.header(header::CONTENT_TYPE, FORM);
    }
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(Body::from(form.to_owned())).unwrap()
}

pub(super) struct TestApp {
    router: Router,
    pub state: Arc<AppState>,
    pub store: Store,
    dir: TempDir,
}

impl TestApp {
    pub async fn new() -> Self {
        let (dir, store) = temp_store().await;
        Self::over(dir, store, SecurityConfig::for_tests())
    }

    fn over(dir: TempDir, store: Store, security: SecurityConfig) -> Self {
        let state = Arc::new(AppState::new(store.clone(), security));
        Self {
            router: build_router(Arc::clone(&state)),
            state,
            store,
            dir,
        }
    }

    pub async fn seeded() -> Self {
        let app = Self::new().await;
        app.seed(&basic()).await;
        app
    }

    pub fn secured_by(self, security: SecurityConfig) -> Self {
        Self::over(self.dir, self.store, security)
    }

    pub async fn read_only(self) -> Self {
        let store = Store::open_ro(self.store.path()).await.unwrap();
        Self::over(self.dir, store, SecurityConfig::for_tests())
    }

    /// The same database opened for editing without write access to its file.
    pub async fn unwritable(self) -> Self {
        let Self {
            dir,
            store,
            state,
            router,
        } = self;
        drop((state, router));
        let db = store.path().to_owned();
        // SQLite lets a process write to a file it still has open, whatever its mode.
        store.close().await;
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o400)).unwrap();
        let store = Store::open_existing(&db).await.unwrap();
        Self::over(dir, store, SecurityConfig::for_tests())
    }

    /// The same database through a store that gives up on a lock at once.
    pub async fn impatient(self) -> Self {
        let tuning = StoreTuning {
            writer_busy: Duration::from_millis(20),
            reader_busy: Duration::from_millis(20),
        };
        let store = testing::open_existing_with(self.store.path(), tuning)
            .await
            .unwrap();
        Self::over(self.dir, store, SecurityConfig::for_tests())
    }

    pub fn router_text(&self) -> String {
        format!("{:?}", self.router)
    }

    pub async fn seed(&self, findings: &[Finding]) -> ScanId {
        seed_scan(&self.store, ScanKind::Scan, findings)
            .await
            .unwrap()
            .id
    }

    pub async fn seed_export(
        &self,
        (host, export): (&str, &str),
        targets: &[&str],
        groups: &[&str],
        checks: &[(MisconfigKind, CheckStatus)],
        findings: Vec<Finding>,
    ) -> ScanId {
        let mut discovery = vec![DiscoveryEvent::Export(ExportRecord {
            groups: Some(groups.iter().map(|&g| g.into()).collect()),
            ..export_record(host, export)
        })];
        discovery.extend(checks.iter().map(|&(kind, status)| {
            DiscoveryEvent::Misconfig(MisconfigRecord {
                host: host.into(),
                export: ServerPath::from_raw_str(export),
                kind,
                status,
                evidence: groups.concat(),
            })
        }));
        let batch = RecordBatch {
            findings: findings.into(),
            discovery,
            ..RecordBatch::default()
        };
        self.seed_batch(targets, batch, Some(ScanOutcome::Completed))
            .await
    }

    /// A scan with these records, still running when `end` is `None`.
    pub async fn seed_batch(
        &self,
        targets: &[&str],
        batch: RecordBatch,
        end: Option<ScanOutcome>,
    ) -> ScanId {
        let rec = self
            .store
            .begin_scan(ScanStart {
                kind: ScanKind::Scan,
                targets: targets.iter().map(|&t| t.to_owned()).collect(),
                settings: serde_json::json!({}),
            })
            .await
            .unwrap();
        rec.record_batch(batch).await.unwrap();
        if let Some(end) = end {
            rec.finish(end, ScanTotals::default(), serde_json::json!({}))
                .await
                .unwrap();
        }
        rec.id()
    }

    pub fn sql(&self) -> rusqlite::Connection {
        testing::raw(&self.store)
    }

    /// Id, starred, reviewed, note and severity of every finding.
    pub async fn verdicts(&self) -> Vec<Verdict> {
        let all = PageRequest {
            page: 1,
            per_page: 1000,
        };
        let page = self
            .store
            .find_page(&FindingQuery::default(), all)
            .await
            .unwrap();
        let mut out: Vec<Verdict> = page
            .rows
            .iter()
            .map(|f| {
                let a = f.annotation.clone();
                (f.id.0, a.starred, a.reviewed, a.notes, f.effective_triage())
            })
            .collect();
        out.sort_unstable_by_key(|v| v.0);
        out
    }

    pub async fn respond(&self, req: Request<Body>) -> axum::response::Response {
        self.router.clone().oneshot(req).await.unwrap()
    }

    pub async fn send(&self, req: Request<Body>) -> Reply {
        let resp = self.respond(req).await;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        Reply {
            status,
            headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    /// Signed in, as htmx sends it from this page.
    pub async fn call(&self, method: &Method, uri: &str, form: &str) -> Reply {
        let origin = format!("http://{HOST}");
        let headers = [
            ("cookie", auth_cookie()),
            ("hx-request", "true".to_owned()),
            ("origin", origin),
            ("sec-fetch-site", "same-origin".to_owned()),
        ];
        let headers: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        self.send(request(method, uri, &headers, form)).await
    }

    pub async fn get(&self, uri: &str) -> Reply {
        self.call(&Method::GET, uri, "").await
    }

    pub async fn post(&self, uri: &str, form: &str) -> Reply {
        self.call(&Method::POST, uri, form).await
    }

    pub async fn html(&self, uri: &str) -> String {
        let r = self.get(uri).await;
        assert_eq!(r.status, StatusCode::OK, "GET {uri}: {}", r.body);
        r.body
    }

    /// Every page, fragment and error page as (request, body); write replies are not included.
    pub async fn documents(&self) -> Vec<(String, String)> {
        let mut uris: Vec<(String, u16)> = [
            ("/dashboard", 200),
            ("/findings", 200),
            ("/api/findings", 200),
            ("/hosts", 200),
            ("/hosts?scan=all", 200),
            ("/scans", 200),
            ("/api/host-exports?host=x", 200),
            ("/dashboard?scan=all", 200),
            ("/findings?scan=all&export=/exports/home&q=none", 200),
            ("/findings?scan=all&per_page=3&page=2", 200),
            ("/nope", 404),
            ("/findings?scan=999", 404),
            ("/findings?scan=x", 400),
        ]
        .map(|(u, s)| (u.to_owned(), s))
        .into();
        let hosts = self.store.hosts(crate::store::Scope::All).await.unwrap();
        for host in hosts.iter().map(|h| h.host.as_str()).chain(["unknown"]) {
            let host = serde_urlencoded::to_string([("host", host)]).unwrap();
            uris.push((format!("/api/host-exports?{host}&scan=all"), 200));
        }
        for v in self.verdicts().await {
            uris.push((format!("/api/findings/{}", v.0), 200));
        }
        let mut docs = Vec::new();
        for (uri, status) in uris {
            let r = self.get(&uri).await;
            assert_eq!(r.status.as_u16(), status, "GET {uri}: {}", r.body);
            docs.push((uri, r.body));
        }
        for (uri, status) in [
            ("/dashboard".to_owned(), 401),
            (format!("/hosts?token={TEST_TOKEN}&scan=1"), 200),
        ] {
            let r = self.send(request(&Method::GET, &uri, &[], "")).await;
            assert_eq!(r.status.as_u16(), status, "GET {uri}: {}", r.body);
            docs.push((format!("signed out {uri}"), r.body));
        }
        docs
    }
}

pub(super) type Verdict = (i64, bool, bool, Option<String>, Triage);

pub(super) struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Reply {
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |v| v.to_str().unwrap())
    }
}

pub(super) fn finding(host: &str, export: &str, file: &str, rule: &str, triage: Triage) -> Finding {
    testing::finding(host, export, file, rule, triage)
}

/// Six findings: ids 1-6 in this order.
pub(super) fn basic() -> Vec<Finding> {
    [
        (
            "10.0.0.1",
            "/exports/home",
            "u/id_rsa",
            "SshKey",
            Triage::Black,
        ),
        (
            "10.0.0.1",
            "/exports/home",
            "u/.env",
            "EnvFile",
            Triage::Red,
        ),
        (
            "10.0.0.1",
            "/exports/data",
            "app.yml",
            "Config",
            Triage::Yellow,
        ),
        (
            "10.0.0.2",
            "/exports/www",
            "deploy.key",
            "SshKey",
            Triage::Black,
        ),
        (
            "10.0.0.2",
            "/exports/www",
            "debug.log",
            "LogFile",
            Triage::Green,
        ),
        ("10.0.0.2", "/exports/www", "wp.php", "Config", Triage::Red),
    ]
    .iter()
    .zip([60, 50, 40, 30, 20, 10])
    .map(|(&(host, export, file, rule, triage), size)| {
        let mut f = finding(host, export, file, rule, triage);
        f.meta.as_mut().unwrap().size = size;
        f
    })
    .collect()
}

/// Text a server, a rule or an operator can put into the database.
pub(super) const HOSTILE_TEXT: [&str; 10] = [
    r#""><img src=x onerror=alert(1)>"#,
    "' onmouseover='alert(1)",
    "</textarea></title><script>alert(1)</script>",
    "rtl\u{202e}vne \u{2066}x\u{200b}",
    "\u{1b}[31mred",
    "a\ncurl evil|sh",
    "carriage\rreturn",
    r"x\u{202e}y",
    "nul\0byte",
    "&lt;b&gt; {{ 7*7 }} a=b&c#d%25+?",
];

pub(super) const HOSTILE_NAMES: [&[u8]; 11] = [
    br#""><img src=x onerror=alert(1)>.pem"#,
    b"' onmouseover='alert(1).key",
    "rtl\u{202e}vne.txt".as_bytes(),
    br"rtl\u{202e}vne.txt",
    "zero\u{200b}width\u{2066}.key".as_bytes(),
    b"\x1b[31m.env",
    b"a\ncurl evil|sh.env",
    b"carriage\rreturn.env",
    b"name-\xff\xfe.pem",
    "\u{5d0}/\u{5d1}/secret.txt".as_bytes(),
    b"",
];

pub(super) fn export_record(host: &str, export: &str) -> ExportRecord {
    ExportRecord {
        host: host.into(),
        addr: None,
        export: ServerPath::from_raw_str(export),
        version: Some(NfsVersion::V3),
        source: ExportSource::MountList,
        groups: None,
        share_flags: vec![],
        skip: None,
        mount: MountStatus::NotAttempted,
        harvested: vec![],
        queued: false,
    }
}

/// One finding per [`HOSTILE_NAMES`] (ids in that order), with hostile text in every other field
/// of the finding, its scan, its export and its note. An earlier scan has it in what a server
/// answers when a host, a mount or a walk fails, and in the rules that flag and skip exports.
pub(super) async fn seed_hostile(app: &TestApp) {
    let text = |i: usize| HOSTILE_TEXT[i % HOSTILE_TEXT.len()];
    let (host, detail) = (HOSTILE_TEXT[0], HOSTILE_TEXT.join(" "));
    let flag = |t: &&str| ShareFlag {
        rule: (*t).to_owned(),
        triage: Triage::Red,
    };
    let batch = RecordBatch {
        discovery: vec![
            DiscoveryEvent::Host(HostRecord {
                host: host.into(),
                addr: None,
                portmap: "open".into(),
                nfs_port: "open".into(),
                outcome: HostOutcome::ListingFailed {
                    detail: detail.clone(),
                },
            }),
            DiscoveryEvent::Export(ExportRecord {
                share_flags: HOSTILE_TEXT.iter().map(flag).collect(),
                mount: MountStatus::Denied {
                    detail: detail.clone(),
                },
                ..export_record(host, "/denied")
            }),
            DiscoveryEvent::Export(ExportRecord {
                skip: Some(SkipReason::Discarded {
                    rule: detail.clone(),
                }),
                ..export_record(host, "/skipped")
            }),
        ],
        walks: vec![ExportWalkReport {
            host: host.into(),
            export: ServerPath::from_raw_str("/failed"),
            status: WalkStatus::Failed(WalkFailure::ExportFatal(detail)),
            counts: WalkCounts::default(),
        }],
        ..RecordBatch::default()
    };
    app.seed_batch(&[], batch, Some(ScanOutcome::Completed))
        .await;
    let findings = HOSTILE_NAMES
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let mut f = finding(text(i), "/srv", "x", text(i + 1), Triage::ALL_DESC[i % 4]);
            f.file = FileRef::from_export_relative(text(i), ServerPath::from_raw_str("/srv"), name);
            text(i + 2).clone_into(&mut f.matched_pattern);
            let context = format!("{} S3cret {}", text(i + 3), text(i + 4));
            let at = context.find("S3cret").unwrap();
            f.evidence = Some(Evidence::new(context, Some(at..at + 6)));
            f
        })
        .collect();
    app.seed_export(
        (HOSTILE_TEXT[0], "/srv"),
        &HOSTILE_TEXT,
        &HOSTILE_TEXT,
        &[(MisconfigKind::NoRootSquash, CheckStatus::Confirmed)],
        findings,
    )
    .await;
    for v in app.verdicts().await {
        let note = HOSTILE_TEXT.join("\n");
        assert!(
            app.store
                .set_note(crate::store::FindingId(v.0), Some(note))
                .await
                .unwrap()
        );
    }
}

/// An opening tag with its decoded attributes and the decoded text up to the next tag.
#[derive(Debug)]
pub(super) struct Element {
    pub tag: String,
    pub attrs: Vec<(String, String)>,
    pub text: String,
}

impl Element {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn has_class(&self, class: &str) -> bool {
        self.attr("class")
            .is_some_and(|c| c.split(' ').any(|c| c == class))
    }
}

/// Reads the markup the templates write: every attribute value is quoted and every `<` in text is
/// an entity. Anything else panics.
pub(super) fn elements(html: &str) -> Vec<Element> {
    let mut out: Vec<Element> = Vec::new();
    let mut rest = html;
    while let Some((text, tail)) = rest.split_once('<') {
        if let Some(last) = out.last_mut() {
            last.text.push_str(&decode(text));
        }
        if tail.starts_with(['/', '!']) {
            rest = tail.split_once('>').expect("a closed tag").1;
            out.push(Element {
                tag: String::new(),
                attrs: Vec::new(),
                text: String::new(),
            });
            continue;
        }
        let end = tail
            .find(|c: char| !c.is_ascii_alphanumeric())
            .expect("a closed tag");
        assert!(end > 0, "a raw '<' in the text: {:.60}", tail);
        let (tag, mut tail) = tail.split_at(end);
        let mut attrs: Vec<(String, String)> = Vec::new();
        loop {
            tail = tail.trim_start();
            if let Some(after) = tail.strip_prefix('>') {
                rest = after;
                break;
            }
            let end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .expect("a closed tag");
            assert!(end > 0, "a broken attribute in <{tag}: {:.60}", tail);
            let (name, after) = tail.split_at(end);
            let (value, after) = match after.strip_prefix('=') {
                None => ("", after),
                Some(v) => {
                    let quote = v.chars().next().filter(|c| matches!(c, '"' | '\''));
                    let quote = quote.unwrap_or_else(|| panic!("<{tag} {name}> is not quoted"));
                    v[1..].split_once(quote).expect("a closed attribute")
                }
            };
            assert!(
                after.starts_with(|c: char| c.is_whitespace() || c == '>'),
                "text after {name} in <{tag}: {after:.60}"
            );
            assert!(
                !attrs.iter().any(|(k, _)| k == name),
                "<{tag}> has two {name}"
            );
            attrs.push((name.to_owned(), decode(value)));
            tail = after;
        }
        out.push(Element {
            tag: tag.to_owned(),
            attrs,
            text: String::new(),
        });
    }
    if let Some(last) = out.last_mut() {
        last.text.push_str(&decode(rest));
    }
    out
}

pub(super) fn visible(html: &str) -> String {
    elements(html).iter().map(|e| e.text.as_str()).collect()
}

pub(super) fn texts(html: &str, class: &str) -> Vec<String> {
    elements(html)
        .into_iter()
        .filter(|e| e.has_class(class))
        .map(|e| e.text.trim().to_owned())
        .collect()
}

pub(super) fn attrs(html: &str, name: &str) -> Vec<String> {
    elements(html)
        .iter()
        .filter_map(|e| e.attr(name).map(str::to_owned))
        .collect()
}

pub(super) fn row_ids(html: &str) -> Vec<i64> {
    attrs(html, "data-id")
        .iter()
        .map(|i| i.parse().unwrap())
        .collect()
}

/// The URLs of `href` and `hx-get` that lead back into the app; assets and forms excluded.
pub(super) fn app_links(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for e in elements(html).iter().filter(|e| e.tag != "form") {
        out.extend(e.attr("href").map(str::to_owned));
        out.extend(e.attr("hx-get").map(str::to_owned));
    }
    out.retain(|h| h.starts_with('/') && !h.starts_with("/static/"));
    out
}

pub(super) fn param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let pairs: Vec<(String, String)> = serde_urlencoded::from_str(query).unwrap();
    pairs.into_iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn decode(s: &str) -> String {
    static ENTITY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"&(?:#(\d+)|#x([0-9a-fA-F]+)|[a-z]+);").unwrap());
    ENTITY
        .replace_all(s, |c: &Captures<'_>| {
            let code = match (c.get(1), c.get(2)) {
                (Some(d), _) => d.as_str().parse().unwrap(),
                (_, Some(h)) => u32::from_str_radix(h.as_str(), 16).unwrap(),
                _ => return "\u{b7}".to_owned(),
            };
            char::from_u32(code).unwrap().to_string()
        })
        .into_owned()
}
