//! Thin handlers: parse → resolve scope → store reads → view → template.

use std::collections::HashMap;
use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, RawForm, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::error::{AppError, PageError};
use super::scope::{ScopeView, resolve_scope_id, scope_view};
use super::server::AppState;
use super::state::{
    BulkAction, FindingsForm, FindingsState, MAX_BULK_IDS, MAX_FILTER_CHARS, MAX_NOTE_CHARS,
    decode, parse_ids, parse_selector, scope_selector,
};
use super::templates::{
    Chrome, DashboardPage, FindingDetailFragment, FindingsFragment, FindingsPage,
    HostExportsFragment, HostsPage, NoteSaved, ReviewButton, ScansPage, StarButton,
};
use super::view::{
    AllScansView, DashboardView, FindingDetailView, FindingsView, HostExportView, HostView,
    ScanView, ToggleView,
};
use crate::store::{Applied, ExportRow, FindingId, ScanSelector, Scope, SeverityCounts};

const TOP_PER_EXPORT: u32 = 20;

fn html(t: &impl Template) -> Result<Html<String>, AppError> {
    Ok(Html(t.render()?))
}

fn form<T: DeserializeOwned + Default>(raw: &RawForm) -> Result<T, AppError> {
    let body = std::str::from_utf8(&raw.0)
        .map_err(|_| AppError::BadRequest("form body is not UTF-8".to_owned()))?;
    decode(Some(body))
}

/// Keeps a requested scan; the value is re-serialized from the parsed selector, never echoed.
pub(crate) async fn root_redirect(RawQuery(query): RawQuery) -> Result<Redirect, PageError> {
    Ok(match scope_selector(query.as_deref())? {
        ScanSelector::Latest => Redirect::to("/dashboard"),
        sel => Redirect::to(&format!("/dashboard?scan={sel}")),
    })
}

pub(crate) async fn not_found() -> PageError {
    PageError(AppError::NotFound("page"))
}

pub(crate) async fn dashboard(
    State(app): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Html<String>, PageError> {
    let scope = scope_view(&app.store, scope_selector(query.as_deref())?, "/dashboard").await?;
    let resolved = scope.resolved;
    let v = match resolved.store_scope() {
        None => DashboardView::new(resolved, SeverityCounts::default(), &[], &[]),
        Some(s) => {
            let store = &app.store;
            let (summary, hosts, recent) = tokio::try_join!(
                store.summary(s),
                store.top_hosts(s, 10),
                store.recent_findings(s, 10),
            )?;
            let mut v = DashboardView::new(resolved, summary.severity, &hosts, &recent);
            if s == Scope::All {
                v.all = Some(AllScansView {
                    scans: summary.scans,
                    hosts: summary.hosts,
                });
            }
            v
        }
    };
    Ok(html(&DashboardPage {
        chrome: Chrome::new("dashboard", scope.nav_qs.clone(), app.read_only),
        scope,
        v,
    })?)
}

/// The one findings builder for the page, the fragment and the post-mutation reload.
async fn build_findings_view(
    app: &AppState,
    state: FindingsState,
    scope: Option<ScopeView>,
) -> Result<FindingsView, AppError> {
    let resolved = match &scope {
        Some(v) => v.resolved,
        None => resolve_scope_id(&app.store, state.scope).await?,
    };
    let state = state.resolve(resolved);
    let Some(store_scope) = resolved.store_scope() else {
        return Ok(FindingsView::empty(state, scope, app.read_only));
    };
    let q = state.query(store_scope);
    let (page, facets) = tokio::try_join!(
        app.store.find_page(&q, state.page_request()),
        app.store.facets(&q),
    )?;
    // The form of a database without scans asks for `all`, its only choice.
    if page.total == 0 && store_scope == Scope::All && app.store.scan_briefs(1).await?.is_empty() {
        return Ok(FindingsView::empty(state, scope, app.read_only));
    }
    Ok(FindingsView::new(state, scope, page, facets, app.read_only))
}

pub(crate) async fn findings(
    State(app): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Html<String>, PageError> {
    let state = FindingsState::parse(decode::<FindingsForm>(query.as_deref())?)?;
    let scope = scope_view(&app.store, state.scope, "/findings").await?;
    let nav_qs = scope.nav_qs.clone();
    let v = build_findings_view(&app, state, Some(scope)).await?;
    Ok(html(&FindingsPage {
        chrome: Chrome::new("findings", nav_qs, app.read_only),
        v,
    })?)
}

/// The client asks for a history entry (`X-Niffler-History: push`) on explicit state changes;
/// typing, pagination and reloads replace the current one.
pub(crate) async fn api_findings(
    State(app): State<Arc<AppState>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let state = FindingsState::parse(decode::<FindingsForm>(query.as_deref())?)?;
    let v = build_findings_view(&app, state, None).await?;
    let url = format!("/findings?{}", v.canonical_qs);
    let push = headers
        .get("x-niffler-history")
        .is_some_and(|h| h.as_bytes() == b"push");
    let mut resp = html(&FindingsFragment { v })?.into_response();
    if let Ok(url) = HeaderValue::from_str(&url) {
        let name = if push {
            "hx-push-url"
        } else {
            "hx-replace-url"
        };
        resp.headers_mut().insert(name, url);
    }
    Ok(resp)
}

pub(crate) async fn hosts(
    State(app): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Html<String>, PageError> {
    let scope = scope_view(&app.store, scope_selector(query.as_deref())?, "/hosts").await?;
    let (mut hosts, exports, records) = match scope.resolved.store_scope() {
        Some(s) => tokio::try_join!(
            app.store.hosts(s),
            app.store.exports(s),
            app.store.host_records(s)
        )?,
        None => Default::default(),
    };
    let mut by_host: HashMap<String, Vec<ExportRow>> = HashMap::new();
    for e in exports {
        by_host.entry(e.host.clone()).or_default().push(e);
    }
    // Oldest first per host, so the newest record stays.
    let outcomes: HashMap<_, _> = records
        .into_iter()
        .map(|(_, r)| (r.host, r.outcome))
        .collect();
    hosts.sort_by(|a, b| {
        b.findings
            .cmp(&a.findings)
            .then_with(|| a.host.cmp(&b.host))
    });
    let hosts = hosts
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let exports = by_host.get(&h.host).map_or(&[][..], Vec::as_slice);
            let outcome = outcomes.get(h.host.as_str());
            HostView::new(i, h, outcome, exports, scope.resolved)
        })
        .collect();
    Ok(html(&HostsPage {
        chrome: Chrome::new("hosts", scope.nav_qs.clone(), app.read_only),
        scope,
        hosts,
    })?)
}

/// The scan list is not scoped; `scan` only keeps the nav on the scope it came from.
pub(crate) async fn scans(
    State(app): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Html<String>, PageError> {
    let resolved = resolve_scope_id(&app.store, scope_selector(query.as_deref())?).await?;
    let scans = app.store.scans(None).await?;
    Ok(html(&ScansPage {
        chrome: Chrome::new("scans", resolved.nav_qs(), app.read_only),
        scans: scans.iter().map(ScanView::from).collect(),
    })?)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BulkFields {
    ids: String,
    action: String,
    bulk_triage: Option<String>,
}

/// 204 with a toast and a reload event: the form re-reads with its current state after the
/// write, so the rows reflect both the filters on screen and the change.
pub(crate) async fn api_findings_bulk(
    State(app): State<Arc<AppState>>,
    raw: RawForm,
) -> Result<Response, AppError> {
    let fields: BulkFields = form(&raw)?;
    let ids = parse_ids(&fields.ids, MAX_BULK_IDS)?;
    let action = BulkAction::parse(&fields.action, fields.bulk_triage.as_deref())?;
    let requested = ids.len();
    let store = &app.store;
    let applied = match action {
        BulkAction::Star => store.set_starred(ids, true).await?,
        BulkAction::Unstar => store.set_starred(ids, false).await?,
        BulkAction::Review => store.set_reviewed(ids, true).await?,
        BulkAction::Unreview => store.set_reviewed(ids, false).await?,
        BulkAction::SetTriage(t) => store.set_triage_override(ids, Some(t)).await?,
        BulkAction::ClearTriage => store.set_triage_override(ids, None).await?,
    };
    if applied.matched == 0 {
        return Err(AppError::NotFound("selected findings"));
    }
    let trigger = serde_json::json!({
        "niffler:toast": { "message": action.toast(applied.matched, requested) },
        "niffler:reload": true,
    });
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Ok(v) = HeaderValue::from_str(&trigger.to_string()) {
        resp.headers_mut().insert("hx-trigger", v);
    }
    Ok(resp)
}

pub(crate) async fn api_finding_detail(
    State(app): State<Arc<AppState>>,
    Path(id): Path<FindingId>,
) -> Result<Html<String>, AppError> {
    let f = app.store.finding(id).await?;
    html(&FindingDetailFragment {
        d: FindingDetailView::new(&f, app.read_only),
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NoteFields {
    note: Option<String>,
}

pub(crate) async fn api_finding_note(
    State(app): State<Arc<AppState>>,
    Path(id): Path<FindingId>,
    raw: RawForm,
) -> Result<Html<String>, AppError> {
    let fields: NoteFields = form(&raw)?;
    let note = fields
        .note
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if note
        .as_ref()
        .is_some_and(|n| n.chars().count() > MAX_NOTE_CHARS)
    {
        return Err(AppError::TooLarge(format!(
            "notes are limited to {MAX_NOTE_CHARS} characters"
        )));
    }
    if !app.store.set_note(id, note).await? {
        return Err(AppError::NotFound("finding"));
    }
    html(&NoteSaved)
}

fn flag(raw: Option<&str>, key: &str) -> Result<bool, AppError> {
    match raw.map(str::trim) {
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        _ => Err(AppError::BadRequest(format!("{key} must be true or false"))),
    }
}

fn exists(a: Applied) -> Result<(), AppError> {
    if a.matched == 0 {
        Err(AppError::NotFound("finding"))
    } else {
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StarFields {
    starred: Option<String>,
}

pub(crate) async fn api_finding_star(
    State(app): State<Arc<AppState>>,
    Path(id): Path<FindingId>,
    raw: RawForm,
) -> Result<Html<String>, AppError> {
    let fields: StarFields = form(&raw)?;
    let on = flag(fields.starred.as_deref(), "starred")?;
    exists(app.store.set_starred(vec![id], on).await?)?;
    html(&StarButton {
        id,
        star: ToggleView::new(on),
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ReviewFields {
    reviewed: Option<String>,
}

pub(crate) async fn api_finding_review(
    State(app): State<Arc<AppState>>,
    Path(id): Path<FindingId>,
    raw: RawForm,
) -> Result<Html<String>, AppError> {
    let fields: ReviewFields = form(&raw)?;
    let on = flag(fields.reviewed.as_deref(), "reviewed")?;
    exists(app.store.set_reviewed(vec![id], on).await?)?;
    html(&ReviewButton {
        id,
        review: ToggleView::new(on),
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HostExportsForm {
    host: Option<String>,
    scan: Option<String>,
}

/// `host` is the raw stored host; a query parameter, so any byte survives the round trip.
pub(crate) async fn api_host_exports(
    State(app): State<Arc<AppState>>,
    RawQuery(query): RawQuery,
) -> Result<Html<String>, AppError> {
    let form: HostExportsForm = decode(query.as_deref())?;
    let host = form
        .host
        .filter(|h| !h.is_empty())
        .ok_or_else(|| AppError::BadRequest("host is required".to_owned()))?;
    if host.chars().count() > MAX_FILTER_CHARS {
        return Err(AppError::BadRequest(format!(
            "host is longer than {MAX_FILTER_CHARS} characters"
        )));
    }
    let resolved = resolve_scope_id(&app.store, parse_selector(form.scan.as_deref())?).await?;
    let Some(scope) = resolved.store_scope() else {
        return html(&HostExportsFragment {
            exports: Vec::new(),
        });
    };
    let topology = app
        .store
        .host_topology(scope, &host, TOP_PER_EXPORT)
        .await?;
    let max = topology.iter().map(|t| t.finding_count).max().unwrap_or(0);
    let exports = topology
        .iter()
        .map(|t| HostExportView::new(t, max, &host, resolved))
        .collect();
    html(&HostExportsFragment { exports })
}
