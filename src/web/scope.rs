//! Scan scope. Every request resolves its selector to a concrete scan (or `all`) once; full
//! pages also build the selector options and the newer-scans banner.

use super::error::AppError;
use super::view::{ScanView, scan_status};
use crate::core::display::utc_datetime;
use crate::store::{ScanBrief, ScanId, ScanRecord, ScanSelector, Scope, Store};

const SELECTOR_SCANS: u32 = 200;
const NEWER_SHOWN: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolvedScope {
    Scan(ScanId),
    All,
    NoScans,
}

impl ResolvedScope {
    /// `None` when there are no scans: handlers skip their queries and render empty.
    pub(crate) const fn store_scope(self) -> Option<Scope> {
        match self {
            Self::Scan(id) => Some(Scope::Scan(id)),
            Self::All => Some(Scope::All),
            Self::NoScans => None,
        }
    }

    pub(crate) fn param(self) -> String {
        match self {
            Self::Scan(id) => id.to_string(),
            Self::All => "all".to_owned(),
            Self::NoScans => String::new(),
        }
    }

    /// `?scan=7`, `?scan=all`, or empty without scans: what every nav link carries.
    pub(crate) fn nav_qs(self) -> String {
        match self {
            Self::NoScans => String::new(),
            r => format!("?scan={}", r.param()),
        }
    }
}

/// `Latest` is one `latest_scan` row (the store's ranking), `Id(n)` one existence check, `All`
/// no query.
pub(crate) async fn resolve_scope_id(
    store: &Store,
    sel: ScanSelector,
) -> Result<ResolvedScope, AppError> {
    Ok(resolve_record(store, sel).await?.0)
}

async fn resolve_record(
    store: &Store,
    sel: ScanSelector,
) -> Result<(ResolvedScope, Option<ScanRecord>), AppError> {
    let record = match sel {
        ScanSelector::All => return Ok((ResolvedScope::All, None)),
        ScanSelector::Id(id) => Some(store.scan(id).await?),
        ScanSelector::Latest => store.latest_scan().await?,
    };
    Ok(match record {
        Some(r) => (ResolvedScope::Scan(r.id), Some(r)),
        None => (ResolvedScope::NoScans, None),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScopeOption {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScopeLink {
    pub label: String,
    pub href: String,
}

pub(crate) struct ScopeView {
    pub resolved: ResolvedScope,
    /// The selected scan with its live finding count; `None` for `all` or without scans.
    pub scan: Option<ScanView>,
    /// "All scans" first, then the newest scans.
    pub options: Vec<ScopeOption>,
    /// Only when the request asked for `Latest`: scans started after the resolved one, newest
    /// first.
    pub newer: Vec<ScopeLink>,
    pub nav_qs: String,
}

fn status_label(b: &ScanBrief) -> &'static str {
    scan_status(b.status, b.stale).1
}

/// Full pages only. `page` is the path the banner links point at (e.g. `/findings`).
pub(crate) async fn scope_view(
    store: &Store,
    sel: ScanSelector,
    page: &str,
) -> Result<ScopeView, AppError> {
    let (resolved, record) = resolve_record(store, sel).await?;
    let briefs = store.scan_briefs(SELECTOR_SCANS).await?;
    let current = match resolved {
        ResolvedScope::Scan(id) => Some(id),
        ResolvedScope::All | ResolvedScope::NoScans => None,
    };
    let mut options = vec![ScopeOption {
        value: "all".to_owned(),
        label: "All scans".to_owned(),
        selected: resolved == ResolvedScope::All,
    }];
    options.extend(briefs.iter().map(|b| ScopeOption {
        value: b.id.to_string(),
        label: format!(
            "#{} · {} · {} · {}",
            b.id,
            b.kind.as_str(),
            utc_datetime(b.started_at),
            status_label(b)
        ),
        selected: Some(b.id) == current,
    }));
    if let Some(id) = current
        && !briefs.iter().any(|b| b.id == id)
    {
        options.push(ScopeOption {
            value: id.to_string(),
            label: format!("#{id}"),
            selected: true,
        });
    }
    let newer = match (sel, current) {
        (ScanSelector::Latest, Some(id)) => briefs
            .iter()
            .take_while(|b| b.id != id)
            .take(NEWER_SHOWN)
            .map(|b| ScopeLink {
                label: format!("#{} {} ({})", b.id, b.kind.as_str(), status_label(b)),
                href: format!("{page}?scan={}", b.id),
            })
            .collect(),
        _ => Vec::new(),
    };
    Ok(ScopeView {
        resolved,
        scan: record.as_ref().map(ScanView::from),
        options,
        newer,
        nav_qs: resolved.nav_qs(),
    })
}
