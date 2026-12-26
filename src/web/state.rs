//! Request state: the lenient wire forms, the one normalized findings state with its canonical
//! query string, id lists and bulk actions.

use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::error::AppError;
use super::scope::ResolvedScope;
use crate::core::Triage;
use crate::store::{
    FindingId, FindingQuery, PageRequest, ScanSelector, Scope, ShowFilter, SortDir, SortKey,
};

pub(crate) const DEFAULT_PER_PAGE: u32 = 50;
pub(crate) const MAX_PER_PAGE: u32 = 1000;
pub(crate) const MAX_BULK_IDS: usize = 1000;
pub(crate) const MAX_EXPORT_IDS: usize = 10_000;
pub(crate) const MAX_NOTE_CHARS: usize = 16_384;
pub(crate) const MAX_FILTER_CHARS: usize = 1024;
/// A path of 4096 bytes with every byte escaped as `\xNN`.
pub(crate) const MAX_EXPORT_CHARS: usize = 16_384;
pub(crate) const MAX_QUERY_CHARS: usize = 512;

/// A query string or form body; a malformed one (e.g. a repeated key) is a 400.
pub(crate) fn decode<T: DeserializeOwned + Default>(raw: Option<&str>) -> Result<T, AppError> {
    match raw {
        None | Some("") => Ok(T::default()),
        Some(s) => serde_urlencoded::from_str(s)
            .map_err(|e| AppError::BadRequest(format!("malformed parameters: {e}"))),
    }
}

/// Lenient wire form: every field is an optional string, so empty form fields never cause
/// serde 400s and unknown keys (ids, action, …) are ignored.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct FindingsForm {
    #[serde(alias = "scan_id")]
    pub scan: Option<String>,
    pub triage: Option<String>,
    pub host: Option<String>,
    pub export: Option<String>,
    pub rule: Option<String>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub dir: Option<String>,
    pub show: Option<String>,
    pub page: Option<String>,
    pub per_page: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct ScopeForm {
    #[serde(alias = "scan_id")]
    pub scan: Option<String>,
}

pub(crate) fn scope_selector(query: Option<&str>) -> Result<ScanSelector, AppError> {
    parse_selector(decode::<ScopeForm>(query)?.scan.as_deref())
}

/// Blank → `Latest`; `latest`, `all` or a scan id > 0, else 400.
pub(crate) fn parse_selector(raw: Option<&str>) -> Result<ScanSelector, AppError> {
    let raw = raw.map(str::trim).unwrap_or_default();
    if raw.is_empty() {
        return Ok(ScanSelector::Latest);
    }
    match raw.parse::<ScanSelector>() {
        Ok(ScanSelector::Id(id)) if id.0 <= 0 => Err(bad_scan(raw)),
        Ok(sel) => Ok(sel),
        Err(_) => Err(bad_scan(raw)),
    }
}

fn bad_scan(raw: &str) -> AppError {
    AppError::BadRequest(format!(
        "invalid scan '{}' (expected latest, all or a scan id)",
        clip(raw)
    ))
}

/// Echoes user input in an error without letting it grow the response or carry a raw control
/// or bidi character into the page or toast.
fn clip(s: &str) -> String {
    crate::core::display::escape(&s.chars().take(64).collect::<String>()).into_owned()
}

const SORTS: [(&str, SortKey); 8] = [
    ("severity", SortKey::Severity),
    ("rule", SortKey::Rule),
    ("host", SortKey::Host),
    ("path", SortKey::Path),
    ("size", SortKey::Size),
    ("modified", SortKey::Modified),
    ("first_seen", SortKey::FirstSeen),
    ("last_seen", SortKey::LastSeen),
];

const SORT_ALIASES: [(&str, SortKey); 5] = [
    ("triage", SortKey::Severity),
    ("rule_name", SortKey::Rule),
    ("file_path", SortKey::Path),
    ("file_size", SortKey::Size),
    ("timestamp", SortKey::Modified),
];

const SHOWS: [(&str, ShowFilter); 5] = [
    ("all", ShowFilter::All),
    ("starred", ShowFilter::Starred),
    ("reviewed", ShowFilter::Reviewed),
    ("unreviewed", ShowFilter::Unreviewed),
    ("changed", ShowFilter::EvidenceChanged),
];

pub(crate) fn sort_name(k: SortKey) -> &'static str {
    SORTS
        .iter()
        .find(|(_, v)| *v == k)
        .map_or("severity", |(n, _)| n)
}

pub(crate) fn show_name(s: ShowFilter) -> &'static str {
    SHOWS
        .iter()
        .find(|(_, v)| *v == s)
        .map_or("all", |(n, _)| n)
}

pub(crate) const fn dir_name(d: SortDir) -> &'static str {
    match d {
        SortDir::Asc => "asc",
        SortDir::Desc => "desc",
    }
}

fn parse_sort(raw: &str) -> SortKey {
    SORTS
        .iter()
        .chain(&SORT_ALIASES)
        .find(|(n, _)| *n == raw)
        .map_or(SortKey::Severity, |(_, k)| *k)
}

fn parse_show(raw: &str) -> ShowFilter {
    match raw {
        "evidence_changed" => ShowFilter::EvidenceChanged,
        _ => SHOWS
            .iter()
            .find(|(n, _)| *n == raw)
            .map_or(ShowFilter::All, |(_, s)| *s),
    }
}

fn trimmed(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn limited(raw: Option<String>, key: &str, max: usize) -> Result<Option<String>, AppError> {
    bounded(trimmed(raw), key, max)
}

fn bounded(v: Option<String>, key: &str, max: usize) -> Result<Option<String>, AppError> {
    if v.as_ref().is_some_and(|s| s.chars().count() > max) {
        return Err(AppError::BadRequest(format!(
            "{key} is longer than {max} characters"
        )));
    }
    Ok(v)
}

fn number(raw: Option<String>, key: &str) -> Result<Option<u64>, AppError> {
    trimmed(raw)
        .map(|s| {
            s.parse::<u64>().map_err(|_| {
                AppError::BadRequest(format!("{key} must be a number, not '{}'", clip(&s)))
            })
        })
        .transpose()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FindingsState {
    /// `Latest` only before `resolve`; `Id(_)` or `All` afterwards.
    pub scope: ScanSelector,
    pub triage: Option<Triage>,
    pub host: Option<String>,
    pub export: Option<String>,
    pub rule: Option<String>,
    pub q: Option<String>,
    pub sort: SortKey,
    pub dir: SortDir,
    pub show: ShowFilter,
    /// At least 1; replaced by the store's clamped page after the query.
    pub page: u64,
    /// `1..=MAX_PER_PAGE`.
    pub per_page: u32,
}

impl Default for FindingsState {
    fn default() -> Self {
        Self {
            scope: ScanSelector::Latest,
            triage: None,
            host: None,
            export: None,
            rule: None,
            q: None,
            sort: SortKey::Severity,
            dir: SortDir::Desc,
            show: ShowFilter::All,
            page: 1,
            per_page: DEFAULT_PER_PAGE,
        }
    }
}

impl FindingsState {
    /// Scope-changing values are strict (400); presentation values fall back to their default,
    /// which the canonical query string then echoes.
    pub(crate) fn parse(form: FindingsForm) -> Result<Self, AppError> {
        let triage = trimmed(form.triage)
            .map(|t| {
                t.parse::<Triage>().map_err(|_| {
                    AppError::BadRequest(format!(
                        "invalid severity '{}' (expected black, red, yellow or green)",
                        clip(&t)
                    ))
                })
            })
            .transpose()?;
        let per_page = number(form.per_page, "per_page")?.map_or(DEFAULT_PER_PAGE, |n| {
            u32::try_from(n.clamp(1, u64::from(MAX_PER_PAGE))).unwrap_or(MAX_PER_PAGE)
        });
        Ok(Self {
            scope: parse_selector(form.scan.as_deref())?,
            triage,
            host: limited(form.host, "host", MAX_FILTER_CHARS)?,
            // The server chooses the name, so its outer spaces count.
            export: bounded(
                form.export.filter(|s| !s.is_empty()),
                "export",
                MAX_EXPORT_CHARS,
            )?,
            rule: limited(form.rule, "rule", MAX_FILTER_CHARS)?,
            q: limited(form.q, "q", MAX_QUERY_CHARS)?,
            sort: form.sort.as_deref().map_or(SortKey::Severity, parse_sort),
            dir: match form.dir.as_deref() {
                Some("asc") => SortDir::Asc,
                _ => SortDir::Desc,
            },
            show: form.show.as_deref().map_or(ShowFilter::All, parse_show),
            page: number(form.page, "page")?.unwrap_or(1).max(1),
            per_page,
        })
    }

    /// Pins the scope to a concrete scan (or `all`), so every generated URL keeps it.
    #[must_use]
    pub(crate) fn resolve(mut self, scope: ResolvedScope) -> Self {
        self.scope = match scope {
            ResolvedScope::Scan(id) => ScanSelector::Id(id),
            ResolvedScope::All | ResolvedScope::NoScans => ScanSelector::All,
        };
        self
    }

    /// The unfiltered findings view of `scope`, the base of links from other pages.
    #[must_use]
    pub(crate) fn scoped(scope: ResolvedScope) -> Self {
        Self::default().resolve(scope)
    }

    pub(crate) fn href(&self) -> String {
        format!("/findings?{}", self.query_string())
    }

    #[must_use]
    pub(crate) fn with_page(&self, page: u64) -> Self {
        Self {
            page: page.max(1),
            ..self.clone()
        }
    }

    /// Fixed key order; every key but `scan` is omitted at its default. The only URL builder
    /// for findings state.
    pub(crate) fn query_string(&self) -> String {
        let mut pairs = self.export_pairs();
        if self.page != 1 {
            pairs.push(("page", self.page.to_string()));
        }
        if self.per_page != DEFAULT_PER_PAGE {
            pairs.push(("per_page", self.per_page.to_string()));
        }
        encode(&pairs)
    }

    /// The canonical query string without `page`/`per_page`.
    pub(crate) fn export_query_string(&self) -> String {
        encode(&self.export_pairs())
    }

    fn export_pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::with_capacity(11);
        if self.scope != ScanSelector::Latest {
            pairs.push(("scan", self.scope.to_string()));
        }
        if let Some(t) = self.triage {
            pairs.push(("triage", t.as_str().to_owned()));
        }
        for (key, value) in [
            ("host", &self.host),
            ("export", &self.export),
            ("rule", &self.rule),
            ("q", &self.q),
        ] {
            if let Some(v) = value {
                pairs.push((key, v.clone()));
            }
        }
        if self.sort != SortKey::Severity {
            pairs.push(("sort", sort_name(self.sort).to_owned()));
        }
        if self.dir != SortDir::Desc {
            pairs.push(("dir", dir_name(self.dir).to_owned()));
        }
        if self.show != ShowFilter::All {
            pairs.push(("show", show_name(self.show).to_owned()));
        }
        pairs
    }

    pub(crate) fn query(&self, scope: Scope) -> FindingQuery {
        FindingQuery {
            scope,
            triage: self.triage,
            host: self.host.clone(),
            export: self.export.clone(),
            rule: self.rule.clone(),
            text: self.q.clone(),
            show: self.show,
            sort: self.sort,
            dir: self.dir,
            ..FindingQuery::default()
        }
    }

    pub(crate) const fn page_request(&self) -> PageRequest {
        PageRequest {
            page: self.page,
            per_page: self.per_page,
        }
    }
}

fn encode(pairs: &[(&str, String)]) -> String {
    serde_urlencoded::to_string(pairs).unwrap_or_default()
}

/// Comma-separated ids > 0, deduplicated in order; empty is a 400 (never "everything"), more
/// than `max` a 422.
pub(crate) fn parse_ids(raw: &str, max: usize) -> Result<Vec<FindingId>, AppError> {
    let mut ids: Vec<FindingId> = Vec::new();
    for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let id = token
            .parse::<i64>()
            .ok()
            .filter(|n| *n > 0)
            .map(FindingId)
            .ok_or_else(|| AppError::BadRequest(format!("invalid id '{}'", clip(token))))?;
        if !ids.contains(&id) {
            if ids.len() == max {
                return Err(AppError::Unprocessable(format!(
                    "at most {max} findings can be selected"
                )));
            }
            ids.push(id);
        }
    }
    if ids.is_empty() {
        return Err(AppError::BadRequest("no findings selected".to_owned()));
    }
    Ok(ids)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BulkAction {
    Star,
    Unstar,
    Review,
    Unreview,
    SetTriage(Triage),
    ClearTriage,
}

impl BulkAction {
    pub(crate) fn parse(action: &str, bulk_triage: Option<&str>) -> Result<Self, AppError> {
        Ok(match action {
            "star" => Self::Star,
            "unstar" => Self::Unstar,
            "review" => Self::Review,
            "unreview" => Self::Unreview,
            "clear_triage" => Self::ClearTriage,
            "triage" => {
                let tier = bulk_triage.map(str::trim).unwrap_or_default();
                if tier.is_empty() {
                    return Err(AppError::Unprocessable(
                        "choose a severity first".to_owned(),
                    ));
                }
                Self::SetTriage(tier.parse().map_err(|_| {
                    AppError::Unprocessable(format!("invalid severity '{}'", clip(tier)))
                })?)
            }
            other => {
                return Err(AppError::Unprocessable(format!(
                    "unknown bulk action '{}'",
                    clip(other)
                )));
            }
        })
    }

    /// ASCII only: it travels in an `HX-Trigger` header.
    pub(crate) fn toast(&self, applied: u64, requested: usize) -> String {
        let n = |k: u64| format!("{k} finding{}", if k == 1 { "" } else { "s" });
        let mut msg = match self {
            Self::Star => format!("Starred {}", n(applied)),
            Self::Unstar => format!("Unstarred {}", n(applied)),
            Self::Review => format!("Marked {} reviewed", n(applied)),
            Self::Unreview => format!("Marked {} unreviewed", n(applied)),
            Self::SetTriage(t) => format!("Set severity to {} for {}", t.title(), n(applied)),
            Self::ClearTriage => format!("Restored the classifier severity of {}", n(applied)),
        };
        let missing = u64::try_from(requested)
            .unwrap_or(u64::MAX)
            .saturating_sub(applied);
        if missing > 0 {
            msg.push_str(&format!(" ({missing} no longer exist)"));
        }
        msg
    }
}
