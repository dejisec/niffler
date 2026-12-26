//! Hostile text reaches a template only through the helpers here: free text through the
//! reversible `escape` (so a literal `\u{202e}` and a real U+202E look different), rule patterns
//! through `sanitize` (regex source keeps its backslashes), paths as the stored `ServerPath`
//! (already escaped, never escaped twice), and evidence split at its span before it is escaped,
//! so the highlight covers exactly the match.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt::Write as _;

use chrono::{DateTime, Utc};

use super::scope::{ResolvedScope, ScopeOption, ScopeView};
use super::state::{FindingsState, dir_name, show_name, sort_name};
use crate::core::display::{
    escape, human_size, is_unsafe_char, mode_octal, mode_string, rfc3339, sanitize,
    sanitize_multiline, utc_date, utc_datetime,
};
use crate::core::{
    DisplayEvidence, HostOutcome, MountStatus, ServerPath, SkipReason, Triage, WalkCounts,
};
use crate::store::{
    ExportRow, ExportTopology, Facets, FindingId, FindingPage, HostCount, ScanId, ScanRecord,
    ScanSelector, ScanStatus, SeverityCounts, ShowFilter, SortDir, SortKey, StoredFinding,
    WalkState,
};

const NONE: &str = "\u{2014}";
const ELLIPSIS: char = '\u{2026}';
const PREVIEW_CHARS: usize = 120;

/// Table cells, titles and aria-labels; the detail view is unclipped.
pub(crate) const MAX_CELL_CHARS: usize = 4096;

fn clip(s: Cow<'_, str>, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((at, _)) => {
            let mut out = s[..at].to_owned();
            out.push(ELLIPSIS);
            out
        }
        None => s.into_owned(),
    }
}

/// Free text for a cell: escaped, then clipped to [`MAX_CELL_CHARS`].
#[must_use]
pub(crate) fn display(s: &str) -> String {
    clip(escape(s), MAX_CELL_CHARS)
}

/// Free text for the detail view: escaped, unclipped.
#[must_use]
pub(crate) fn display_full(s: &str) -> String {
    escape(s).into_owned()
}

/// A rule pattern for a cell: unsafe chars escaped, `\` kept, clipped to [`MAX_CELL_CHARS`].
/// Doubling the backslashes of regex source would show a pattern other than the rule's.
#[must_use]
pub(crate) fn display_pattern(s: &str) -> String {
    clip(sanitize(s), MAX_CELL_CHARS)
}

/// [`escape`] applied between `\n`/`\t`, which pass through (context and notes keep their
/// lines).
#[must_use]
pub(crate) fn escape_block(s: &str) -> Cow<'_, str> {
    if !needs_block_escape(s) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    let mut rest = s;
    while let Some(at) = rest.find(['\n', '\t']) {
        out.push_str(&escape(&rest[..at]));
        out.push_str(&rest[at..=at]);
        rest = &rest[at + 1..];
    }
    out.push_str(&escape(rest));
    Cow::Owned(out)
}

fn needs_escape(s: &str) -> bool {
    s.contains(|c: char| c == '\\' || is_unsafe_char(c))
}

fn needs_block_escape(s: &str) -> bool {
    s.contains(|c: char| c == '\\' || (is_unsafe_char(c) && c != '\n' && c != '\t'))
}

/// One line: whitespace runs become one space, then escaped and clipped.
#[must_use]
pub(crate) fn preview(s: &str, max_chars: usize) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    clip(escape(&flat), max_chars)
}

/// A server path for display: the stored escaped text, rendered left-to-right with each segment
/// isolated (`m::path`).
pub(crate) struct PathView {
    pub full: String,
    pub absolute: bool,
    pub segments: Vec<String>,
}

/// `p` is already in the escape grammar, so it is never escaped again; `clip` shortens the
/// segments too, so a cell never renders more than [`MAX_CELL_CHARS`].
#[must_use]
pub(crate) fn path_view(p: &ServerPath, clip_cell: bool) -> PathView {
    let full = if clip_cell {
        clip(Cow::Borrowed(p.as_str()), MAX_CELL_CHARS)
    } else {
        p.as_str().to_owned()
    };
    let (absolute, rest) = full
        .strip_prefix('/')
        .map_or((false, full.as_str()), |r| (true, r));
    let segments = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('/').map(str::to_owned).collect()
    };
    PathView {
        full,
        absolute,
        segments,
    }
}

/// What a Copy button puts on the clipboard.
pub(crate) struct ClipText {
    pub text: String,
    /// `text` is bash/zsh ANSI-C quoted.
    pub quoted: bool,
}

/// Raw bytes as they paste safely: unchanged when valid UTF-8 without unsafe characters,
/// otherwise a bash/zsh `$'…'` string, so no control or bidi character reaches a terminal raw.
#[must_use]
pub(crate) fn clipboard_text(raw: &[u8]) -> ClipText {
    if let Ok(s) = std::str::from_utf8(raw)
        && !s.contains(is_unsafe_char)
    {
        return ClipText {
            text: s.to_owned(),
            quoted: false,
        };
    }
    let mut out = String::with_capacity(raw.len() + 8);
    out.push_str("$'");
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '\'' => out.push_str("\\'"),
                c if c <= '\u{1f}' || c == '\u{7f}' => {
                    let _ = write!(out, "\\x{:02x}", u32::from(c));
                }
                c if is_unsafe_char(c) && u32::from(c) <= 0xffff => {
                    let _ = write!(out, "\\u{:04x}", u32::from(c));
                }
                c if is_unsafe_char(c) => {
                    let _ = write!(out, "\\U{:08x}", u32::from(c));
                }
                c => out.push(c),
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out.push('\'');
    ClipText {
        text: out,
        quoted: true,
    }
}

/// `rwsr-xr-x (4755)`: special bits included, masked to `0o7777`.
#[must_use]
pub(crate) fn permissions(mode: u32) -> String {
    format!("{} ({})", mode_string(mode & 0o7777), mode_octal(mode))
}

#[must_use]
pub(crate) fn when(t: Option<DateTime<Utc>>) -> String {
    t.map_or_else(|| NONE.to_owned(), utc_datetime)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SevView {
    pub label: &'static str,
    pub class: &'static str,
}

#[must_use]
pub(crate) const fn sev(t: Triage) -> SevView {
    SevView {
        label: t.title(),
        class: t.as_str(),
    }
}

/// `next` is the value the button posts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ToggleView {
    pub on: bool,
    pub next: &'static str,
}

impl ToggleView {
    #[must_use]
    pub(crate) const fn new(on: bool) -> Self {
        Self {
            on,
            next: if on { "false" } else { "true" },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ContextSegment {
    pub text: String,
    pub is_match: bool,
}

/// `d` is `Evidence::display(escape_block)`, whose span is already recomputed on the escaped
/// text; a span that still does not slice `d.text`, or an empty one, gives one plain segment.
#[must_use]
pub(crate) fn context_segments(d: &DisplayEvidence) -> Vec<ContextSegment> {
    let plain = |text: &str| ContextSegment {
        text: text.to_owned(),
        is_match: false,
    };
    let Some((before, matched, after)) = d.span.as_ref().filter(|r| !r.is_empty()).and_then(|r| {
        Some((
            d.text.get(..r.start)?,
            d.text.get(r.clone())?,
            d.text.get(r.end..)?,
        ))
    }) else {
        return vec![plain(&d.text)];
    };
    let mut out = Vec::with_capacity(3);
    if !before.is_empty() {
        out.push(plain(before));
    }
    out.push(ContextSegment {
        text: matched.to_owned(),
        is_match: true,
    });
    if !after.is_empty() {
        out.push(plain(after));
    }
    out
}

/// Also a row of the dashboard's recent list and the host drill-down.
pub(crate) struct FindingRowView {
    pub id: FindingId,
    /// Effective severity (operator override, else the classifier's).
    pub sev: SevView,
    pub overridden: bool,
    pub rule: String,
    pub pattern: String,
    pub host: String,
    /// Absolute server path, clipped for the cell.
    pub path: PathView,
    /// `host:/absolute/path`.
    pub location: String,
    pub context_preview: String,
    pub context_title: String,
    pub size: String,
    pub mtime_date: String,
    pub mtime_full: String,
    pub last_seen: String,
    pub star: ToggleView,
    pub review: ToggleView,
}

impl From<&StoredFinding> for FindingRowView {
    fn from(s: &StoredFinding) -> Self {
        let f = &s.finding;
        let mtime = f.meta.and_then(|m| m.mtime);
        let host = display(&f.file.host);
        let path = path_view(&f.file.path, true);
        let context = f.context().unwrap_or_default();
        Self {
            id: s.id,
            sev: sev(s.effective_triage()),
            overridden: s.triage_override.is_some(),
            rule: display(&f.rule),
            pattern: display_pattern(&f.matched_pattern),
            location: format!("{host}:{}", path.full),
            host,
            path,
            context_preview: preview(context, PREVIEW_CHARS),
            context_title: clip(escape_block(context), MAX_CELL_CHARS),
            size: f
                .meta
                .map_or_else(|| NONE.to_owned(), |m| human_size(m.size)),
            mtime_date: mtime.map_or_else(|| NONE.to_owned(), utc_date),
            mtime_full: when(mtime),
            last_seen: utc_datetime(s.last_seen),
            star: ToggleView::new(s.annotation.starred),
            review: ToggleView::new(s.annotation.reviewed),
        }
    }
}

/// Every field is unclipped.
pub(crate) struct FindingDetailView {
    pub id: FindingId,
    pub sev: SevView,
    /// The classifier's verdict, when an operator override replaced it.
    pub classifier_sev: Option<SevView>,
    pub rule: String,
    pub pattern: String,
    pub host: String,
    pub full_path: PathView,
    pub export: String,
    pub path_in_export: String,
    /// `None` without evidence.
    pub context: Option<Vec<ContextSegment>>,
    pub copy_path: ClipText,
    /// `None` without a match.
    pub copy_match: Option<ClipText>,
    pub permissions: String,
    pub uid: String,
    pub gid: String,
    pub size_bytes: String,
    pub mtime: String,
    pub first_seen: String,
    pub last_seen: String,
    pub evidence_changed: Option<String>,
    /// Read-only display of the note.
    pub note: String,
    /// The note as the textarea edits it. `sanitize_multiline`, not `escape`: it is idempotent,
    /// so saving an unchanged note never doubles its backslashes.
    pub note_edit: String,
    /// Some displayed field contains an escape, so the legend is shown.
    pub escaped: bool,
    pub read_only: bool,
}

impl FindingDetailView {
    #[must_use]
    pub(crate) fn new(s: &StoredFinding, read_only: bool) -> Self {
        let f = &s.finding;
        let meta = f.meta;
        let text = |v: Option<String>| v.unwrap_or_else(|| NONE.to_owned());
        let note = s.annotation.notes.as_deref().unwrap_or_default();
        let context = f.context().unwrap_or_default();
        let escaped = [&f.rule, &f.file.host].iter().any(|t| needs_escape(t))
            || f.matched_pattern.contains(is_unsafe_char)
            || needs_block_escape(context)
            || needs_block_escape(note)
            || f.file.path.contains('\\')
            || f.file.export.contains('\\');
        Self {
            id: s.id,
            sev: sev(s.effective_triage()),
            classifier_sev: s.triage_override.map(|_| sev(s.classifier_triage())),
            rule: display_full(&f.rule),
            pattern: sanitize(&f.matched_pattern).into_owned(),
            host: display_full(&f.file.host),
            full_path: path_view(&f.file.path, false),
            export: f.file.export.as_str().to_owned(),
            path_in_export: f.file.relative().to_owned(),
            context: f
                .evidence
                .as_ref()
                .map(|e| context_segments(&e.display(escape_block))),
            copy_path: clipboard_text(&f.file.path.to_bytes()),
            copy_match: f
                .evidence
                .as_ref()
                .and_then(|e| e.matched())
                .filter(|m| !m.is_empty())
                .map(|m| clipboard_text(m.as_bytes())),
            permissions: text(meta.map(|m| permissions(m.mode))),
            uid: text(meta.map(|m| m.uid.to_string())),
            gid: text(meta.map(|m| m.gid.to_string())),
            size_bytes: text(meta.map(|m| format!("{} bytes", m.size))),
            mtime: when(meta.and_then(|m| m.mtime)),
            first_seen: utc_datetime(s.first_seen),
            last_seen: utc_datetime(s.last_seen),
            evidence_changed: s.evidence_changed_at.map(utc_datetime),
            note: escape_block(note).into_owned(),
            note_edit: sanitize_multiline(note).into_owned(),
            escaped,
            read_only,
        }
    }
}

/// The CSS class and label of a scan status; a running scan whose heartbeat stopped shows as
/// interrupted.
#[must_use]
pub(crate) const fn scan_status(status: ScanStatus, stale: bool) -> (&'static str, &'static str) {
    match (status, stale) {
        (ScanStatus::Running, true) => ("interrupted", "running (stale)"),
        (s, _) => (s.as_str(), s.as_str()),
    }
}

pub(crate) struct ScanView {
    pub id: ScanId,
    pub kind: &'static str,
    pub status_class: &'static str,
    pub status_label: &'static str,
    pub targets: String,
    pub started: String,
    pub started_title: String,
    pub completed: String,
    pub hosts: u64,
    pub exports: u64,
    /// The live count, the same number on the dashboard card and the Scans page.
    pub findings: u64,
    pub findings_href: String,
    pub dashboard_href: String,
}

impl From<&ScanRecord> for ScanView {
    fn from(s: &ScanRecord) -> Self {
        let (status_class, status_label) = scan_status(s.status, s.stale);
        Self {
            id: s.id,
            kind: s.kind.as_str(),
            status_class,
            status_label,
            targets: s
                .targets
                .iter()
                .map(|t| display(t))
                .collect::<Vec<_>>()
                .join(", "),
            started: utc_datetime(s.started_at),
            started_title: rfc3339(s.started_at),
            completed: s.finished_at.map_or_else(|| NONE.to_owned(), utc_datetime),
            hosts: s.totals.hosts_probed,
            exports: s.totals.exports_found,
            findings: s.finding_count,
            findings_href: FindingsState::scoped(ResolvedScope::Scan(s.id)).href(),
            dashboard_href: format!("/dashboard?scan={}", s.id),
        }
    }
}

/// Largest-remainder percentages: they sum to 100 whenever any count is non-zero, and a zero
/// count never gets a share.
#[must_use]
pub(crate) fn percentages(counts: &[u64]) -> Vec<u8> {
    let total: u128 = counts.iter().map(|&c| u128::from(c)).sum();
    if total == 0 {
        return vec![0; counts.len()];
    }
    let mut out = Vec::with_capacity(counts.len());
    let mut remainders = Vec::with_capacity(counts.len());
    for (i, &c) in counts.iter().enumerate() {
        let scaled = u128::from(c) * 100;
        out.push(u8::try_from(scaled / total).unwrap_or(100));
        remainders.push((scaled % total, i));
    }
    let assigned: u32 = out.iter().map(|&p| u32::from(p)).sum();
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    for &(_, i) in remainders
        .iter()
        .take(usize::try_from(100_u32.saturating_sub(assigned)).unwrap_or(0))
    {
        out[i] = out[i].saturating_add(1);
    }
    out
}

/// `n` as a whole percentage of `max` (bar widths), capped at 100; at least 1 unless `n` is 0.
#[must_use]
pub(crate) fn share(n: u64, max: u64) -> u8 {
    if n == 0 || max == 0 {
        return 0;
    }
    u8::try_from(u128::from(n.min(max)) * 100 / u128::from(max))
        .unwrap_or(100)
        .max(1)
}

pub(crate) struct TierView {
    pub label: &'static str,
    pub class: &'static str,
    pub count: u64,
    pub pct: u8,
    pub href: String,
}

pub(crate) struct HostBarView {
    pub host: String,
    pub count: u64,
    /// Relative to the busiest host.
    pub pct: u8,
    pub href: String,
}

pub(crate) struct AllScansView {
    pub scans: u64,
    pub hosts: u64,
}

pub(crate) struct DashboardView {
    pub tiers: Vec<TierView>,
    /// The distribution bar's accessible name: every tier's count and share.
    pub distribution_label: String,
    pub total: u64,
    pub top_hosts: Vec<HostBarView>,
    pub recent: Vec<FindingRowView>,
    /// Only under `scan=all`.
    pub all: Option<AllScansView>,
}

impl DashboardView {
    #[must_use]
    pub(crate) fn new(
        resolved: ResolvedScope,
        counts: SeverityCounts,
        top_hosts: &[HostCount],
        recent: &[StoredFinding],
    ) -> Self {
        let base = FindingsState::scoped(resolved);
        let pcts = percentages(&Triage::ALL_DESC.map(|t| counts.get(t)));
        let tiers = Triage::ALL_DESC
            .into_iter()
            .zip(pcts)
            .map(|(t, pct)| TierView {
                label: t.title(),
                class: t.as_str(),
                count: counts.get(t),
                pct,
                href: FindingsState {
                    triage: Some(t),
                    ..base.clone()
                }
                .href(),
            })
            .collect::<Vec<_>>();
        let distribution_label = format!(
            "Severity distribution: {}",
            tiers
                .iter()
                .map(|t| format!("{} {} ({}%)", t.label, t.count, t.pct))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let max = top_hosts.iter().map(|h| h.findings).max().unwrap_or(0);
        let top_hosts = top_hosts
            .iter()
            .map(|h| HostBarView {
                host: display(&h.host),
                count: h.findings,
                pct: share(h.findings, max),
                href: FindingsState {
                    host: Some(h.host.clone()),
                    ..base.clone()
                }
                .href(),
            })
            .collect();
        Self {
            tiers,
            distribution_label,
            total: counts.total(),
            top_hosts,
            recent: recent.iter().map(FindingRowView::from).collect(),
            all: None,
        }
    }
}

pub(crate) struct Badge {
    pub label: String,
    /// The end of a CSS class: a severity, or one of the scan status names.
    pub class: &'static str,
    /// Empty: no tooltip.
    pub title: String,
}

impl Badge {
    fn new(label: impl Into<String>, class: &'static str, title: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            class,
            title: title.into(),
        }
    }
}

/// What keeps an export from counting as fully walked.
fn walk_badge(e: &ExportRow) -> Option<Badge> {
    let (state, detail, counts) = match &e.walk {
        Some((state, detail, counts)) => (Some(*state), detail.as_deref(), Some(counts)),
        None => (None, None, None),
    };
    let detail = detail.unwrap_or_default();
    Some(match state {
        Some(WalkState::Complete) => return None,
        Some(WalkState::Partial) => Badge::new(
            "partial",
            "interrupted",
            counts.map(gaps).unwrap_or_default(),
        ),
        Some(WalkState::Covered) => Badge::new(
            "covered",
            "none",
            format!("walked as part of {}", export_label(detail)),
        ),
        Some(WalkState::Denied) => Badge::new(
            "denied",
            "failed",
            "permission denied for every identity tried",
        ),
        Some(WalkState::Unreachable) => Badge::new("unreachable", "failed", ""),
        Some(WalkState::HostUnavailable) => Badge::new("host unavailable", "failed", ""),
        Some(WalkState::Failed) => Badge::new("failed", "failed", display(detail)),
        Some(WalkState::Cancelled) => Badge::new(
            "cancelled",
            "interrupted",
            "the scan stopped before the walk ended",
        ),
        Some(WalkState::Unknown) => Badge::new("outcome unknown", "interrupted", ""),
        Some(WalkState::NotWalked) | None => return unwalked_badge(e, state.is_none()),
    })
}

/// The skip reason comes first: an export that the walk of `/` covers has a failed mount too.
fn unwalked_badge(e: &ExportRow, open: bool) -> Option<Badge> {
    let Some(d) = &e.discovery else {
        return (!open).then(|| Badge::new("not walked", "none", ""));
    };
    Some(match (&d.skip, &d.mount) {
        (Some(SkipReason::Discarded { rule }), _) => {
            Badge::new("skipped", "none", format!("rule {}", display(rule)))
        }
        (Some(SkipReason::NotWalkable { note }), _) => Badge::new("skipped", "none", display(note)),
        (None, MountStatus::Denied { detail }) => {
            Badge::new("denied at mount", "failed", display(detail))
        }
        (None, MountStatus::Failed { detail }) if !d.queued => {
            Badge::new("mount failed", "failed", display(detail))
        }
        _ if open && d.queued => Badge::new("not finished", "interrupted", ""),
        _ => Badge::new("not walked", "none", ""),
    })
}

/// The gaps of a partial walk, in the words of the end-of-scan summary.
fn gaps(c: &WalkCounts) -> String {
    let counted = [
        (c.dirs_denied, "denied"),
        (c.dirs_failed, "failed"),
        (c.dirs_truncated, "incomplete"),
        (c.depth_truncated, "at depth limit"),
    ];
    let mut parts: Vec<String> = counted
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
    if let Some(first) = parts.first_mut() {
        first.insert_str(0, "directories: ");
    }
    if c.budget_exhausted {
        parts.push("a walk limit was reached".to_owned());
    }
    parts.join(" \u{b7} ")
}

fn outcome_badge(outcome: &HostOutcome) -> Option<Badge> {
    let (label, class, detail) = match outcome {
        HostOutcome::Exports { .. } | HostOutcome::NoExports => return None,
        HostOutcome::ListingFailed { detail } => ("listing failed", "failed", detail),
        HostOutcome::Unsupported { detail } => ("unsupported", "interrupted", detail),
        HostOutcome::ResolveFailed { detail } => ("not resolved", "failed", detail),
    };
    Some(Badge::new(label, class, display(detail)))
}

pub(crate) struct HostView {
    pub host: String,
    pub count: u64,
    pub exports: u64,
    /// The drill-down fragment, keyed by the raw host and scoped.
    pub exports_url: String,
    pub findings_href: String,
    pub dom_id: String,
    /// A failed listing, then how many exports have each walk badge.
    pub badges: Vec<Badge>,
}

impl HostView {
    #[must_use]
    pub(crate) fn new(
        index: usize,
        h: &HostCount,
        outcome: Option<&HostOutcome>,
        exports: &[ExportRow],
        resolved: ResolvedScope,
    ) -> Self {
        let base = FindingsState::scoped(resolved);
        // By class first, whose names sort from failed to none.
        let mut walks: BTreeMap<(&'static str, String), u64> = BTreeMap::new();
        for b in exports.iter().filter_map(walk_badge) {
            *walks.entry((b.class, b.label)).or_default() += 1;
        }
        let walks = walks
            .into_iter()
            .map(|((class, label), n)| Badge::new(format!("{n} {label}"), class, ""));
        Self {
            host: display(&h.host),
            count: h.findings,
            exports: h.exports,
            exports_url: format!(
                "/api/host-exports?{}&{}",
                serde_urlencoded::to_string([("host", &h.host)]).unwrap_or_default(),
                base.query_string()
            ),
            findings_href: FindingsState {
                host: Some(h.host.clone()),
                ..base
            }
            .href(),
            dom_id: format!("host-{index}"),
            badges: outcome
                .and_then(outcome_badge)
                .into_iter()
                .chain(walks)
                .collect(),
        }
    }
}

pub(crate) struct HostExportView {
    pub export: String,
    pub nfs_version: Option<String>,
    pub allowed_hosts: Option<String>,
    pub walk: Option<Badge>,
    /// The checks with a severity, worst first.
    pub misconfigs: Vec<Badge>,
    /// The export rules that flagged it, worst first.
    pub flags: Vec<Badge>,
    pub count: u64,
    /// Relative to the export with the most findings.
    pub pct: u8,
    pub top: Vec<FindingRowView>,
    /// Findings beyond `top`.
    pub more: u64,
    pub all_href: String,
}

impl HostExportView {
    #[must_use]
    pub(crate) fn new(t: &ExportTopology, max: u64, host: &str, resolved: ResolvedScope) -> Self {
        let discovery = t.export.discovery.as_ref();
        let mut checks: Vec<_> = t
            .misconfigs
            .iter()
            .filter_map(|m| m.triage.map(|triage| (triage, &m.record)))
            .collect();
        checks.sort_by_key(|(triage, _)| Reverse(*triage));
        let misconfigs = checks
            .into_iter()
            .map(|(triage, m)| {
                let label = format!("{} {}", m.kind.as_str(), m.status.as_str());
                Badge::new(label, triage.as_str(), display(&m.evidence))
            })
            .collect();
        let mut flags: Vec<_> = discovery
            .map_or(&[][..], |d| &d.share_flags)
            .iter()
            .collect();
        flags.sort_by_key(|f| Reverse(f.triage));
        let flags = flags
            .into_iter()
            .map(|f| {
                let title = format!("flagged by an export rule ({})", f.triage.title());
                Badge::new(display(&f.rule), f.triage.as_str(), title)
            })
            .collect();
        let shown = u64::try_from(t.top.len()).unwrap_or(u64::MAX);
        Self {
            export: t.export.export.as_str().to_owned(),
            nfs_version: discovery
                .and_then(|d| d.version)
                .map(|v| v.as_str().to_owned()),
            allowed_hosts: discovery
                .and_then(|d| d.groups.as_ref())
                .filter(|g| !g.is_empty())
                .map(|g| display(&g.join(", "))),
            walk: walk_badge(&t.export),
            misconfigs,
            flags,
            count: t.finding_count,
            pct: share(t.finding_count, max),
            top: t.top.iter().map(FindingRowView::from).collect(),
            more: t.finding_count.saturating_sub(shown),
            all_href: FindingsState {
                host: Some(host.to_owned()),
                export: Some(t.export.export.as_str().to_owned()),
                ..FindingsState::scoped(resolved)
            }
            .href(),
        }
    }
}

pub(crate) struct ExportChip {
    pub label: String,
    pub clear_href: String,
}

pub(crate) struct FacetOption {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

/// `value` is the raw stored text, so the filter round-trips; `label` is display-safe. An active
/// value the narrowed list no longer contains stays listed and selected.
#[must_use]
pub(crate) fn facet_options(values: Vec<String>, current: Option<&str>) -> Vec<FacetOption> {
    let mut out: Vec<FacetOption> = values
        .into_iter()
        .map(|v| FacetOption {
            label: display(&v),
            selected: current == Some(v.as_str()),
            value: v,
        })
        .collect();
    if let Some(c) = current
        && !out.iter().any(|o| o.selected)
    {
        out.insert(
            0,
            FacetOption {
                value: c.to_owned(),
                label: format!("{} (no matches)", display(c)),
                selected: true,
            },
        );
    }
    out
}

pub(crate) struct ExportHrefs {
    pub csv: String,
    pub json: String,
    pub jsonl: String,
    pub tsv: String,
    pub markdown: String,
}

impl ExportHrefs {
    fn new(export_qs: &str) -> Self {
        let href = |format: &str| format!("/api/export/{format}?{export_qs}");
        Self {
            csv: href("csv"),
            json: href("json"),
            jsonl: href("jsonl"),
            tsv: href("tsv"),
            markdown: href("markdown"),
        }
    }
}

pub(crate) struct SortHeaderView {
    pub key: &'static str,
    pub label: &'static str,
    pub sortable: bool,
    /// `ascending`, `descending` or `none`.
    pub aria_sort: &'static str,
    pub arrow: &'static str,
}

/// Columns of the findings table, the select/expand/actions columns included.
pub(crate) const TABLE_COLS: usize = COLUMNS.len() + 3;

/// Column order of the findings table, between the select/expand and the actions columns.
const COLUMNS: [(&str, &str, Option<SortKey>); 8] = [
    ("severity", "Severity", Some(SortKey::Severity)),
    ("rule", "Rule", Some(SortKey::Rule)),
    ("pattern", "Rule pattern", None),
    ("host", "Host", Some(SortKey::Host)),
    ("path", "Path", Some(SortKey::Path)),
    ("context", "Context", None),
    ("size", "Size", Some(SortKey::Size)),
    ("modified", "Modified", Some(SortKey::Modified)),
];

fn sort_headers(sort: SortKey, dir: SortDir) -> Vec<SortHeaderView> {
    COLUMNS
        .iter()
        .map(|&(key, label, k)| {
            let active = k == Some(sort);
            SortHeaderView {
                key,
                label,
                sortable: k.is_some(),
                aria_sort: match (active, dir) {
                    (false, _) => "none",
                    (true, SortDir::Asc) => "ascending",
                    (true, SortDir::Desc) => "descending",
                },
                arrow: match (active, dir) {
                    (false, _) => "",
                    (true, SortDir::Asc) => "\u{2191}",
                    (true, SortDir::Desc) => "\u{2193}",
                },
            }
        })
        .collect()
}

pub(crate) struct ShowToggleView {
    pub value: &'static str,
    pub label: &'static str,
    pub pressed: bool,
}

fn show_toggles(show: ShowFilter) -> Vec<ShowToggleView> {
    [
        (ShowFilter::All, "All"),
        (ShowFilter::Starred, "Starred"),
        (ShowFilter::Unreviewed, "Unreviewed"),
        (ShowFilter::Reviewed, "Reviewed"),
        (ShowFilter::EvidenceChanged, "Changed"),
    ]
    .into_iter()
    .map(|(s, label)| ShowToggleView {
        value: show_name(s),
        label,
        pressed: s == show,
    })
    .collect()
}

fn triage_options(current: Option<Triage>) -> Vec<FacetOption> {
    Triage::ALL_DESC
        .into_iter()
        .map(|t| FacetOption {
            value: t.as_str().to_owned(),
            label: t.title().to_owned(),
            selected: current == Some(t),
        })
        .collect()
}

pub(crate) struct FindingsView {
    pub state: FindingsState,
    /// Full page only.
    pub scope: Option<ScopeView>,
    pub rows: Vec<FindingRowView>,
    pub total: u64,
    pub total_pages: u64,
    pub showing_start: u64,
    pub showing_end: u64,
    pub prev_qs: Option<String>,
    pub next_qs: Option<String>,
    pub canonical_qs: String,
    pub triage_options: Vec<FacetOption>,
    pub hosts: Vec<FacetOption>,
    pub rules: Vec<FacetOption>,
    pub export_hrefs: ExportHrefs,
    pub export_chip: Option<ExportChip>,
    pub sort_headers: Vec<SortHeaderView>,
    pub show_toggles: Vec<ShowToggleView>,
    pub no_scans: bool,
    /// Mutating controls are not rendered.
    pub read_only: bool,
}

impl FindingsView {
    /// `state` is resolved; its page is replaced by the store's clamped one.
    #[must_use]
    pub(crate) fn new(
        state: FindingsState,
        scope: Option<ScopeView>,
        page: FindingPage,
        facets: Facets,
        read_only: bool,
    ) -> Self {
        let mut state = state.with_page(page.page);
        state.per_page = page.per_page;
        let rows: Vec<FindingRowView> = page.rows.iter().map(FindingRowView::from).collect();
        let showing_start = if page.total == 0 {
            0
        } else {
            (page.page - 1)
                .checked_mul(u64::from(page.per_page))
                .and_then(|n| n.checked_add(1))
                .unwrap_or(u64::MAX)
        };
        let shown = u64::try_from(rows.len()).unwrap_or(u64::MAX);
        let showing_end = showing_start.saturating_add(shown.saturating_sub(1));
        let prev_qs = (page.page > 1).then(|| state.with_page(page.page - 1).query_string());
        let next_qs =
            (page.page < page.total_pages).then(|| state.with_page(page.page + 1).query_string());
        Self {
            hosts: facet_options(facets.hosts, state.host.as_deref()),
            rules: facet_options(facets.rules, state.rule.as_deref()),
            total: page.total,
            total_pages: page.total_pages,
            showing_start,
            showing_end: if page.total == 0 { 0 } else { showing_end },
            prev_qs,
            next_qs,
            rows,
            no_scans: false,
            ..Self::empty(state, scope, read_only)
        }
    }

    /// No scans yet: nothing was queried.
    #[must_use]
    pub(crate) fn empty(state: FindingsState, scope: Option<ScopeView>, read_only: bool) -> Self {
        Self {
            canonical_qs: state.query_string(),
            export_hrefs: ExportHrefs::new(&state.export_query_string()),
            export_chip: state.export.as_deref().map(|e| ExportChip {
                label: export_label(e),
                clear_href: FindingsState {
                    export: None,
                    page: 1,
                    ..state.clone()
                }
                .href(),
            }),
            triage_options: triage_options(state.triage),
            hosts: facet_options(Vec::new(), state.host.as_deref()),
            rules: facet_options(Vec::new(), state.rule.as_deref()),
            sort_headers: sort_headers(state.sort, state.dir),
            show_toggles: show_toggles(state.show),
            rows: Vec::new(),
            total: 0,
            total_pages: 1,
            showing_start: 0,
            showing_end: 0,
            prev_qs: None,
            next_qs: None,
            scope,
            state,
            no_scans: true,
            read_only,
        }
    }

    /// Why the table is empty.
    #[must_use]
    pub(crate) fn empty_message(&self) -> &'static str {
        let s = &self.state;
        let filtered = s.triage.is_some()
            || s.host.is_some()
            || s.export.is_some()
            || s.rule.is_some()
            || s.q.is_some()
            || s.show != ShowFilter::All;
        if self.no_scans {
            "No scans yet"
        } else if filtered {
            "No findings match your filters"
        } else if s.scope == ScanSelector::All {
            "No findings in any scan"
        } else {
            "No findings in this scan"
        }
    }

    /// The only source for `colspan`.
    #[must_use]
    pub(crate) const fn cols(&self) -> usize {
        TABLE_COLS
    }

    #[must_use]
    pub(crate) fn scope_options(&self) -> &[ScopeOption] {
        self.scope.as_ref().map_or(&[], |s| s.options.as_slice())
    }

    #[must_use]
    pub(crate) fn sort_param(&self) -> &'static str {
        sort_name(self.state.sort)
    }

    #[must_use]
    pub(crate) const fn dir_param(&self) -> &'static str {
        dir_name(self.state.dir)
    }

    #[must_use]
    pub(crate) fn show_param(&self) -> &'static str {
        show_name(self.state.show)
    }

    #[must_use]
    pub(crate) fn export_param(&self) -> &str {
        self.state.export.as_deref().unwrap_or_default()
    }

    #[must_use]
    pub(crate) fn q_param(&self) -> &str {
        self.state.q.as_deref().unwrap_or_default()
    }
}

/// An export filter value as shown: a canonical `ServerPath` text is already escaped, anything
/// else (a hand-written query) is escaped like free text.
fn export_label(e: &str) -> String {
    match ServerPath::from_escaped(e) {
        Ok(p) => clip(Cow::Borrowed(p.as_str()), MAX_CELL_CHARS),
        Err(_) => display(e),
    }
}
