use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::core::{
    DiscoveryEvent, ExportRecord, ExportWalkReport, Finding, MisconfigRecord, ServerPath, Triage,
    WalkCounts,
};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct ScanId(pub i64);

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct FindingId(pub i64);

macro_rules! id_text {
    ($t:ty) => {
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $t {
            type Err = ParseIntError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                s.parse().map(Self)
            }
        }
    };
}
id_text!(ScanId);
id_text!(FindingId);

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanKind {
    Recon,
    Enumerate,
    Scan,
    Shell,
}

impl ScanKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recon => "recon",
            Self::Enumerate => "enumerate",
            Self::Scan => "scan",
            Self::Shell => "shell",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        [Self::Recon, Self::Enumerate, Self::Scan, Self::Shell]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanStatus {
    Running,
    Completed,
    Interrupted,
    Failed,
}

impl ScanStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Interrupted => "interrupted",
            Self::Failed => "failed",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        [
            Self::Running,
            Self::Completed,
            Self::Interrupted,
            Self::Failed,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

/// Persisted walk state: the `WalkStatus` projection plus the states `finish` assigns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WalkState {
    Complete,
    Partial,
    Covered,
    Denied,
    Unreachable,
    HostUnavailable,
    Failed,
    Cancelled,
    NotWalked,
    Unknown,
}

impl WalkState {
    const ALL: [Self; 10] = [
        Self::Complete,
        Self::Partial,
        Self::Covered,
        Self::Denied,
        Self::Unreachable,
        Self::HostUnavailable,
        Self::Failed,
        Self::Cancelled,
        Self::NotWalked,
        Self::Unknown,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Covered => "covered",
            Self::Denied => "denied",
            Self::Unreachable => "unreachable",
            Self::HostUnavailable => "host_unavailable",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::NotWalked => "not_walked",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

#[derive(Debug, Clone)]
pub struct ScanStart {
    pub kind: ScanKind,
    pub targets: Vec<String>,
    pub settings: serde_json::Value,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct ScanTotals {
    pub hosts_probed: u64,
    pub exports_found: u64,
    pub files_seen: u64,
    pub files_read: u64,
    pub errors: u64,
    pub findings_dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    Completed,
    Interrupted,
    Failed(String),
}

impl ScanOutcome {
    #[must_use]
    pub const fn status(&self) -> ScanStatus {
        match self {
            Self::Completed => ScanStatus::Completed,
            Self::Interrupted => ScanStatus::Interrupted,
            Self::Failed(_) => ScanStatus::Failed,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanRecord {
    pub id: ScanId,
    pub kind: ScanKind,
    pub status: ScanStatus,
    /// Still `running`, but no heartbeat for longer than `STALE_AFTER`.
    pub stale: bool,
    /// Marked `interrupted` by a later `open_rw` because its process was gone.
    pub swept: bool,
    pub targets: Vec<String>,
    pub settings: serde_json::Value,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub heartbeat_at: DateTime<Utc>,
    pub totals: ScanTotals,
    /// Live `COUNT(finding_scans)`; equals `findings_written` once finished.
    pub finding_count: u64,
    /// Findings this scan stored first.
    pub new_finding_count: u64,
    pub error: Option<String>,
    pub niffler_version: String,
    pub stats: serde_json::Value,
}

/// A scan without its counts, for selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct ScanBrief {
    pub id: ScanId,
    pub kind: ScanKind,
    pub status: ScanStatus,
    pub stale: bool,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default)]
pub struct RecordBatch {
    pub findings: Arc<[Finding]>,
    pub discovery: Vec<DiscoveryEvent>,
    pub walks: Vec<ExportWalkReport>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Novelty {
    /// First time this finding was stored.
    New,
    /// Stored by an earlier scan, first seen in this one.
    NewInScan,
    /// Already linked to this scan.
    Repeat,
}

impl Novelty {
    #[must_use]
    pub const fn is_new_in_scan(self) -> bool {
        !matches!(self, Self::Repeat)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecordCounts {
    pub new: u64,
    pub new_in_scan: u64,
    pub repeats: u64,
}

impl RecordCounts {
    #[must_use]
    pub fn tally(novelty: &[Novelty]) -> Self {
        novelty.iter().fold(Self::default(), |mut c, n| {
            match n {
                Novelty::New => c.new += 1,
                Novelty::NewInScan => c.new_in_scan += 1,
                Novelty::Repeat => c.repeats += 1,
            }
            c
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Annotation {
    pub starred: bool,
    pub reviewed: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StoredFinding {
    pub id: FindingId,
    /// `found_at` is `last_seen`.
    pub finding: Finding,
    pub triage_override: Option<Triage>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub first_scan: ScanId,
    pub last_scan: ScanId,
    pub evidence_changed_at: Option<DateTime<Utc>>,
    pub annotation: Annotation,
}

impl StoredFinding {
    #[must_use]
    pub fn effective_triage(&self) -> Triage {
        self.triage_override.unwrap_or(self.finding.triage)
    }

    #[must_use]
    pub const fn classifier_triage(&self) -> Triage {
        self.finding.triage
    }
}

/// `matched`: existing findings among the ids; `changed`: rows whose value actually changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Applied {
    pub matched: u64,
    pub changed: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ExportRow {
    pub scan: ScanId,
    pub host: String,
    pub export: ServerPath,
    /// `None`: never inventoried (a local root, or a walk report without discovery).
    pub discovery: Option<ExportRecord>,
    pub walk: Option<(WalkState, Option<String>, WalkCounts)>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MisconfigRow {
    pub scan: ScanId,
    pub record: MisconfigRecord,
    pub triage: Option<Triage>,
    pub recorded_at: DateTime<Utc>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ExportTopology {
    pub export: ExportRow,
    pub misconfigs: Vec<MisconfigRow>,
    pub finding_count: u64,
    pub top: Vec<StoredFinding>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Scope {
    #[default]
    All,
    Scan(ScanId),
}

impl Scope {
    pub(crate) const fn scan_param(self) -> Option<i64> {
        match self {
            Self::All => None,
            Self::Scan(id) => Some(id.0),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanSelector {
    Latest,
    All,
    Id(ScanId),
}

#[derive(Debug, thiserror::Error)]
#[error("invalid scan selector {0:?} (expected latest, all or a scan id)")]
pub struct BadScanSelector(pub String);

impl FromStr for ScanSelector {
    type Err = BadScanSelector;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("latest") {
            Ok(Self::Latest)
        } else if s.eq_ignore_ascii_case("all") {
            Ok(Self::All)
        } else {
            s.parse()
                .map(Self::Id)
                .map_err(|_| BadScanSelector(s.to_owned()))
        }
    }
}

impl fmt::Display for ScanSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Latest => f.write_str("latest"),
            Self::All => f.write_str("all"),
            Self::Id(id) => id.fmt(f),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ShowFilter {
    #[default]
    All,
    Starred,
    Reviewed,
    Unreviewed,
    EvidenceChanged,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SortKey {
    #[default]
    Severity,
    Modified,
    FirstSeen,
    LastSeen,
    Host,
    Rule,
    Size,
    Path,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SortDir {
    Asc,
    #[default]
    Desc,
}

#[derive(Debug, Clone, Default)]
pub struct FindingQuery {
    pub scope: Scope,
    pub triage: Option<Triage>,
    pub min_triage: Option<Triage>,
    pub host: Option<String>,
    pub export: Option<String>,
    pub rule: Option<String>,
    /// Raw user text; tokenized into an FTS expression.
    pub text: Option<String>,
    pub show: ShowFilter,
    /// Combined with the other filters.
    pub ids: Option<Vec<FindingId>>,
    pub sort: SortKey,
    pub dir: SortDir,
}

/// `page` 0 is treated as 1; `per_page` is clamped to `1..=1000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRequest {
    pub page: u64,
    pub per_page: u32,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FindingPage {
    pub rows: Vec<StoredFinding>,
    pub total: u64,
    /// Clamped into `1..=total_pages`.
    pub page: u64,
    pub per_page: u32,
    /// At least 1.
    pub total_pages: u64,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Facets {
    pub hosts: Vec<String>,
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct SeverityCounts {
    pub black: u64,
    pub red: u64,
    pub yellow: u64,
    pub green: u64,
}

impl SeverityCounts {
    #[must_use]
    pub const fn get(&self, t: Triage) -> u64 {
        match t {
            Triage::Black => self.black,
            Triage::Red => self.red,
            Triage::Yellow => self.yellow,
            Triage::Green => self.green,
        }
    }

    #[must_use]
    pub const fn total(&self) -> u64 {
        self.black + self.red + self.yellow + self.green
    }

    pub fn add(&mut self, t: Triage, n: u64) {
        let slot = match t {
            Triage::Black => &mut self.black,
            Triage::Red => &mut self.red,
            Triage::Yellow => &mut self.yellow,
            Triage::Green => &mut self.green,
        };
        *slot = slot.saturating_add(n);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HostCount {
    pub host: String,
    pub findings: u64,
    pub exports: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StoreSummary {
    pub findings: u64,
    pub hosts: u64,
    pub scans: u64,
    pub severity: SeverityCounts,
    pub misconfigs: SeverityCounts,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StreamOptions {
    /// Web: `Some(60s)`; CLI: `None` (wait for the consumer forever).
    pub stall_timeout: Option<Duration>,
}

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct StreamHeader {
    pub counts: SeverityCounts,
    pub total: u64,
}
