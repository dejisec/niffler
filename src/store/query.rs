//! Read API. Every row and step error propagates; every ORDER BY ends with a unique tiebreak.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use rusqlite::types::Value;
use rusqlite::{OptionalExtension, Row, Transaction, params, params_from_iter};

use super::fts::fts_match_expr;
use super::sql::{
    clamp_epoch, enum_col, from_epoch, from_epoch_or_zero, json_col, opt_enum_col, opt_json_col,
    opt_u32_col, text_lossy, to_i64, to_u64, u32_col,
};
use super::types::{
    Annotation, ExportRow, ExportTopology, Facets, FindingId, FindingPage, FindingQuery, HostCount,
    MisconfigRow, PageRequest, ScanBrief, ScanId, ScanRecord, ScanSelector, ScanStatus, Scope,
    SeverityCounts, ShowFilter, SortDir, SortKey, StoreSummary, StoredFinding, WalkState,
};
use super::{STALE_AFTER, Store, StoreError};
use crate::core::{
    Evidence, ExportRecord, FileRef, FileStat, Finding, HostOutcome, HostRecord, MisconfigRecord,
    MountStatus, ServerPath, Triage, WalkCounts,
};

const MAX_PER_PAGE: u32 = 1000;

const SCAN_SELECT: &str = "\
SELECT s.id, s.kind, s.status, s.swept, s.targets, s.settings, s.started_at, s.finished_at,
       s.heartbeat_at, s.hosts_probed, s.exports_found, s.files_seen, s.files_read, s.errors,
       s.findings_dropped,
       (SELECT count(*) FROM finding_scans fs WHERE fs.scan_id = s.id),
       (SELECT count(*) FROM findings f WHERE f.first_scan_id = s.id),
       s.error_message, s.niffler_version, s.stats
FROM scans s";

fn stale_after() -> i64 {
    to_i64(STALE_AFTER.as_secs())
}

fn is_stale(status: ScanStatus, heartbeat: i64) -> bool {
    status == ScanStatus::Running && super::sql::now().saturating_sub(heartbeat) > stale_after()
}

/// The `latest_scan` ranking (`?1` now, `?2` the stale age): pipeline scans before recon
/// before shell sessions, then finished (or stale) before live, then newest. A later recon,
/// shell session or second running scan never replaces a finished pipeline scan.
const LATEST_RANK: &str = "CASE s.kind WHEN 'recon' THEN 1 WHEN 'shell' THEN 2 ELSE 0 END, \
     (s.status = 'running' AND ?1 - s.heartbeat_at <= ?2), s.started_at DESC, s.id DESC";

fn row_to_scan(r: &Row<'_>) -> rusqlite::Result<ScanRecord> {
    let status: ScanStatus = r.get(2)?;
    let heartbeat: i64 = r.get(8)?;
    Ok(ScanRecord {
        id: r.get(0)?,
        kind: r.get(1)?,
        status,
        stale: is_stale(status, heartbeat),
        swept: r.get(3)?,
        targets: json_col(r, 4)?,
        settings: json_col(r, 5)?,
        started_at: from_epoch_or_zero(r.get(6)?),
        finished_at: r.get::<_, Option<i64>>(7)?.and_then(from_epoch),
        heartbeat_at: from_epoch_or_zero(heartbeat),
        totals: super::types::ScanTotals {
            hosts_probed: to_u64(r.get(9)?),
            exports_found: to_u64(r.get(10)?),
            files_seen: to_u64(r.get(11)?),
            files_read: to_u64(r.get(12)?),
            errors: to_u64(r.get(13)?),
            findings_dropped: to_u64(r.get(14)?),
        },
        finding_count: to_u64(r.get(15)?),
        new_finding_count: to_u64(r.get(16)?),
        error: r.get(17)?,
        niffler_version: r.get(18)?,
        stats: json_col(r, 19)?,
    })
}

pub(crate) fn scan_in(tx: &Transaction<'_>, id: ScanId) -> Result<ScanRecord, StoreError> {
    tx.query_row(&format!("{SCAN_SELECT} WHERE s.id = ?1"), [id], row_to_scan)
        .optional()?
        .ok_or(StoreError::ScanNotFound(id))
}

const FINDING_COLUMNS: &str = "\
f.id, f.host, f.export, f.path, f.rule, f.triage, f.triage_override, f.matched_pattern, f.context,
f.match_start, f.match_end, f.file_size, f.file_mode, f.file_uid, f.file_gid, f.file_mtime,
f.first_seen, f.last_seen, f.first_scan_id, f.last_scan_id, f.evidence_changed_at,
coalesce(a.starred, 0), coalesce(a.reviewed, 0), a.notes";

const FINDING_FROM: &str = "FROM findings f LEFT JOIN annotations a ON a.finding_id = f.id";

/// Number of columns `row_to_stored` reads; extra columns follow it.
const FINDING_WIDTH: usize = 24;

/// Stored paths that are not in escaped form (a damaged or foreign file), read as text instead
/// of failing the row; logged once per query.
#[derive(Default)]
pub(crate) struct PathRepairs(u64);

impl PathRepairs {
    fn path(&mut self, text: Option<String>) -> ServerPath {
        let text = text.unwrap_or_default();
        ServerPath::from_escaped(&text).unwrap_or_else(|_| {
            self.0 += 1;
            ServerPath::from_raw_str(&text)
        })
    }
}

impl Drop for PathRepairs {
    fn drop(&mut self) {
        if self.0 > 0 {
            tracing::warn!(
                rows = self.0,
                "stored paths not in escaped form were read as plain text"
            );
        }
    }
}

/// A stored rank outside the schema's range reads as the nearest tier.
fn tier(rank: Option<i64>) -> Triage {
    rank.and_then(|t| Triage::from_rank(t.clamp(0, 3)))
        .unwrap_or(Triage::Green)
}

/// Total: every value a damaged or foreign file can hold decodes (lossy, saturated or `None`),
/// so one bad row cannot fail a whole page.
pub(crate) fn row_to_stored(
    r: &Row<'_>,
    repairs: &mut PathRepairs,
) -> Result<StoredFinding, StoreError> {
    let int = |i: usize| r.get::<_, Option<i64>>(i);
    let text = |i: usize| text_lossy(r, i);
    let export = repairs.path(text(2)?);
    let path = repairs.path(text(3)?);
    let span = int(9)?
        .zip(int(10)?)
        .and_then(|(s, e)| Some(usize::try_from(s).ok()?..usize::try_from(e).ok()?));
    let id_of = |v: Option<i64>| u32::try_from(v.unwrap_or(0)).unwrap_or(u32::MAX);
    let meta = match int(11)? {
        None => None,
        Some(size) => Some(FileStat {
            size: to_u64(size),
            mode: int(12)?.map_or(0, |m| u32::try_from(m & 0o7777).unwrap_or(0)),
            uid: id_of(int(13)?),
            gid: id_of(int(14)?),
            mtime: int(15)?.and_then(from_epoch),
        }),
    };
    let last_seen = clamp_epoch(int(17)?.unwrap_or(0));
    Ok(StoredFinding {
        id: r.get(0)?,
        finding: Finding {
            file: FileRef {
                host: text(1)?.unwrap_or_default(),
                export,
                path,
            },
            rule: text(4)?.unwrap_or_default(),
            triage: tier(int(5)?),
            matched_pattern: text(7)?.unwrap_or_default(),
            evidence: text(8)?.map(|c| Evidence::new(c, span)),
            meta,
            found_at: last_seen,
        },
        triage_override: int(6)?.and_then(Triage::from_rank),
        first_seen: clamp_epoch(int(16)?.unwrap_or(0)),
        last_seen,
        first_scan: ScanId(int(18)?.unwrap_or(0)),
        last_scan: ScanId(int(19)?.unwrap_or(0)),
        evidence_changed_at: int(20)?.and_then(from_epoch),
        annotation: Annotation {
            starred: int(21)?.is_some_and(|v| v != 0),
            reviewed: int(22)?.is_some_and(|v| v != 0),
            notes: text(23)?,
        },
    })
}

fn collect_stored(
    tx: &Transaction<'_>,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<StoredFinding>, StoreError> {
    let mut stmt = tx.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    let mut repairs = PathRepairs::default();
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(row_to_stored(r, &mut repairs)?);
    }
    Ok(out)
}

/// Scope filter for fixed queries: `?N` is the scan id or NULL.
fn scope_clause(n: u8) -> String {
    format!(
        "(?{n} IS NULL OR EXISTS (SELECT 1 FROM finding_scans fs \
         WHERE fs.scan_id = ?{n} AND fs.finding_id = f.id))"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Omit {
    None,
    Host,
    Rule,
}

/// The dynamic part of a findings query, with owned parameters in text order.
pub(crate) struct FindingWhere {
    joins: String,
    clauses: Vec<&'static str>,
    params: Vec<Value>,
}

impl FindingWhere {
    pub(crate) fn build(q: &FindingQuery, omit: Omit) -> Self {
        let mut w = Self {
            joins: String::new(),
            clauses: Vec::new(),
            params: Vec::new(),
        };
        if let Scope::Scan(id) = q.scope {
            w.joins
                .push_str(" JOIN finding_scans fs ON fs.finding_id = f.id AND fs.scan_id = ?");
            w.params.push(Value::Integer(id.0));
        }
        if let Some(t) = q.triage {
            w.push("f.triage_effective = ?", Value::Integer(t.rank().into()));
        }
        if let Some(t) = q.min_triage {
            w.push("f.triage_effective >= ?", Value::Integer(t.rank().into()));
        }
        if omit != Omit::Host
            && let Some(h) = &q.host
        {
            w.push("f.host = ?", Value::Text(h.clone()));
        }
        if let Some(e) = &q.export {
            w.push("f.export = ?", Value::Text(e.clone()));
        }
        if omit != Omit::Rule
            && let Some(r) = &q.rule
        {
            w.push("f.rule = ?", Value::Text(r.clone()));
        }
        if let Some(expr) = q.text.as_deref().and_then(fts_match_expr) {
            w.push(
                "f.id IN (SELECT rowid FROM findings_fts WHERE findings_fts MATCH ?)",
                Value::Text(expr),
            );
        }
        match q.show {
            ShowFilter::All => {}
            ShowFilter::Starred => w.clauses.push("a.starred = 1"),
            ShowFilter::Reviewed => w.clauses.push("a.reviewed = 1"),
            ShowFilter::Unreviewed => w.clauses.push("coalesce(a.reviewed, 0) = 0"),
            ShowFilter::EvidenceChanged => w.clauses.push("f.evidence_changed_at IS NOT NULL"),
        }
        if let Some(ids) = &q.ids {
            let json = serde_json::Value::from(ids.iter().map(|i| i.0).collect::<Vec<_>>());
            w.push(
                "f.id IN (SELECT value FROM json_each(?))",
                Value::Text(json.to_string()),
            );
        }
        w
    }

    fn push(&mut self, clause: &'static str, v: Value) {
        self.clauses.push(clause);
        self.params.push(v);
    }

    fn sql_tail(&self) -> String {
        let mut s = format!("{FINDING_FROM}{}", self.joins);
        if !self.clauses.is_empty() {
            let _ = write!(s, " WHERE {}", self.clauses.join(" AND "));
        }
        s
    }

    fn params(&self) -> impl rusqlite::Params + '_ {
        params_from_iter(self.params.iter())
    }
}

fn order_by(sort: SortKey, dir: SortDir) -> String {
    let dir = match dir {
        SortDir::Asc => "ASC",
        SortDir::Desc => "DESC",
    };
    let (col, nulls_last) = match sort {
        SortKey::Severity => ("f.triage_effective", false),
        SortKey::Modified => ("f.file_mtime", true),
        SortKey::FirstSeen => ("f.first_seen", false),
        SortKey::LastSeen => ("f.last_seen", false),
        SortKey::Host => ("f.host", false),
        SortKey::Rule => ("f.rule", false),
        SortKey::Size => ("f.file_size", true),
        SortKey::Path => ("f.path", false),
    };
    let nulls = if nulls_last { " NULLS LAST" } else { "" };
    format!(" ORDER BY {col} {dir}{nulls}, f.id {dir}")
}

fn severity_in(
    tx: &Transaction<'_>,
    from_where: &str,
    params: impl rusqlite::Params,
) -> Result<SeverityCounts, StoreError> {
    let mut stmt = tx.prepare(&format!(
        "SELECT f.triage_effective, count(*) {from_where} GROUP BY 1"
    ))?;
    let mut rows = stmt.query(params)?;
    let mut counts = SeverityCounts::default();
    while let Some(r) = rows.next()? {
        counts.add(tier(r.get(0)?), to_u64(r.get(1)?));
    }
    Ok(counts)
}

pub(crate) fn header_in(
    tx: &Transaction<'_>,
    q: &FindingQuery,
) -> Result<super::types::StreamHeader, StoreError> {
    let w = FindingWhere::build(q, Omit::None);
    let counts = severity_in(tx, &w.sql_tail(), w.params())?;
    Ok(super::types::StreamHeader {
        counts,
        total: counts.total(),
    })
}

pub(crate) fn stream_sql(q: &FindingQuery) -> (String, Vec<Value>) {
    let w = FindingWhere::build(q, Omit::None);
    let sql = format!(
        "SELECT {FINDING_COLUMNS} {}{}",
        w.sql_tail(),
        order_by(q.sort, q.dir)
    );
    (sql, w.params)
}

/// Misconfigs of one scan, or under `Scope::All` the latest record per (host, export, kind).
const MISCONFIG_SCOPE: &str = "(CASE WHEN ?1 IS NULL THEN m.scan_id = (SELECT max(m2.scan_id) \
     FROM misconfigs m2 WHERE m2.host = m.host AND m2.export = m.export AND m2.kind = m.kind) \
     ELSE m.scan_id = ?1 END)";

fn misconfig_counts_in(tx: &Transaction<'_>, scope: Scope) -> Result<SeverityCounts, StoreError> {
    let mut stmt = tx.prepare(&format!(
        "SELECT m.triage, count(*) FROM misconfigs m \
         WHERE m.triage IS NOT NULL AND {MISCONFIG_SCOPE} GROUP BY 1"
    ))?;
    let mut rows = stmt.query([scope.scan_param()])?;
    let mut counts = SeverityCounts::default();
    while let Some(r) = rows.next()? {
        counts.add(tier(r.get(0)?), to_u64(r.get(1)?));
    }
    Ok(counts)
}

fn row_to_misconfig(r: &Row<'_>, repairs: &mut PathRepairs) -> Result<MisconfigRow, StoreError> {
    let host: String = r.get(1)?;
    Ok(MisconfigRow {
        scan: r.get(0)?,
        record: MisconfigRecord {
            host: Arc::from(host),
            export: repairs.path(text_lossy(r, 2)?),
            kind: enum_col(r, 3)?,
            status: enum_col(r, 4)?,
            evidence: r.get(6)?,
        },
        triage: r.get(5)?,
        recorded_at: from_epoch_or_zero(r.get(7)?),
    })
}

const EXPORT_COLUMNS: &str = "\
e.scan_id, e.host, e.export, e.addr, e.nfs_version, e.source, e.groups, e.share_flags,
e.skip_reason, e.mount_state, e.mount_detail, e.root_uid, e.root_gid, e.root_mode, e.harvested,
e.queued, e.walk_status, e.walk_detail, e.dirs, e.files, e.dirs_denied, e.dirs_failed,
e.dirs_vanished, e.dirs_truncated, e.depth_truncated, e.skipped_cycle, e.skipped_nested,
e.budget_exhausted";

/// Exports of one scan (`?1`), or under `Scope::All` each as last walked: pipeline scans before
/// recon before shell sessions, settled before live, then newest.
fn exports_sql(filter: &str) -> String {
    format!(
        "WITH ranked AS (
           SELECT e.scan_id, e.host, e.export, ROW_NUMBER() OVER (
                    PARTITION BY e.host, e.export
                    ORDER BY CASE s.kind WHEN 'recon' THEN 1 WHEN 'shell' THEN 2 ELSE 0 END,
                             e.walk_status IS NULL, e.scan_id DESC) AS rn
           FROM exports e JOIN scans s ON s.id = e.scan_id
           WHERE (?1 IS NULL OR e.scan_id = ?1) AND {filter})
         SELECT {EXPORT_COLUMNS} FROM ranked r
         JOIN exports e ON e.scan_id = r.scan_id AND e.host = r.host AND e.export = r.export
         WHERE r.rn = 1 ORDER BY e.host, e.export"
    )
}

fn row_to_export(r: &Row<'_>, repairs: &mut PathRepairs) -> Result<ExportRow, StoreError> {
    let host: String = r.get(1)?;
    let export = repairs.path(text_lossy(r, 2)?);
    let discovery = match opt_enum_col(r, 5)? {
        None => None,
        Some(source) => {
            let detail = || -> rusqlite::Result<String> {
                Ok(r.get::<_, Option<String>>(10)?.unwrap_or_default())
            };
            let mount = match r.get::<_, Option<String>>(9)?.as_deref() {
                Some("mounted") => MountStatus::Mounted {
                    root_uid: opt_u32_col(r.get(11)?),
                    root_gid: opt_u32_col(r.get(12)?),
                    root_mode: opt_u32_col(r.get(13)?),
                },
                Some("denied") => MountStatus::Denied { detail: detail()? },
                Some("failed") => MountStatus::Failed { detail: detail()? },
                _ => MountStatus::NotAttempted,
            };
            Some(ExportRecord {
                host: Arc::from(host.as_str()),
                addr: r.get::<_, Option<String>>(3)?.and_then(|a| a.parse().ok()),
                export: export.clone(),
                version: opt_enum_col(r, 4)?,
                source,
                groups: opt_json_col(r, 6)?,
                share_flags: json_col(r, 7)?,
                skip: opt_json_col(r, 8)?,
                mount,
                harvested: json_col(r, 14)?,
                queued: r.get(15)?,
            })
        }
    };
    let walk = match r.get::<_, Option<WalkState>>(16)? {
        None => None,
        Some(state) => Some((
            state,
            r.get(17)?,
            WalkCounts {
                dirs: to_u64(r.get(18)?),
                files: to_u64(r.get(19)?),
                dirs_denied: to_u64(r.get(20)?),
                dirs_failed: to_u64(r.get(21)?),
                dirs_vanished: to_u64(r.get(22)?),
                dirs_truncated: to_u64(r.get(23)?),
                depth_truncated: to_u64(r.get(24)?),
                skipped_cycle: to_u64(r.get(25)?),
                skipped_nested: to_u64(r.get(26)?),
                budget_exhausted: r.get(27)?,
            },
        )),
    };
    Ok(ExportRow {
        scan: r.get(0)?,
        host,
        export,
        discovery,
        walk,
    })
}

fn page_bounds(total: u64, req: PageRequest) -> (u32, u64, u64, i64) {
    let per_page = req.per_page.clamp(1, MAX_PER_PAGE);
    let total_pages = total.div_ceil(u64::from(per_page)).max(1);
    let page = req.page.clamp(1, total_pages);
    let offset = (page - 1).saturating_mul(u64::from(per_page));
    (per_page, page, total_pages, to_i64(offset))
}

impl Store {
    /// Newest first.
    pub async fn scans(&self, limit: Option<u32>) -> Result<Vec<ScanRecord>, StoreError> {
        let limit = limit.map_or(-1, i64::from);
        self.read(move |tx| {
            let mut stmt = tx.prepare(&format!(
                "{SCAN_SELECT} ORDER BY s.started_at DESC, s.id DESC LIMIT ?1"
            ))?;
            let rows = stmt.query_map([limit], row_to_scan)?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .await
    }

    pub async fn scan(&self, id: ScanId) -> Result<ScanRecord, StoreError> {
        self.read(move |tx| scan_in(tx, id)).await
    }

    /// The default scope, by `LATEST_RANK`.
    pub async fn latest_scan(&self) -> Result<Option<ScanRecord>, StoreError> {
        self.read(|tx| {
            Ok(tx
                .query_row(
                    &format!("{SCAN_SELECT} ORDER BY {LATEST_RANK} LIMIT 1"),
                    params![super::sql::now(), stale_after()],
                    row_to_scan,
                )
                .optional()?)
        })
        .await
    }

    /// Newest first, without the per-scan counts `scans` computes.
    pub async fn scan_briefs(&self, limit: u32) -> Result<Vec<ScanBrief>, StoreError> {
        self.read(move |tx| {
            let mut stmt = tx.prepare(
                "SELECT id, kind, status, heartbeat_at, started_at, finished_at FROM scans \
                 ORDER BY started_at DESC, id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map([limit], |r| {
                let status: ScanStatus = r.get(2)?;
                Ok(ScanBrief {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    status,
                    stale: is_stale(status, r.get(3)?),
                    started_at: from_epoch_or_zero(r.get(4)?),
                    finished_at: r.get::<_, Option<i64>>(5)?.and_then(from_epoch),
                })
            })?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .await
    }

    pub async fn resolve_scope(&self, sel: ScanSelector) -> Result<Scope, StoreError> {
        match sel {
            ScanSelector::All => Ok(Scope::All),
            ScanSelector::Latest => Ok(self
                .latest_scan()
                .await?
                .map_or(Scope::All, |s| Scope::Scan(s.id))),
            ScanSelector::Id(id) => self.scan(id).await.map(|s| Scope::Scan(s.id)),
        }
    }

    /// Count, clamp and rows in one read transaction.
    pub async fn find_page(
        &self,
        q: &FindingQuery,
        req: PageRequest,
    ) -> Result<FindingPage, StoreError> {
        let q = q.clone();
        self.read(move |tx| {
            let w = FindingWhere::build(&q, Omit::None);
            let from_where = w.sql_tail();
            let total = to_u64(tx.query_row(
                &format!("SELECT count(*) {from_where}"),
                w.params(),
                |r| r.get(0),
            )?);
            let (per_page, page, total_pages, offset) = page_bounds(total, req);
            let mut params = w.params.clone();
            params.push(Value::Integer(i64::from(per_page)));
            params.push(Value::Integer(offset));
            let rows = collect_stored(
                tx,
                &format!(
                    "SELECT {FINDING_COLUMNS} {from_where}{} LIMIT ? OFFSET ?",
                    order_by(q.sort, q.dir)
                ),
                params_from_iter(params.iter()),
            )?;
            Ok(FindingPage {
                rows,
                total,
                page,
                per_page,
                total_pages,
            })
        })
        .await
    }

    pub async fn finding(&self, id: FindingId) -> Result<StoredFinding, StoreError> {
        self.read(move |tx| {
            collect_stored(
                tx,
                &format!("SELECT {FINDING_COLUMNS} {FINDING_FROM} WHERE f.id = ?1"),
                [id],
            )?
            .pop()
            .ok_or(StoreError::FindingNotFound(id))
        })
        .await
    }

    /// Hosts ignore `q.host` and rules ignore `q.rule`, so each facet lists its alternatives.
    pub async fn facets(&self, q: &FindingQuery) -> Result<Facets, StoreError> {
        let q = q.clone();
        self.read(move |tx| {
            let distinct = |col: &str, omit: Omit| -> Result<Vec<String>, StoreError> {
                let w = FindingWhere::build(&q, omit);
                let mut stmt = tx.prepare(&format!(
                    "SELECT DISTINCT {col} {} ORDER BY 1",
                    w.sql_tail()
                ))?;
                let rows = stmt.query_map(w.params(), |r| text_lossy(r, 0))?;
                let mut values: Vec<String> = rows
                    .map(|v| v.map(Option::unwrap_or_default))
                    .collect::<Result<_, _>>()?;
                values.dedup();
                Ok(values)
            };
            Ok(Facets {
                hosts: distinct("f.host", Omit::Host)?,
                rules: distinct("f.rule", Omit::Rule)?,
            })
        })
        .await
    }

    /// By effective triage. Under `Scope::Scan` every finding linked to the scan counts, new
    /// and repeat alike (the source of `--fail-on`).
    pub async fn severity_counts(&self, scope: Scope) -> Result<SeverityCounts, StoreError> {
        self.read(move |tx| {
            severity_in(
                tx,
                &format!("FROM findings f WHERE {}", scope_clause(1)),
                [scope.scan_param()],
            )
        })
        .await
    }

    pub async fn misconfig_counts(&self, scope: Scope) -> Result<SeverityCounts, StoreError> {
        self.read(move |tx| misconfig_counts_in(tx, scope)).await
    }

    pub async fn top_hosts(&self, scope: Scope, limit: u32) -> Result<Vec<HostCount>, StoreError> {
        self.read(move |tx| {
            let mut stmt = tx.prepare(&format!(
                "SELECT f.host, count(*), count(DISTINCT f.export) FROM findings f \
                 WHERE {} GROUP BY f.host ORDER BY 2 DESC, f.host LIMIT ?2",
                scope_clause(1)
            ))?;
            let rows = stmt.query_map(params![scope.scan_param(), limit], |r| {
                Ok(HostCount {
                    host: text_lossy(r, 0)?.unwrap_or_default(),
                    findings: to_u64(r.get(1)?),
                    exports: to_u64(r.get(2)?),
                })
            })?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .await
    }

    /// Every host seen in discovery, walks or findings.
    pub async fn hosts(&self, scope: Scope) -> Result<Vec<HostCount>, StoreError> {
        self.read(move |tx| {
            let fs = scope_clause(1);
            let mut stmt = tx.prepare(&format!(
                "WITH h(host) AS (
                   SELECT host FROM hosts WHERE ?1 IS NULL OR scan_id = ?1
                   UNION SELECT host FROM exports WHERE ?1 IS NULL OR scan_id = ?1
                   UNION SELECT f.host FROM findings f WHERE {fs})
                 SELECT h.host,
                   (SELECT count(*) FROM findings f WHERE f.host = h.host AND {fs}),
                   (SELECT count(*) FROM (
                      SELECT e.export FROM exports e
                      WHERE e.host = h.host AND (?1 IS NULL OR e.scan_id = ?1)
                      UNION SELECT f.export FROM findings f WHERE f.host = h.host AND {fs}))
                 FROM h ORDER BY h.host"
            ))?;
            let rows = stmt.query_map([scope.scan_param()], |r| {
                Ok(HostCount {
                    host: text_lossy(r, 0)?.unwrap_or_default(),
                    findings: to_u64(r.get(1)?),
                    exports: to_u64(r.get(2)?),
                })
            })?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .await
    }

    /// The export records `host_topology` shows, of every host.
    pub async fn exports(&self, scope: Scope) -> Result<Vec<ExportRow>, StoreError> {
        self.read(move |tx| {
            let mut repairs = PathRepairs::default();
            let mut stmt = tx.prepare(&exports_sql("TRUE"))?;
            let mut rows = stmt.query([scope.scan_param()])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(row_to_export(r, &mut repairs)?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn host_records(
        &self,
        scope: Scope,
    ) -> Result<Vec<(ScanId, HostRecord)>, StoreError> {
        self.read(move |tx| {
            let mut stmt = tx.prepare(
                "SELECT scan_id, host, addr, portmap, nfs_port, outcome, export_count, detail \
                 FROM hosts WHERE ?1 IS NULL OR scan_id = ?1 ORDER BY host, scan_id",
            )?;
            let rows = stmt.query_map([scope.scan_param()], |r| {
                let host: String = r.get(1)?;
                let detail = r.get::<_, Option<String>>(7)?.unwrap_or_default();
                let outcome = match r.get::<_, String>(5)?.as_str() {
                    "exports" => HostOutcome::Exports {
                        count: u32_col(r.get(6)?),
                    },
                    "no_exports" => HostOutcome::NoExports,
                    "listing_failed" => HostOutcome::ListingFailed { detail },
                    "unsupported" => HostOutcome::Unsupported { detail },
                    _ => HostOutcome::ResolveFailed { detail },
                };
                Ok((
                    r.get(0)?,
                    HostRecord {
                        host: Arc::from(host),
                        addr: r.get::<_, Option<String>>(2)?.and_then(|a| a.parse().ok()),
                        portmap: r.get(3)?,
                        nfs_port: r.get(4)?,
                        outcome,
                    },
                ))
            })?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .await
    }

    pub async fn recent_findings(
        &self,
        scope: Scope,
        limit: u32,
    ) -> Result<Vec<StoredFinding>, StoreError> {
        self.read(move |tx| {
            collect_stored(
                tx,
                &format!(
                    "SELECT {FINDING_COLUMNS} {FINDING_FROM} WHERE {} \
                     ORDER BY f.last_seen DESC, f.id DESC LIMIT ?2",
                    scope_clause(1)
                ),
                params![scope.scan_param(), limit],
            )
        })
        .await
    }

    /// Exports with their misconfigs, finding totals and top findings, in one read transaction
    /// and three statements whatever the export count. Under `Scope::All` each export is shown as
    /// last walked and each check as last run.
    pub async fn host_topology(
        &self,
        scope: Scope,
        host: &str,
        top_per_export: u32,
    ) -> Result<Vec<ExportTopology>, StoreError> {
        let host = host.to_owned();
        self.read(move |tx| {
            let scan = scope.scan_param();
            let mut repairs = PathRepairs::default();
            let mut exports: BTreeMap<String, ExportTopology> = BTreeMap::new();
            {
                let mut stmt = tx.prepare(&exports_sql("e.host = ?2"))?;
                let mut rows = stmt.query(params![scan, host])?;
                while let Some(r) = rows.next()? {
                    let row = row_to_export(r, &mut repairs)?;
                    exports.insert(
                        row.export.as_str().to_owned(),
                        ExportTopology {
                            export: row,
                            misconfigs: Vec::new(),
                            finding_count: 0,
                            top: Vec::new(),
                        },
                    );
                }
            }
            {
                let mut stmt = tx.prepare(&format!(
                    "SELECT m.scan_id, m.host, m.export, m.kind, m.status, m.triage, m.evidence, \
                     m.recorded_at \
                     FROM misconfigs m WHERE m.host = ?2 AND {MISCONFIG_SCOPE} \
                     ORDER BY m.export, m.kind"
                ))?;
                let mut rows = stmt.query(params![scan, host])?;
                while let Some(r) = rows.next()? {
                    let m = row_to_misconfig(r, &mut repairs)?;
                    if let Some(t) = exports.get_mut(m.record.export.as_str()) {
                        t.misconfigs.push(m);
                    }
                }
            }
            {
                let mut stmt = tx.prepare(&format!(
                    "WITH s AS (
                       SELECT f.id, f.export,
                              ROW_NUMBER() OVER (PARTITION BY f.export
                                                 ORDER BY f.triage_effective DESC, f.id) AS rn,
                              COUNT(*) OVER (PARTITION BY f.export) AS total
                       FROM findings f
                       WHERE f.host = ?1 AND {})
                     SELECT {FINDING_COLUMNS}, s.total
                     FROM s JOIN findings f ON f.id = s.id
                     LEFT JOIN annotations a ON a.finding_id = f.id
                     WHERE s.rn <= ?3 ORDER BY f.export, s.rn",
                    scope_clause(2)
                ))?;
                let mut rows = stmt.query(params![host, scan, top_per_export])?;
                while let Some(r) = rows.next()? {
                    let total = to_u64(r.get(FINDING_WIDTH)?);
                    let f = row_to_stored(r, &mut repairs)?;
                    let entry = exports
                        .entry(f.finding.file.export.as_str().to_owned())
                        .or_insert_with(|| ExportTopology {
                            export: ExportRow {
                                scan: f.last_scan,
                                host: f.finding.file.host.clone(),
                                export: f.finding.file.export.clone(),
                                discovery: None,
                                walk: None,
                            },
                            misconfigs: Vec::new(),
                            finding_count: 0,
                            top: Vec::new(),
                        });
                    entry.finding_count = total;
                    entry.top.push(f);
                }
            }
            Ok(exports.into_values().collect())
        })
        .await
    }

    pub async fn misconfigs(
        &self,
        scope: Scope,
        min_triage: Option<Triage>,
    ) -> Result<Vec<MisconfigRow>, StoreError> {
        self.read(move |tx| {
            let mut stmt = tx.prepare(&format!(
                "SELECT m.scan_id, m.host, m.export, m.kind, m.status, m.triage, m.evidence, \
                 m.recorded_at \
                 FROM misconfigs m WHERE {MISCONFIG_SCOPE} \
                 AND (?2 IS NULL OR m.triage >= ?2) \
                 ORDER BY m.triage DESC NULLS LAST, m.host, m.export, m.kind, m.scan_id"
            ))?;
            let mut rows = stmt.query(params![scope.scan_param(), min_triage])?;
            let mut repairs = PathRepairs::default();
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(row_to_misconfig(r, &mut repairs)?);
            }
            Ok(out)
        })
        .await
    }

    /// Dashboard totals in one read transaction.
    pub async fn summary(&self, scope: Scope) -> Result<StoreSummary, StoreError> {
        self.read(move |tx| {
            let scan = scope.scan_param();
            let fs = scope_clause(1);
            let severity = severity_in(tx, &format!("FROM findings f WHERE {fs}"), [scan])?;
            let scans: i64 = tx.query_row(
                "SELECT count(*) FROM scans WHERE ?1 IS NULL OR id = ?1",
                [scan],
                |r| r.get(0),
            )?;
            let hosts: i64 = tx.query_row(
                &format!(
                    "SELECT count(*) FROM (
                       SELECT host FROM hosts WHERE ?1 IS NULL OR scan_id = ?1
                       UNION SELECT host FROM exports WHERE ?1 IS NULL OR scan_id = ?1
                       UNION SELECT f.host FROM findings f WHERE {fs})"
                ),
                [scan],
                |r| r.get(0),
            )?;
            Ok(StoreSummary {
                findings: severity.total(),
                hosts: to_u64(hosts),
                scans: to_u64(scans),
                severity,
                misconfigs: misconfig_counts_in(tx, scope)?,
            })
        })
        .await
    }
}
