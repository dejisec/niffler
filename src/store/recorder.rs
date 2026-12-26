//! Scan lifecycle: `begin_scan` → `record_batch`… → `finish`, the owned heartbeat, and the sweep
//! of runs whose process provably died.

use std::fmt;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rusqlite::{Transaction, params};
use tracing::{debug, info};

use super::query::scan_in;
use super::sql::{enum_text, now, to_i64, to_json};
use super::types::{
    Novelty, RecordBatch, RecordCounts, ScanId, ScanKind, ScanOutcome, ScanRecord, ScanStart,
    ScanTotals, WalkState,
};
use super::{Store, StoreError, WeakStore};
use crate::core::{
    DiscoveryEvent, ExportRecord, ExportWalkReport, FileStat, Finding, HostOutcome, HostRecord,
    MisconfigRecord, MountStatus, WalkFailure, WalkStatus,
};

pub const HEARTBEAT_EVERY: Duration = Duration::from_secs(30);
/// A running scan without a heartbeat for this long is shown as stale.
pub const STALE_AFTER: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct ScanRecorder {
    inner: Arc<RecorderInner>,
}

struct RecorderInner {
    store: Store,
    id: ScanId,
    kind: ScanKind,
    _heartbeat: HeartbeatGuard,
}

/// Aborts the heartbeat task when the last recorder clone drops.
pub struct HeartbeatGuard(tokio::task::JoinHandle<()>);

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl fmt::Debug for ScanRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanRecorder")
            .field("id", &self.inner.id)
            .field("kind", &self.inner.kind)
            .finish_non_exhaustive()
    }
}

impl Store {
    /// Inserts a `running` scan row owned by this process and starts its heartbeat. Nothing is
    /// inserted when the caller gave up while the database was locked.
    pub async fn begin_scan(&self, start: ScanStart) -> Result<ScanRecorder, StoreError> {
        let kind = start.kind;
        let waiting = Arc::new(());
        let caller = Arc::downgrade(&waiting);
        let id = self
            .write(move |tx| {
                if caller.strong_count() == 0 {
                    return Err(StoreError::Closed);
                }
                let me = me();
                let now = now();
                let id = tx.query_row(
                    "INSERT INTO scans (kind, targets, settings, started_at, heartbeat_at, \
                     owner_host, owner_ns, owner_pid, owner_nonce, niffler_version) \
                     VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7, ?8, ?9) RETURNING id",
                    params![
                        start.kind,
                        to_json(&start.targets)?,
                        to_json(&start.settings)?,
                        now,
                        me.host,
                        me.ns,
                        me.pid,
                        me.nonce,
                        env!("CARGO_PKG_VERSION"),
                    ],
                    |r| r.get(0),
                )?;
                Ok(ScanId(id))
            })
            .await?;
        drop(waiting);
        let heartbeat = HeartbeatGuard(tokio::spawn(heartbeat(self.downgrade(), id)));
        Ok(ScanRecorder {
            inner: Arc::new(RecorderInner {
                store: self.clone(),
                id,
                kind,
                _heartbeat: heartbeat,
            }),
        })
    }
}

/// Holds the store weakly: an aborted heartbeat drops asynchronously and must not keep the
/// last handle from closing it.
async fn heartbeat(store: WeakStore, id: ScanId) {
    loop {
        tokio::time::sleep(HEARTBEAT_EVERY).await;
        let Some(store) = store.upgrade() else {
            return;
        };
        let beat = store
            .write(move |tx| {
                tx.execute(
                    "UPDATE scans SET heartbeat_at = ?1 WHERE id = ?2 AND status = 'running'",
                    params![now(), id],
                )?;
                Ok(())
            })
            .await;
        if let Err(e) = beat {
            debug!(scan = %id, error = %e, "heartbeat failed");
        }
    }
}

impl ScanRecorder {
    #[must_use]
    pub fn id(&self) -> ScanId {
        self.inner.id
    }

    #[must_use]
    pub fn kind(&self) -> ScanKind {
        self.inner.kind
    }

    #[must_use]
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// One IMMEDIATE transaction for the whole batch; also bumps the heartbeat. Novelty is
    /// returned in `batch.findings` order.
    pub async fn record_batch(&self, batch: RecordBatch) -> Result<Vec<Novelty>, StoreError> {
        let scan = self.id();
        self.inner
            .store
            .write(move |tx| write_batch(tx, scan, &batch))
            .await
    }

    pub async fn record(&self, findings: &[Finding]) -> Result<RecordCounts, StoreError> {
        let novelty = self
            .record_batch(RecordBatch {
                findings: findings.into(),
                ..RecordBatch::default()
            })
            .await?;
        Ok(RecordCounts::tally(&novelty))
    }

    /// Appends `target` to the scan's targets unless it is already there.
    pub async fn add_target(&self, target: &str) -> Result<(), StoreError> {
        let (scan, target) = (self.id(), target.to_owned());
        self.inner
            .store
            .write(move |tx| {
                tx.execute(
                    "UPDATE scans SET targets = json_insert(targets, '$[#]', ?2) WHERE id = ?1 \
                     AND NOT EXISTS (SELECT 1 FROM json_each(scans.targets) WHERE value = ?2)",
                    params![scan, target],
                )?;
                Ok(())
            })
            .await
    }

    /// `findings_written` comes from `finding_scans`; exports without a walk report are resolved.
    /// Returns the final row.
    pub async fn finish(
        &self,
        outcome: ScanOutcome,
        totals: ScanTotals,
        stats: serde_json::Value,
    ) -> Result<ScanRecord, StoreError> {
        let scan = self.id();
        self.inner
            .store
            .write(move |tx| {
                let error = match &outcome {
                    ScanOutcome::Failed(msg) => Some(msg.as_str()),
                    _ => None,
                };
                tx.execute(
                    "UPDATE scans SET status = ?2, error_message = ?3, finished_at = ?4, \
                     hosts_probed = ?5, exports_found = ?6, files_seen = ?7, files_read = ?8, \
                     errors = ?9, findings_dropped = ?10, stats = ?11, \
                     findings_written = (SELECT count(*) FROM finding_scans WHERE scan_id = ?1) \
                     WHERE id = ?1 AND (status = 'running' OR swept = 1)",
                    params![
                        scan,
                        outcome.status(),
                        error,
                        now(),
                        to_i64(totals.hosts_probed),
                        to_i64(totals.exports_found),
                        to_i64(totals.files_seen),
                        to_i64(totals.files_read),
                        to_i64(totals.errors),
                        to_i64(totals.findings_dropped),
                        to_json(&stats)?,
                    ],
                )?;
                resolve_unwalked(tx, scan)?;
                scan_in(tx, scan)
            })
            .await
    }
}

/// Exports that never got a walk report: not walked (recon, or never queued), cancelled (the
/// scan was interrupted) or unknown.
fn resolve_unwalked(tx: &Transaction<'_>, scan: ScanId) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE exports SET walk_status = CASE \
           WHEN queued = 0 OR (SELECT kind FROM scans WHERE id = ?1) = 'recon' THEN 'not_walked' \
           WHEN (SELECT status FROM scans WHERE id = ?1) = 'interrupted' THEN 'cancelled' \
           ELSE 'unknown' END \
         WHERE scan_id = ?1 AND walk_status IS NULL",
        [scan],
    )?;
    Ok(())
}

const UPSERT_FINDING: &str = "\
INSERT INTO findings (host, export, path, rule, triage, matched_pattern, context, match_start,
                      match_end, evidence_hash, file_size, file_mode, file_uid, file_gid, file_mtime,
                      first_seen, last_seen, first_scan_id, last_scan_id)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16, ?17, ?17)
ON CONFLICT (host, export, path, rule) DO UPDATE SET
    triage = excluded.triage, matched_pattern = excluded.matched_pattern,
    context = excluded.context, match_start = excluded.match_start, match_end = excluded.match_end,
    evidence_changed_at   = CASE WHEN findings.evidence_hash IS NOT excluded.evidence_hash
                                 THEN excluded.last_seen ELSE findings.evidence_changed_at END,
    evidence_changed_scan = CASE WHEN findings.evidence_hash IS NOT excluded.evidence_hash
                                 THEN excluded.last_scan_id ELSE findings.evidence_changed_scan END,
    evidence_hash = excluded.evidence_hash,
    file_size = excluded.file_size, file_mode = excluded.file_mode, file_uid = excluded.file_uid,
    file_gid = excluded.file_gid, file_mtime = excluded.file_mtime,
    last_seen = excluded.last_seen, last_scan_id = excluded.last_scan_id
RETURNING id, first_scan_id, coalesce(evidence_changed_scan = last_scan_id, 0)";

fn write_batch(
    tx: &Transaction<'_>,
    scan: ScanId,
    batch: &RecordBatch,
) -> Result<Vec<Novelty>, StoreError> {
    let now = now();
    let mut novelty = Vec::with_capacity(batch.findings.len());
    {
        let mut upsert = tx.prepare_cached(UPSERT_FINDING)?;
        let mut link = tx.prepare_cached(
            "INSERT OR IGNORE INTO finding_scans (scan_id, finding_id, seen_at) VALUES (?1, ?2, ?3)",
        )?;
        let mut unreview = tx.prepare_cached(
            "UPDATE annotations SET reviewed = 0, updated_at = ?2 \
             WHERE finding_id = ?1 AND reviewed = 1",
        )?;
        for f in batch.findings.iter() {
            let ev = f.evidence.as_ref();
            let span = ev
                .and_then(|e| {
                    e.span
                        .clone()
                        .filter(|r| e.context.get(r.clone()).is_some())
                })
                .and_then(|r| Some((i64::try_from(r.start).ok()?, i64::try_from(r.end).ok()?)));
            let hash = ev.map_or_else(|| name_only_hash(f.meta.as_ref()), |e| e.fingerprint());
            let meta = f.meta.as_ref();
            let (id, first_scan, changed): (i64, i64, bool) = upsert.query_row(
                params![
                    f.file.host,
                    f.file.export,
                    f.file.path,
                    f.rule,
                    f.triage,
                    f.matched_pattern,
                    ev.map(|e| e.context.as_str()),
                    span.map(|s| s.0),
                    span.map(|s| s.1),
                    i64::from_ne_bytes(hash.to_ne_bytes()),
                    meta.map(|m| to_i64(m.size)),
                    meta.map(|m| i64::from(m.mode)),
                    meta.map(|m| i64::from(m.uid)),
                    meta.map(|m| i64::from(m.gid)),
                    meta.and_then(|m| m.mtime).map(|t| t.timestamp()),
                    f.found_at.timestamp(),
                    scan,
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let linked = link.execute(params![scan, id, now])? == 1;
            let n = match (linked, first_scan == scan.0) {
                (false, _) => Novelty::Repeat,
                (true, true) => Novelty::New,
                (true, false) => Novelty::NewInScan,
            };
            // Only the first sighting of changed evidence in a scan clears `reviewed`, so a
            // duplicate cannot undo a review the user made after it.
            if changed && n == Novelty::NewInScan {
                unreview.execute(params![id, now])?;
            }
            novelty.push(n);
        }
    }
    for ev in &batch.discovery {
        match ev {
            DiscoveryEvent::Host(h) => upsert_host(tx, scan, h, now)?,
            DiscoveryEvent::Export(e) => upsert_export(tx, scan, e, now)?,
            DiscoveryEvent::Misconfig(m) => upsert_misconfig(tx, scan, m, now)?,
        }
    }
    for w in &batch.walks {
        upsert_walk(tx, scan, w, now)?;
    }
    tx.execute(
        "UPDATE scans SET heartbeat_at = ?1 WHERE id = ?2 AND status = 'running'",
        params![now, scan],
    )?;
    Ok(novelty)
}

/// Identity of a name-only finding's content: size and mtime.
fn name_only_hash(meta: Option<&FileStat>) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let size = meta.map_or(0, |m| m.size);
    let mtime = meta
        .and_then(|m| m.mtime)
        .map_or(i64::MIN, |t| t.timestamp());
    size.to_le_bytes()
        .into_iter()
        .chain(mtime.to_le_bytes())
        .fold(OFFSET, |h, b| (h ^ u64::from(b)).wrapping_mul(PRIME))
}

fn upsert_host(
    tx: &Transaction<'_>,
    scan: ScanId,
    h: &HostRecord,
    now: i64,
) -> rusqlite::Result<()> {
    let (outcome, count, detail) = match &h.outcome {
        HostOutcome::Exports { count } => ("exports", Some(*count), None),
        HostOutcome::NoExports => ("no_exports", None, None),
        HostOutcome::ListingFailed { detail } => ("listing_failed", None, Some(detail)),
        HostOutcome::Unsupported { detail } => ("unsupported", None, Some(detail)),
        HostOutcome::ResolveFailed { detail } => ("resolve_failed", None, Some(detail)),
    };
    tx.prepare_cached(
        "INSERT INTO hosts (scan_id, host, addr, portmap, nfs_port, outcome, export_count, detail, \
         recorded_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
         ON CONFLICT (scan_id, host) DO UPDATE SET addr = excluded.addr, \
         portmap = excluded.portmap, nfs_port = excluded.nfs_port, outcome = excluded.outcome, \
         export_count = excluded.export_count, detail = excluded.detail, \
         recorded_at = excluded.recorded_at",
    )?
    .execute(params![
        scan,
        &*h.host,
        h.addr.map(|a| a.to_string()),
        h.portmap,
        h.nfs_port,
        outcome,
        count,
        detail,
        now,
    ])?;
    Ok(())
}

fn upsert_export(
    tx: &Transaction<'_>,
    scan: ScanId,
    e: &ExportRecord,
    now: i64,
) -> rusqlite::Result<()> {
    let (state, detail, root) = match &e.mount {
        MountStatus::NotAttempted => ("not_attempted", None, (None, None, None)),
        MountStatus::Mounted {
            root_uid,
            root_gid,
            root_mode,
        } => ("mounted", None, (*root_uid, *root_gid, *root_mode)),
        MountStatus::Denied { detail } => ("denied", Some(detail), (None, None, None)),
        MountStatus::Failed { detail } => ("failed", Some(detail), (None, None, None)),
    };
    tx.prepare_cached(
        "INSERT INTO exports (scan_id, host, export, addr, nfs_version, source, groups, \
         share_flags, skip_reason, mount_state, mount_detail, root_uid, root_gid, root_mode, \
         harvested, queued, discovered_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17) \
         ON CONFLICT (scan_id, host, export) DO UPDATE SET addr = excluded.addr, \
         nfs_version = excluded.nfs_version, source = excluded.source, groups = excluded.groups, \
         share_flags = excluded.share_flags, skip_reason = excluded.skip_reason, \
         mount_state = excluded.mount_state, mount_detail = excluded.mount_detail, \
         root_uid = excluded.root_uid, root_gid = excluded.root_gid, \
         root_mode = excluded.root_mode, harvested = excluded.harvested, \
         queued = excluded.queued, discovered_at = excluded.discovered_at",
    )?
    .execute(params![
        scan,
        &*e.host,
        e.export,
        e.addr.map(|a| a.to_string()),
        e.version.map(|v| v.as_str()),
        enum_text(e.source)?,
        e.groups.as_ref().map(to_json).transpose()?,
        to_json(&e.share_flags)?,
        e.skip.as_ref().map(to_json).transpose()?,
        state,
        detail,
        root.0,
        root.1,
        root.2,
        to_json(&e.harvested)?,
        e.queued,
        now,
    ])?;
    Ok(())
}

fn upsert_misconfig(
    tx: &Transaction<'_>,
    scan: ScanId,
    m: &MisconfigRecord,
    now: i64,
) -> rusqlite::Result<()> {
    tx.prepare_cached(
        "INSERT INTO misconfigs (scan_id, host, export, kind, status, triage, evidence, \
         recorded_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         ON CONFLICT (scan_id, host, export, kind) DO UPDATE SET status = excluded.status, \
         triage = excluded.triage, evidence = excluded.evidence, recorded_at = excluded.recorded_at",
    )?
    .execute(params![
        scan,
        &*m.host,
        m.export,
        enum_text(m.kind)?,
        enum_text(m.status)?,
        m.triage(),
        m.evidence,
        now,
    ])?;
    Ok(())
}

fn walk_state(s: &WalkStatus) -> (WalkState, Option<&str>) {
    match s {
        WalkStatus::Complete => (WalkState::Complete, None),
        WalkStatus::Partial => (WalkState::Partial, None),
        WalkStatus::Covered { by } => (WalkState::Covered, Some(by.as_str())),
        WalkStatus::Failed(WalkFailure::Denied) => (WalkState::Denied, None),
        WalkStatus::Failed(WalkFailure::Unreachable) => (WalkState::Unreachable, None),
        WalkStatus::Failed(WalkFailure::HostUnavailable) => (WalkState::HostUnavailable, None),
        WalkStatus::Failed(WalkFailure::ExportFatal(msg)) => (WalkState::Failed, Some(msg)),
        WalkStatus::Cancelled => (WalkState::Cancelled, None),
    }
}

fn upsert_walk(
    tx: &Transaction<'_>,
    scan: ScanId,
    w: &ExportWalkReport,
    now: i64,
) -> rusqlite::Result<()> {
    let (state, detail) = walk_state(&w.status);
    let c = &w.counts;
    tx.prepare_cached(
        "INSERT INTO exports (scan_id, host, export, walk_status, walk_detail, dirs, files, \
         dirs_denied, dirs_failed, dirs_vanished, dirs_truncated, depth_truncated, skipped_cycle, \
         skipped_nested, budget_exhausted, walked_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16) \
         ON CONFLICT (scan_id, host, export) DO UPDATE SET walk_status = excluded.walk_status, \
         walk_detail = excluded.walk_detail, dirs = excluded.dirs, files = excluded.files, \
         dirs_denied = excluded.dirs_denied, dirs_failed = excluded.dirs_failed, \
         dirs_vanished = excluded.dirs_vanished, dirs_truncated = excluded.dirs_truncated, \
         depth_truncated = excluded.depth_truncated, skipped_cycle = excluded.skipped_cycle, \
         skipped_nested = excluded.skipped_nested, budget_exhausted = excluded.budget_exhausted, \
         walked_at = excluded.walked_at",
    )?
    .execute(params![
        scan,
        &*w.host,
        w.export,
        state,
        detail,
        to_i64(c.dirs),
        to_i64(c.files),
        to_i64(c.dirs_denied),
        to_i64(c.dirs_failed),
        to_i64(c.dirs_vanished),
        to_i64(c.dirs_truncated),
        to_i64(c.depth_truncated),
        to_i64(c.skipped_cycle),
        to_i64(c.skipped_nested),
        c.budget_exhausted,
        now,
    ])?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    pub host: String,
    pub ns: String,
    pub pid: i64,
    pub nonce: i64,
}

pub(crate) fn me() -> &'static Owner {
    static ME: OnceLock<Owner> = OnceLock::new();
    ME.get_or_init(|| Owner {
        host: crate::sys::hostname(),
        ns: pid_namespace(),
        pid: i64::from(std::process::id()),
        nonce: fastrand::i64(..),
    })
}

#[cfg(target_os = "linux")]
fn pid_namespace() -> String {
    std::fs::read_link("/proc/self/ns/pid")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(not(target_os = "linux"))]
fn pid_namespace() -> String {
    String::new()
}

/// A pid that is safe to pass to `kill`: `1..=i32::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pid(i32);

impl Pid {
    pub(crate) fn new(raw: i64) -> Option<Self> {
        i32::try_from(raw).ok().filter(|&p| p >= 1).map(Self)
    }
}

/// Only ESRCH proves the process is gone; EPERM means it exists under another user.
fn pid_alive(pid: Pid) -> bool {
    // SAFETY: signal 0 only checks that the process exists and may be signalled.
    let rc = unsafe { libc::kill(pid.0, 0) };
    rc == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Keep,
    Dead,
}

/// Runs on other machines or in other PID namespaces are never judged here; staleness is
/// computed on read instead.
pub(crate) fn classify_owner(row: &Owner, me: &Owner, alive: impl Fn(Pid) -> bool) -> Verdict {
    if row.host != me.host || row.ns != me.ns {
        return Verdict::Keep;
    }
    if row.pid == me.pid {
        return if row.nonce == me.nonce {
            Verdict::Keep
        } else {
            Verdict::Dead
        };
    }
    match Pid::new(row.pid) {
        Some(pid) if !alive(pid) => Verdict::Dead,
        _ => Verdict::Keep,
    }
}

pub(crate) async fn sweep_dead_runs(store: &Store) -> Result<usize, StoreError> {
    let swept = store
        .write(|tx| {
            let running: Vec<(ScanId, Owner)> = {
                let mut stmt = tx.prepare(
                    "SELECT id, owner_host, owner_ns, owner_pid, owner_nonce FROM scans \
                     WHERE status = 'running'",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        Owner {
                            host: r.get(1)?,
                            ns: r.get(2)?,
                            pid: r.get(3)?,
                            nonce: r.get(4)?,
                        },
                    ))
                })?;
                rows.collect::<Result<_, _>>()?
            };
            let mut swept = 0;
            for (id, owner) in running {
                if classify_owner(&owner, me(), pid_alive) == Verdict::Keep {
                    continue;
                }
                tx.execute(
                    "UPDATE scans SET status = 'interrupted', swept = 1, finished_at = heartbeat_at, \
                     error_message = 'process ' || owner_pid || ' exited without finishing', \
                     findings_written = (SELECT count(*) FROM finding_scans WHERE scan_id = ?1) \
                     WHERE id = ?1 AND status = 'running'",
                    [id],
                )?;
                resolve_unwalked(tx, id)?;
                swept += 1;
            }
            Ok(swept)
        })
        .await?;
    if swept > 0 {
        info!(swept, "marked scans of exited processes as interrupted");
    }
    Ok(swept)
}
