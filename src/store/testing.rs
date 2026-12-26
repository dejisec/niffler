//! Helpers for tests that need a real store. Stores are always files in a `TempDir`, so the
//! `-wal`/`-shm` files go away with the directory.

use std::path::Path;
use std::sync::atomic::Ordering;

use chrono::{TimeZone, Utc};
use tempfile::TempDir;

pub use super::open::StoreTuning;
use super::types::{ScanKind, ScanOutcome, ScanRecord, ScanStart, ScanTotals};
use super::{OpenMode, Store, StoreError};
use crate::core::fs::OwnerPolicy;
use crate::core::{Evidence, FileRef, FileStat, Finding, ServerPath, Triage};

pub async fn temp_store() -> (TempDir, Store) {
    let dir = tempfile::tempdir().expect("create temp dir");
    let store = Store::open_rw(&dir.path().join("t.db"))
        .await
        .expect("open temp store");
    (dir, store)
}

pub async fn open_existing_with(path: &Path, tuning: StoreTuning) -> Result<Store, StoreError> {
    Store::open_tuned(path, OpenMode::Existing, OwnerPolicy::current(), tuning).await
}

/// Rows `stream_findings` has handed to its consumers since the store was opened.
#[must_use]
pub fn rows_streamed(store: &Store) -> u64 {
    store.rows_streamed().load(Ordering::Relaxed)
}

/// The evidence span covers `secret-<rel>` inside `ctx=secret-<rel>;`.
#[must_use]
pub fn finding(host: &str, export: &str, rel: &str, rule: &str, triage: Triage) -> Finding {
    let matched = format!("secret-{rel}");
    let context = format!("ctx={matched};");
    let span = 4..4 + matched.len();
    Finding {
        file: FileRef::from_export_relative(host, ServerPath::from_raw_str(export), rel.as_bytes()),
        rule: rule.to_owned(),
        triage,
        matched_pattern: "secret-.*".to_owned(),
        evidence: Some(Evidence::new(context, Some(span))),
        meta: Some(FileStat {
            size: 42,
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime: Utc.timestamp_opt(1_700_000_000, 0).single(),
        }),
        found_at: Utc::now(),
    }
}

pub async fn seed_scan(
    store: &Store,
    kind: ScanKind,
    findings: &[Finding],
) -> Result<ScanRecord, StoreError> {
    let rec = store
        .begin_scan(ScanStart {
            kind,
            targets: vec!["seed".to_owned()],
            settings: serde_json::json!({}),
        })
        .await?;
    rec.record(findings).await?;
    rec.finish(
        ScanOutcome::Completed,
        ScanTotals::default(),
        serde_json::json!({}),
    )
    .await
}

/// For setting up states the API cannot produce.
pub fn raw(store: &Store) -> rusqlite::Connection {
    rusqlite::Connection::open(store.path()).expect("open raw connection")
}

/// Replaces `annotations` with a view whose `notes` takes minutes to compute: a findings stream
/// still gets its header at once, then runs without producing a row.
pub fn stall_rows(store: &Store) {
    raw(store)
        .execute_batch(
            "DROP TABLE annotations;
             CREATE VIEW annotations AS
                 SELECT id AS finding_id, 0 AS starred, 0 AS reviewed,
                        (WITH RECURSIVE c(x) AS (
                             SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1000000000)
                         SELECT max(x) FROM c) AS notes
                 FROM findings;",
        )
        .expect("replace annotations with a slow view");
}
