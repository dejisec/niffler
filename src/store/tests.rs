use std::path::{Path, PathBuf};

use super::testing::{finding, raw, seed_scan, temp_store};
use super::*;
use crate::core::{Evidence, Finding, Triage};

mod open;
mod queries;
mod scans;
mod streams;

fn start(kind: ScanKind) -> ScanStart {
    ScanStart {
        kind,
        targets: vec!["t".to_owned()],
        settings: serde_json::json!({"k": 1}),
    }
}

fn red(rel: &str) -> Finding {
    finding("h", "/e", rel, "r", Triage::Red)
}

fn with_evidence(mut f: Finding, context: &str, matched: &str) -> Finding {
    let at = context.find(matched).unwrap();
    let span = at..at + matched.len();
    f.evidence = Some(Evidence::new(context.to_owned(), Some(span)));
    f
}

async fn seed(store: &Store, findings: &[Finding]) -> ScanRecord {
    seed_scan(store, ScanKind::Scan, findings).await.unwrap()
}

async fn finish(rec: &ScanRecorder, outcome: ScanOutcome) -> ScanRecord {
    rec.finish(outcome, ScanTotals::default(), serde_json::json!({}))
        .await
        .unwrap()
}

async fn find(store: &Store, q: FindingQuery) -> Vec<StoredFinding> {
    let req = PageRequest {
        page: 1,
        per_page: 1000,
    };
    store.find_page(&q, req).await.unwrap().rows
}

async fn all(store: &Store) -> Vec<StoredFinding> {
    let q = FindingQuery {
        sort: SortKey::Path,
        dir: SortDir::Asc,
        ..FindingQuery::default()
    };
    find(store, q).await
}

fn names(rows: &[StoredFinding]) -> Vec<&str> {
    rows.iter().map(|r| r.finding.file.relative()).collect()
}

async fn search(store: &Store, text: &str) -> Vec<StoredFinding> {
    let q = FindingQuery {
        text: Some(text.to_owned()),
        sort: SortKey::Path,
        dir: SortDir::Asc,
        ..FindingQuery::default()
    };
    find(store, q).await
}

fn number(store: &Store, sql: &str) -> i64 {
    raw(store).query_row(sql, [], |r| r.get(0)).unwrap()
}

fn check_index(store: &Store) {
    raw(store)
        .execute(
            "INSERT INTO findings_fts(findings_fts, rank) VALUES ('integrity-check', 1)",
            [],
        )
        .unwrap();
}
