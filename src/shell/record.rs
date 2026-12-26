//! The session's scan row (kind `shell`): started by the first recording command, extended
//! with each new host and export, finished once at shutdown.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use crate::core::display::escape;
use crate::core::{DiscoveryEvent, ExportRecord, ExportSource, Finding, MountStatus, ServerPath};
use crate::discovery::NfsHost;
use crate::nfs::{AuthCreds, NfsAttrs, NfsVersion};
use crate::shell::error::ShellError;
use crate::store::{
    RecordBatch, RecordCounts, ScanKind, ScanOutcome, ScanRecord, ScanRecorder, ScanStart,
    ScanTotals, Store,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FileCounts {
    pub seen: u64,
    /// Content actually read and matched.
    pub read: u64,
    pub errors: u64,
}

pub(crate) struct RecordAt<'a> {
    pub host: &'a NfsHost,
    pub export: &'a ServerPath,
    pub version: NfsVersion,
    pub root: &'a NfsAttrs,
    pub harvested: &'a [AuthCreds],
    /// The scan's `settings` when this batch starts it.
    pub settings: serde_json::Value,
}

pub(crate) struct Recorder {
    db_path: PathBuf,
    active: Option<Active>,
}

struct Active {
    rec: ScanRecorder,
    totals: ScanTotals,
    hosts: BTreeSet<Arc<str>>,
    exports: BTreeSet<(Arc<str>, ServerPath)>,
    counts: RecordCounts,
}

impl Recorder {
    pub(crate) const fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            active: None,
        }
    }

    /// One transaction per batch. A store error fails this command only: nothing of the batch
    /// is counted, and the next command tries again.
    pub(crate) async fn record(
        &mut self,
        at: RecordAt<'_>,
        batch: Vec<Finding>,
        files: FileCounts,
    ) -> Result<RecordCounts, ShellError> {
        let label = &at.host.label;
        let active = match &mut self.active {
            Some(a) => a,
            None => {
                let store = Store::open_rw(&self.db_path).await?;
                let rec = store
                    .begin_scan(ScanStart {
                        kind: ScanKind::Shell,
                        targets: vec![label.to_string()],
                        settings: at.settings.clone(),
                    })
                    .await?;
                self.active.insert(Active {
                    rec,
                    totals: ScanTotals::default(),
                    hosts: BTreeSet::from([Arc::clone(label)]),
                    exports: BTreeSet::new(),
                    counts: RecordCounts::default(),
                })
            }
        };
        if !active.hosts.contains(label) {
            active.rec.add_target(label).await?;
            active.hosts.insert(Arc::clone(label));
        }
        let key = (Arc::clone(label), at.export.clone());
        let counts = if active.exports.contains(&key) {
            active.rec.record(&batch).await?
        } else {
            let novelty = active
                .rec
                .record_batch(RecordBatch {
                    findings: batch.into(),
                    discovery: vec![DiscoveryEvent::Export(export_record(&at))],
                    walks: Vec::new(),
                })
                .await?;
            active.exports.insert(key);
            RecordCounts::tally(&novelty)
        };
        let c = &mut active.counts;
        c.new += counts.new;
        c.new_in_scan += counts.new_in_scan;
        c.repeats += counts.repeats;
        let t = &mut active.totals;
        t.files_seen += files.seen;
        t.files_read += files.read;
        t.errors += files.errors;
        t.hosts_probed = active.hosts.len() as u64;
        t.exports_found = active.exports.len() as u64;
        Ok(counts)
    }

    /// Ends the scan row, if one was started; later records start a new one.
    pub(crate) async fn finish(
        &mut self,
        outcome: ScanOutcome,
    ) -> Result<Option<ScanRecord>, ShellError> {
        let Some(a) = self.active.take() else {
            return Ok(None);
        };
        let finished = a.rec.finish(outcome, a.totals, serde_json::json!({})).await;
        let store = a.rec.store().clone();
        drop(a.rec);
        store.close().await;
        Ok(Some(finished?))
    }

    /// The database and its side files, while a store has them open.
    pub(crate) fn files(&self) -> Option<[PathBuf; 4]> {
        self.active.as_ref().map(|a| a.rec.store().files())
    }

    /// `None` before the first record.
    pub(crate) fn summary(&self) -> Option<String> {
        self.active.as_ref().map(|a| {
            format!(
                "db {}, scan #{}, {} recorded ({} new)",
                escape(&self.db_path.display().to_string()),
                a.rec.id(),
                a.counts.new + a.counts.new_in_scan,
                a.counts.new
            )
        })
    }
}

/// The mounted export as inventory, so its row exists before its findings. A subtree walk is
/// not an export walk: no walk report is recorded, and `finish` marks it not walked.
fn export_record(at: &RecordAt<'_>) -> ExportRecord {
    ExportRecord {
        host: Arc::clone(&at.host.label),
        addr: at.host.ip,
        export: at.export.clone(),
        version: Some(at.version),
        source: ExportSource::Explicit,
        groups: None,
        share_flags: Vec::new(),
        skip: None,
        mount: MountStatus::Mounted {
            root_uid: Some(at.root.uid),
            root_gid: Some(at.root.gid),
            root_mode: Some(at.root.mode),
        },
        harvested: at.harvested.iter().map(|c| (c.uid, c.gid)).collect(),
        queued: false,
    }
}
