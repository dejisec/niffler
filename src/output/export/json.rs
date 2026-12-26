//! JSON and JSONL: raw context and raw span (a machine format; serde escapes control
//! characters), lowercase triage, octal `file_mode`, RFC 3339 times, `null` for unknowns.

use std::io::Write;

use super::ExportError;
use crate::core::display::{mode_octal, rfc3339};
use crate::core::{CheckStatus, MisconfigKind, ServerPath, Triage};
use crate::store::{FindingId, MisconfigRow, ScanId, StoredFinding};

/// `array`: `[\n`, records joined by `,\n`, then `\n]\n` (`[]\n` when empty). Otherwise one
/// record per line.
pub(super) struct JsonWriter<W: Write> {
    out: W,
    array: bool,
    first: bool,
}

impl<W: Write> JsonWriter<W> {
    pub(super) const fn new(out: W, array: bool) -> Self {
        Self {
            out,
            array,
            first: true,
        }
    }

    pub(super) fn push(&mut self, record: &impl serde::Serialize) -> Result<(), ExportError> {
        if self.array {
            self.out
                .write_all(if self.first { b"[\n" } else { b",\n" })?;
        }
        self.first = false;
        serde_json::to_writer(&mut self.out, record)?;
        if !self.array {
            self.out.write_all(b"\n")?;
        }
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<W, ExportError> {
        if self.array {
            self.out
                .write_all(if self.first { b"[]\n" } else { b"\n]\n" })?;
        }
        Ok(self.out)
    }
}

/// Field order is `COLUMNS`.
#[derive(serde::Serialize)]
pub(super) struct FindingRecord<'a> {
    id: FindingId,
    triage: Triage,
    classifier_triage: Triage,
    host: &'a str,
    export: &'a ServerPath,
    path: &'a ServerPath,
    rule: &'a str,
    matched_pattern: &'a str,
    match_start: Option<usize>,
    match_end: Option<usize>,
    context: Option<&'a str>,
    file_size: Option<u64>,
    file_mode: Option<String>,
    file_uid: Option<u32>,
    file_gid: Option<u32>,
    file_mtime: Option<String>,
    first_seen: String,
    last_seen: String,
    evidence_changed_at: Option<String>,
    first_scan_id: ScanId,
    last_scan_id: ScanId,
    starred: bool,
    reviewed: bool,
    notes: Option<&'a str>,
}

impl<'a> FindingRecord<'a> {
    pub(super) fn new(s: &'a StoredFinding) -> Self {
        let f = &s.finding;
        let span = f
            .evidence
            .as_ref()
            .and_then(|e| e.span.clone().filter(|_| e.matched().is_some()));
        Self {
            id: s.id,
            triage: s.effective_triage(),
            classifier_triage: s.classifier_triage(),
            host: &f.file.host,
            export: &f.file.export,
            path: &f.file.path,
            rule: &f.rule,
            matched_pattern: &f.matched_pattern,
            match_start: span.as_ref().map(|r| r.start),
            match_end: span.map(|r| r.end),
            context: f.context(),
            file_size: f.meta.map(|m| m.size),
            file_mode: f.meta.map(|m| mode_octal(m.mode)),
            file_uid: f.meta.map(|m| m.uid),
            file_gid: f.meta.map(|m| m.gid),
            file_mtime: f.meta.and_then(|m| m.mtime).map(rfc3339),
            first_seen: rfc3339(s.first_seen),
            last_seen: rfc3339(s.last_seen),
            evidence_changed_at: s.evidence_changed_at.map(rfc3339),
            first_scan_id: s.first_scan,
            last_scan_id: s.last_scan,
            starred: s.annotation.starred,
            reviewed: s.annotation.reviewed,
            notes: s.annotation.notes.as_deref(),
        }
    }
}

/// Field order is `MISCONFIG_COLUMNS`.
#[derive(serde::Serialize)]
pub(super) struct MisconfigJson<'a> {
    scan_id: ScanId,
    host: &'a str,
    export: &'a ServerPath,
    kind: MisconfigKind,
    status: CheckStatus,
    triage: Option<Triage>,
    evidence: &'a str,
    recorded_at: String,
}

impl<'a> MisconfigJson<'a> {
    pub(super) fn new(m: &'a MisconfigRow) -> Self {
        Self {
            scan_id: m.scan,
            host: &m.record.host,
            export: &m.record.export,
            kind: m.record.kind,
            status: m.record.status,
            triage: m.triage,
            evidence: &m.record.evidence,
            recorded_at: rfc3339(m.recorded_at),
        }
    }
}
