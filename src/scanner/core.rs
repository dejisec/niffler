//! The one plan, fetch, classify and build-findings path for a file, shared by the pipeline
//! scanner and the shell.

use std::cell::OnceCell;
use std::num::NonZeroU32;
use std::sync::Arc;

use chrono::Utc;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::classifier::{
    ContentView, Coverage, Encoding, FileSubject, MetaVerdict, Plan, Report, RuleHit, RuleSet,
    SpanBase,
};
use crate::config::ScannerConfig;
use crate::core::{Evidence, FileRef, FileStat, Finding};
use crate::nfs::{NfsAttrs, NfsFileType};

use super::context::{excerpt, excerpt_bytes};
use super::fetch::{ContentFetcher, FetchError, Fetched};
use super::keys::{enrich, key_blocks};

#[derive(Debug, Clone, Copy)]
pub(crate) struct CoreLimits {
    pub max_read: u64,
    pub read_chunk: NonZeroU32,
}

impl CoreLimits {
    #[must_use]
    pub(crate) fn from_config(cfg: &ScannerConfig) -> Self {
        Self {
            max_read: cfg.max_scan_size,
            read_chunk: NonZeroU32::new(cfg.read_chunk_size).unwrap_or(NonZeroU32::MIN),
        }
    }
}

#[derive(Clone)]
pub(crate) struct ScanCore {
    rules: Arc<RuleSet>,
    limits: CoreLimits,
    classify_slots: Arc<Semaphore>,
}

#[derive(Debug)]
pub(crate) struct Planned {
    pub verdict: MetaVerdict,
    /// Name findings of rules that report whatever the content says; sent before any I/O.
    pub now: Vec<Finding>,
    /// The plan reads content and the file is a regular file.
    pub read: bool,
}

impl Planned {
    #[must_use]
    pub(crate) const fn is_discard(&self) -> bool {
        matches!(self.verdict.plan(), Plan::Discard { .. })
    }
}

#[derive(Debug)]
pub(crate) struct FileOutcome {
    pub findings: Vec<Finding>,
    pub status: FileStatus,
}

#[derive(Debug)]
pub(crate) enum FileStatus {
    Discarded,
    NameOnly,
    Scanned {
        bytes: u64,
        truncated: bool,
        encoding: Encoding,
    },
    Unreadable(FetchError),
    Cancelled,
}

impl ScanCore {
    #[must_use]
    pub(crate) fn new(rules: Arc<RuleSet>, limits: CoreLimits) -> Self {
        let slots = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        Self {
            rules,
            limits,
            classify_slots: Arc::new(Semaphore::new(slots)),
        }
    }

    #[must_use]
    pub(crate) const fn limits(&self) -> CoreLimits {
        self.limits
    }

    /// No I/O.
    #[must_use]
    pub(crate) fn plan(&self, file: &FileRef, attrs: &NfsAttrs) -> Planned {
        let stat = FileStat::from(attrs);
        let regular = attrs.file_type == NfsFileType::Regular;
        let subject = FileSubject::new(file.path.as_str(), &stat);
        let subject = if regular {
            subject
        } else {
            subject.non_regular()
        };
        let verdict = self.rules.classify_meta(&subject);
        let (now, read) = match verdict.plan() {
            Plan::Discard { .. } => (Vec::new(), false),
            plan => {
                let mut now: Vec<&RuleHit> = verdict
                    .name_hits()
                    .filter(|h| self.rules.info(h.rule).report == Report::Always)
                    .collect();
                now.dedup_by_key(|h| h.rule);
                (
                    now.into_iter()
                        .map(|h| finding(file, &stat, h, None))
                        .collect(),
                    matches!(plan, Plan::ReadContent(_)) && regular,
                )
            }
        };
        Planned { verdict, now, read }
    }

    /// Without the findings `plan` already returned.
    #[must_use]
    pub(crate) fn unread(
        &self,
        file: &FileRef,
        attrs: &NfsAttrs,
        verdict: MetaVerdict,
    ) -> Vec<Finding> {
        let stat = FileStat::from(attrs);
        let hits: Vec<RuleHit> = verdict
            .finish(None)
            .into_iter()
            .filter(|h| !sent_at_plan(&self.rules, h))
            .collect();
        hit_findings(&self.rules, file, &stat, &hits, None)
    }

    /// Runs off the runtime threads, under a classify slot; a cancelled token stops it between
    /// rules.
    pub(crate) async fn classify(
        &self,
        file: FileRef,
        attrs: NfsAttrs,
        verdict: MetaVerdict,
        content: Fetched,
        cancel: &CancellationToken,
    ) -> FileOutcome {
        let slot = tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            slot = Arc::clone(&self.classify_slots).acquire_owned() => slot.ok(),
        };
        let Some(slot) = slot else {
            return FileOutcome {
                findings: self.unread(&file, &attrs, verdict),
                status: FileStatus::Cancelled,
            };
        };
        let rules = Arc::clone(&self.rules);
        let cancel = cancel.clone();
        let joined = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            classify_blocking(&rules, &file, &attrs, verdict, &content, &cancel)
        })
        .await;
        match joined {
            Ok(outcome) => outcome,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(_) => FileOutcome {
                findings: Vec::new(),
                status: FileStatus::Cancelled,
            },
        }
    }

    /// Never reads a Discard, NameOnly or non-regular file.
    pub(crate) async fn scan<F: ContentFetcher>(
        &self,
        file: FileRef,
        attrs: &NfsAttrs,
        fetcher: &mut F,
        cancel: &CancellationToken,
    ) -> FileOutcome {
        let planned = self.plan(&file, attrs);
        if planned.is_discard() {
            return FileOutcome {
                findings: Vec::new(),
                status: FileStatus::Discarded,
            };
        }
        let Planned {
            verdict,
            now: mut findings,
            read,
        } = planned;
        if !read {
            findings.extend(self.unread(&file, attrs, verdict));
            return FileOutcome {
                findings,
                status: FileStatus::NameOnly,
            };
        }
        let status = match fetcher.fetch(self.limits.max_read).await {
            Ok(content) => {
                let out = self
                    .classify(file, attrs.clone(), verdict, content, cancel)
                    .await;
                findings.extend(out.findings);
                out.status
            }
            Err(e) => {
                findings.extend(self.unread(&file, attrs, verdict));
                match e {
                    FetchError::Cancelled => FileStatus::Cancelled,
                    e => FileStatus::Unreadable(e),
                }
            }
        };
        FileOutcome { findings, status }
    }
}

fn sent_at_plan(rules: &RuleSet, hit: &RuleHit) -> bool {
    hit.span.is_none() && rules.info(hit.rule).report == Report::Always
}

fn classify_blocking(
    rules: &RuleSet,
    file: &FileRef,
    attrs: &NfsAttrs,
    verdict: MetaVerdict,
    content: &Fetched,
    cancel: &CancellationToken,
) -> FileOutcome {
    let stat = FileStat::from(attrs);
    let Some(plan) = verdict.content_plan() else {
        let hits = verdict.finish(None);
        let hits: Vec<RuleHit> = hits
            .into_iter()
            .filter(|h| !sent_at_plan(rules, h))
            .collect();
        return FileOutcome {
            findings: hit_findings(rules, file, &stat, &hits, None),
            status: FileStatus::NameOnly,
        };
    };
    let view = ContentView::new(&content.bytes, content.truncated, plan.decode_hint());
    let cv = rules.classify_content_until(&view, plan, &|| cancel.is_cancelled());
    let stopped = cv.coverage == Coverage::Stopped;
    let hits: Vec<RuleHit> = verdict
        .finish(Some(cv))
        .into_iter()
        .filter(|h| !sent_at_plan(rules, h))
        .collect();
    let findings = hit_findings(rules, file, &stat, &hits, Some(&view));
    let status = if stopped {
        FileStatus::Cancelled
    } else {
        FileStatus::Scanned {
            bytes: content.bytes.len() as u64,
            truncated: content.truncated,
            encoding: view.encoding(),
        }
    };
    FileOutcome { findings, status }
}

/// The only `RuleHit` to `Finding` constructor.
pub(crate) fn finding(
    file: &FileRef,
    stat: &FileStat,
    hit: &RuleHit,
    evidence: Option<Evidence>,
) -> Finding {
    Finding {
        file: file.clone(),
        rule: hit.rule_name.to_string(),
        triage: hit.triage,
        matched_pattern: hit.matched_pattern.to_string(),
        evidence,
        meta: Some(*stat),
        found_at: Utc::now(),
    }
}

fn hit_findings(
    rules: &RuleSet,
    file: &FileRef,
    stat: &FileStat,
    hits: &[RuleHit],
    view: Option<&ContentView<'_>>,
) -> Vec<Finding> {
    let keys = OnceCell::new();
    hits.iter()
        .map(|hit| {
            let evidence = view.and_then(|view| hit_evidence(rules, view, hit));
            let mut f = finding(file, stat, hit, evidence);
            if let (Some(view), Some(span)) = (view, &hit.span)
                && span.base == SpanBase::Text
                && let Some(text) = view.text()
            {
                enrich(&mut f, &span.matched, keys.get_or_init(|| key_blocks(text)));
            }
            f
        })
        .collect()
}

fn hit_evidence(rules: &RuleSet, view: &ContentView<'_>, hit: &RuleHit) -> Option<Evidence> {
    let span = hit.span.as_ref()?;
    let window = rules.info(hit.rule).context_bytes;
    match span.base {
        SpanBase::Text => Some(excerpt(view.text()?, span, window)),
        SpanBase::Raw => Some(excerpt_bytes(view.raw(), span, window)),
    }
}

#[cfg(test)]
mod tests;
