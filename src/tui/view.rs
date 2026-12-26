//! The one display-safe projection of findings and misconfiguration records. Every field a
//! renderer draws is neutralized here, once: host and rule through `escape`, paths as the
//! already-escaped `ServerPath`, evidence through `one_line`.

use crate::core::display::{escape, human_size, mode_octal, one_line, truncate_end, utc_datetime};
use crate::core::{FileStat, Finding, MisconfigRecord, Triage};

/// Columns kept of a context or evidence excerpt; the raw text stays in SQLite.
pub(crate) const CONTEXT_COLS: usize = 240;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FindingView {
    /// Assigned by the consumer; 0 when unused.
    pub seq: u64,
    pub triage: Triage,
    /// `host:path` for findings, `host:export` for misconfigs.
    pub location: String,
    /// The rule, or `misconfig:<kind>`.
    pub label: String,
    pub misconfig: bool,
    pub detail: Detail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Detail {
    /// A file or directory finding. `meta: None` means the server returned no attributes.
    File {
        meta: Option<MetaView>,
        context: Option<String>,
    },
    /// A misconfiguration record; `status` is the check status name (`confirmed`, ...).
    Export {
        status: String,
        context: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MetaView {
    pub size: String,
    /// Four octal digits.
    pub mode: String,
    pub uid: u32,
    pub mtime: Option<String>,
}

impl From<&FileStat> for MetaView {
    fn from(m: &FileStat) -> Self {
        Self {
            size: human_size(m.size),
            mode: mode_octal(m.mode),
            uid: m.uid,
            mtime: m.mtime.map(utc_datetime),
        }
    }
}

fn prose(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| truncate_end(text, CONTEXT_COLS).into_owned())
}

impl FindingView {
    #[must_use]
    pub(crate) fn from_finding(f: &Finding, seq: u64) -> Self {
        let context = f
            .evidence
            .as_ref()
            .and_then(|ev| prose(&ev.display(one_line).text));
        Self {
            seq,
            triage: f.triage,
            location: format!("{}:{}", escape(&f.file.host), f.file.path.as_str()),
            label: escape(&f.rule).into_owned(),
            misconfig: false,
            detail: Detail::File {
                meta: f.meta.as_ref().map(MetaView::from),
                context,
            },
        }
    }

    /// The sink delivers only records with a triage; one without maps to Green.
    #[must_use]
    pub(crate) fn from_misconfig(m: &MisconfigRecord, seq: u64) -> Self {
        debug_assert!(m.triage().is_some(), "unreported misconfig {m:?}");
        Self {
            seq,
            triage: m.triage().unwrap_or(Triage::Green),
            location: format!("{}:{}", escape(&m.host), m.export.as_str()),
            label: format!("misconfig:{}", m.kind.as_str()),
            misconfig: true,
            detail: Detail::Export {
                status: m.status.as_str().to_owned(),
                context: prose(&one_line(&m.evidence)),
            },
        }
    }

    #[must_use]
    pub(crate) fn context(&self) -> Option<&str> {
        match &self.detail {
            Detail::File { context, .. } | Detail::Export { context, .. } => context.as_deref(),
        }
    }
}
