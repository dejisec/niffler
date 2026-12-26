//! Markdown report, built so that no stored text can change the document structure:
//!
//! - Free text (rule, kind, status, note, scope) is sanitized, then every ASCII punctuation
//!   character is backslash-escaped, so it can open no link, image, emphasis or HTML.
//! - Paths and patterns are code spans with a backtick fence longer than any run inside.
//! - Evidence is a fenced block whose backtick fence is longer than any run in the text. Every
//!   line after an item's first line, blank ones included, is indented to the item's content
//!   column, so no evidence line can end the item or the fence.

use std::io::{self, Write};

use super::{ExportError, ExportHeader};
use crate::core::Triage;
use crate::core::display::{
    human_size, mode_octal, one_line, rfc3339, sanitize, sanitize_multiline, utc_date,
};
use crate::store::{MisconfigRow, StoredFinding};

const SEP: &str = " \u{b7} ";

fn longest_run(s: &str, c: char) -> usize {
    let (mut best, mut cur) = (0, 0);
    for x in s.chars() {
        if x == c {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

fn md_escape(s: &str) -> String {
    let s = sanitize(s);
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c.is_ascii_punctuation() {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn code_span(s: &str) -> String {
    let s = sanitize(s);
    if s.is_empty() {
        return "` `".to_owned();
    }
    let ticks = "`".repeat(longest_run(&s, '`') + 1);
    let spaced = s.starts_with(' ') && s.ends_with(' ') && !s.trim_matches(' ').is_empty();
    let pad = if s.starts_with('`') || s.ends_with('`') || spaced {
        " "
    } else {
        ""
    };
    format!("{ticks}{pad}{s}{pad}{ticks}")
}

fn header_line(h: &ExportHeader, noun: &str) -> String {
    let c = h.counts;
    format!(
        "Generated {}{SEP}scope: {}{SEP}{noun}: {} ({} black, {} red, {} yellow, {} green)",
        rfc3339(h.generated_at),
        md_escape(&h.scope),
        c.total(),
        c.black,
        c.red,
        c.yellow,
        c.green,
    )
}

/// One list item: `first` on the marker line, then an optional note and an optional evidence
/// block, each line indented by two spaces.
fn item(
    out: &mut impl Write,
    first: &str,
    note: Option<&str>,
    evidence: Option<&str>,
) -> io::Result<()> {
    writeln!(out, "- {first}")?;
    if let Some(note) = note.map(one_line).filter(|n| !n.trim().is_empty()) {
        write!(out, "  \n  Note: {}\n", md_escape(&note))?;
    }
    if let Some(text) = evidence {
        let fence = "`".repeat(longest_run(text, '`').max(2) + 1);
        write!(out, "  \n  {fence}text\n")?;
        for line in text.split('\n') {
            writeln!(out, "  {line}")?;
        }
        writeln!(out, "  {fence}")?;
    }
    writeln!(out)
}

fn finding_line(s: &StoredFinding) -> String {
    let f = &s.finding;
    let mut parts = vec![
        code_span(&format!("{}:{}", f.file.host, f.file.path)),
        md_escape(&f.rule),
    ];
    if !f.matched_pattern.is_empty() {
        parts.push(code_span(&f.matched_pattern));
    }
    parts.push(f.meta.map_or_else(
        || "no metadata".to_owned(),
        |m| {
            let mut meta = format!(
                "{}, mode {}, uid {}, gid {}",
                human_size(m.size),
                mode_octal(m.mode),
                m.uid,
                m.gid
            );
            if let Some(t) = m.mtime {
                meta.push_str(", modified ");
                meta.push_str(&utc_date(t));
            }
            meta
        },
    ));
    if s.annotation.starred {
        parts.push("starred".to_owned());
    }
    if s.annotation.reviewed {
        parts.push("reviewed".to_owned());
    }
    if let Some(t) = s.evidence_changed_at {
        parts.push(format!("evidence changed {}", utc_date(t)));
    }
    if s.effective_triage() != s.classifier_triage() {
        parts.push(format!(
            "severity overridden (classifier: {})",
            s.classifier_triage().title()
        ));
    }
    parts.join(SEP)
}

pub(super) struct FindingsWriter<W: Write> {
    out: W,
    counts: crate::store::SeverityCounts,
    section: Option<Triage>,
}

impl<W: Write> FindingsWriter<W> {
    pub(super) fn new(mut out: W, header: &ExportHeader) -> Result<Self, ExportError> {
        write!(
            out,
            "# Niffler findings\n\n{}\n\n",
            header_line(header, "findings")
        )?;
        Ok(Self {
            out,
            counts: header.counts,
            section: None,
        })
    }

    pub(super) fn finding(&mut self, s: &StoredFinding) -> Result<(), ExportError> {
        let t = s.effective_triage();
        if self.section != Some(t) {
            debug_assert!(
                self.section.is_none_or(|prev| prev > t),
                "markdown rows must be severity ordered"
            );
            write!(self.out, "## {} ({})\n\n", t.title(), self.counts.get(t))?;
            self.section = Some(t);
        }
        let evidence = s
            .finding
            .evidence
            .as_ref()
            .map(|e| e.display(sanitize_multiline).text);
        item(
            &mut self.out,
            &finding_line(s),
            s.annotation.notes.as_deref(),
            evidence.as_deref(),
        )?;
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<W, ExportError> {
        if self.section.is_none() {
            writeln!(self.out, "No findings.")?;
        }
        Ok(self.out)
    }
}

fn misconfig_line(m: &MisconfigRow) -> String {
    let r = &m.record;
    [
        code_span(&format!("{}:{}", r.host, r.export)),
        md_escape(r.kind.as_str()),
        md_escape(r.status.as_str()),
        format!("scan {}", m.scan),
        format!("recorded {}", utc_date(m.recorded_at)),
    ]
    .join(SEP)
}

/// Grouped Black to Green, then rows without a triage.
pub(super) fn misconfigs<W: Write>(
    rows: &[MisconfigRow],
    header: &ExportHeader,
    mut out: W,
) -> Result<W, ExportError> {
    write!(
        out,
        "# Niffler misconfigurations\n\n{}\n\n",
        header_line(header, "misconfigurations")
    )?;
    let groups = Triage::ALL_DESC
        .into_iter()
        .map(|t| (t.title(), Some(t)))
        .chain([("Untriaged", None)]);
    let mut any = false;
    for (title, triage) in groups {
        let group: Vec<_> = rows.iter().filter(|m| m.triage == triage).collect();
        if group.is_empty() {
            continue;
        }
        any = true;
        write!(out, "## {title} ({})\n\n", group.len())?;
        for m in group {
            let evidence = sanitize_multiline(&m.record.evidence);
            item(&mut out, &misconfig_line(m), None, Some(&evidence))?;
        }
    }
    if !any {
        writeln!(out, "No misconfigurations.")?;
    }
    Ok(out)
}
