//! CSV and TSV, both with a `COLUMNS` header row.
//!
//! - CSV text cells are `neutralize_formula(sanitize_multiline(..))`; `--raw` writes them as
//!   stored. The csv crate quotes as needed.
//! - TSV text cells are `escape(..)` (reversible; never contains a tab, LF or CR), then
//!   formula-neutralized. `--raw` has no effect: TSV has no quoting.
//! - `export`/`path` are the stored `ServerPath`, already in the escape grammar, so they are
//!   never re-escaped.
//! - `match_start`/`match_end` index the emitted `context` cell.

use std::borrow::Cow;
use std::io::Write;
use std::ops::Range;

use super::ExportError;
use crate::core::display::{escape, mode_octal, neutralize_formula, rfc3339, sanitize_multiline};
use crate::core::{DisplayEvidence, Evidence, ServerPath};
use crate::store::{MisconfigRow, StoredFinding};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Csv,
    CsvRaw,
    Tsv,
}

fn then<'a>(c: Cow<'a, str>, f: fn(&str) -> Cow<'_, str>) -> Cow<'a, str> {
    match c {
        Cow::Borrowed(s) => f(s),
        Cow::Owned(s) => match f(&s) {
            Cow::Borrowed(_) => Cow::Owned(s),
            Cow::Owned(t) => Cow::Owned(t),
        },
    }
}

fn neutralized(d: DisplayEvidence) -> (String, Option<Range<usize>>) {
    match neutralize_formula(&d.text) {
        Cow::Borrowed(_) => (d.text, d.span),
        Cow::Owned(text) => {
            let shift = text.len() - d.text.len();
            let span = d.span.map(|r| r.start + shift..r.end + shift);
            (text, span)
        }
    }
}

fn opt<T: ToString>(v: Option<T>) -> Cow<'static, str> {
    v.map_or(Cow::Borrowed(""), |v| Cow::Owned(v.to_string()))
}

fn num<T: ToString>(v: T) -> Cow<'static, str> {
    Cow::Owned(v.to_string())
}

const fn flag(b: bool) -> Cow<'static, str> {
    Cow::Borrowed(if b { "true" } else { "false" })
}

impl Dialect {
    fn text(self, s: &str) -> Cow<'_, str> {
        match self {
            Self::Csv => then(sanitize_multiline(s), neutralize_formula),
            Self::CsvRaw => Cow::Borrowed(s),
            Self::Tsv => then(escape(s), neutralize_formula),
        }
    }

    fn path(self, p: &ServerPath) -> Cow<'_, str> {
        match self {
            Self::CsvRaw => Cow::Borrowed(p.as_str()),
            Self::Csv | Self::Tsv => neutralize_formula(p.as_str()),
        }
    }

    fn evidence(self, e: &Evidence) -> (String, Option<Range<usize>>) {
        match self {
            Self::CsvRaw => (
                e.context.clone(),
                e.span.clone().filter(|_| e.matched().is_some()),
            ),
            Self::Csv => neutralized(e.display(sanitize_multiline)),
            Self::Tsv => neutralized(e.display(escape)),
        }
    }

    fn finding(self, s: &StoredFinding) -> [Cow<'_, str>; 24] {
        let f = &s.finding;
        let (context, span) = f
            .evidence
            .as_ref()
            .map_or((String::new(), None), |e| self.evidence(e));
        let meta = f.meta;
        [
            num(s.id),
            Cow::Borrowed(s.effective_triage().as_str()),
            Cow::Borrowed(s.classifier_triage().as_str()),
            self.text(&f.file.host),
            self.path(&f.file.export),
            self.path(&f.file.path),
            self.text(&f.rule),
            self.text(&f.matched_pattern),
            opt(span.as_ref().map(|r| r.start)),
            opt(span.map(|r| r.end)),
            Cow::Owned(context),
            opt(meta.map(|m| m.size)),
            opt(meta.map(|m| mode_octal(m.mode))),
            opt(meta.map(|m| m.uid)),
            opt(meta.map(|m| m.gid)),
            opt(meta.and_then(|m| m.mtime).map(rfc3339)),
            Cow::Owned(rfc3339(s.first_seen)),
            Cow::Owned(rfc3339(s.last_seen)),
            opt(s.evidence_changed_at.map(rfc3339)),
            num(s.first_scan),
            num(s.last_scan),
            flag(s.annotation.starred),
            flag(s.annotation.reviewed),
            s.annotation
                .notes
                .as_deref()
                .map_or(Cow::Borrowed(""), |n| self.text(n)),
        ]
    }

    fn misconfig(self, m: &MisconfigRow) -> [Cow<'_, str>; 8] {
        let r = &m.record;
        [
            num(m.scan),
            self.text(&r.host),
            self.path(&r.export),
            Cow::Borrowed(r.kind.as_str()),
            Cow::Borrowed(r.status.as_str()),
            Cow::Borrowed(m.triage.map_or("", |t| t.as_str())),
            self.text(&r.evidence),
            Cow::Owned(rfc3339(m.recorded_at)),
        ]
    }
}

pub(super) struct CsvWriter<W: Write> {
    w: Box<csv::Writer<W>>,
    dialect: Dialect,
}

impl<W: Write> CsvWriter<W> {
    pub(super) fn new(out: W, raw: bool, header: &[&str]) -> Result<Self, ExportError> {
        let mut w = csv::Writer::from_writer(out);
        w.write_record(header)?;
        Ok(Self {
            w: Box::new(w),
            dialect: if raw { Dialect::CsvRaw } else { Dialect::Csv },
        })
    }

    pub(super) fn finding(&mut self, f: &StoredFinding) -> Result<(), ExportError> {
        let cells = self.dialect.finding(f);
        Ok(self.w.write_record(cells.iter().map(|c| c.as_bytes()))?)
    }

    pub(super) fn misconfig(&mut self, m: &MisconfigRow) -> Result<(), ExportError> {
        let cells = self.dialect.misconfig(m);
        Ok(self.w.write_record(cells.iter().map(|c| c.as_bytes()))?)
    }

    pub(super) fn finish(self) -> Result<W, ExportError> {
        Ok(self.w.into_inner().map_err(|e| e.into_error())?)
    }
}

pub(super) struct TsvWriter<W: Write> {
    out: W,
}

impl<W: Write> TsvWriter<W> {
    pub(super) fn new(mut out: W, header: &[&str]) -> Result<Self, ExportError> {
        writeln!(out, "{}", header.join("\t"))?;
        Ok(Self { out })
    }

    fn line(&mut self, cells: &[Cow<'_, str>]) -> Result<(), ExportError> {
        for (i, c) in cells.iter().enumerate() {
            if i > 0 {
                self.out.write_all(b"\t")?;
            }
            self.out.write_all(c.as_bytes())?;
        }
        Ok(self.out.write_all(b"\n")?)
    }

    pub(super) fn finding(&mut self, f: &StoredFinding) -> Result<(), ExportError> {
        self.line(&Dialect::Tsv.finding(f))
    }

    pub(super) fn misconfig(&mut self, m: &MisconfigRow) -> Result<(), ExportError> {
        self.line(&Dialect::Tsv.misconfig(m))
    }

    pub(super) fn finish(self) -> Result<W, ExportError> {
        Ok(self.out)
    }
}
