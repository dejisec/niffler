//! One column set for every format; each format applies its own cell policy (see the `json`,
//! `delimited` and `markdown` modules).

mod delimited;
mod json;
mod markdown;

use std::io::{self, Write};
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use chrono::{DateTime, Utc};
use tokio::sync::mpsc;

use crate::core::fs::{CheckError, Insecure};
use crate::store::{
    FindingQuery, FindingStream, MisconfigRow, Scope, SeverityCounts, SortDir, SortKey, Store,
    StoreError, StoredFinding, StreamInterrupt,
};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    /// One JSON array
    Json,
    /// One JSON object per line
    Jsonl,
    /// For spreadsheets; cells like formulas get a ' in front
    Csv,
    /// Tabs and line breaks escaped; cells like formulas get a ' too
    Tsv,
    /// Report grouped by severity; md also works
    #[value(alias = "md")]
    Markdown,
}

impl ExportFormat {
    #[must_use]
    pub const fn mime(self) -> &'static str {
        match self {
            Self::Json => "application/json; charset=utf-8",
            Self::Jsonl => "application/x-ndjson; charset=utf-8",
            Self::Csv => "text/csv; charset=utf-8",
            Self::Tsv => "text/tab-separated-values; charset=utf-8",
            Self::Markdown => "text/markdown; charset=utf-8",
        }
    }

    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Markdown => "md",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum ExportTable {
    /// Files and matches
    #[default]
    Findings,
    /// Results of the export checks
    Misconfigs,
}

/// `raw` (CSV only): cells are written exactly as stored, with no sanitizing or formula
/// neutralization.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExportOptions {
    pub raw: bool,
}

#[derive(Debug, Clone)]
pub struct ExportHeader {
    pub generated_at: DateTime<Utc>,
    pub scope: String,
    pub counts: SeverityCounts,
}

impl ExportHeader {
    #[must_use]
    pub fn new(scope: Scope, counts: SeverityCounts) -> Self {
        Self {
            generated_at: Utc::now(),
            scope: scope_label(scope),
            counts,
        }
    }
}

#[must_use]
pub fn scope_label(scope: Scope) -> String {
    match scope {
        Scope::All => "all scans".to_owned(),
        Scope::Scan(id) => format!("scan {id}"),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Csv(#[from] csv::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Insecure(#[from] Insecure),
}

impl From<CheckError> for ExportError {
    fn from(e: CheckError) -> Self {
        match e {
            CheckError::Io(e) => Self::Io(e),
            CheckError::Insecure(e) => Self::Insecure(e),
        }
    }
}

impl ExportError {
    #[must_use]
    pub fn is_broken_pipe(&self) -> bool {
        let kind = match self {
            Self::Io(e) => Some(e.kind()),
            Self::Csv(e) => match e.kind() {
                csv::ErrorKind::Io(e) => Some(e.kind()),
                _ => None,
            },
            Self::Json(e) => e.io_error_kind(),
            Self::Store(_) | Self::Insecure(_) => None,
        };
        kind == Some(io::ErrorKind::BrokenPipe)
    }
}

pub const COLUMNS: [&str; 24] = [
    "id",
    "triage",
    "classifier_triage",
    "host",
    "export",
    "path",
    "rule",
    "matched_pattern",
    "match_start",
    "match_end",
    "context",
    "file_size",
    "file_mode",
    "file_uid",
    "file_gid",
    "file_mtime",
    "first_seen",
    "last_seen",
    "evidence_changed_at",
    "first_scan_id",
    "last_scan_id",
    "starred",
    "reviewed",
    "notes",
];

pub const MISCONFIG_COLUMNS: [&str; 8] = [
    "scan_id",
    "host",
    "export",
    "kind",
    "status",
    "triage",
    "evidence",
    "recorded_at",
];

pub struct Exporter<W: Write> {
    inner: Inner<W>,
}

enum Inner<W: Write> {
    Json(json::JsonWriter<W>),
    Csv(delimited::CsvWriter<W>),
    Tsv(delimited::TsvWriter<W>),
    Markdown(markdown::FindingsWriter<W>),
}

impl<W: Write> Exporter<W> {
    /// Markdown needs severity-ordered rows (`order_for`); its counts come from `header`.
    pub fn new(
        format: ExportFormat,
        opts: ExportOptions,
        header: &ExportHeader,
        out: W,
    ) -> Result<Self, ExportError> {
        let inner = match format {
            ExportFormat::Json => Inner::Json(json::JsonWriter::new(out, true)),
            ExportFormat::Jsonl => Inner::Json(json::JsonWriter::new(out, false)),
            ExportFormat::Csv => Inner::Csv(delimited::CsvWriter::new(out, opts.raw, &COLUMNS)?),
            ExportFormat::Tsv => Inner::Tsv(delimited::TsvWriter::new(out, &COLUMNS)?),
            ExportFormat::Markdown => Inner::Markdown(markdown::FindingsWriter::new(out, header)?),
        };
        Ok(Self { inner })
    }

    pub fn write(&mut self, f: &StoredFinding) -> Result<(), ExportError> {
        match &mut self.inner {
            Inner::Json(w) => w.push(&json::FindingRecord::new(f)),
            Inner::Csv(w) => w.finding(f),
            Inner::Tsv(w) => w.finding(f),
            Inner::Markdown(w) => w.finding(f),
        }
    }

    pub fn finish(self) -> Result<W, ExportError> {
        match self.inner {
            Inner::Json(w) => w.finish(),
            Inner::Csv(w) => w.finish(),
            Inner::Tsv(w) => w.finish(),
            Inner::Markdown(w) => w.finish(),
        }
    }
}

/// Writes misconfiguration rows with the same cell policy as findings.
pub fn write_misconfigs<W: Write>(
    rows: &[MisconfigRow],
    format: ExportFormat,
    opts: ExportOptions,
    header: &ExportHeader,
    out: W,
) -> Result<W, ExportError> {
    match format {
        ExportFormat::Json | ExportFormat::Jsonl => {
            let mut w = json::JsonWriter::new(out, format == ExportFormat::Json);
            for r in rows {
                w.push(&json::MisconfigJson::new(r))?;
            }
            w.finish()
        }
        ExportFormat::Csv => {
            let mut w = delimited::CsvWriter::new(out, opts.raw, &MISCONFIG_COLUMNS)?;
            for r in rows {
                w.misconfig(r)?;
            }
            w.finish()
        }
        ExportFormat::Tsv => {
            let mut w = delimited::TsvWriter::new(out, &MISCONFIG_COLUMNS)?;
            for r in rows {
                w.misconfig(r)?;
            }
            w.finish()
        }
        ExportFormat::Markdown => markdown::misconfigs(rows, header, out),
    }
}

/// Markdown groups by severity, so it forces `sort = Severity, dir = Desc` (any source,
/// including an `ids` selection).
pub fn order_for(format: ExportFormat, q: &mut FindingQuery) {
    if format == ExportFormat::Markdown {
        q.sort = SortKey::Severity;
        q.dir = SortDir::Desc;
    }
}

/// Refuses an `-o` naming the database being read or one of its side files, which opening
/// the output would otherwise truncate.
pub fn refuse_store_files(path: &Path, store: &Store) -> Result<(), ExportError> {
    use std::os::unix::fs::MetadataExt;

    let files = store.files();
    let hit = match std::fs::metadata(path) {
        Ok(out) => files.iter().any(|f| {
            std::fs::metadata(f).is_ok_and(|m| m.dev() == out.dev() && m.ino() == out.ino())
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            match (parent.canonicalize(), path.file_name()) {
                (Ok(dir), Some(name)) => files.contains(&dir.join(name)),
                _ => false,
            }
        }
        Err(e) => return Err(e.into()),
    };
    if hit {
        return Err(Insecure {
            path: path.to_path_buf(),
            reason: format!(
                "it is the database being exported ({}) or one of its side files",
                store.path().display()
            ),
        }
        .into());
    }
    Ok(())
}

/// Blocking: writes every row of `stream` to `out`. Call from `spawn_blocking`.
pub fn write_stream<W: Write>(
    stream: FindingStream,
    format: ExportFormat,
    opts: ExportOptions,
    header: &ExportHeader,
    out: W,
) -> Result<W, ExportError> {
    let mut ex = Exporter::new(format, opts, header, out)?;
    for row in stream.rows.into_blocking_iter() {
        ex.write(&row?)?;
    }
    ex.finish()
}

const CHUNK: usize = 64 * 1024;

enum Chunk {
    Data(Vec<u8>),
    Failed(io::Error),
    /// Sent after the exporter finished; a stream that ends without it was cut short.
    Done,
}

/// Buffers export bytes into 64 KiB chunks for a response body. Every write checks for a
/// dropped receiver and fails with `BrokenPipe` at once, which ends the export and with it the
/// database stream. `flush` does nothing, so writers that flush per record still fill chunks.
struct ChunkWriter {
    buf: Vec<u8>,
    tx: mpsc::Sender<Chunk>,
    sent: bool,
}

impl ChunkWriter {
    fn new(tx: mpsc::Sender<Chunk>) -> Self {
        Self {
            buf: Vec::with_capacity(CHUNK),
            tx,
            sent: false,
        }
    }

    fn send(&self, chunk: Chunk) -> io::Result<()> {
        self.tx
            .blocking_send(chunk)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn send_buf(&mut self) -> io::Result<()> {
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK));
        self.sent = true;
        self.send(Chunk::Data(chunk))
    }

    /// The rest of the buffer, then the completion marker. A successful export always yields
    /// at least one (possibly empty) chunk.
    fn complete(mut self) -> io::Result<()> {
        if !self.buf.is_empty() || !self.sent {
            self.send_buf()?;
        }
        self.send(Chunk::Done)
    }
}

impl Write for ChunkWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.tx.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() >= CHUNK {
            self.send_buf()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The receiving end of [`spawn_export`]. Dropping it interrupts the database query, even
/// while the exporter is still waiting for a first row.
struct ExportChunks {
    rx: mpsc::Receiver<Chunk>,
    interrupt: StreamInterrupt,
    ended: bool,
}

impl tokio_stream::Stream for ExportChunks {
    type Item = io::Result<Vec<u8>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        let item = match ready!(this.rx.poll_recv(cx)) {
            Some(Chunk::Data(v)) => return Poll::Ready(Some(Ok(v))),
            Some(Chunk::Failed(e)) => Some(Err(e)),
            Some(Chunk::Done) => None,
            None => Some(Err(io::Error::other(
                "the export ended before it completed",
            ))),
        };
        this.ended = true;
        Poll::Ready(item)
    }
}

impl Drop for ExportChunks {
    fn drop(&mut self) {
        self.interrupt.interrupt();
    }
}

/// The exporter on a blocking thread, feeding 64 KiB chunks through a channel of 8. The
/// stream ends cleanly only after the exporter finished; any other end (an error, a panic) is
/// an `Err` item. Dropping the stream stops the SQLite statement.
pub fn spawn_export(
    stream: FindingStream,
    format: ExportFormat,
    opts: ExportOptions,
    scope: String,
) -> impl tokio_stream::Stream<Item = io::Result<Vec<u8>>> + Send + Unpin + 'static {
    let header = ExportHeader {
        generated_at: Utc::now(),
        scope,
        counts: stream.header.counts,
    };
    let interrupt = stream.rows.interrupter();
    let (tx, rx) = mpsc::channel(8);
    let out = ChunkWriter::new(tx.clone());
    tokio::task::spawn_blocking(move || {
        let result = write_stream(stream, format, opts, &header, out)
            .and_then(|w| w.complete().map_err(ExportError::from));
        match result {
            Ok(()) => {}
            Err(e) if e.is_broken_pipe() || tx.is_closed() => {
                tracing::debug!("export abandoned: {e}");
            }
            Err(e) => {
                tracing::error!("export failed: {e}");
                let _ = tx.blocking_send(Chunk::Failed(io::Error::other(e)));
            }
        }
    });
    ExportChunks {
        rx,
        interrupt,
        ended: false,
    }
}

#[cfg(test)]
mod tests;
