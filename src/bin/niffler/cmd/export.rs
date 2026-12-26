use std::io::{self, BufWriter, Write};

use anyhow::anyhow;
use niffler::core::Triage;
use niffler::core::display::sanitize;
use niffler::output::export::{
    self, ExportError, ExportFormat, ExportHeader, ExportOptions, ExportTable,
};
use niffler::store::{
    FindingQuery, FindingStream, MisconfigRow, ScanSelector, SeverityCounts, SortDir, SortKey,
    Store, StoreError, StreamOptions,
};

use crate::cli::ExportArgs;
use crate::exit::{self, Exit, Fail, runtime, usage};
use crate::files::{self, WriteMode};
use crate::logging::Logging;

enum Rows {
    Findings(FindingStream),
    Misconfigs(Vec<MisconfigRow>),
}

pub async fn run(a: ExportArgs, log: &Logging) -> Result<Exit, Fail> {
    if a.raw && a.format != ExportFormat::Csv {
        return Err(usage(anyhow!("--raw applies only to -f csv")));
    }
    if a.rule.is_some() && a.table == ExportTable::Misconfigs {
        return Err(usage(anyhow!("--rule applies only to --table findings")));
    }
    log.refuse_database(&a.db)?;
    let store = Store::open_ro(&a.db).await.map_err(exit::store)?;
    let result = export(a, &store).await;
    store.close().await;
    result
}

async fn export(a: ExportArgs, store: &Store) -> Result<Exit, Fail> {
    let scope = store.resolve_scope(a.scan).await.map_err(|e| match e {
        StoreError::ScanNotFound(_) => usage(anyhow!(
            "{e} in {db}; use --scan latest or --scan all, or look the ID up on the Scans page of \
             niffler serve --db {db}",
            db = a.db.display()
        )),
        e => exit::store(e),
    })?;
    let filters = filters(&a);
    let (rows, header) = match a.table {
        ExportTable::Findings => {
            let mut query = FindingQuery {
                scope,
                min_triage: a.min_severity,
                host: a.host,
                rule: a.rule,
                sort: SortKey::Severity,
                dir: SortDir::Desc,
                ..FindingQuery::default()
            };
            export::order_for(a.format, &mut query);
            let stream = store
                .stream_findings(query, StreamOptions::default())
                .await
                .map_err(exit::store)?;
            let header = ExportHeader::new(scope, stream.header.counts);
            (Rows::Findings(stream), header)
        }
        ExportTable::Misconfigs => {
            let mut rows = store
                .misconfigs(scope, Some(a.min_severity.unwrap_or(Triage::Green)))
                .await
                .map_err(exit::store)?;
            if let Some(host) = &a.host {
                rows.retain(|m| *m.record.host == **host);
            }
            let mut counts = SeverityCounts::default();
            for t in rows.iter().filter_map(|m| m.triage) {
                counts.add(t, 1);
            }
            (Rows::Misconfigs(rows), ExportHeader::new(scope, counts))
        }
    };
    if header.counts.total() == 0 {
        tracing::warn!("nothing to export{filters}");
    }
    // Opened last, so a failing export does not truncate the target first.
    let out: Box<dyn Write + Send> = match &a.output {
        Some(path) => {
            export::refuse_store_files(path, store).map_err(export_fail)?;
            let file = files::open_private(path, WriteMode::Truncate).map_err(|e| {
                usage(
                    anyhow::Error::from(e)
                        .context(format!("cannot open output file {}", path.display())),
                )
            })?;
            Box::new(file)
        }
        None => Box::new(io::stdout()),
    };
    export_rows(rows, a.format, ExportOptions { raw: a.raw }, header, out).await
}

/// The options that narrow an export, for the message that it is empty.
fn filters(a: &ExportArgs) -> String {
    let scan = (a.scan != ScanSelector::All).then(|| a.scan.to_string());
    let given: Vec<String> = [
        ("--scan", scan.as_deref()),
        ("--min-severity", a.min_severity.map(Triage::as_str)),
        ("--host", a.host.as_deref()),
        ("--rule", a.rule.as_deref()),
    ]
    .into_iter()
    .filter_map(|(flag, value)| Some(format!("{flag} {}", sanitize(value?))))
    .collect();
    if given.is_empty() {
        String::new()
    } else {
        format!(" with {}", given.join(" "))
    }
}

/// A closed reader (`| head`) is success; the check covers only the export writer.
async fn export_rows(
    rows: Rows,
    format: ExportFormat,
    opts: ExportOptions,
    header: ExportHeader,
    out: Box<dyn Write + Send>,
) -> Result<Exit, Fail> {
    let written = tokio::task::spawn_blocking(move || {
        let out = BufWriter::new(out);
        let out = match rows {
            Rows::Findings(stream) => export::write_stream(stream, format, opts, &header, out),
            Rows::Misconfigs(rows) => export::write_misconfigs(&rows, format, opts, &header, out),
        };
        out.and_then(|mut w| Ok(w.flush()?))
    })
    .await
    .map_err(runtime)?;
    match written {
        Ok(()) => Ok(Exit::Success),
        Err(e) if e.is_broken_pipe() => Ok(Exit::Success),
        Err(e) => Err(export_fail(e)),
    }
}

fn export_fail(e: ExportError) -> Fail {
    match e {
        ExportError::Store(e) => exit::store(e),
        e @ ExportError::Insecure(_) => usage(e),
        e => runtime(e),
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use niffler::core::{CheckStatus, MisconfigKind, MisconfigRecord, ServerPath};
    use niffler::store::{ScanId, Scope};

    use super::*;

    struct Limited {
        room: usize,
        error: i32,
    }

    impl Write for Limited {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::Error::from_raw_os_error(self.error));
            }
            let n = buf.len().min(self.room);
            self.room -= n;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_reader_that_left_is_success_but_a_full_disk_is_not() {
        for (room, error, want) in [
            (0, libc::EPIPE, Exit::Success),
            (4096, libc::EPIPE, Exit::Success),
            (0, libc::ENOSPC, Exit::Failure),
            (4096, libc::ENOSPC, Exit::Failure),
        ] {
            let row = MisconfigRow {
                scan: ScanId(1),
                record: MisconfigRecord {
                    host: "10.0.0.1".into(),
                    export: ServerPath::from_raw_str("/exports"),
                    kind: MisconfigKind::NoRootSquash,
                    status: CheckStatus::Confirmed,
                    evidence: "uid 0 getattr ok".into(),
                },
                triage: Some(Triage::Red),
                recorded_at: Utc::now(),
            };
            let got = export_rows(
                Rows::Misconfigs(vec![row; 500]),
                ExportFormat::Jsonl,
                ExportOptions { raw: false },
                ExportHeader::new(Scope::All, SeverityCounts::default()),
                Box::new(Limited { room, error }),
            )
            .await;
            assert_eq!(got.unwrap_or_else(|f| f.exit), want, "{error} after {room}");
        }
    }
}
