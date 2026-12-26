use std::time::Duration;

use chrono::TimeZone;
use pulldown_cmark::{Event, Parser, Tag, TagEnd};
use serde_json::Value;
use tokio_stream::StreamExt;

use super::*;
use crate::core::display::{sanitize_multiline, unescape};
use crate::core::{
    CheckStatus, Evidence, FileRef, FileStat, Finding, MisconfigKind, MisconfigRecord, ServerPath,
    Triage,
};
use crate::store::testing::{finding, raw, rows_streamed, seed_scan, stall_rows, temp_store};
use crate::store::{Annotation, FindingId, ScanId, ScanKind, StreamOptions, pool};

const FORMATS: [ExportFormat; 5] = [
    ExportFormat::Json,
    ExportFormat::Jsonl,
    ExportFormat::Csv,
    ExportFormat::Tsv,
    ExportFormat::Markdown,
];
const RAW: ExportOptions = ExportOptions { raw: true };

fn at(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_736_935_800 + secs, 0).unwrap()
}

fn bare(host: &str, export: &str, rel: &str, triage: Triage) -> StoredFinding {
    StoredFinding {
        id: FindingId(8),
        finding: Finding {
            file: FileRef::from_export_relative(
                host,
                ServerPath::from_raw_str(export),
                rel.as_bytes(),
            ),
            rule: "Name".into(),
            triage,
            matched_pattern: String::new(),
            evidence: None,
            meta: None,
            found_at: at(0),
        },
        triage_override: None,
        first_seen: at(0),
        last_seen: at(0),
        first_scan: ScanId(2),
        last_scan: ScanId(2),
        evidence_changed_at: None,
        annotation: Annotation::default(),
    }
}

fn full() -> StoredFinding {
    let mut f = bare("h", "/srv", "a.env", Triage::Yellow);
    f.id = FindingId(7);
    f.triage_override = Some(Triage::Black);
    f.finding.rule = "Env_File".into();
    f.finding.matched_pattern = "pw=.*".into();
    f.finding.evidence = Some(Evidence::new("x,\npw=\"s3\"; y".into(), Some(3..10)));
    f.finding.meta = Some(FileStat {
        size: 1536,
        mode: 0o4640,
        uid: 0,
        gid: 20,
        mtime: Some(at(-86400)),
    });
    f.last_seen = at(60);
    f.first_scan = ScanId(1);
    f.evidence_changed_at = Some(at(60));
    f.annotation = Annotation {
        starred: true,
        reviewed: true,
        notes: Some("ask\nbob".into()),
    };
    f
}

fn header(counts: SeverityCounts) -> ExportHeader {
    ExportHeader {
        generated_at: at(0),
        scope: scope_label(Scope::Scan(ScanId(2))),
        counts,
    }
}

fn counts(triages: impl Iterator<Item = Triage>) -> SeverityCounts {
    let mut counts = SeverityCounts::default();
    triages.for_each(|t| counts.add(t, 1));
    counts
}

fn write_to<W: Write>(
    format: ExportFormat,
    opts: ExportOptions,
    rows: &[StoredFinding],
    out: W,
) -> Result<W, ExportError> {
    let counts = counts(rows.iter().map(StoredFinding::effective_triage));
    let mut ex = Exporter::new(format, opts, &header(counts), out)?;
    for r in rows {
        ex.write(r)?;
    }
    ex.finish()
}

fn export(format: ExportFormat, opts: ExportOptions, rows: &[StoredFinding]) -> String {
    let out = write_to(format, opts, rows, Vec::new()).unwrap();
    String::from_utf8(out).unwrap()
}

fn export_misconfigs(format: ExportFormat, opts: ExportOptions, rows: &[MisconfigRow]) -> String {
    let header = header(counts(rows.iter().filter_map(|m| m.triage)));
    let out = write_misconfigs(rows, format, opts, &header, Vec::new()).unwrap();
    String::from_utf8(out).unwrap()
}

/// Rows of a CSV, TSV or JSONL export; each cell is found by its column name.
fn cells(format: ExportFormat, out: &str) -> Vec<Value> {
    if format == ExportFormat::Jsonl {
        let parse = |l| serde_json::from_str(l).unwrap();
        return out.lines().map(parse).collect();
    }
    let mut r = csv::ReaderBuilder::new()
        .delimiter(if format == ExportFormat::Tsv {
            b'\t'
        } else {
            b','
        })
        .quoting(format == ExportFormat::Csv)
        .from_reader(out.as_bytes());
    let columns = r.headers().unwrap().clone();
    r.records()
        .map(|row| {
            let row = row.unwrap();
            let cell = |(k, v): (&str, &str)| (k.to_owned(), Value::from(v));
            columns.iter().zip(&row).map(cell).collect()
        })
        .collect()
}

#[test]
fn every_format_has_the_same_columns_in_the_same_order() {
    let rows = [full(), bare("h", "/srv", "b", Triage::Red)];
    let got = |format| export(format, ExportOptions::default(), &rows);
    let first = r#"{"id":7,"triage":"black","classifier_triage":"yellow","host":"h","export":"/srv","path":"/srv/a.env","rule":"Env_File","matched_pattern":"pw=.*","match_start":3,"match_end":10,"context":"x,\npw=\"s3\"; y","file_size":1536,"file_mode":"4640","file_uid":0,"file_gid":20,"file_mtime":"2025-01-14T10:10:00Z","first_seen":"2025-01-15T10:10:00Z","last_seen":"2025-01-15T10:11:00Z","evidence_changed_at":"2025-01-15T10:11:00Z","first_scan_id":1,"last_scan_id":2,"starred":true,"reviewed":true,"notes":"ask\nbob"}"#;
    let second = r#"{"id":8,"triage":"red","classifier_triage":"red","host":"h","export":"/srv","path":"/srv/b","rule":"Name","matched_pattern":"","match_start":null,"match_end":null,"context":null,"file_size":null,"file_mode":null,"file_uid":null,"file_gid":null,"file_mtime":null,"first_seen":"2025-01-15T10:10:00Z","last_seen":"2025-01-15T10:10:00Z","evidence_changed_at":null,"first_scan_id":2,"last_scan_id":2,"starred":false,"reviewed":false,"notes":null}"#;
    let want = format!("[\n{first},\n{second}\n]\n");
    assert_eq!(got(ExportFormat::Json), want);
    assert_eq!(got(ExportFormat::Jsonl), format!("{first}\n{second}\n"));

    let columns = "id,triage,classifier_triage,host,export,path,rule,matched_pattern,match_start,\
                   match_end,context,file_size,file_mode,file_uid,file_gid,file_mtime,first_seen,\
                   last_seen,evidence_changed_at,first_scan_id,last_scan_id,starred,reviewed,notes";
    let csv = "7,black,yellow,h,/srv,/srv/a.env,Env_File,pw=.*,3,10,\"x,\npw=\"\"s3\"\"; y\",1536,\
               4640,0,20,2025-01-14T10:10:00Z,2025-01-15T10:10:00Z,2025-01-15T10:11:00Z,\
               2025-01-15T10:11:00Z,1,2,true,true,\"ask\nbob\"\n\
               8,red,red,h,/srv,/srv/b,Name,,,,,,,,,,2025-01-15T10:10:00Z,2025-01-15T10:10:00Z,,\
               2,2,false,false,\n";
    assert_eq!(got(ExportFormat::Csv), format!("{columns}\n{csv}"));
    let tsv = "7,black,yellow,h,/srv,/srv/a.env,Env_File,pw=.*,6,13,x;\\x0apw=\"s3\"; y,1536,4640,\
               0,20,2025-01-14T10:10:00Z,2025-01-15T10:10:00Z,2025-01-15T10:11:00Z,\
               2025-01-15T10:11:00Z,1,2,true,true,ask\\x0abob\n\
               8,red,red,h,/srv,/srv/b,Name,,,,,,,,,,2025-01-15T10:10:00Z,2025-01-15T10:10:00Z,,\
               2,2,false,false,\n";
    let tsv = format!("{columns}\n{tsv}")
        .replace(',', "\t")
        .replace("x;", "x,");
    assert_eq!(got(ExportFormat::Tsv), tsv);
    assert_eq!(
        got(ExportFormat::Markdown),
        r#"# Niffler findings

Generated 2025-01-15T10:10:00Z · scope: scan 2 · findings: 2 (1 black, 1 red, 0 yellow, 0 green)

## Black (1)

- `h:/srv/a.env` · Env\_File · `pw=.*` · 1.5 KiB, mode 4640, uid 0, gid 20, modified 2025-01-14 · starred · reviewed · evidence changed 2025-01-15 · severity overridden (classifier: Yellow)
  
  Note: ask bob
  
  ```text
  x,
  pw="s3"; y
  ```

## Red (1)

- `h:/srv/b` · Name · no metadata

"#
    );

    let tabs = columns.replace(',', "\t");
    for (format, want) in [
        (ExportFormat::Json, "[]\n".to_owned()),
        (ExportFormat::Jsonl, String::new()),
        (ExportFormat::Csv, format!("{columns}\n")),
        (ExportFormat::Tsv, format!("{tabs}\n")),
    ] {
        assert_eq!(export(format, RAW, &[]), want, "{format:?} without rows");
    }
    let none = export(ExportFormat::Markdown, RAW, &[]);
    assert!(none.ends_with("0 green)\n\nNo findings.\n"), "{none}");
}

fn misconfig(host: &str, export: &str, evidence: &str, triage: Option<Triage>) -> MisconfigRow {
    MisconfigRow {
        scan: ScanId(2),
        record: MisconfigRecord {
            host: host.into(),
            export: ServerPath::from_raw_str(export),
            kind: MisconfigKind::NoRootSquash,
            status: CheckStatus::Confirmed,
            evidence: evidence.into(),
        },
        triage,
        recorded_at: at(0),
    }
}

#[test]
fn misconfigurations_have_their_own_columns_in_every_format() {
    let rows = [
        misconfig("a", "/x", "not reported", None),
        misconfig("h", "/srv", "uid 0,\n\"kept\"", Some(Triage::Red)),
    ];
    let got = |format| export_misconfigs(format, ExportOptions::default(), &rows);
    let first = r#"{"scan_id":2,"host":"a","export":"/x","kind":"no_root_squash","status":"confirmed","triage":null,"evidence":"not reported","recorded_at":"2025-01-15T10:10:00Z"}"#;
    let second = r#"{"scan_id":2,"host":"h","export":"/srv","kind":"no_root_squash","status":"confirmed","triage":"red","evidence":"uid 0,\n\"kept\"","recorded_at":"2025-01-15T10:10:00Z"}"#;
    let want = format!("[\n{first},\n{second}\n]\n");
    assert_eq!(got(ExportFormat::Json), want);
    assert_eq!(got(ExportFormat::Jsonl), format!("{first}\n{second}\n"));
    assert_eq!(
        got(ExportFormat::Csv),
        "scan_id,host,export,kind,status,triage,evidence,recorded_at\n\
         2,a,/x,no_root_squash,confirmed,,not reported,2025-01-15T10:10:00Z\n\
         2,h,/srv,no_root_squash,confirmed,red,\"uid 0,\n\"\"kept\"\"\",2025-01-15T10:10:00Z\n"
    );
    assert_eq!(
        got(ExportFormat::Tsv),
        "scan_id\thost\texport\tkind\tstatus\ttriage\tevidence\trecorded_at\n\
         2\ta\t/x\tno_root_squash\tconfirmed\t\tnot reported\t2025-01-15T10:10:00Z\n\
         2\th\t/srv\tno_root_squash\tconfirmed\tred\tuid 0,\\x0a\"kept\"\t2025-01-15T10:10:00Z\n"
    );
    assert_eq!(
        got(ExportFormat::Markdown),
        r#"# Niffler misconfigurations

Generated 2025-01-15T10:10:00Z · scope: scan 2 · misconfigurations: 1 (0 black, 1 red, 0 yellow, 0 green)

## Red (1)

- `h:/srv` · no\_root\_squash · confirmed · scan 2 · recorded 2025-01-15
  
  ```text
  uid 0,
  "kept"
  ```

## Untriaged (1)

- `a:/x` · no\_root\_squash · confirmed · scan 2 · recorded 2025-01-15
  
  ```text
  not reported
  ```

"#
    );
    let none = export_misconfigs(ExportFormat::Markdown, RAW, &[]);
    assert!(none.ends_with("\n\nNo misconfigurations.\n"), "{none}");
}

/// `text` in every cell that holds text from a server or a user.
fn hostile(text: &str) -> StoredFinding {
    let mut f = bare(text, text, "a", Triage::Red);
    f.finding.rule = text.into();
    f.finding.matched_pattern = text.into();
    f.finding.evidence = Some(Evidence::new(text.into(), None));
    f.annotation.notes = Some(text.into());
    f
}

const TEXT_CELLS: [&str; 5] = ["host", "rule", "matched_pattern", "context", "notes"];

#[test]
fn no_cell_starts_a_spreadsheet_formula_unless_raw() {
    use ExportFormat::{Csv, Tsv};
    for (text, csv, tsv) in [
        (
            "=HYPERLINK(\"http://x\")",
            "'=HYPERLINK(\"http://x\")",
            "'=HYPERLINK(\"http://x\")",
        ),
        ("+1", "'+1", "'+1"),
        (
            "-----BEGIN KEY-----\nx",
            "'-----BEGIN KEY-----\nx",
            r"'-----BEGIN KEY-----\x0ax",
        ),
        ("@SUM(A1)", "'@SUM(A1)", "'@SUM(A1)"),
        ("\t=1", "'\t=1", r"\x09=1"),
        ("\r=1", r"\x0d=1", r"\x0d=1"),
        ("'=1", "'=1", "'=1"),
        ("a=1", "a=1", "a=1"),
    ] {
        let path = ServerPath::from_raw_str(text);
        let safe_path = match path.as_str() {
            p if p.starts_with(['=', '+', '-', '@']) => format!("'{p}"),
            p => p.to_owned(),
        };
        let check = misconfig(text, text, text, None);
        for (format, opts, want, path) in [
            (Csv, ExportOptions::default(), csv, safe_path.as_str()),
            (Tsv, ExportOptions::default(), tsv, &safe_path),
            (Tsv, RAW, tsv, &safe_path),
            (Csv, RAW, text, &path),
        ] {
            let what = format!("{text:?}, {format:?}, {opts:?}");
            let out = export(format, opts, &[hostile(text)]);
            let row = &cells(format, &out)[0];
            for cell in TEXT_CELLS {
                assert_eq!(row[cell], want, "{cell} of {what}");
            }
            assert_eq!(row["export"], path, "export of {what}");
            assert_eq!(row["path"], format!("{path}/a"), "path of {what}");

            let out = export_misconfigs(format, opts, std::slice::from_ref(&check));
            let row = &cells(format, &out)[0];
            for (cell, want) in [("host", want), ("export", path), ("evidence", want)] {
                assert_eq!(row[cell], want, "misconfig {cell} of {what}");
            }
        }
    }
}

#[test]
fn a_tsv_row_is_one_line_that_unescapes_to_the_original() {
    let text = "a\tb\nc\r\\d\u{1b}[2J\u{202e}\u{2028}é";
    let name: &[u8] = b"n\xff\t\n\x1b";
    let mut f = hostile(text);
    f.finding.file = FileRef::from_export_relative(text, ServerPath::from_raw_str("/e"), name);
    let tsv = export(ExportFormat::Tsv, ExportOptions::default(), &[f.clone()]);
    assert_eq!(tsv.lines().count(), 2, "{tsv}");
    let row = &cells(ExportFormat::Tsv, &tsv)[0];
    for cell in TEXT_CELLS {
        let back = unescape(row[cell].as_str().unwrap()).unwrap();
        assert_eq!(back, text.as_bytes(), "{cell}");
    }
    let path = ServerPath::from_escaped(row["path"].as_str().unwrap()).unwrap();
    assert_eq!(path.to_bytes(), b"/e/n\xff\t\n\x1b");

    // Printing any export must not drive the terminal; JSON escapes C0 by itself.
    for format in FORMATS {
        let out = export(format, ExportOptions::default(), &[f.clone()]);
        assert!(!out.contains(['\u{1b}', '\r']), "{format:?}: {out:?}");
    }
}

#[test]
fn match_offsets_point_into_the_context_as_written() {
    use ExportFormat::{Csv, Jsonl, Tsv};
    let plain = ExportOptions::default();
    for (context, matched, csv, tsv) in [
        ("key=SECRET;", "SECRET", "SECRET", "SECRET"),
        ("=k\u{feff}=SECRET", "SECRET", "SECRET", "SECRET"),
        (
            "\u{202e}é\n=SE\u{1b}CRET\\;",
            "SE\u{1b}CRET\\",
            r"SE\x1bCRET\",
            r"SE\x1bCRET\\",
        ),
        ("-SECRET", "-SECRET", "-SECRET", "-SECRET"),
    ] {
        let mut f = bare("h", "/e", "a", Triage::Red);
        let start = context.find(matched).unwrap();
        let span = start..start + matched.len();
        f.finding.evidence = Some(Evidence::new(context.into(), Some(span)));
        for (format, opts, want) in [
            (Csv, plain, csv),
            (Csv, RAW, matched),
            (Tsv, plain, tsv),
            (Jsonl, plain, matched),
        ] {
            let what = format!("{context:?}, {format:?}, {opts:?}");
            let row = &cells(format, &export(format, opts, &[f.clone()]))[0];
            let offset = |cell: &str| -> usize {
                let text = row[cell].to_string();
                text.trim_matches('"').parse().expect(&what)
            };
            let context = row["context"].as_str().unwrap();
            let written = &context[offset("match_start")..offset("match_end")];
            assert_eq!(written, want, "{what}");
        }
    }

    // A span that does not fit the context, as a damaged database may hold.
    for span in [2..40, 1..2] {
        let mut f = bare("h", "/e", "a", Triage::Red);
        f.finding.evidence = Some(Evidence {
            context: "é short".into(),
            span: Some(span.clone()),
        });
        for (format, opts) in [(Csv, plain), (Csv, RAW), (Tsv, plain), (Jsonl, plain)] {
            let row = &cells(format, &export(format, opts, &[f.clone()]))[0];
            let none = if format == Jsonl {
                Value::Null
            } else {
                "".into()
            };
            let what = format!("{span:?}, {format:?}, {opts:?}");
            assert_eq!(row["match_start"], none, "{what}");
            assert_eq!(row["match_end"], none, "{what}");
            assert_eq!(row["context"], "é short", "{what}");
        }
    }
}

struct Report {
    headings: Vec<String>,
    spans: Vec<String>,
    blocks: Vec<String>,
    items: usize,
}

/// Panics on anything the reports never contain by themselves.
fn read(md: &str) -> Report {
    let mut report = Report {
        headings: Vec::new(),
        spans: Vec::new(),
        blocks: Vec::new(),
        items: 0,
    };
    let mut text = String::new();
    for event in Parser::new(md) {
        match event {
            Event::Start(Tag::Heading { .. } | Tag::CodeBlock(_)) => text.clear(),
            Event::End(TagEnd::Heading(_)) => report.headings.push(text.clone()),
            Event::End(TagEnd::CodeBlock) => report.blocks.push(text.clone()),
            Event::Text(t) => text.push_str(&t),
            Event::Code(t) => report.spans.push(t.into_string()),
            Event::Start(Tag::Item) => report.items += 1,
            Event::Start(Tag::List(_) | Tag::Paragraph)
            | Event::End(TagEnd::Item | TagEnd::List(_) | TagEnd::Paragraph)
            | Event::SoftBreak => {}
            other => panic!("{other:?} in {md}"),
        }
    }
    report
}

#[test]
fn stored_text_cannot_change_a_markdown_report() {
    let text = "x\n# Owned\n![](http://tracker/x.png)\n[link](http://e)\n```\n~~~\nrun ``````` \
                here\nkey\tvalue\r\n\tlead tab\n  indented\n\n- no item\n*a* _b_ <b>\n***\n> q";
    let one_line = "`<b>[r](http://e)` *x* ![i](http://x) &amp; # h";
    let mut rows = Vec::new();
    for triage in [Triage::Black, Triage::Red, Triage::Red, Triage::Green] {
        let mut f = hostile(one_line);
        f.finding.triage = triage;
        f.finding.evidence = Some(Evidence::new(text.into(), Some(2..9)));
        f.annotation.notes = Some(text.into());
        rows.push(f);
    }
    let block = format!("{}\n", sanitize_multiline(text));
    let report = read(&export(
        ExportFormat::Markdown,
        ExportOptions::default(),
        &rows,
    ));
    let headings = ["Niffler findings", "Black (1)", "Red (2)", "Green (1)"];
    assert_eq!(report.headings, headings);
    assert_eq!(report.items, 4);
    assert_eq!(report.blocks, vec![block.clone(); 4]);
    let path = format!("{one_line}:{one_line}/a");
    assert_eq!(report.spans, [path.as_str(), one_line].repeat(4));

    let checks = [misconfig(one_line, one_line, text, Some(Triage::Red))];
    let report = read(&export_misconfigs(ExportFormat::Markdown, RAW, &checks));
    assert_eq!(report.headings, ["Niffler misconfigurations", "Red (1)"]);
    assert_eq!((report.items, report.blocks), (1, vec![block]));
    assert_eq!(report.spans, [format!("{one_line}:{one_line}")]);
}

async fn stream(store: &Store, q: FindingQuery) -> FindingStream {
    let stream = store.stream_findings(q, StreamOptions::default()).await;
    stream.unwrap()
}

async fn write_all(stream: FindingStream, format: ExportFormat) -> Result<Vec<u8>, ExportError> {
    let header = header(stream.header.counts);
    let opts = ExportOptions::default();
    let write = move || write_stream(stream, format, opts, &header, Vec::new());
    tokio::task::spawn_blocking(write).await.unwrap()
}

#[tokio::test]
async fn a_markdown_report_has_one_section_per_severity_whatever_order_was_asked() {
    let (_dir, store) = temp_store().await;
    let findings = [
        ("a", Triage::Green),
        ("b", Triage::Black),
        ("c", Triage::Red),
        ("d", Triage::Black),
    ]
    .map(|(name, triage)| finding("h", "/e", name, "R", triage));
    seed_scan(&store, ScanKind::Scan, &findings).await.unwrap();
    for format in FORMATS {
        let mut q = FindingQuery {
            ids: Some([3, 1, 2, 4].map(FindingId).into()),
            sort: SortKey::Path,
            dir: SortDir::Asc,
            ..FindingQuery::default()
        };
        order_for(format, &mut q);
        let out = write_all(stream(&store, q).await, format).await.unwrap();
        let out = String::from_utf8(out).unwrap();
        let mut order: Vec<_> = ["/e/a", "/e/b", "/e/c", "/e/d"].into();
        order.sort_by_key(|path| out.find(path).unwrap());
        if format == ExportFormat::Markdown {
            assert_eq!(order, ["/e/d", "/e/b", "/e/c", "/e/a"]);
            let headings = ["Niffler findings", "Black (2)", "Red (1)", "Green (1)"];
            assert_eq!(read(&out).headings, headings);
        } else {
            assert_eq!(order, ["/e/a", "/e/b", "/e/c", "/e/d"], "{format:?}");
        }
    }
}

#[tokio::test]
async fn an_export_that_fails_midway_does_not_look_complete() {
    let (_dir, store) = temp_store().await;
    let findings = ["a", "b", "c"].map(|n| finding("h", "/e", n, "R", Triage::Red));
    seed_scan(&store, ScanKind::Scan, &findings).await.unwrap();
    // Text is read whatever it holds; a mistyped flag is what still fails a row.
    raw(&store)
        .execute_batch(
            "DROP TABLE annotations;
             CREATE VIEW annotations AS
                 SELECT 2 AS finding_id, 'x' AS starred, 0 AS reviewed, NULL AS notes;",
        )
        .unwrap();
    for format in FORMATS {
        let q = FindingQuery::default;
        let written = write_all(stream(&store, q()).await, format).await;
        assert!(
            matches!(written, Err(ExportError::Store(_))),
            "{format:?}: {written:?}"
        );
        let rows = stream(&store, q()).await;
        let body = spawn_export(rows, format, ExportOptions::default(), "all".into());
        let mut items: Vec<_> = body.collect().await;
        assert!(items.pop().unwrap().is_err(), "{format:?}");
        assert!(items.iter().all(Result::is_ok), "{format:?}");
    }

    // The exporter's thread died without a word.
    let (tx, rx) = mpsc::channel(8);
    tx.try_send(Chunk::Data(b"a".to_vec())).unwrap();
    drop(tx);
    let body = ExportChunks {
        rx,
        interrupt: StreamInterrupt::default(),
        ended: false,
    };
    let items: Vec<_> = body.collect().await;
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].as_ref().unwrap(), b"a");
    let err = items[1].as_ref().unwrap_err();
    assert_eq!(err.to_string(), "the export ended before it completed");
}

struct Limited {
    room: usize,
    error: io::ErrorKind,
}

impl Write for Limited {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(self.error.into());
        }
        let n = buf.len().min(self.room);
        self.room -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_closed_pipe_is_told_apart_from_a_full_disk() {
    let rows = vec![full(); 200];
    for format in FORMATS {
        for room in [0, 10, 20_000] {
            for (error, closed) in [
                (io::ErrorKind::BrokenPipe, true),
                (io::ErrorKind::StorageFull, false),
            ] {
                let what = format!("{format:?}, {error:?} after {room} bytes");
                let out = Limited { room, error };
                let Err(e) = write_to(format, ExportOptions::default(), &rows, out) else {
                    panic!("{what}: reported as written");
                };
                assert_eq!(e.is_broken_pipe(), closed, "{what}: {e}");
            }
        }
    }
}

async fn large(store: &Store, n: usize) {
    let long = |i: usize| {
        let mut f = finding("h", "/e", &format!("f{i}"), "R", Triage::Red);
        f.matched_pattern = "p".repeat(2000);
        f
    };
    let findings: Vec<_> = (0..n).map(long).collect();
    seed_scan(store, ScanKind::Scan, &findings).await.unwrap();
}

#[tokio::test]
async fn a_download_arrives_in_chunks_and_is_complete() {
    let (_dir, store) = temp_store().await;
    let q = FindingQuery::default;
    let download = |format| {
        let store = store.clone();
        async move {
            let rows = stream(&store, q()).await;
            let body = spawn_export(rows, format, ExportOptions::default(), "all".into());
            body.collect::<Result<Vec<_>, _>>().await.unwrap()
        }
    };
    let empty = download(ExportFormat::Jsonl).await;
    assert_eq!(
        empty,
        [Vec::<u8>::new()],
        "a success always has a first chunk"
    );

    large(&store, 300).await;
    for format in [ExportFormat::Json, ExportFormat::Csv, ExportFormat::Tsv] {
        let chunks = download(format).await;
        let sizes: Vec<_> = chunks.iter().map(Vec::len).collect();
        assert!(sizes.len() >= 9, "{format:?}: {sizes:?}");
        assert!(
            sizes.iter().all(|n| *n < 2 * CHUNK),
            "{format:?}: {sizes:?}"
        );
        let whole = write_all(stream(&store, q()).await, format).await.unwrap();
        assert_eq!(chunks.concat(), whole, "{format:?}");
    }
}

#[tokio::test]
async fn a_download_nobody_reads_ends_its_query() {
    let (_dir, store) = temp_store().await;
    large(&store, 800).await;
    let guard = Duration::from_secs(60);
    store.readers().set_lease_timeout(guard);
    let start = || async {
        let rows = stream(&store, FindingQuery::default()).await;
        spawn_export(
            rows,
            ExportFormat::Csv,
            ExportOptions::default(),
            "all".into(),
        )
    };
    let all_readers = || async {
        let mut leases = Vec::new();
        for _ in 0..pool::READERS {
            leases.push(store.readers().acquire().await.expect("a reader is stuck"));
        }
    };
    for _ in 0..=pool::READERS {
        let mut body = start().await;
        assert!(!body.next().await.unwrap().unwrap().is_empty());
    }
    all_readers().await;
    let rounds = pool::READERS as u64 + 1;
    assert!(
        rows_streamed(&store) < rounds * 800,
        "a dropped export ran on"
    );

    // The exporter waits for a first row that is minutes away.
    stall_rows(&store);
    drop(start().await);
    all_readers().await;
}

#[tokio::test]
async fn an_export_never_overwrites_the_database_it_reads() {
    let (dir, scan) = temp_store().await;
    let store = Store::open_ro(scan.path()).await.unwrap();
    let at = |name: &str| dir.path().join(name);
    std::os::unix::fs::symlink(store.path(), at("link")).unwrap();
    std::fs::create_dir(at("sub")).unwrap();
    std::fs::write(at("old.csv"), "").unwrap();
    for (name, refused) in [
        ("t.db", true),
        ("t.db-wal", true),
        ("t.db-journal", true),
        ("sub/../t.db", true),
        ("link", true),
        ("new.csv", false),
        ("old.csv", false),
        ("sub/t.db", false),
        ("missing/t.db", false),
    ] {
        match refuse_store_files(&at(name), &store) {
            Err(ExportError::Insecure(e)) if refused => {
                assert!(
                    e.reason.contains("the database being exported"),
                    "{name}: {e}"
                );
            }
            Ok(()) if !refused => {}
            other => panic!("{name}: {other:?}"),
        }
    }
}
