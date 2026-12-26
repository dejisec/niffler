use std::path::Path;

use niffler::output::export::COLUMNS;
use serde_json::Value;

use crate::support::{SECRET, Sandbox, mode_of, side_files};

/// How many findings an export holds; panics when it is not in the format it should be.
fn rows(format: &str, text: &str) -> usize {
    let bad = |e: &dyn std::fmt::Display| -> ! { panic!("{format}: {e}\n{text}") };
    let delimited = |delimiter| {
        let mut rows = csv::ReaderBuilder::new()
            .delimiter(delimiter)
            .from_reader(text.as_bytes());
        assert_eq!(rows.headers().unwrap(), &COLUMNS.to_vec()[..], "{format}");
        let rows: Result<Vec<_>, _> = rows.records().collect();
        rows.unwrap_or_else(|e| bad(&e)).len()
    };
    let json = |line| serde_json::from_str::<Value>(line).unwrap_or_else(|e| bad(&e));
    match format {
        "json" => json(text).as_array().expect("an array").len(),
        "jsonl" => text.lines().map(json).filter(Value::is_object).count(),
        "csv" => delimited(b','),
        "tsv" => delimited(b'\t'),
        _ => {
            assert!(text.starts_with("# Niffler findings\n"), "{text}");
            let entry = |line: &&str| line.starts_with("- `local:");
            text.lines().filter(entry).count()
        }
    }
}

/// Without the line that says when a Markdown export was made.
fn undated(text: &str) -> Vec<&str> {
    let dated = |line: &&str| line.starts_with("Generated ");
    text.lines().filter(|line| !dated(line)).collect()
}

#[test]
fn every_format_exports_the_findings_of_a_scan() {
    let sandbox = Sandbox::new(&[("a,\"b\"\x1b[2J.env", SECRET), ("old.env", SECRET)]);
    sandbox.scan(&[]).expect(0);
    std::fs::remove_file(sandbox.path("data/old.env")).unwrap();
    sandbox.scan(&[]).expect(0);
    let db = sandbox.path("work/niffler.db");
    let export = |extra: &[&str]| sandbox.run([&["export"], extra].concat()).expect(0);
    for format in ["json", "jsonl", "csv", "tsv", "markdown"] {
        let all = export(&["-f", format]);
        assert!(!all.stdout.contains('\x1b'), "{format}: {:?}", all.stdout);
        assert_eq!(all.stderr, "", "{format}");
        assert_eq!(side_files(&db), [""; 0], "{format}");
        assert_eq!(rows(format, &all.stdout), 4, "{format}: {all}");
        let latest = export(&["-f", format, "--scan", "latest"]);
        assert_eq!(rows(format, &latest.stdout), 2, "{format}: {latest}");
        let none = export(&["-f", format, "-b", "black"]);
        assert_eq!(rows(format, &none.stdout), 0, "{format}: {none}");
        let said = "nothing to export with --min-severity black";
        assert!(none.stderr.contains(said), "{format}: {none}");

        let to_file = export(&["-f", format, "-o", "out"]);
        assert_eq!(to_file.stdout, "", "{format}");
        let file = sandbox.path("work/out");
        let written = std::fs::read_to_string(&file).unwrap();
        assert_eq!(undated(&written), undated(&all.stdout), "{format}");
        assert_eq!(mode_of(&file), 0o600, "{format}");
    }
    let csv = export(&["-f", "csv"]).stdout;
    assert_eq!(export(&["-f", "csv", "-o", "/dev/stdout"]).stdout, csv);
}

#[test]
fn a_database_is_never_overwritten_and_a_wrong_one_is_refused_unchanged() {
    let sandbox = Sandbox::new(&[("a.env", SECRET)]);
    sandbox.scan(&[]).expect(0);
    let ours = sandbox.path("work/niffler.db");
    std::os::unix::fs::symlink(&ours, sandbox.path("work/link.db")).unwrap();
    let old = sandbox.path("work/old.db");
    rusqlite::Connection::open(&old)
        .unwrap()
        .execute_batch(
            "CREATE TABLE scans (id INTEGER PRIMARY KEY, started_at TEXT, targets TEXT,
                                 mode TEXT, status TEXT);
             CREATE TABLE findings (id INTEGER PRIMARY KEY, scan_id INTEGER, file_path TEXT);
             CREATE TABLE annotations (finding_id INTEGER PRIMARY KEY, starred INTEGER);",
        )
        .unwrap();
    let scan = format!("scan --plain -i {}", sandbox.arg("data"));
    let scan = scan.as_str();
    let missing = sandbox.path("work/missing.db");
    let read = |db: &Path| std::fs::read(db).unwrap();
    let before = (read(&ours), read(&old));
    const READING: &str = "is the database being exported";
    const LOGGING: &str = "is the database";
    for (args, message) in [
        ("export -f json -o niffler.db", READING),
        ("export -f json --db link.db -o niffler.db", READING),
        ("export -f json -o niffler.db-wal", READING),
        ("export -f json -o link.db", READING),
        ("export -f csv --log-file niffler.db", LOGGING),
        ("serve --port 0 --log-file niffler.db", LOGGING),
        (&format!("{scan} --log-file niffler.db"), LOGGING),
        ("shell --log-file niffler.db -c version", LOGGING),
        ("export -f csv -d link.db --log-file niffler.db", LOGGING),
        ("export -f csv --db missing.db", "missing.db does not exist"),
        (
            "serve --port 0 --db missing.db",
            "missing.db does not exist",
        ),
        ("export -f csv --db old.db", "niffler 1.x"),
        ("serve --port 0 --db old.db", "niffler 1.x"),
        ("serve --port 0 --read-only --db old.db", "niffler 1.x"),
        (&format!("{scan} -d old.db"), "niffler 1.x"),
    ] {
        let run = sandbox.run(args.split(' ')).expect_error(2, message);
        assert_eq!(run.stdout, "", "{run}");
        assert!(read(&ours) == before.0, "changed niffler.db: {run}");
        assert!(read(&old) == before.1, "changed old.db: {run}");
        assert!(!missing.exists(), "{run}");
    }
}
