//! Writes the detection corpus for the Docker lab (`lab/runner/test.sh`).
//!
//! `write_detection_corpus <dir> [--chown] [--expect-json <file>]`
//!
//! `--chown` applies each case's owner and mode (run as root). `--expect-json` writes one JSON
//! line per case, `{path, plan, scan, enumerate}`, with `path` relative to `<dir>` and the hits
//! a scan of `<dir>` gives in each mode, then one `plan: "dir"` line per directory with hits.
//! When `<dir>` already holds a complete corpus (another runner of the same lab run wrote it)
//! only the expectations are written.

#[allow(dead_code, reason = "the corpus tests use the rest")]
#[path = "../tests/detection_corpus/corpus.rs"]
mod corpus;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use niffler::classifier::RuleSet;
use niffler::core::Triage;

struct Args {
    dir: PathBuf,
    chown: bool,
    expect: Option<PathBuf>,
}

fn parse() -> Result<Args, String> {
    let mut args = std::env::args_os().skip(1);
    let mut dir = None;
    let mut chown = false;
    let mut expect = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--chown") => chown = true,
            Some("--expect-json") => {
                expect = Some(PathBuf::from(
                    args.next().ok_or("--expect-json needs a file")?,
                ));
            }
            Some(flag) if flag.starts_with('-') => return Err(format!("unknown option {flag}")),
            _ if dir.is_none() => dir = Some(PathBuf::from(arg)),
            _ => return Err("only one directory".into()),
        }
    }
    Ok(Args {
        dir: dir.ok_or("missing <dir>")?,
        chown,
        expect,
    })
}

/// `false` when a complete corpus is already there.
fn write_corpus(dir: &Path, chown: bool) -> Result<bool, String> {
    let marker = dir.join(corpus::MARKER);
    if marker.exists() {
        return Ok(false);
    }
    let occupied = dir
        .read_dir()
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .next()
        .is_some();
    if occupied {
        return Err(format!(
            "{} is not empty and has no {}: an earlier write was interrupted",
            dir.display(),
            corpus::MARKER
        ));
    }
    corpus::write(dir, chown).map_err(|e| format!("write corpus: {e}"))?;
    std::fs::write(&marker, b"").map_err(|e| format!("write marker: {e}"))?;
    Ok(true)
}

fn hits_json(hits: &[(String, Triage)]) -> serde_json::Value {
    hits.iter()
        .map(|(rule, triage)| serde_json::json!([rule, triage.to_string()]))
        .collect()
}

fn write_expectations(dir: &Path, out: &Path) -> Result<usize, String> {
    let rules = RuleSet::embedded().map_err(|e| format!("rules: {e}"))?;
    let root = std::path::absolute(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let root = root
        .to_str()
        .ok_or_else(|| format!("{} is not UTF-8", root.display()))?;
    let scan = corpus::route(&rules, root, corpus::Mode::Scan);
    let enumerate = corpus::route(&rules, root, corpus::Mode::Enumerate);
    let mut file = std::fs::File::create(out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (path, routed) in &scan {
        let unread = enumerate.get(path).map_or(&[][..], |r| &r.hits);
        let line = serde_json::json!({
            "path": path,
            "plan": routed.plan,
            "scan": hits_json(&routed.hits),
            "enumerate": hits_json(unread),
        });
        writeln!(file, "{line}").map_err(|e| format!("{}: {e}", out.display()))?;
    }
    let dirs = corpus::dir_hits(&rules, root);
    for (path, hits) in &dirs {
        let line = serde_json::json!({
            "path": path,
            "plan": "dir",
            "scan": hits_json(hits),
            "enumerate": hits_json(hits),
        });
        writeln!(file, "{line}").map_err(|e| format!("{}: {e}", out.display()))?;
    }
    Ok(scan.len() + dirs.len())
}

fn run() -> Result<(), String> {
    let args = parse()?;
    std::fs::create_dir_all(&args.dir).map_err(|e| format!("{}: {e}", args.dir.display()))?;
    let verb = if write_corpus(&args.dir, args.chown)? {
        "wrote"
    } else {
        "kept"
    };
    println!("corpus: {verb} {}", args.dir.display());
    if let Some(out) = &args.expect {
        let n = write_expectations(&args.dir, out)?;
        println!("corpus: {n} expectations in {}", out.display());
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("write_detection_corpus: {e}");
            ExitCode::FAILURE
        }
    }
}
