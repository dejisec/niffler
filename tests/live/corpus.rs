//! The detection corpus over NFS: a scan must report exactly what
//! `examples/write_detection_corpus.rs` computed for each corpus file. The corpus sits on
//! `ROOT_SQUASH`, so its root-only files are unreadable.

use std::collections::BTreeSet;

use niffler::testkit::lab::Lab;

use crate::detection_corpus;
use crate::support::{Findings, findings, niffler, run, work_dir};

#[tokio::test]
#[ignore = "lab"]
async fn a_scan_of_the_corpus_finds_exactly_what_its_rules_promise() {
    let lab = Lab::from_env();
    let (corpus, expectations) = Lab::corpus();
    assert_eq!(corpus, detection_corpus::LAB_ROOT);
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(expectations)
        .expect("expectations")
        .lines()
        .map(|l| serde_json::from_str(l).expect("expectation"))
        .collect();
    for mode in ["scan", "enumerate"] {
        let mut want = Findings::new();
        for line in &lines {
            let hits: BTreeSet<(String, String)> =
                serde_json::from_value(line[mode].clone()).expect("hits");
            if !hits.is_empty() {
                let path = format!("{corpus}/{}", line["path"].as_str().expect("path"));
                let hits = hits
                    .into_iter()
                    .map(|(rule, triage)| (rule, triage.parse().expect("triage")));
                want.insert(path, hits.collect());
            }
        }
        assert!(want.len() > 100, "{} files expected", want.len());

        let work = work_dir();
        let db = work.path().join("niffler.db");
        let mut scan = niffler();
        scan.args(["scan", "--plain", "--nfs-version", "3", "-m", mode, "-t"])
            .arg(lab.host.to_string())
            .arg("-d")
            .arg(&db);
        run(&mut scan, 0);
        let mut got = findings(&db).await;
        got.retain(|path, _| path.starts_with(&format!("{corpus}/")));
        let differ: Vec<String> = got
            .keys()
            .chain(want.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|path| got.get(*path) != want.get(*path))
            .map(|path| format!("{path}: got {:?}, want {:?}", got.get(path), want.get(path)))
            .collect();
        assert!(differ.is_empty(), "{mode}:\n{}", differ.join("\n"));
    }
}
