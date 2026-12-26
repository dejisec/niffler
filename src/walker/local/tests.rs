use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::time::Duration;

use super::*;
use crate::nfs::NfsFileType;
use crate::output::{SinkEvent, SinkRx};
use crate::pipeline::ExportKind;

struct Harness {
    env: LocalEnv,
    files: mpsc::Receiver<FileJob>,
    sink: SinkRx,
}

fn harness(rules: RuleSet, file_bound: usize) -> Harness {
    let (files_tx, files) = mpsc::channel(file_bound);
    let (sink_tx, sink) = crate::output::channel(1024, Arc::default());
    Harness {
        env: LocalEnv {
            rules: Arc::new(rules),
            stats: Arc::default(),
            files: files_tx,
            sink: sink_tx,
            cancel: CancellationToken::new(),
            skip: Arc::default(),
            host: "local:here".into(),
            max_depth: 50,
            max_files: NonZeroU64::MAX,
        },
        files,
        sink,
    }
}

#[derive(Default)]
struct Walked {
    jobs: Vec<FileJob>,
    reports: Vec<ExportWalkReport>,
    /// `path rule`
    findings: Vec<String>,
}

impl Walked {
    /// The jobs' paths below `dir`, sorted.
    fn below(&self, dir: &Path) -> Vec<&str> {
        let dir = format!("{}/", dir.display());
        let mut paths: Vec<_> = self
            .jobs
            .iter()
            .map(|j| j.path.as_str().strip_prefix(&dir).expect("below dir"))
            .collect();
        paths.sort_unstable();
        paths
    }

    fn statuses(&self) -> Vec<&WalkStatus> {
        self.reports.iter().map(|r| &r.status).collect()
    }
}

async fn collect(mut files: mpsc::Receiver<FileJob>, mut sink: SinkRx) -> Walked {
    let mut w = Walked::default();
    while let Some(job) = files.recv().await {
        w.jobs.push(job);
    }
    while let Some(ev) = sink.recv().await {
        match ev {
            SinkEvent::Walk(r) => w.reports.push(r),
            SinkEvent::Finding(f) => w.findings.push(format!("{} {}", f.file.path, f.rule)),
            SinkEvent::Discovery(d) => panic!("local walker sent {d:?}"),
        }
    }
    w
}

async fn walk(h: Harness, roots: &[&Path]) -> Walked {
    let stats = Arc::clone(&h.env.stats);
    let roots: Vec<_> = roots
        .iter()
        .map(|p| LocalRoot::resolve(p).unwrap())
        .collect();
    let exports: Vec<_> = roots.iter().map(LocalRoot::export).collect();
    let (result, w) = tokio::join!(run_local(h.env, roots), collect(h.files, h.sink));
    let reported: Vec<_> = w.reports.iter().map(|r| r.export.clone()).collect();
    assert_eq!(reported, exports, "one report per root, in order");
    assert_eq!(result.unwrap().exports_received, exports.len() as u64);
    assert_eq!(stats.get(Counter::FilesDiscovered), w.jobs.len() as u64);
    w
}

/// A new directory by its canonical path, as walks report it.
fn temp() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap();
    (tmp, dir)
}

fn put(dir: &Path, files: &[&str]) {
    for f in files {
        let path = dir.join(f);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "12345").unwrap();
    }
}

#[tokio::test]
async fn a_local_tree_is_walked_once_without_following_links_or_touching_special_files() {
    let (_tmp, dir) = temp();
    let (_other, outside) = temp();
    put(&outside, &["secret"]);
    put(&dir, &["a.txt", "sub/deep/new\nline"]);
    fs::create_dir(dir.join("empty")).unwrap();
    symlink(dir.join("a.txt"), dir.join("link")).unwrap();
    symlink(&dir, dir.join("sub/loop")).unwrap();
    symlink(&outside, dir.join("sub/out")).unwrap();
    symlink("nowhere", dir.join("sub/dangling")).unwrap();
    let fifo = std::process::Command::new("mkfifo")
        .arg(dir.join("pipe"))
        .status();
    assert!(fifo.unwrap().success());

    let h = harness(RuleSet::empty(), 64);
    let stats = Arc::clone(&h.env.stats);
    let w = walk(h, &[&dir.join("sub/../.")]).await;
    assert_eq!(
        w.below(&dir),
        [
            "a.txt",
            "link",
            "sub/dangling",
            "sub/deep/new\\x0aline",
            "sub/loop",
            "sub/out"
        ]
    );
    let r = &w.reports[0];
    let counts = WalkCounts {
        dirs: 4,
        files: 6,
        ..WalkCounts::default()
    };
    assert_eq!((&r.status, r.counts), (&WalkStatus::Complete, counts));
    assert_eq!(
        (&*r.host, r.export.as_str()),
        ("local:here", dir.to_str().unwrap())
    );
    assert_eq!(stats.get(Counter::SymlinksSeen), 4);
    assert_eq!(stats.get(Counter::EntriesSkipped), 1);
    for job in &w.jobs {
        let FileHandle::Local(path) = &job.handle else {
            panic!("{job:?}");
        };
        let meta = fs::symlink_metadata(path).unwrap();
        assert_eq!(job.attrs, NfsAttrs::from_metadata(&meta));
        assert_eq!(
            job.attrs.file_type == NfsFileType::Symlink,
            meta.is_symlink()
        );
        assert!(matches!(job.export.kind, ExportKind::Local));
    }
}

#[tokio::test]
async fn a_single_file_is_a_root_reported_under_its_directory() {
    let (_tmp, dir) = temp();
    put(&dir, &["one", "two"]);
    let w = walk(harness(RuleSet::empty(), 64), &[&dir.join("one")]).await;
    assert_eq!(w.below(&dir), ["one"]);
    assert_eq!(w.jobs[0].export.export.as_str(), dir.to_str().unwrap());
    assert_eq!(w.statuses(), [&WalkStatus::Complete]);
}

#[tokio::test]
async fn a_local_walk_stops_exactly_at_its_limits_and_says_so() {
    let (_tmp, dir) = temp();
    put(&dir, &["a", "d/b", "d/e/c"]);
    let all = WalkCounts {
        dirs: 3,
        files: 3,
        ..WalkCounts::default()
    };
    for (what, depth, files, want) in [
        ("exact", 3, 3, (WalkStatus::Complete, all)),
        (
            "depth",
            2,
            3,
            (
                WalkStatus::Partial,
                WalkCounts {
                    dirs: 2,
                    files: 2,
                    depth_truncated: 1,
                    ..all
                },
            ),
        ),
    ] {
        let mut h = harness(RuleSet::empty(), 64);
        h.env.max_depth = depth;
        h.env.max_files = NonZeroU64::new(files).unwrap();
        let w = walk(h, &[&dir]).await;
        let r = &w.reports[0];
        assert_eq!((r.status.clone(), r.counts), want, "{what}");
    }
    let mut h = harness(RuleSet::empty(), 64);
    h.env.max_files = NonZeroU64::new(2).unwrap();
    let w = walk(h, &[&dir]).await;
    let r = &w.reports[0];
    assert_eq!(r.status, WalkStatus::Partial);
    assert_eq!((r.counts.files, r.counts.budget_exhausted), (2, true));
    assert_eq!(w.jobs.len(), 2);
}

#[tokio::test]
async fn local_directories_follow_the_rules_but_a_root_is_never_discarded() {
    let (_tmp, dir) = temp();
    put(
        &dir,
        &[
            ".ssh/config",
            "keep/a",
            "node_modules/b/c",
            "keep/node_modules/d",
        ],
    );
    let h = harness(RuleSet::embedded().unwrap(), 64);
    let stats = Arc::clone(&h.env.stats);
    let modules = dir.join("node_modules");
    let w = walk(h, &[&dir, &modules]).await;
    assert_eq!(w.below(&dir), [".ssh/config", "keep/a", "node_modules/b/c"]);
    assert_eq!(stats.get(Counter::DirsDiscarded), 2);
    let ssh = format!("{} InterestingSshDir", dir.join(".ssh").display());
    assert_eq!(w.findings, [ssh]);

    // A rule for a directory above the root prunes neither the root nor what is below it.
    let rule = format!(
        "[[rules]]\nname = \"Above\"\nscope = \"DirectoryEnumeration\"\n\
         match_location = \"FilePath\"\nmatch_type = \"Regex\"\n\
         patterns = ['^{}(?:/|$)']\naction = \"Discard\"\n",
        regex::escape(dir.parent().unwrap().to_str().unwrap())
    );
    let rules = RuleSet::from_toml("t", &rule).unwrap();
    let w = walk(harness(rules, 64), &[&dir]).await;
    assert_eq!(w.jobs.len(), 4);
}

#[tokio::test]
async fn unreadable_and_missing_directories_are_reported_and_the_rest_is_walked() {
    let (_tmp, dir) = temp();
    put(&dir, &["a", "locked/b", "z/c"]);
    let locked = dir.join("locked");
    let set_mode = |mode| fs::set_permissions(&locked, fs::Permissions::from_mode(mode)).unwrap();
    let roots = [&dir, &locked].map(|p| LocalRoot::resolve(p).unwrap());
    let missing = LocalRoot {
        path: dir.join("missing"),
        is_file: false,
        dev_ino: (0, 0),
    };
    set_mode(0);
    let privileged = fs::read_dir(&locked).is_ok();
    let h = harness(RuleSet::empty(), 64);
    let [top, locked_root] = roots;
    let roots = vec![locked_root, missing, top];
    let (result, w) = tokio::join!(run_local(h.env, roots), collect(h.files, h.sink));
    set_mode(0o755);
    let [denied, gone, partial] = &w.reports[..] else {
        panic!("{:?}", w.reports);
    };
    let WalkStatus::Failed(WalkFailure::ExportFatal(why)) = &gone.status else {
        panic!("{gone:?}");
    };
    assert!(why.contains("No such file"), "{why}");
    if privileged {
        eprintln!("skipping: mode 0 stops nobody here (root)");
        return;
    }
    assert_eq!(result.unwrap().exports_walked, 1);
    assert_eq!(denied.status, WalkStatus::Failed(WalkFailure::Denied));
    assert_eq!(w.below(&dir), ["a", "z/c"]);
    let counts = WalkCounts {
        dirs: 2,
        files: 2,
        dirs_denied: 1,
        ..WalkCounts::default()
    };
    let got = (&partial.status, partial.counts);
    assert_eq!(got, (&WalkStatus::Partial, counts));
}

#[tokio::test]
async fn the_scan_never_reports_its_own_database() {
    let (_tmp, dir) = temp();
    put(&dir, &["niffler.db", "niffler.db-wal", "other.db"]);
    let mut h = harness(RuleSet::empty(), 64);
    h.env.skip = Arc::new(SkipSet::for_database(&dir.join("./niffler.db")));
    put(&dir, &["niffler.db-shm", "niffler.db-journal", "sub/x"]);
    fs::hard_link(dir.join("niffler.db"), dir.join("sub/copy.db")).unwrap();
    let w = walk(h, &[&dir]).await;
    assert_eq!(w.below(&dir), ["other.db", "sub/x"]);
}

/// The walk runs on a blocking thread, which outlives an aborted caller.
#[tokio::test]
async fn a_local_walk_stops_when_cancelled_or_when_nobody_takes_its_files() {
    let (_tmp, dir) = temp();
    put(&dir, &["a", "b", "c", "d", "e", "f"]);
    let roots = || vec![LocalRoot::resolve(&dir).unwrap(); 2];

    let mut h = harness(RuleSet::empty(), 1);
    let cancel = h.env.cancel.clone();
    let task = tokio::spawn(run_local(h.env, roots()));
    h.files.recv().await.unwrap();
    task.abort();
    cancel.cancel();
    let rest = collect(h.files, h.sink);
    let w = tokio::time::timeout(Duration::from_secs(30), rest)
        .await
        .expect("the walk goes on after the cancel");
    assert_eq!(w.statuses(), [&WalkStatus::Cancelled; 2]);
    assert!(w.jobs.len() < 5, "{}", w.jobs.len());
    assert_eq!(w.reports[1].counts, WalkCounts::default());

    let h = harness(RuleSet::empty(), 1);
    drop(h.files);
    let result = run_local(h.env, roots()).await;
    assert!(matches!(result, Err(WalkError::FilesClosed)), "{result:?}");
    let (_, no_files) = mpsc::channel(1);
    let w = collect(no_files, h.sink).await;
    let fatal = WalkStatus::Failed(WalkFailure::ExportFatal("scanner stopped".into()));
    assert_eq!(w.statuses(), [&fatal; 2]);
}
