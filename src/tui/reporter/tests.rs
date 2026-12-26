use super::*;
use crate::config::OperatingMode;
use crate::core::CheckStatus;
use crate::output::SinkReport;
use crate::pipeline::{RunStatus, StatsSnapshot};
use crate::store::ScanKind;
use crate::store::testing::{seed_scan, temp_store};
use crate::tui::tests::{Out, finding, header, logged, misconfig, view, wait_for};

fn options(stdout: &Out, stderr: &Out) -> ReporterOptions {
    ReporterOptions {
        resolution: DisplayResolution {
            display: EffectiveDisplay::Line,
            tee_stdout: false,
            fallback: None,
        },
        header: header(OperatingMode::Scan, &["10.0.0.0/24"], &[]),
        stats: Arc::default(),
        logs: LogRouter::new(),
        shutdown: Shutdown::new(),
        colors: Colors {
            stdout: false,
            stderr: false,
        },
        heartbeat: false,
        replay_max: LevelFilter::WARN,
        linger: true,
        db_path: "niffler.db".into(),
        io: ReporterIo {
            stdout: Box::new(stdout.clone()),
            stderr: Arc::new(Mutex::new(stderr.clone())),
        },
    }
}

fn completed() -> RunReport {
    RunReport {
        status: RunStatus::Completed,
        phase_errors: Vec::new(),
        follow_on_errors: 0,
        stats: StatsSnapshot::default(),
        sink: Some(SinkReport::default()),
        elapsed: Duration::from_secs(3),
        exports_queued: 0,
        exports_walked: None,
        found: None,
    }
}

/// A finding and a misconfiguration to print, and a check that found nothing.
fn observe(reporter: &Reporter) {
    let observer = reporter.observer();
    observer.finding(&finding("h1", "a", Triage::Black));
    observer.misconfig(&misconfig("h2", CheckStatus::Confirmed, ""));
    observer.misconfig(&misconfig("h3", CheckStatus::NotDetected, ""));
}

const LINES: &str =
    "BLACK   h1:/e/a  [Rule]\nRED     h2:/e  [misconfig:no_root_squash confirmed]\n";

#[tokio::test]
async fn without_a_dashboard_findings_go_to_stdout_and_everything_else_to_stderr() {
    for color in [None, Some("stdout"), Some("stderr")] {
        let (out, err) = (Out::new(), Out::new());
        let mut opts = options(&out, &err);
        opts.colors.stdout = color == Some("stdout");
        opts.colors.stderr = color == Some("stderr");
        let stats = Arc::clone(&opts.stats);
        let reporter = Reporter::start(opts);
        observe(&reporter);
        let heartbeat = Heartbeat::spawn(
            stats,
            Arc::clone(&reporter.counters),
            reporter.header.clone(),
            Arc::clone(&reporter.stderr),
            Duration::from_millis(1),
        );
        *lock(&reporter.heartbeat) = Some(heartbeat.unwrap());
        wait_for("progress", || err.text().lines().count() > 1);
        reporter.finish(&completed()).await;

        let (out, err) = (out.text(), err.text());
        assert_eq!(out.contains('\x1b'), color == Some("stdout"), "{out:?}");
        assert_eq!(err.contains('\x1b'), color == Some("stderr"), "{err:?}");
        if color != Some("stdout") {
            assert_eq!(out, LINES);
        }
        let (progress, card) = err.split_once("\u{2713} Scan complete").expect(&err);
        assert!(progress.starts_with("[00:0"), "{err}");
        assert!(!card.contains("\n[00:0"), "progress after the end: {err}");
        assert!(!err.contains("h1:/e/a"), "{err}");
    }

    // Neither stream has to work, and what was not printed is said.
    let (out, err) = (Out::closing_after(0), Out::new());
    let reporter = Reporter::start(options(&out, &err));
    observe(&reporter);
    reporter.finish(&completed()).await;
    assert!(err.text().contains(" 2 not printed"), "{}", err.text());
    let out = Out::new();
    let reporter = Reporter::start(options(&out, &Out::closing_after(0)));
    observe(&reporter);
    reporter.finish(&completed()).await;
    assert_eq!(out.text(), LINES);

    // A scan that fails before its report: main prints the error, there is no card.
    let (out, err) = (Out::new(), Out::new());
    let reporter = Reporter::start(options(&out, &err));
    observe(&reporter);
    drop(reporter);
    assert_eq!((out.text(), err.text()), (LINES.to_owned(), String::new()));
}

/// Stops the clock until the sender is dropped: the database works on threads of its own, and
/// the digest must not give up on a slow machine.
fn freeze() -> mpsc::Sender<()> {
    tokio::time::pause();
    let (tx, rx) = mpsc::channel::<()>();
    drop(tokio::task::spawn_blocking(move || {
        rx.recv_timeout(Duration::from_secs(120))
    }));
    tx
}

/// A reporter whose dashboard feed holds two items and whose dashboard then stopped.
fn after_a_dashboard(opts: ReporterOptions, before: impl FnOnce(&Reporter)) -> Reporter {
    let counters = Arc::new(DisplayCounters::default());
    let (feed, unread) = mpsc::sync_channel(2);
    let sink = Arc::new(ReporterSink {
        counters: Arc::clone(&counters),
        feed: Some(feed),
        feed_alive: Arc::new(AtomicBool::new(true)),
        line: OnceLock::new(),
    });
    let fallback = Fallback {
        counters: Arc::clone(&counters),
        sink: Arc::clone(&sink),
        stdout: Arc::new(Mutex::new(Some(opts.io.stdout))),
        line: Arc::default(),
        heartbeat: Arc::default(),
        stats: opts.stats,
        header: opts.header.clone(),
        color: opts.colors.stdout,
        stderr: Arc::clone(&opts.io.stderr),
    };
    let reporter = Reporter {
        counters,
        sink,
        tui: None,
        line: Arc::clone(&fallback.line),
        heartbeat: Arc::clone(&fallback.heartbeat),
        logs: opts.logs,
        replay_max: opts.replay_max,
        shutdown: opts.shutdown,
        header: opts.header,
        db_path: opts.db_path,
        linger: opts.linger,
        colors: opts.colors,
        stderr: opts.io.stderr,
        captured: true,
    };
    before(&reporter);
    assert_eq!(unread.try_iter().count(), 2);
    drop(unread);
    reporter.sink.feed_alive.store(false, Ordering::Release);
    fallback.without_dashboard(true);
    assert!(lock(&reporter.heartbeat).is_some(), "progress goes on");
    fallback.without_dashboard(true);
    reporter
}

#[tokio::test]
async fn when_the_dashboard_stops_early_the_rest_prints_as_lines_and_what_it_hid_is_replayed() {
    let (dir, store) = temp_store().await;
    let old = [finding("old", "x", Triage::Black)];
    seed_scan(&store, ScanKind::Scan, &old).await.unwrap();
    let mut found: Vec<Finding> = (0..12)
        .map(|i| finding("h", &format!("g{i:02}"), Triage::Green))
        .collect();
    found.insert(3, finding("h", "worst", Triage::Black));
    found.insert(7, finding("h", "bad", Triage::Red));
    let scan = seed_scan(&store, ScanKind::Scan, &found).await.unwrap();
    store.close().await;

    let (out, err) = (Out::new(), Out::new());
    let mut opts = options(&out, &err);
    opts.db_path = dir.path().join("t.db");
    opts.header.scan_id = scan.id;
    opts.logs = logged(|| {
        tracing::error!("disk almost full");
        (0..39).for_each(|i| tracing::warn!("slow host {i:02}"));
        tracing::info!("not worth repeating");
    });
    let db = opts.db_path.clone();
    let reporter = after_a_dashboard(opts, |r| {
        let show = r.observer();
        (0..5).for_each(|i| show.finding(&finding("h", &format!("live{i}"), Triage::Red)));
    });
    observe(&reporter);
    let t = reporter.tally();
    assert_eq!((t.findings.total(), t.misconfigs.total()), (6, 1));
    assert_eq!(
        t.not_shown_live, 3,
        "only what the running dashboard missed"
    );
    let clock = freeze();
    reporter.finish(&completed()).await;
    drop(clock);
    tokio::time::resume();
    assert_eq!(out.text(), LINES, "from then on, each once");

    let err = err.text();
    let mut parts = err.split("\n\n");
    let replay: Vec<&str> = parts.next().unwrap().lines().collect();
    assert!(replay[0].contains("(39 warnings, 1 error)"), "{err}");
    assert_eq!(replay[1], "  ERROR disk almost full");
    assert_eq!(replay[10], "  WARN  slow host 08");
    assert!(replay[11].contains(" 10 more not shown "), "{err}");
    assert_eq!(replay[12], "  WARN  slow host 19");
    assert_eq!(replay.last(), Some(&"  WARN  slow host 38"));
    assert_eq!(replay.len(), 32, "{err}");

    let digest: Vec<&str> = parts.next().unwrap().lines().collect();
    let title = format!(
        "(10 of 14) \u{2014} all: niffler serve --db {}",
        db.display()
    );
    assert!(digest[0].ends_with(&title), "{err}");
    let names = digest[1..].iter().map(|l| l.split("/e/").nth(1).unwrap());
    let names: Vec<&str> = names.map(|n| n.split(' ').next().unwrap()).collect();
    let newest = ["g11", "g10", "g09", "g08", "g07", "g06", "g05", "g04"];
    assert_eq!(names[..2], ["worst", "bad"]);
    assert_eq!(names[2..], newest);
    let card = parts.next().unwrap();
    assert!(
        card.starts_with("\u{26a0} Scan finished with 1 error"),
        "{err}"
    );

    // Without a database, what the feed still held; and only the levels the console shows.
    let live = vec![view(&finding("h", "live", Triage::Red))];
    for (db, saved) in [(db, false), (dir.path().join("gone.db"), true)] {
        let mut opts = options(&Out::new(), &Out::new());
        opts.db_path = db;
        let reporter = Reporter::start(opts);
        let digest = reporter.digest(saved, live.clone()).await;
        assert!(
            digest.contains("live (1 of 0)\n  RED     h:/e/live"),
            "{digest}"
        );
        assert!(!digest.contains("serve"), "{digest}");
        assert_eq!(reporter.digest(saved, Vec::new()).await, "");
    }
    for (level, warnings) in [(LevelFilter::ERROR, false), (LevelFilter::WARN, true)] {
        let err = Out::new();
        let mut opts = options(&Out::new(), &err);
        opts.replay_max = level;
        opts.logs = logged(|| {
            tracing::error!("e");
            tracing::warn!("w");
        });
        let mut reporter = Reporter::start(opts);
        reporter.captured = true;
        drop(reporter);
        let err = err.text();
        assert!(
            err.contains("\n  ERROR e\n"),
            "replayed without a card: {err}"
        );
        assert_eq!(err.contains("\n  WARN  w\n"), warnings, "{err}");
    }
}
