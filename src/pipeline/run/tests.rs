use std::future::poll_fn;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::mpsc;
use std::task::Poll;

use tokio::time::sleep;

use super::*;
use crate::config::{OperatingMode, OutputConfig, ScopeConfig};
use crate::core::{ServerPath, Triage};
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta};
use crate::nfs::{NfsError, NfsVersion};
use crate::output::NullObserver;
use crate::pipeline::{prepare, prepare_until, scan_exit_code};
use crate::scanner::ScannerError;
use crate::store::testing::raw;
use crate::store::{ScanRecord, ScanStatus, StoreError};
use crate::walker::WalkError;

const HOST: &str = "192.0.2.1";
const DEAD: &str = "192.0.2.2";
const SECRET: &[u8] = b"DB_PASSWORD=MyS3cur3P@ss\n";
const F: Meta = Meta::file(0o644);

/// Stops the paused clock from moving by itself: the database works on threads of its own, and
/// waiting for them must not look like time passing. Holds until the sender is dropped, or for
/// two minutes, so a test that waits for a timer fails instead of hanging.
fn freeze() -> mpsc::Sender<()> {
    tokio::time::pause();
    let (tx, rx) = mpsc::channel::<()>();
    drop(tokio::task::spawn_blocking(move || {
        rx.recv_timeout(Duration::from_secs(120))
    }));
    tx
}

/// Runs everything else until `done`, without letting the clock move.
async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(
            std::time::Instant::now() < deadline,
            "never happened: {what}"
        );
        tokio::task::yield_now().await;
    }
}

struct Scan {
    work: tempfile::TempDir,
    fake: FakeServer,
    cfg: NifflerConfig,
}

impl Scan {
    fn new() -> Self {
        let (work, fake) = (tempfile::tempdir().unwrap(), FakeServer::new());
        for export in ["/a", "/b"] {
            fake.host(HOST).export(export).file("/app/.env", SECRET, F);
        }
        let mut cfg = NifflerConfig {
            mode: OperatingMode::Scan,
            scope: ScopeConfig {
                targets: vec![HOST.into()],
                ..ScopeConfig::default()
            },
            output: OutputConfig {
                db_path: work.path().join("niffler.db"),
                ..OutputConfig::default()
            },
            ..NifflerConfig::default()
        };
        cfg.walker.retry_delay_ms = 0;
        cfg.scanner.retry_delay_ms = 0;
        Self { work, fake, cfg }
    }

    fn fault(&self, op: FaultOp, action: FaultAction) {
        self.fake.fault(Fault::on(op).action(action));
    }

    fn calls(&self, host: &str, op: FaultOp) -> u64 {
        let ops = self.fake.host_stats(host).ops;
        ops.get(&op).copied().unwrap_or(0)
    }

    /// Ready to walk `exports` without looking for them first.
    async fn prepare(&self, exports: &[(&str, &str)]) -> Prepared {
        let found = exports
            .iter()
            .map(|(h, e)| ExportMsg::new(h, ServerPath::from_raw_str(e), NfsVersion::V3));
        self.discovering().await.with_discovered(found.collect())
    }

    async fn discovering(&self) -> Prepared {
        let p = prepare(self.cfg.clone()).await.expect("prepare");
        p.with_connectors(self.fake.factory())
    }

    async fn record(&self) -> ScanRecord {
        let store = Store::open_ro(&self.cfg.output.db_path).await.unwrap();
        store.latest_scan().await.unwrap().unwrap()
    }
}

async fn finished(p: Prepared) -> RunReport {
    run(p, CancellationToken::new(), Arc::new(NullObserver)).await
}

#[tokio::test]
async fn a_stop_while_the_scan_is_being_recorded_still_records_its_end() {
    // The row can also appear between the look at the database and the poll; then try again.
    for _ in 0..50 {
        let s = Scan::new();
        // Not to create the file before the scan does.
        const READ_ONLY: rusqlite::OpenFlags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
        let recorded = || {
            rusqlite::Connection::open_with_flags(&s.cfg.output.db_path, READ_ONLY)
                .and_then(|c| c.query_row("SELECT count(*) FROM scans", [], |r| r.get(0)))
                .is_ok_and(|n: i64| n == 1)
        };
        let stop = CancellationToken::new();
        let mut preparing = pin!(prepare_until(s.cfg.clone(), &stop));
        // The row is there before the task that waits for it is woken.
        let prepared = poll_fn(|cx| {
            if recorded() {
                stop.cancel();
            }
            preparing.as_mut().poll(cx)
        });
        let prepared = prepared.await.unwrap();
        if !stop.is_cancelled() {
            continue;
        }
        let p = prepared.expect("a recorded scan is not abandoned");
        let report = run(p, stop.clone(), Arc::new(NullObserver)).await;
        assert_eq!(report.status, RunStatus::Interrupted);
        assert_eq!(s.record().await.status, ScanStatus::Interrupted);
        return;
    }
    panic!("the scan was never stopped in time");
}

#[tokio::test]
async fn a_cancelled_scan_ends_at_once_and_is_recorded_as_interrupted() {
    let _frozen = freeze();
    for (what, op) in [
        ("discovering", FaultOp::ExportList),
        ("connecting", FaultOp::Connect),
        ("listing", FaultOp::ReadDir),
        ("reading", FaultOp::Read),
    ] {
        let s = Scan::new();
        s.fault(op, FaultAction::Hang);
        let p = match op {
            FaultOp::ExportList => s.discovering().await,
            _ => s.prepare(&[(HOST, "/a"), (HOST, "/b")]).await,
        };
        let cancel = CancellationToken::new();
        let start = Instant::now();
        let scan = tokio::spawn(run(p, cancel.clone(), Arc::new(NullObserver)));
        until(what, || s.calls(HOST, op) > 0).await;
        assert!(!scan.is_finished(), "{what}");
        cancel.cancel();
        // The server lets go of a hung call only after its caller gave up on it.
        until(what, || s.fake.stats().in_flight == 0).await;
        s.fake.release_hangs();
        let report = scan.await.unwrap();
        assert_eq!(
            start.elapsed(),
            Duration::ZERO,
            "{what}: waited for a timer"
        );
        assert_eq!(report.status, RunStatus::Interrupted, "{what}");
        assert_eq!(report.status.exit_code(), 130, "{what}");
        assert!(report.phase_errors.is_empty(), "{what}: {report:?}");
        assert!(report.sink.is_some(), "{what}: results so far are saved");
        assert_eq!(s.fake.stats().ops_after_cancel, 0, "{what}");
        let record = s.record().await;
        assert_eq!(record.status, ScanStatus::Interrupted, "{what}");
        assert_eq!(record.finding_count, report.stats.sink.written, "{what}");
        assert_eq!(record.totals, report.stats.scan_totals(), "{what}");
    }
}

#[tokio::test]
async fn a_dropped_run_stops_scanning_and_probing() {
    let frozen = freeze();
    let mut s = Scan::new();
    s.cfg.health.min_samples = 1;
    s.fault(FaultOp::Read, FaultAction::Hang);
    let down = FaultAction::Error(NfsError::ConnectionLost("down".into()));
    s.fake.host(DEAD).export("/d");
    s.fake
        .fault(Fault::on(FaultOp::Connect).host(DEAD).action(down));
    let p = s.prepare(&[(HOST, "/a"), (HOST, "/b"), (DEAD, "/d")]).await;
    let scan = tokio::spawn(finished(p));
    until("a read and a failed connect", || {
        s.calls(HOST, FaultOp::Read) > 0 && s.calls(DEAD, FaultOp::Connect) > 0
    })
    .await;
    scan.abort();
    assert!(scan.await.unwrap_err().is_cancelled());
    s.fake.release_hangs();
    let ops = s.fake.stats().ops;
    drop(frozen);
    sleep(Duration::from_secs(24 * 3600)).await;
    assert_eq!(s.fake.stats().ops, ops, "still at work after the drop");
    assert_eq!(
        (s.fake.stats().live, s.fake.stats().ops_after_cancel),
        (0, 0)
    );
}

#[tokio::test]
async fn the_status_tells_how_much_could_be_scanned() {
    let _frozen = freeze();
    let unreachable = RunStatus::Failed(FailReason::NothingReachable { exports: 2 });
    for (what, mode, refused, status, walked, failed) in [
        (
            "all",
            OperatingMode::Scan,
            &[][..],
            RunStatus::Completed,
            Some(2),
            0,
        ),
        (
            "half",
            OperatingMode::Scan,
            &["/a"],
            RunStatus::Completed,
            Some(1),
            1,
        ),
        (
            "none",
            OperatingMode::Scan,
            &["/a", "/b"],
            unreachable,
            Some(0),
            2,
        ),
        (
            "recon",
            OperatingMode::Recon,
            &["/a", "/b"],
            RunStatus::Completed,
            None,
            0,
        ),
    ] {
        let mut s = Scan::new();
        s.cfg.mode = mode;
        for export in refused {
            let no = FaultAction::Error(NfsError::MountRefused("access denied".into()));
            s.fake
                .fault(Fault::on(FaultOp::Connect).export(export).action(no));
        }
        let p = s.prepare(&[(HOST, "/a"), (HOST, "/b")]).await;
        let report = finished(p).await;
        assert_eq!(report.status, status, "{what}");
        assert_eq!(
            (report.exports_queued, report.exports_walked),
            (2, walked),
            "{what}"
        );
        assert_eq!(report.stats.exports_failed, failed, "{what}");
        assert!(report.phase_errors.is_empty(), "{what}");
        let record = s.record().await;
        let error = (what == "none").then_some("none of the 2 queued exports could be walked");
        assert_eq!(record.error.as_deref(), error, "{what}");
        if walked.is_none() {
            assert_eq!(s.fake.stats().connects, 0, "{what}: nothing to walk");
        }
    }

    let mut s = Scan::new();
    std::fs::write(s.work.path().join("notes.txt"), b"nothing here\n").unwrap();
    s.cfg.scope.targets.clear();
    s.cfg.scope.local_paths = vec![s.work.path().to_owned()];
    let report = finished(s.discovering().await).await;
    assert_eq!(
        (report.status, report.exports_walked),
        (RunStatus::Completed, None)
    );
    assert!(report.stats.files_discovered > 0 && report.stats.files_accounted());
    assert_eq!(
        s.fake.stats().ops,
        [].into(),
        "a local scan uses no network"
    );
}

#[tokio::test]
async fn a_finished_scan_accounts_for_every_file_and_finding() {
    let _frozen = freeze();
    let mut s = Scan::new();
    s.cfg.output.fail_on = Some(Triage::Green);
    // An earlier scan in the same database, whose findings are not this scan's.
    let old = s.fake.host("192.0.2.3").export("/old");
    old.file("/.env", SECRET, F);
    let earlier = finished(s.prepare(&[("192.0.2.3", "/old")]).await).await;
    assert!(earlier.stats.sink.written > 0);
    let e = s.fake.host(HOST).export("/srv");
    e.file("/photo.jpg", b"\xff\xd8\xff\xe0 jpeg", F)
        .file("/app/.env", SECRET, F)
        .file("/app/notes.txt", b"nothing here\n", F)
        .file("/app/denied.env", SECRET, F)
        .file("/app/gone.env", SECRET, F)
        .symlink("/app/link.env", b"/srv/app/.env", Meta::file(0o777));
    for (path, error) in [
        ("/app/denied.env", NfsError::PermissionDenied),
        ("/app/gone.env", NfsError::StaleHandle),
    ] {
        let fault = Fault::on(FaultOp::Read).path(path);
        s.fake.fault(fault.action(FaultAction::Error(error)));
    }
    let report = finished(s.prepare(&[(HOST, "/srv")]).await).await;
    let st = &report.stats;
    assert_eq!(st.files_discovered, 6, "{st:?}");
    let ends = [
        st.files_discarded,
        st.files_name_only,
        st.files_content_scanned,
        st.files_denied,
        st.files_vanished,
    ];
    assert_eq!(ends, [1, 1, 2, 1, 1], "{st:?}");
    assert!(st.files_accounted(), "{st:?}");

    let record = s.record().await;
    assert_eq!(record.status, ScanStatus::Completed);
    assert_eq!(record.totals, st.scan_totals());
    assert_eq!(record.stats, st.to_json());
    assert!(st.sink.written > 0);
    assert_eq!(st.sink.written + st.sink.repeats, st.findings_emitted);
    assert_eq!(record.finding_count, st.sink.written);
    let found = report.found.expect("--fail-on counts findings");
    assert_eq!(
        crate::pipeline::at_or_above(&found, Triage::Green),
        st.sink.written
    );
    let code = scan_exit_code(&report.status, s.cfg.output.fail_on, Some(&found));
    assert_eq!(code, 3);
}

#[tokio::test]
async fn a_named_export_and_its_host_file_each_finding_once() {
    let _frozen = freeze();
    let mut s = Scan::new();
    s.cfg.scope.targets.push(format!("{HOST}:/a"));
    let root = s.fake.host(HOST).export("/");
    root.unlisted()
        .file("/a/app/.env", SECRET, F)
        .file("/c/.env", SECRET, F);
    let e = NfsError::Transient("busy".into());
    s.fault(FaultOp::ExportList, FaultAction::Error(e));
    finished(s.discovering().await).await;
    let store = Store::open_ro(&s.cfg.output.db_path).await.unwrap();
    let mut rows: Vec<(String, String, String)> = raw(&store)
        .prepare("SELECT export, path, rule FROM findings")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    rows.sort();
    for (export, path, _) in &rows {
        let named = path.starts_with("/a/");
        assert_eq!(export, if named { "/a" } else { "/" }, "{rows:?}");
    }
    let places: std::collections::BTreeSet<_> = rows.iter().map(|r| (&r.1, &r.2)).collect();
    assert_eq!(places.len(), rows.len(), "{rows:?}");
    for path in ["/a/app/.env", "/c/.env"] {
        assert!(rows.iter().any(|r| r.1 == path), "{path}: {rows:?}");
    }
}

#[tokio::test]
async fn a_run_whose_results_are_not_saved_fails() {
    let _frozen = freeze();
    let s = Scan::new();
    let p = s.prepare(&[(HOST, "/a"), (HOST, "/b")]).await;
    raw(&p.store)
        .execute_batch(
            "CREATE TRIGGER no_findings BEFORE INSERT ON findings \
             BEGIN SELECT RAISE(ABORT, 'disk on fire'); END;",
        )
        .unwrap();
    let report = finished(p).await;
    assert_eq!(report.status, RunStatus::Failed(FailReason::Phases));
    assert_eq!(report.phase_errors.len(), 1, "{:?}", report.phase_errors);
    assert_eq!(report.phase_errors[0].phase, Phase::Output);
    assert!(report.sink.is_none());
    assert_eq!(report.stats.sink.written, 0);
    let record = s.record().await;
    assert_eq!(record.status, ScanStatus::Failed);
    let why = record.error.unwrap();
    assert!(why.contains("disk on fire"), "{why}");

    // The sink never finished: after a cancel that is no surprise, otherwise it is a failure.
    for (interrupted, status, recorded, error) in [
        (true, RunStatus::Interrupted, ScanStatus::Interrupted, None),
        (
            false,
            RunStatus::Failed(FailReason::Phases),
            ScanStatus::Failed,
            Some(
                "output phase failed: output did not finish saving in time; \
                 3 findings were not saved",
            ),
        ),
    ] {
        let s = Scan::new();
        let p = s.prepare(&[]).await;
        p.stats.sink.add_dropped(3);
        let sup = Supervised {
            stalled: true,
            ..Supervised::default()
        };
        let end = finish(
            p.sink,
            &p.store,
            &p.config,
            &p.stats,
            interrupted,
            true,
            sup,
        );
        let report = end.await;
        assert_eq!(report.status, status);
        assert_eq!(report.phase_errors.len(), usize::from(!interrupted));
        let record = s.record().await;
        assert_eq!((record.status, record.error.as_deref()), (recorded, error));
        assert_eq!(record.totals.findings_dropped, 3);
    }
}

type Ended = Result<SinkReport, OutputError>;

fn drain(task: impl Future<Output = Ended> + Send + 'static) -> AbortOnDropHandle<Ended> {
    AbortOnDropHandle::new(tokio::spawn(task))
}

async fn after<T>(seconds: u64, value: T) -> T {
    sleep(Duration::from_secs(seconds)).await;
    value
}

/// Ends with an error `after` some seconds, or fine once cancelled.
async fn worker(token: CancellationToken, after: Option<(u64, PhaseError)>) -> PhaseResult {
    match after {
        Some((seconds, e)) => {
            sleep(Duration::from_secs(seconds)).await;
            Err(e)
        }
        None => {
            token.cancelled().await;
            Ok(PhaseOk::Done)
        }
    }
}

async fn supervised(
    what: &str,
    phases: Phases,
    sink: AbortOnDropHandle<Ended>,
    token: &CancellationToken,
    stop: &CancellationToken,
) -> Supervised {
    let run = supervise(phases, sink, token, stop, Grace::default());
    let ended = tokio::time::timeout(Duration::from_secs(3600), run).await;
    ended.unwrap_or_else(|_| panic!("{what}: never ended"))
}

#[tokio::test(start_paused = true)]
async fn the_first_failure_stops_the_other_phases_and_is_the_only_one_reported() {
    let full = || OutputError::Persist {
        path: "/x.db".into(),
        source: StoreError::Busy(rusqlite::Error::InvalidQuery),
        lost: 1,
    };
    let (walk, scan) = (
        || PhaseError::from(WalkError::SinkClosed),
        || PhaseError::from(ScannerError::SinkClosed),
    );
    let own = || PhaseError::Panicked {
        message: "own".into(),
    };
    /// What; walker's and scanner's end; the sink's; the phase reported; errors that followed.
    type Case = (
        &'static str,
        [Option<(u64, PhaseError)>; 2],
        Option<u64>,
        Phase,
        usize,
    );
    let cases: [Case; 4] = [
        (
            "one phase",
            [None, Some((1, own()))],
            None,
            Phase::Scanner,
            0,
        ),
        (
            "then another",
            [Some((1, own())), Some((2, own()))],
            None,
            Phase::Walker,
            1,
        ),
        (
            "sink, then its users",
            [Some((2, walk())), Some((3, scan()))],
            Some(1),
            Phase::Output,
            2,
        ),
        (
            "users notice first",
            [Some((1, walk())), Some((3, scan()))],
            Some(2),
            Phase::Output,
            2,
        ),
    ];
    for (what, [walker, scanner], sink_fails, phase, follow_on) in cases {
        let (token, stop) = (CancellationToken::new(), CancellationToken::new());
        let mut phases = Phases::default();
        phases.spawn(Phase::Walker, worker(token.clone(), walker));
        phases.spawn(Phase::Scanner, worker(token.clone(), scanner));
        let sink = match sink_fails {
            Some(at) => drain(after(at, Err(full()))),
            None => drain(after(4, Ok(SinkReport::default()))),
        };
        let out = supervised(what, phases, sink, &token, &stop).await;
        assert_eq!(out.failures.len(), 1, "{what}: {:?}", out.failures);
        assert_eq!(out.failures[0].phase, phase, "{what}");
        assert_eq!(out.follow_on, follow_on, "{what}");
        assert!(token.is_cancelled(), "{what}");
        assert_eq!(out.sink.is_some(), sink_fails.is_none(), "{what}: drained");
        assert!(!out.stalled && !out.aborted, "{what}");
    }

    let (token, stop) = (CancellationToken::new(), CancellationToken::new());
    let mut phases = Phases::default();
    phases.spawn(Phase::Walker, worker(token.clone(), None));
    phases.spawn(
        Phase::Scanner,
        std::future::poll_fn(|_| -> Poll<PhaseResult> { panic!("boom") }),
    );
    let sink = drain(after(4, Ok(SinkReport::default())));
    let out = supervised("a panic", phases, sink, &token, &stop).await;
    let failures: Vec<_> = out.failures.iter().map(ToString::to_string).collect();
    assert_eq!(failures, ["scanner phase failed: panicked: boom"]);
    assert!(out.sink.is_some(), "what was found is still saved");
}

#[tokio::test(start_paused = true)]
async fn what_does_not_stop_in_time_is_aborted() {
    let never = std::future::pending::<Ended>;
    let gone = Arc::new(Mutex::new(()));
    for (what, phase_hangs, sink_stops, took, aborted, stalled, saved) in [
        ("a phase", true, None, 5, true, false, true),
        ("a slow sink", false, Some(true), 10, false, true, true),
        ("a hung sink", false, Some(false), 15, false, true, false),
    ] {
        let (token, stop) = (CancellationToken::new(), CancellationToken::new());
        let mut phases = Phases::default();
        phases.spawn(Phase::Walker, async move {
            if phase_hangs {
                std::future::pending::<()>().await;
            }
            Ok(PhaseOk::Done)
        });
        let (stopped, held) = (stop.clone(), Arc::clone(&gone));
        let sink = drain(async move {
            let _held = held;
            match sink_stops {
                None => {}
                Some(true) => stopped.cancelled().await,
                Some(false) => return never().await,
            }
            Ok(SinkReport::default())
        });
        token.cancel();
        let start = Instant::now();
        let out = supervised(what, phases, sink, &token, &stop).await;
        assert_eq!(start.elapsed(), Duration::from_secs(took), "{what}");
        assert_eq!((out.aborted, out.stalled), (aborted, stalled), "{what}");
        assert_eq!(out.sink.is_some(), saved, "{what}");
        assert!(out.failures.is_empty(), "{what}: {:?}", out.failures);
        assert_eq!(
            Arc::strong_count(&gone),
            1,
            "{what}: the sink is gone for good"
        );
    }
}
