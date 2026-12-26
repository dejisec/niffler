use std::path::Path;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, channel as std_channel};
use std::time::Instant;

use super::*;
use crate::core::fs::OwnerPolicy;
use crate::core::{CheckStatus, MisconfigKind, ServerPath, WalkCounts, WalkStatus};
use crate::store::testing::{self, StoreTuning, raw, temp_store};
use crate::store::{OpenMode, ScanKind, ScanStatus, Scope};

fn finding(name: &str, triage: Triage) -> Finding {
    testing::finding("h", "/e", name, "r", triage)
}

fn many(n: usize) -> impl Iterator<Item = SinkEvent> {
    (0..n).map(|i| finding(&format!("f{i}"), Triage::Red).into())
}

fn misconfig(kind: MisconfigKind, status: CheckStatus) -> SinkEvent {
    DiscoveryEvent::Misconfig(MisconfigRecord {
        host: "h".into(),
        export: ServerPath::from_raw_str("/e"),
        kind,
        status,
        evidence: String::new(),
    })
    .into()
}

fn walk() -> ExportWalkReport {
    ExportWalkReport {
        host: "h".into(),
        export: ServerPath::from_raw_str("/e"),
        status: WalkStatus::Cancelled,
        counts: WalkCounts::default(),
    }
}

#[derive(Default)]
struct Seen(Mutex<Vec<String>>);

impl Seen {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

impl FindingObserver for Seen {
    fn finding(&self, f: &Finding) {
        self.0.lock().unwrap().push(f.file.relative().to_owned());
    }

    fn misconfig(&self, m: &MisconfigRecord) {
        self.0.lock().unwrap().push(m.kind.as_str().to_owned());
    }
}

async fn begin(store: &Store, min: Triage) -> Sink {
    let start = ScanStart {
        kind: ScanKind::Scan,
        targets: vec!["t".into()],
        settings: serde_json::json!({}),
    };
    Sink::begin(store, start, min).await.unwrap()
}

async fn send_all(tx: &SinkTx, events: impl IntoIterator<Item = SinkEvent>) {
    let cancel = CancellationToken::new();
    for ev in events {
        tx.send(ev, &cancel).await.unwrap();
    }
}

async fn drain(
    sink: &Sink,
    events: Vec<SinkEvent>,
    observer: Arc<dyn FindingObserver>,
) -> Result<SinkReport, OutputError> {
    let (tx, rx) = sink.channel(events.len());
    send_all(&tx, events).await;
    drop(tx);
    let stop = CancellationToken::new();
    sink.clone().drain(rx, observer, stop).await
}

async fn finish(sink: Sink, outcome: ScanOutcome) -> Result<ScanRecord, OutputError> {
    let (totals, stats) = (ScanTotals::default(), serde_json::json!({}));
    sink.finish(outcome, totals, stats).await
}

fn stored(store: &Store) -> u64 {
    raw(store)
        .query_row("SELECT count(*) FROM findings", [], |r| r.get(0))
        .unwrap()
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn every_finding_is_counted_as_written_repeated_or_filtered() {
    let (_dir, store) = temp_store().await;
    let first = begin(&store, Triage::Green).await;
    let a = || finding("a", Triage::Red).into();
    let report = drain(&first, vec![a()], Arc::new(NullObserver)).await;
    assert_eq!(report.unwrap().counts.written, 1);

    let sink = begin(&store, Triage::Red).await;
    let seen = Arc::new(Seen::default());
    let events = vec![
        misconfig(MisconfigKind::InsecurePort, CheckStatus::Confirmed),
        misconfig(MisconfigKind::NoRootSquash, CheckStatus::Confirmed),
        misconfig(MisconfigKind::SubtreeEscape, CheckStatus::Inconclusive),
        walk().into(),
        finding("low", Triage::Yellow).into(),
        a(),
        finding("b", Triage::Black).into(),
        finding("b", Triage::Black).into(),
        finding("lower", Triage::Green).into(),
    ];
    let report = drain(&sink, events, seen.clone()).await.unwrap();
    let want = SinkReport {
        counts: SinkCountsSnapshot {
            written: 2,
            repeats: 1,
            filtered: 2,
            dropped: 0,
            misconfigs: 1,
            observer_dropped: 0,
        },
        discovery_events: 3,
        walk_reports: 1,
        stopped_early: false,
    };
    assert_eq!(report, want);
    // `a` is new to this scan; the yellow misconfiguration is below the minimum.
    assert_eq!(seen.take(), ["a", "b", "no_root_squash"]);
    assert_eq!(stored(&store), 2, "one row per finding");
    let scope = Scope::Scan(sink.scan_id());
    let checks = store.misconfigs(scope, None).await.unwrap();
    assert_eq!(checks.len(), 3, "every check is stored");
    let record = finish(sink, ScanOutcome::Completed).await.unwrap();
    assert_eq!((record.finding_count, record.new_finding_count), (2, 1));

    // More than one batch, from a producer that has to wait for the sink.
    let sink = begin(&store, Triage::Green).await;
    let (tx, rx) = sink.channel(64);
    let n = 2 * WRITE_BATCH + 200;
    let producer = tokio::spawn(async move { send_all(&tx, many(n)).await });
    let stop = CancellationToken::new();
    let report = sink.clone().drain(rx, seen.clone(), stop).await.unwrap();
    producer.await.unwrap();
    assert_eq!(report.counts.written, n as u64);
    let names: Vec<_> = (0..n).map(|i| format!("f{i}")).collect();
    assert_eq!(seen.take(), names, "shown in order");
    assert_eq!(stored(&store), n as u64 + 2);
}

#[tokio::test]
async fn what_was_sent_before_a_cancel_is_kept_and_the_rest_is_counted() {
    let (_dir, store) = temp_store().await;
    let sink = begin(&store, Triage::Green).await;
    let (tx, rx) = sink.channel(10);
    let cancel = CancellationToken::new();
    let red = |name| finding(name, Triage::Red);
    let check = || misconfig(MisconfigKind::InsecurePort, CheckStatus::Confirmed);
    tx.send(red("before"), &cancel).await.unwrap();
    cancel.cancel();
    let refused = Err(SendError::Cancelled);
    assert_eq!(tx.send(red("after"), &cancel).await, refused);
    assert_eq!(tx.send(check(), &cancel).await, refused);
    // How far the walk came is still recorded.
    tx.report(walk()).await.unwrap();
    let blocking = tokio::task::spawn_blocking(move || tx.blocking_report(walk()));
    blocking.await.unwrap().unwrap();
    let stop = CancellationToken::new();
    let drained = sink.clone().drain(rx, Arc::new(NullObserver), stop).await;
    let report = drained.unwrap();
    assert_eq!((report.counts.written, report.counts.dropped), (1, 1));
    assert_eq!((report.discovery_events, report.walk_reports), (0, 2));

    let (tx, rx) = sink.channel(10);
    drop(rx);
    let cancel = CancellationToken::new();
    let closed = Err(SendError::Closed);
    assert_eq!(tx.send(red("closed"), &cancel).await, closed);
    assert_eq!(tx.send(check(), &cancel).await, closed);
    assert_eq!(tx.report(walk()).await, closed);
    assert_eq!(sink.counters().snapshot().dropped, 2);
}

#[tokio::test]
async fn a_batch_being_written_is_saved_however_the_sink_ends() {
    for aborted in [false, true] {
        let what = if aborted { "aborted" } else { "stopped" };
        let (_dir, store) = temp_store().await;
        let sink = begin(&store, Triage::Yellow).await;
        let (tx, rx) = sink.channel(1000);
        send_all(&tx, many(WRITE_BATCH + 300)).await;
        send_all(&tx, [finding("low", Triage::Green).into()]).await;
        let lock = raw(&store);
        lock.execute_batch("BEGIN IMMEDIATE").unwrap();
        let stop = CancellationToken::new();
        let observer = Arc::new(NullObserver);
        let drain = tokio::spawn(sink.clone().drain(rx, observer, stop.clone()));
        until("a batch is taken", || tx.tx.capacity() == 1000 - 301).await;
        if aborted {
            drain.abort();
            assert!(drain.await.unwrap_err().is_cancelled());
            lock.execute_batch("COMMIT").unwrap();
        } else {
            stop.cancel();
            lock.execute_batch("COMMIT").unwrap();
            let report = drain.await.unwrap().unwrap();
            assert!(report.stopped_early);
            assert_eq!(report.counts.written, WRITE_BATCH as u64);
        }
        let counts = sink.counters().snapshot();
        assert_eq!((counts.dropped, counts.filtered), (300, 1), "{what}");
        let late = finding("late", Triage::Red);
        let sent = tx.send(late, &CancellationToken::new()).await;
        assert_eq!(sent, Err(SendError::Closed), "{what}");
        let record = finish(sink, ScanOutcome::Interrupted).await.unwrap();
        assert_eq!(record.finding_count, WRITE_BATCH as u64, "{what}");
        assert_eq!(stored(&store), WRITE_BATCH as u64, "{what}");
    }
}

/// A store that reports a locked database at once instead of waiting for it.
async fn impatient(db: &Path) -> Store {
    let tuning = StoreTuning {
        writer_busy: Duration::ZERO,
        reader_busy: Duration::ZERO,
    };
    Store::open_tuned(db, OpenMode::ReadWrite, OwnerPolicy::current(), tuning)
        .await
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_locked_database_is_waited_for_but_not_forever() {
    let dir = tempfile::tempdir().unwrap();
    let store = impatient(&dir.path().join("t.db")).await;
    let sink = begin(&store, Triage::Green).await;
    let lock = raw(&store);
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (tx, rx) = sink.channel(64);
    let sender = tx.clone();
    let producer = tokio::spawn(async move { send_all(&sender, many(1200)).await });
    let release = async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(tx.tx.capacity(), 0, "producers wait");
        lock.execute_batch("COMMIT").unwrap();
        lock
    };
    let stop = CancellationToken::new();
    let drain = sink.clone().drain(rx, Arc::new(NullObserver), stop);
    let (report, lock) = tokio::join!(drain, release);
    producer.await.unwrap();
    let counts = report.unwrap().counts;
    assert_eq!((counts.written, counts.dropped), (1200, 0));
    assert_eq!(stored(&store), 1200);

    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let err = drain_lost(&sink).await;
    assert!(matches!(err, (StoreError::Busy(_), 10)), "{err:?}");
}

async fn drain_lost(sink: &Sink) -> (StoreError, u64) {
    let events = many(10).collect();
    match drain(sink, events, Arc::new(NullObserver)).await {
        Err(OutputError::Persist { source, lost, .. }) => (source, lost),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_failed_write_says_what_was_lost_and_still_shows_it() {
    let (_dir, store) = temp_store().await;
    let trigger = format!(
        "CREATE TRIGGER full BEFORE INSERT ON findings WHEN new.path = '/e/f{}'
         BEGIN SELECT RAISE(ABORT, 'disk on fire'); END;",
        WRITE_BATCH + 100
    );
    raw(&store).execute_batch(&trigger).unwrap();
    let sink = begin(&store, Triage::Green).await;
    let seen = Arc::new(Seen::default());
    let events = many(2 * WRITE_BATCH + 100).collect();
    let err = drain(&sink, events, seen.clone()).await.unwrap_err();
    let want = format!(
        "could not save findings to {}: disk on fire ({} findings not saved)",
        store.path().display(),
        WRITE_BATCH + 100
    );
    assert_eq!(err.to_string(), want);
    assert_eq!(seen.take().len(), 2 * WRITE_BATCH, "the failed batch too");
    let counts = sink.counters().snapshot();
    let saved = WRITE_BATCH as u64;
    assert_eq!((counts.written, counts.dropped), (saved, saved + 100));
    let record = finish(sink, ScanOutcome::Failed(want.clone())).await;
    let record = record.unwrap();
    assert_eq!(record.status, ScanStatus::Failed);
    assert_eq!(record.error, Some(want));
    assert_eq!(record.finding_count, saved);
}

/// Hangs in the first finding until the other end of the channel is dropped.
struct Stuck {
    hold: Mutex<Receiver<()>>,
    shown: AtomicU64,
}

impl FindingObserver for Stuck {
    fn finding(&self, _: &Finding) {
        self.shown.fetch_add(1, Ordering::Relaxed);
        let _ = self.hold.lock().unwrap().recv();
    }
}

#[tokio::test(start_paused = true)]
async fn a_display_that_hangs_never_holds_up_the_scan() {
    let (_dir, store) = temp_store().await;
    let batch: Arc<[Finding]> = [finding("a", Triage::Red), finding("b", Triage::Red)].into();
    for flooded in [false, true] {
        let (release, hold) = std_channel();
        let stuck = Arc::new(Stuck {
            hold: Mutex::new(hold),
            shown: AtomicU64::new(0),
        });
        let observer = stuck.clone();
        let lost = if flooded {
            let counters = Arc::new(SinkCounters::default());
            let pump = ObserverPump::start(observer, Arc::clone(&counters)).unwrap();
            for _ in 0..OBSERVER_QUEUE + 8 {
                pump.findings(Arc::clone(&batch), vec![0, 1]);
            }
            let at_once = counters.snapshot().observer_dropped;
            assert!(at_once >= 14, "a full queue does not wait: {at_once}");
            pump.close().await;
            assert_eq!(counters.snapshot().observer_dropped, 144);
            144
        } else {
            let sink = begin(&store, Triage::Green).await;
            let events = many(1200).collect();
            let report = drain(&sink, events, observer).await.unwrap();
            assert_eq!(stored(&store), 1200);
            assert_eq!(report.counts.written, 1200);
            report.counts.observer_dropped
        };
        assert_eq!(lost, if flooded { 144 } else { 1200 });
        drop(release);
        until("the display thread ends", || Arc::strong_count(&stuck) == 1).await;
        let shown = stuck.shown.load(Ordering::Relaxed);
        assert!(shown <= 1, "{shown} shown after the scan had moved on");
    }
}

#[tokio::test(start_paused = true)]
async fn finishing_gives_up_on_a_database_that_stays_locked() {
    let (_dir, store) = temp_store().await;
    let sink = begin(&store, Triage::Green).await;
    let lock = raw(&store);
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = tokio::time::Instant::now();
    let err = finish(sink, ScanOutcome::Completed).await.unwrap_err();
    assert!(matches!(err, OutputError::FinishTimeout(_)), "{err}");
    assert_eq!(started.elapsed(), FINISH_TIMEOUT);
    lock.execute_batch("COMMIT").unwrap();
}
