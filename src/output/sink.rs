//! The single channel every producer sends findings and inventory events on, and the observer
//! pump that tees committed findings to the display without ever blocking persistence.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::OutputError;
use crate::core::{DiscoveryEvent, ExportWalkReport, Finding, MisconfigRecord, Triage};
use crate::store::{
    Novelty, RecordBatch, RecordCounts, ScanId, ScanOutcome, ScanRecord, ScanRecorder, ScanStart,
    ScanTotals, Store, StoreError,
};

#[derive(Debug)]
pub enum SinkEvent {
    Finding(Finding),
    Discovery(DiscoveryEvent),
    Walk(ExportWalkReport),
}

impl From<Finding> for SinkEvent {
    fn from(f: Finding) -> Self {
        Self::Finding(f)
    }
}

impl From<DiscoveryEvent> for SinkEvent {
    fn from(e: DiscoveryEvent) -> Self {
        Self::Discovery(e)
    }
}

impl From<ExportWalkReport> for SinkEvent {
    fn from(r: ExportWalkReport) -> Self {
        Self::Walk(r)
    }
}

pub const SINK_CHANNEL_BOUND: usize = 10_000;
pub const WRITE_BATCH: usize = 500;
/// Batches, so at most `OBSERVER_QUEUE * WRITE_BATCH` findings wait for the display.
pub const OBSERVER_QUEUE: usize = 64;
pub const OBSERVER_DRAIN: Duration = Duration::from_secs(2);
pub const FINISH_TIMEOUT: Duration = Duration::from_secs(15);
/// Waits before retrying a batch that hit `SQLITE_BUSY` (each attempt also waits busy_timeout).
const BUSY_RETRY: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_secs(1),
    Duration::from_secs(4),
];

#[derive(Clone)]
pub struct SinkTx {
    tx: mpsc::Sender<SinkEvent>,
    counters: Arc<SinkCounters>,
}

pub type SinkRx = mpsc::Receiver<SinkEvent>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    #[error("output sink closed")]
    Closed,
    #[error("cancelled")]
    Cancelled,
}

impl SinkTx {
    /// Waits for capacity and never times out. On close or cancel the event is not delivered
    /// and, for a `Finding`, counted in `dropped`. Cancellation wins over free capacity, so
    /// nothing is delivered once `cancel` has fired.
    pub async fn send(
        &self,
        ev: impl Into<SinkEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), SendError> {
        let ev = ev.into();
        let err = tokio::select! {
            biased;
            () = cancel.cancelled() => SendError::Cancelled,
            permit = self.tx.reserve() => match permit {
                Ok(permit) => {
                    permit.send(ev);
                    return Ok(());
                }
                Err(_) => SendError::Closed,
            },
        };
        if matches!(ev, SinkEvent::Finding(_)) {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
        }
        Err(err)
    }

    /// Not cancel-gated, unlike `send`: a walk outcome (`Cancelled` included) must still reach
    /// the store after the run is cancelled. Waits only while the sink is draining.
    pub async fn report(&self, r: ExportWalkReport) -> Result<(), SendError> {
        self.tx.send(r.into()).await.map_err(|_| SendError::Closed)
    }

    /// `report` for blocking threads.
    ///
    /// # Panics
    /// If called on an async worker thread.
    pub fn blocking_report(&self, r: ExportWalkReport) -> Result<(), SendError> {
        self.tx
            .blocking_send(r.into())
            .map_err(|_| SendError::Closed)
    }
}

#[must_use]
pub fn channel(bound: usize, counters: Arc<SinkCounters>) -> (SinkTx, SinkRx) {
    let (tx, rx) = mpsc::channel(bound.max(1));
    (SinkTx { tx, counters }, rx)
}

/// Called on the sink's observer thread, in commit order. Implementations may block; the sink
/// never waits for them (bounded queue, drop count, `OBSERVER_DRAIN` at close).
pub trait FindingObserver: Send + Sync + 'static {
    /// Findings newly linked to this scan, and every finding of a batch that failed to persist.
    fn finding(&self, f: &Finding);
    /// Misconfigs whose `triage()` is `Some(t)` with `t >= min_severity`.
    fn misconfig(&self, m: &MisconfigRecord) {
        let _ = m;
    }
}

pub struct NullObserver;

impl FindingObserver for NullObserver {
    fn finding(&self, _: &Finding) {}
}

#[derive(Debug, Default)]
pub struct SinkCounters {
    written: AtomicU64,
    repeats: AtomicU64,
    filtered: AtomicU64,
    dropped: AtomicU64,
    misconfigs: AtomicU64,
    observer_dropped: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct SinkCountsSnapshot {
    pub written: u64,
    pub repeats: u64,
    pub filtered: u64,
    pub dropped: u64,
    pub misconfigs: u64,
    pub observer_dropped: u64,
}

impl SinkCounters {
    #[must_use]
    pub fn snapshot(&self) -> SinkCountsSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        SinkCountsSnapshot {
            written: get(&self.written),
            repeats: get(&self.repeats),
            filtered: get(&self.filtered),
            dropped: get(&self.dropped),
            misconfigs: get(&self.misconfigs),
            observer_dropped: get(&self.observer_dropped),
        }
    }

    pub(crate) fn add_written(&self, n: u64) {
        self.written.fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn add_repeats(&self, n: u64) {
        self.repeats.fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn add_filtered(&self, n: u64) {
        self.filtered.fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn add_dropped(&self, n: u64) {
        self.dropped.fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn add_misconfigs(&self, n: u64) {
        self.misconfigs.fetch_add(n, Ordering::Relaxed);
    }

    fn add_observer_dropped(&self, n: u64) {
        self.observer_dropped.fetch_add(n, Ordering::Relaxed);
    }
}

enum ObserverItem {
    Findings(Arc<[Finding]>, Vec<u32>),
    Misconfigs(Vec<MisconfigRecord>),
}

impl ObserverItem {
    fn len(&self) -> u64 {
        match self {
            Self::Findings(_, idx) => idx.len() as u64,
            Self::Misconfigs(v) => v.len() as u64,
        }
    }
}

#[derive(Default)]
struct PumpShared {
    /// Items queued or being delivered, so a timed-out close can count what never arrived.
    pending: AtomicU64,
    abandoned: AtomicBool,
}

/// Delivers committed items to the observer on its own thread, so neither SQLite nor the sink
/// ever waits on stdout or the dashboard.
pub(crate) struct ObserverPump {
    tx: Option<SyncSender<ObserverItem>>,
    done: oneshot::Receiver<()>,
    shared: Arc<PumpShared>,
    counters: Arc<SinkCounters>,
}

impl ObserverPump {
    pub(crate) fn start(
        observer: Arc<dyn FindingObserver>,
        counters: Arc<SinkCounters>,
    ) -> std::io::Result<Self> {
        let (tx, rx) = sync_channel::<ObserverItem>(OBSERVER_QUEUE);
        let (done_tx, done) = oneshot::channel();
        let shared = Arc::new(PumpShared::default());
        let thread_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("niffler-observer".into())
            .spawn(move || {
                while let Ok(item) = rx.recv() {
                    let n = item.len();
                    if !thread_shared.abandoned.load(Ordering::Relaxed) {
                        deliver(observer.as_ref(), &thread_shared, item);
                    }
                    thread_shared.pending.fetch_sub(n, Ordering::Relaxed);
                }
                let _ = done_tx.send(());
            })?;
        Ok(Self {
            tx: Some(tx),
            done,
            shared,
            counters,
        })
    }

    pub(crate) fn findings(&self, batch: Arc<[Finding]>, idx: Vec<u32>) {
        if !idx.is_empty() {
            self.push(ObserverItem::Findings(batch, idx));
        }
    }

    pub(crate) fn misconfigs(&self, records: Vec<MisconfigRecord>) {
        if !records.is_empty() {
            self.push(ObserverItem::Misconfigs(records));
        }
    }

    fn push(&self, item: ObserverItem) {
        let n = item.len();
        let Some(tx) = &self.tx else {
            self.counters.add_observer_dropped(n);
            return;
        };
        self.shared.pending.fetch_add(n, Ordering::Relaxed);
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = tx.try_send(item) {
            self.shared.pending.fetch_sub(n, Ordering::Relaxed);
            self.counters.add_observer_dropped(n);
        }
    }

    /// Lets the observer finish for at most `OBSERVER_DRAIN`. On timeout the thread is detached
    /// (it is blocked in the observer), delivers nothing more, and its backlog is counted in
    /// `observer_dropped`.
    pub(crate) async fn close(mut self) {
        drop(self.tx.take());
        if tokio::time::timeout(OBSERVER_DRAIN, &mut self.done)
            .await
            .is_err()
        {
            self.shared.abandoned.store(true, Ordering::Relaxed);
            let lost = self.shared.pending.load(Ordering::Relaxed);
            self.counters.add_observer_dropped(lost);
            tracing::warn!(lost, "display output stalled; items not shown");
        }
    }
}

fn deliver(observer: &dyn FindingObserver, shared: &PumpShared, item: ObserverItem) {
    let live = || !shared.abandoned.load(Ordering::Relaxed);
    match item {
        ObserverItem::Findings(batch, idx) => {
            for f in idx.iter().filter_map(|&i| batch.get(i as usize)) {
                if !live() {
                    return;
                }
                observer.finding(f);
            }
        }
        ObserverItem::Misconfigs(records) => {
            for m in &records {
                if !live() {
                    return;
                }
                observer.misconfig(m);
            }
        }
    }
}

/// The receiver while a sink drains. Whatever is still queued when it drops is counted, also
/// when the drain task is aborted.
struct Queue {
    rx: SinkRx,
    min_severity: Triage,
    counters: Arc<SinkCounters>,
}

impl Queue {
    /// Closes the channel and counts what is still queued; returns the findings dropped.
    fn discard(&mut self) -> u64 {
        self.rx.close();
        let mut dropped = 0;
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                SinkEvent::Finding(f) if f.triage < self.min_severity => {
                    self.counters.add_filtered(1);
                }
                SinkEvent::Finding(_) => dropped += 1,
                SinkEvent::Discovery(_) | SinkEvent::Walk(_) => {}
            }
        }
        self.counters.add_dropped(dropped);
        dropped
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        self.discard();
    }
}

/// Persists one scan: owns its `ScanRecorder`, filters by `min_severity`, tees new-in-scan
/// findings to the observer and counts everything that is not stored.
#[derive(Clone)]
pub struct Sink {
    recorder: ScanRecorder,
    min_severity: Triage,
    counters: Arc<SinkCounters>,
    path: PathBuf,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SinkReport {
    pub counts: SinkCountsSnapshot,
    pub discovery_events: u64,
    pub walk_reports: u64,
    pub stopped_early: bool,
}

impl Sink {
    pub async fn begin(
        store: &Store,
        start: ScanStart,
        min_severity: Triage,
    ) -> Result<Self, OutputError> {
        let recorder = store.begin_scan(start).await?;
        Ok(Self {
            recorder,
            min_severity,
            counters: Arc::default(),
            path: store.path().to_owned(),
        })
    }

    /// Counts into `counters`, so a caller holding them sees the sink live.
    #[must_use]
    pub fn with_counters(mut self, counters: Arc<SinkCounters>) -> Self {
        self.counters = counters;
        self
    }

    #[must_use]
    pub fn scan_id(&self) -> ScanId {
        self.recorder.id()
    }

    #[must_use]
    pub fn counters(&self) -> Arc<SinkCounters> {
        Arc::clone(&self.counters)
    }

    #[must_use]
    pub fn channel(&self, bound: usize) -> (SinkTx, SinkRx) {
        channel(bound, Arc::clone(&self.counters))
    }

    /// Runs until every `SinkTx` is dropped (`Ok`), `stop` fires (`Ok`, `stopped_early`), or a
    /// write fails persistently (`Err(Persist)`). `stop` is only observed between batches, so
    /// a batch that started always commits or fails as a whole.
    pub async fn drain(
        self,
        rx: SinkRx,
        observer: Arc<dyn FindingObserver>,
        stop: CancellationToken,
    ) -> Result<SinkReport, OutputError> {
        let mut queue = Queue {
            rx,
            min_severity: self.min_severity,
            counters: Arc::clone(&self.counters),
        };
        let pump = ObserverPump::start(observer, Arc::clone(&self.counters))
            .map_err(|e| StoreError::io("start the display thread for", &self.path, e))?;
        let mut report = SinkReport::default();
        let result = self.drain_into(&mut queue, &pump, &stop, &mut report).await;
        drop(queue);
        pump.close().await;
        report.counts = self.counters.snapshot();
        result.map(|()| report)
    }

    async fn drain_into(
        &self,
        queue: &mut Queue,
        pump: &ObserverPump,
        stop: &CancellationToken,
        report: &mut SinkReport,
    ) -> Result<(), OutputError> {
        let mut events = Vec::with_capacity(WRITE_BATCH);
        loop {
            let received = tokio::select! {
                biased;
                () = stop.cancelled() => {
                    queue.discard();
                    report.stopped_early = true;
                    return Ok(());
                }
                n = queue.rx.recv_many(&mut events, WRITE_BATCH) => n,
            };
            if received == 0 {
                return Ok(());
            }
            let (batch, misconfigs) = self.partition(events.drain(..));
            if batch.findings.is_empty() && batch.discovery.is_empty() && batch.walks.is_empty() {
                continue;
            }
            let findings = Arc::clone(&batch.findings);
            let (discovery, walks) = (batch.discovery.len() as u64, batch.walks.len() as u64);
            match self.persist(batch).await {
                Ok(novelty) => {
                    let fresh: Vec<u32> = (0..)
                        .zip(&novelty)
                        .filter(|(_, n)| n.is_new_in_scan())
                        .map(|(i, _)| i)
                        .collect();
                    self.counters.add_written(fresh.len() as u64);
                    self.counters
                        .add_repeats(RecordCounts::tally(&novelty).repeats);
                    pump.findings(findings, fresh);
                    self.counters.add_misconfigs(misconfigs.len() as u64);
                    pump.misconfigs(misconfigs);
                    report.discovery_events += discovery;
                    report.walk_reports += walks;
                }
                Err(source) => {
                    let failed = findings.len() as u64;
                    pump.findings(Arc::clone(&findings), (0..).take(findings.len()).collect());
                    self.counters.add_dropped(failed);
                    let lost = failed + queue.discard();
                    return Err(OutputError::Persist {
                        path: self.path.clone(),
                        source,
                        lost,
                    });
                }
            }
        }
    }

    fn partition(
        &self,
        events: impl Iterator<Item = SinkEvent>,
    ) -> (RecordBatch, Vec<MisconfigRecord>) {
        let mut findings = Vec::new();
        let mut discovery = Vec::new();
        let mut walks = Vec::new();
        let mut observed = Vec::new();
        for ev in events {
            match ev {
                SinkEvent::Finding(f) if f.triage < self.min_severity => {
                    self.counters.add_filtered(1);
                }
                SinkEvent::Finding(f) => findings.push(f),
                SinkEvent::Discovery(d) => {
                    if let DiscoveryEvent::Misconfig(m) = &d
                        && m.triage().is_some_and(|t| t >= self.min_severity)
                    {
                        observed.push(m.clone());
                    }
                    discovery.push(d);
                }
                SinkEvent::Walk(w) => walks.push(w),
            }
        }
        let batch = RecordBatch {
            findings: findings.into(),
            discovery,
            walks,
        };
        (batch, observed)
    }

    async fn persist(&self, batch: RecordBatch) -> Result<Vec<Novelty>, StoreError> {
        let mut retries = BUSY_RETRY.iter();
        loop {
            match self.recorder.record_batch(batch.clone()).await {
                Err(e) if e.is_busy() => match retries.next() {
                    Some(&delay) => {
                        tracing::debug!(?delay, "database busy; retrying batch");
                        tokio::time::sleep(delay).await;
                    }
                    None => return Err(e),
                },
                result => return result,
            }
        }
    }

    /// Bounded by `FINISH_TIMEOUT`. It runs on the writer thread after any batch still queued
    /// there, so `findings_written` always equals the rows linked to the scan.
    pub async fn finish(
        self,
        outcome: ScanOutcome,
        totals: ScanTotals,
        stats: serde_json::Value,
    ) -> Result<ScanRecord, OutputError> {
        tokio::time::timeout(FINISH_TIMEOUT, self.recorder.finish(outcome, totals, stats))
            .await
            .map_err(|_| OutputError::FinishTimeout(FINISH_TIMEOUT))?
            .map_err(OutputError::from)
    }
}

#[cfg(test)]
mod tests;
