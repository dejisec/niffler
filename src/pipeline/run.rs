use std::collections::HashMap;
use std::future::{Future, pending};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{Receiver, Sender};
use tokio::task::{Id, JoinError, JoinSet};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

use crate::classifier::RuleSet;
use crate::config::NifflerConfig;
use crate::discovery::{DiscoveryCtx, DiscoverySinks, TargetSet};
use crate::nfs::ConnectorFactory;
use crate::output::{FindingObserver, OutputError, Sink, SinkReport, SinkTx};
use crate::store::{ScanId, ScanOutcome, Scope, SeverityCounts, Store};
use crate::walker::{LocalRoot, SkipSet, WalkSummary};
use crate::{discovery, scanner, walker};

use super::channels::{ExportMsg, FileJob, PipelineChannels};
use super::conn::{ConnLimits, ConnectionManager};
use super::creds::CredConfig;
use super::error::PhaseError;
use super::prepare::{Prepared, ResolvedScope, local_connectors};
use super::queues::{CreditLimits, FileCredits};
use super::report::{
    FailReason, Phase, PhaseFailure, RunReport, RunStatus, panic_message, status_of,
};
use super::stats::{Counter, PipelineStats};

/// Only when a `Prepared` was built without `prepare` (its remote limits are always set).
const FALLBACK_MAX_CONNS: NonZeroUsize = NonZeroUsize::new(64).unwrap();

/// Always returns a report and never cancels `cancel` (internal stops use a child token), so a
/// cancelled `cancel` at the end means a stop was requested. Dropping the future cancels and aborts
/// every phase.
pub async fn run(
    p: Prepared,
    cancel: CancellationToken,
    observer: Arc<dyn FindingObserver>,
) -> RunReport {
    let started = Instant::now();
    let token = cancel.child_token();
    let _cancel_on_drop = token.clone().drop_guard();
    let remote = matches!(p.scope, ResolvedScope::Remote(_));
    let walks = p.config.mode.runs_walker();
    let connectors = p.connectors.clone().unwrap_or_else(local_connectors);
    let conns = remote.then(|| {
        manager(
            &p.config,
            connectors.clone(),
            p.limits.clone(),
            &token,
            &p.stats,
        )
    });

    let channels = PipelineChannels::with_counters(p.sink.counters());
    let stop = CancellationToken::new();
    let drain = AbortOnDropHandle::new(tokio::spawn(p.sink.clone().drain(
        channels.sink_rx,
        observer,
        stop.clone(),
    )));
    let wiring = Wiring {
        config: Arc::clone(&p.config),
        rules: Arc::clone(&p.rules),
        stats: Arc::clone(&p.stats),
        token: token.clone(),
        sink: channels.sink_tx,
    };
    let mut phases = Phases::default();
    match p.scope {
        ResolvedScope::Remote(targets) => {
            let export_rx = walks.then_some(channels.export_rx);
            let discovers = p.discovered.is_some() || !targets.is_empty();
            if let Some(c) = conns.as_ref().filter(|_| discovers) {
                let exports = walks.then_some(channels.export_tx);
                phases.spawn(
                    Phase::Discovery,
                    wiring.discovery(targets, p.discovered, c.clone(), connectors, exports),
                );
            } else {
                drop(channels.export_tx);
            }
            if let (Some(conns), Some(exports)) = (&conns, export_rx) {
                phases.spawn(
                    Phase::Walker,
                    wiring.remote_walker(conns.clone(), exports, channels.file_tx.clone()),
                );
            }
        }
        ResolvedScope::Local(roots) => {
            drop(channels.export_tx);
            if walks {
                phases.spawn(
                    Phase::Walker,
                    wiring.local_walker(roots, p.skip, channels.file_tx.clone()),
                );
            }
        }
    }
    if walks {
        phases.spawn(
            Phase::Scanner,
            wiring.scanner(conns.clone(), channels.file_rx),
        );
    }
    drop(channels.file_tx);
    drop(wiring);

    let sup = supervise(phases, drain, &token, &stop, Grace::default()).await;
    if let Some(conns) = &conns {
        conns.shutdown().await;
    }
    let interrupted = cancel.is_cancelled();
    let report = finish(
        p.sink,
        &p.store,
        &p.config,
        &p.stats,
        interrupted,
        remote && walks,
        sup,
    );
    let report = report.await;
    p.store.close().await;
    RunReport {
        elapsed: started.elapsed(),
        ..report
    }
}

fn manager(
    config: &NifflerConfig,
    factory: ConnectorFactory,
    limits: Option<ConnLimits>,
    token: &CancellationToken,
    stats: &Arc<PipelineStats>,
) -> ConnectionManager {
    let limits = limits.unwrap_or_else(|| ConnLimits::from_config(config, FALLBACK_MAX_CONNS));
    let m = ConnectionManager::with_stats(factory, limits, token.child_token(), Arc::clone(stats));
    m.spawn_reaper();
    m
}

async fn finish(
    sink: Sink,
    store: &Store,
    config: &NifflerConfig,
    stats: &PipelineStats,
    interrupted: bool,
    remote_walk: bool,
    sup: Supervised,
) -> RunReport {
    let Supervised {
        mut failures,
        follow_on,
        walk,
        sink: sink_report,
        stalled,
        ..
    } = sup;
    if stalled && !interrupted {
        let dropped = stats.sink.snapshot().dropped;
        record(
            &mut failures,
            Phase::Output,
            PhaseError::OutputStalled { dropped },
        );
    }
    let (exports_queued, exports_walked) = match walk {
        Some(s) if remote_walk => (s.exports_received, Some(s.exports_walked)),
        _ if remote_walk => (
            stats.get(Counter::ExportsQueued),
            Some(stats.get(Counter::ExportsWalked)),
        ),
        _ => (stats.get(Counter::ExportsFound), None),
    };
    let status = status_of(&failures, interrupted, exports_queued, exports_walked);
    let snapshot = stats.snapshot();
    let found = match sink
        .finish(
            outcome_of(&status, &failures),
            snapshot.scan_totals(),
            snapshot.to_json(),
        )
        .await
    {
        Ok(rec) if config.output.fail_on.is_some() => count_found(store, rec.id).await,
        Ok(_) => None,
        Err(e) if status == RunStatus::Completed => {
            record(&mut failures, Phase::Output, PhaseError::Output(e));
            None
        }
        Err(e) => {
            tracing::warn!("cannot record the scan's outcome: {e}");
            None
        }
    };
    RunReport {
        status: status_of(&failures, interrupted, exports_queued, exports_walked),
        phase_errors: failures,
        follow_on_errors: follow_on,
        stats: stats.snapshot(),
        sink: sink_report,
        elapsed: Duration::ZERO,
        exports_queued,
        exports_walked,
        found,
    }
}

async fn count_found(store: &Store, id: ScanId) -> Option<SeverityCounts> {
    store
        .severity_counts(Scope::Scan(id))
        .await
        .inspect_err(|e| tracing::warn!("cannot count this scan's findings for --fail-on: {e}"))
        .ok()
}

fn outcome_of(status: &RunStatus, failures: &[PhaseFailure]) -> ScanOutcome {
    match status {
        RunStatus::Completed => ScanOutcome::Completed,
        RunStatus::Interrupted => ScanOutcome::Interrupted,
        RunStatus::Failed(FailReason::NothingReachable { exports }) => ScanOutcome::Failed(
            format!("none of the {exports} queued exports could be walked"),
        ),
        RunStatus::Failed(FailReason::Phases) => ScanOutcome::Failed(
            failures
                .first()
                .map_or_else(|| "a scan phase failed".to_owned(), ToString::to_string),
        ),
    }
}

struct Wiring {
    config: Arc<NifflerConfig>,
    rules: Arc<RuleSet>,
    stats: Arc<PipelineStats>,
    token: CancellationToken,
    sink: SinkTx,
}

impl Wiring {
    fn discovery(
        &self,
        targets: Arc<TargetSet>,
        discovered: Option<Vec<ExportMsg>>,
        conns: ConnectionManager,
        connectors: ConnectorFactory,
        exports: Option<Sender<ExportMsg>>,
    ) -> impl Future<Output = PhaseResult> + Send + 'static {
        let (config, rules, stats) = (
            Arc::clone(&self.config),
            Arc::clone(&self.rules),
            Arc::clone(&self.stats),
        );
        let (token, sink) = (self.token.clone(), self.sink.clone());
        async move {
            match discovered {
                Some(found) => feed(found, exports, &token, &stats).await,
                None => {
                    let ctx = DiscoveryCtx::from_config(
                        &config,
                        conns,
                        connectors,
                        rules,
                        stats,
                        token.child_token(),
                    )?;
                    discovery::run(Arc::new(ctx), targets, DiscoverySinks { sink, exports })
                        .await?;
                }
            }
            Ok(PhaseOk::Done)
        }
    }

    fn remote_walker(
        &self,
        conns: ConnectionManager,
        exports: Receiver<ExportMsg>,
        files: Sender<FileJob>,
    ) -> impl Future<Output = PhaseResult> + Send + 'static {
        let env = Arc::new(walker::WalkEnv {
            conns,
            rules: Arc::clone(&self.rules),
            stats: Arc::clone(&self.stats),
            limits: walker::WalkLimits::from_config(&self.config),
            creds: CredConfig::from_config(&self.config.auth),
            cancel: self.token.clone(),
            files,
            sink: self.sink.clone(),
            visited: walker::VisitedRegistry::default(),
            credits: Arc::new(FileCredits::new(CreditLimits::default())),
            tap: None,
        });
        async move { Ok(PhaseOk::Walk(walker::run(env, exports).await?)) }
    }

    fn local_walker(
        &self,
        roots: Vec<LocalRoot>,
        skip: Arc<SkipSet>,
        files: Sender<FileJob>,
    ) -> impl Future<Output = PhaseResult> + Send + 'static {
        let env = walker::LocalEnv {
            rules: Arc::clone(&self.rules),
            stats: Arc::clone(&self.stats),
            files,
            sink: self.sink.clone(),
            cancel: self.token.clone(),
            skip,
            host: walker::local_host(),
            max_depth: self.config.walker.max_depth,
            max_files: NonZeroU64::new(self.config.walker.max_files_per_export)
                .unwrap_or(NonZeroU64::MIN),
        };
        async move { Ok(PhaseOk::Walk(walker::run_local(env, roots).await?)) }
    }

    fn scanner(
        &self,
        conns: Option<ConnectionManager>,
        files: Receiver<FileJob>,
    ) -> impl Future<Output = PhaseResult> + Send + 'static {
        let config = &self.config;
        let env = Arc::new(scanner::ScanEnv {
            core: scanner::ScanCore::new(
                Arc::clone(&self.rules),
                scanner::CoreLimits::from_config(&config.scanner),
            ),
            conns,
            stats: Arc::clone(&self.stats),
            sink: self.sink.clone(),
            mode: scanner::ScanMode::from(config.mode),
            limits: scanner::ScanLimits::from_config(config),
            cancel: self.token.clone(),
        });
        async move {
            scanner::run(env, files).await?;
            Ok(PhaseOk::Done)
        }
    }
}

/// Stands in for discovery.
async fn feed(
    exports: Vec<ExportMsg>,
    tx: Option<Sender<ExportMsg>>,
    token: &CancellationToken,
    stats: &PipelineStats,
) {
    for export in exports {
        stats.inc(Counter::ExportsFound);
        let Some(tx) = &tx else { continue };
        tokio::select! {
            sent = tx.send(export) => if sent.is_err() { return },
            () = token.cancelled() => return,
        }
        stats.inc(Counter::ExportsQueued);
    }
}

pub(crate) enum PhaseOk {
    Walk(WalkSummary),
    Done,
}

pub(crate) type PhaseResult = Result<PhaseOk, PhaseError>;

/// A task's id names its phase, also after a panic.
#[derive(Default)]
pub(crate) struct Phases {
    set: JoinSet<PhaseResult>,
    ids: HashMap<Id, Phase>,
}

impl Phases {
    pub(crate) fn spawn(
        &mut self,
        phase: Phase,
        task: impl Future<Output = PhaseResult> + Send + 'static,
    ) {
        let id = self.set.spawn(task).id();
        self.ids.insert(id, phase);
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Grace {
    /// From the cancel until phases still running are aborted.
    pub(crate) producers: Duration,
    /// From the end of the last phase until the sink is told to stop.
    pub(crate) drain: Duration,
    /// From the stop until the sink is aborted.
    pub(crate) stop: Duration,
}

impl Default for Grace {
    fn default() -> Self {
        Self {
            producers: Duration::from_secs(5),
            drain: Duration::from_secs(10),
            stop: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Supervised {
    pub(crate) failures: Vec<PhaseFailure>,
    /// Phase errors after the first failure or the stop, logged at DEBUG.
    pub(crate) follow_on: usize,
    pub(crate) walk: Option<WalkSummary>,
    /// `None` when the drain failed or was aborted.
    pub(crate) sink: Option<SinkReport>,
    /// The drain grace ran out: the sink was stopped (and maybe aborted).
    pub(crate) stalled: bool,
    /// Phases still running after the producer grace were aborted.
    pub(crate) aborted: bool,
}

type Drained = Result<Result<SinkReport, OutputError>, JoinError>;

impl Supervised {
    fn drained(&mut self, r: Drained, token: &CancellationToken) {
        match r {
            Ok(Ok(report)) => self.sink = Some(report),
            Ok(Err(e)) => self.fail(Phase::Output, PhaseError::Output(e), token),
            Err(e) if e.is_panic() => {
                let message = panic_message(&*e.into_panic());
                self.fail(Phase::Output, PhaseError::Panicked { message }, token);
            }
            Err(_) => {}
        }
    }

    fn joined(
        &mut self,
        joined: Result<(Id, PhaseResult), JoinError>,
        ids: &HashMap<Id, Phase>,
        token: &CancellationToken,
    ) {
        match joined {
            Ok((_, Ok(PhaseOk::Walk(s)))) => self.walk = Some(s),
            Ok((_, Ok(PhaseOk::Done))) => {}
            Ok((id, Err(e))) if e.is_secondary() || token.is_cancelled() => {
                tracing::debug!("{} phase ended: {e}", ids[&id]);
                self.follow_on += 1;
            }
            Ok((id, Err(e))) => self.fail(ids[&id], e, token),
            Err(e) if e.is_panic() => {
                let phase = ids[&e.id()];
                let message = panic_message(&*e.into_panic());
                self.fail(phase, PhaseError::Panicked { message }, token);
            }
            Err(_) => self.aborted = true,
        }
    }

    fn fail(&mut self, phase: Phase, error: PhaseError, token: &CancellationToken) {
        record(&mut self.failures, phase, error);
        token.cancel();
    }
}

fn record(failures: &mut Vec<PhaseFailure>, phase: Phase, error: PhaseError) {
    let failure = PhaseFailure { phase, error };
    tracing::error!("{failure}");
    failures.push(failure);
}

/// Waits for every phase and the sink. The first failure cancels `token`; producers get
/// `grace.producers` after a cancel before they are aborted. Once the last phase ended the
/// sink gets `grace.drain` to save what is queued, then `stop`, then `grace.stop` more before
/// it is aborted and awaited (so nothing writes after this returns).
pub(crate) async fn supervise(
    phases: Phases,
    mut drain: AbortOnDropHandle<Result<SinkReport, OutputError>>,
    token: &CancellationToken,
    stop: &CancellationToken,
    grace: Grace,
) -> Supervised {
    let Phases {
        set: mut phases,
        ids,
    } = phases;
    let mut out = Supervised::default();
    let mut sink_open = true;
    let mut producer_deadline = None;
    let mut drain_deadline = None;
    let mut stop_deadline = None;
    loop {
        if phases.is_empty() {
            if !sink_open {
                break;
            }
            drain_deadline.get_or_insert_with(|| Instant::now() + grace.drain);
        }
        tokio::select! {
            biased;
            r = &mut drain, if sink_open => {
                sink_open = false;
                out.drained(r, token);
            }
            Some(j) = phases.join_next_with_id(), if !phases.is_empty() => out.joined(j, &ids, token),
            () = token.cancelled(), if producer_deadline.is_none() && !phases.is_empty() => {
                producer_deadline = Some(Instant::now() + grace.producers);
            }
            () = until(producer_deadline), if !out.aborted && !phases.is_empty() => {
                tracing::warn!(
                    "{} phase(s) still running {:?} after the stop; aborting them",
                    phases.len(),
                    grace.producers
                );
                phases.abort_all();
                out.aborted = true;
            }
            () = until(drain_deadline), if stop_deadline.is_none() && sink_open => {
                tracing::warn!("output is still saving {:?} after the scan ended; stopping it", grace.drain);
                stop.cancel();
                out.stalled = true;
                stop_deadline = Some(Instant::now() + grace.stop);
            }
            () = until(stop_deadline), if sink_open => {
                tracing::warn!("output did not stop within {:?}; aborting it", grace.stop);
                drain.abort();
                let r = (&mut drain).await;
                sink_open = false;
                out.drained(r, token);
            }
            else => break,
        }
    }
    out
}

async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(d) => sleep_until(d).await,
        None => pending().await,
    }
}

#[cfg(test)]
mod tests;
