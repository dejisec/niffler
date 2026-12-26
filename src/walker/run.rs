use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::{Id, JoinError, JoinSet};
use tokio::time::{Instant, MissedTickBehavior};

use crate::core::{ExportWalkReport, WalkCounts, WalkFailure, WalkStatus};
use crate::pipeline::queues::{HostQueues, Ready};
use crate::pipeline::report::panic_message;
use crate::pipeline::{Counter, ExportCtx, ExportId, ExportMsg, ExportNamespace, HostRef};

use super::error::WalkError;
use super::export::{WalkEnv, report, walk_export};
use super::report::{WalkSummary, account};

const PRUNE_EVERY: Duration = Duration::from_secs(10);

type Walked = Result<ExportWalkReport, WalkError>;

/// Sends one walk report per export. Exports of a host cooling down wait for it.
///
/// An export nested below another export of its host that arrived earlier waits until that
/// one is reported. The outer walk claims the nested root on its way through, at any depth, so
/// the nested export is `Covered` and its files keep the outer export in their identity on
/// every run; discovery sends a host's outer exports first, each listing the exports nested in
/// it, so this holds whatever order and however late the root probes finish. An outer export
/// that arrives later claims the roots of the nested exports still open too, so whichever walk
/// reaches one first walks it.
///
/// The NFSv4 pseudo-root `/` waits for the v4 exports that arrived before it, and skips what they
/// walked: those are the names the user or the server gave.
pub(crate) async fn run(
    env: Arc<WalkEnv>,
    mut exports: mpsc::Receiver<ExportMsg>,
) -> Result<WalkSummary, WalkError> {
    let mut d = Dispatcher {
        queues: HostQueues::new(env.limits.exports_per_host),
        tasks: JoinSet::new(),
        running: HashMap::new(),
        open: HashMap::new(),
        held: Vec::new(),
        summary: WalkSummary::default(),
        next_id: 0,
        env,
    };
    let result = d.dispatch(&mut exports).await;
    let finished = d.wind_down(result.is_err()).await;
    debug_assert_eq!((d.queues.len(), d.held.len()), (0, 0));
    d.env.visited.clear();
    result.and(finished).map(|()| d.summary)
}

/// Only for exports that arrived earlier, so no two wait for each other.
fn waits_for(c: &ExportCtx, o: &ExportCtx) -> bool {
    let last = c.namespace == ExportNamespace::V4PseudoRoot && o.is_v4();
    o.id.0 < c.id.0 && (c.export.is_below(&o.export) || last && o.export.is_below(&c.export))
}

struct Dispatcher {
    env: Arc<WalkEnv>,
    queues: HostQueues<Arc<ExportCtx>>,
    tasks: JoinSet<Walked>,
    running: HashMap<Id, (HostRef, Arc<ExportCtx>)>,
    /// Exports received and not yet reported, per host.
    open: HashMap<u64, Vec<Arc<ExportCtx>>>,
    /// Exports waiting for an open one, by [`waits_for`].
    held: Vec<(HostRef, Arc<ExportCtx>)>,
    summary: WalkSummary,
    next_id: u32,
}

impl Dispatcher {
    async fn dispatch(&mut self, exports: &mut mpsc::Receiver<ExportMsg>) -> Result<(), WalkError> {
        let mut open = true;
        let mut health = self.env.conns.health_changes();
        let mut health_open = true;
        let mut prune = tokio::time::interval(PRUNE_EVERY);
        prune.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            self.launch().await?;
            if !open && self.tasks.is_empty() && self.queues.len() == 0 {
                return Ok(());
            }
            tokio::select! {
                biased;
                () = self.env.cancel.cancelled() => return Ok(()),
                Some(joined) = self.tasks.join_next_with_id() => self.joined(joined).await?,
                msg = exports.recv(), if open => match msg {
                    Some(msg) => self.enqueue(&msg),
                    None => open = false,
                },
                changed = health.changed(), if health_open => health_open = changed.is_ok(),
                _ = prune.tick() => self.env.visited.prune_idle(Instant::now()),
            }
        }
    }

    fn enqueue(&mut self, msg: &ExportMsg) {
        self.summary.exports_received += 1;
        let host = self.env.conns.host(&msg.addr);
        let ctx = Arc::new(ExportCtx::nfs(
            ExportId(self.next_id),
            msg,
            host.clone(),
            &self.env.creds,
        ));
        self.next_id = self.next_id.wrapping_add(1);
        self.env.visited.export_queued(&host);
        self.env.visited.expect(&host, &ctx, &msg.nested);
        let open = self.open.entry(host.id()).or_default();
        let nested = open.iter().any(|o| ctx.export.is_below(&o.export));
        let inner: Vec<_> = open
            .iter()
            .filter(|o| o.export.is_below(&ctx.export))
            .map(|o| o.export.clone())
            .collect();
        self.env.visited.expect(&host, &ctx, &inner);
        let held = open.iter().any(|o| waits_for(&ctx, o));
        open.push(Arc::clone(&ctx));
        if nested {
            self.env.visited.expect_root(&host, &ctx);
        }
        if held {
            self.held.push((host, ctx));
        } else {
            self.queues.push(&host, ctx);
        }
    }

    /// `ctx` was reported or abandoned: queues the exports of its host it was holding back.
    fn ended(&mut self, host: &HostRef, ctx: &ExportCtx) {
        self.env.visited.unexpect(host, ctx);
        self.env.visited.export_finished(host);
        let id = host.id();
        if let Some(open) = self.open.get_mut(&id) {
            open.retain(|o| o.id != ctx.id);
            if open.is_empty() {
                self.open.remove(&id);
            }
        }
        let open = self.open.get(&id).map_or(&[][..], Vec::as_slice);
        let (ready, held) = std::mem::take(&mut self.held)
            .into_iter()
            .partition::<Vec<_>, _>(|(h, c)| h.id() == id && !open.iter().any(|o| waits_for(c, o)));
        self.held = held;
        for (h, c) in ready {
            self.queues.push(&h, c);
        }
    }

    async fn launch(&mut self) -> Result<(), WalkError> {
        while self.tasks.len() < self.env.limits.walker_tasks.get() {
            let Some((host, ctx, ready)) = self.queues.next() else {
                return Ok(());
            };
            match ready {
                Ready::Run => {
                    let walk = walk_export(Arc::clone(&self.env), Arc::clone(&ctx));
                    let id = self.tasks.spawn(walk).id();
                    self.running.insert(id, (host, ctx));
                }
                Ready::Drain => {
                    let status = WalkStatus::Failed(WalkFailure::HostUnavailable);
                    self.finished(&host, &ctx, report(&ctx, status, WalkCounts::default()))
                        .await?;
                }
            }
        }
        Ok(())
    }

    async fn joined(&mut self, joined: Result<(Id, Walked), JoinError>) -> Result<(), WalkError> {
        let id = match &joined {
            Ok((id, _)) => *id,
            Err(e) => e.id(),
        };
        let Some((host, ctx)) = self.running.remove(&id) else {
            return Ok(());
        };
        self.queues.done(&host);
        match joined {
            Ok((_, Ok(report))) => self.finished(&host, &ctx, report).await,
            Ok((_, Err(e))) => {
                self.ended(&host, &ctx);
                Err(e)
            }
            Err(e) if e.is_panic() => {
                self.env.visited.release_export(&host, &ctx);
                self.env.stats.inc(Counter::Panics);
                let message = format!("internal error: {}", panic_message(&*e.into_panic()));
                tracing::error!("walking {}:{} failed: {message}", ctx.host, ctx.export);
                let status = WalkStatus::Failed(WalkFailure::ExportFatal(message));
                self.finished(&host, &ctx, report(&ctx, status, WalkCounts::default()))
                    .await
            }
            Err(_) => {
                self.ended(&host, &ctx);
                Ok(())
            }
        }
    }

    async fn finished(
        &mut self,
        host: &HostRef,
        ctx: &ExportCtx,
        report: ExportWalkReport,
    ) -> Result<(), WalkError> {
        self.ended(host, ctx);
        if account(&self.env.stats, &report.status) {
            self.summary.exports_walked += 1;
        }
        self.env
            .sink
            .report(report)
            .await
            .map_err(|_| WalkError::SinkClosed)
    }

    /// Reports the exports never started as cancelled and waits for the running ones, which
    /// stop at the run's cancel; after a phase error they are aborted instead.
    async fn wind_down(&mut self, failed: bool) -> Result<(), WalkError> {
        if failed {
            self.tasks.abort_all();
        }
        let mut result = Ok(());
        let mut left = std::mem::take(&mut self.held);
        left.extend(
            self.queues
                .take_all()
                .into_iter()
                .filter_map(|ctx| Some((ctx.conn()?.clone(), ctx))),
        );
        for (host, ctx) in left {
            let r = report(&ctx, WalkStatus::Cancelled, WalkCounts::default());
            if !failed {
                result = result.and(self.finished(&host, &ctx, r).await);
            } else {
                self.ended(&host, &ctx);
            }
        }
        while let Some(joined) = self.tasks.join_next_with_id().await {
            let r = self.joined(joined).await;
            if !failed {
                result = result.and(r);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests;
