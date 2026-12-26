//! The discovery supervisor: the sweep streams hosts with an NFS signal to the host stage while
//! it is still probing the rest.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::{Id, JoinError, JoinSet};
use tracing::{info, warn};

use super::ctx::{DiscoveryCtx, DiscoverySinks, drain};
use super::error::DiscoveryError;
use super::host::{HostWork, discover_host};
use super::sweep::{SweepOutcome, sweep_host};
use super::targets::TargetSet;
use crate::pipeline::Counter;
use crate::pipeline::report::panic_message;

const HOST_QUEUE: usize = 256;

/// `ctx.token` should be a child of the scan's token: a fatal error cancels it to stop
/// discovery, and leaves the decision about the scan to the caller.
pub async fn run(
    ctx: Arc<DiscoveryCtx>,
    targets: Arc<TargetSet>,
    sinks: DiscoverySinks,
) -> Result<(), DiscoveryError> {
    ctx.stats.set(Counter::HostsTargeted, targets.len());
    if !ctx.checks.root_squash {
        info!("the no_root_squash probe is disabled (--no-root-squash-probe)");
    }
    let (tx, rx) = mpsc::channel(HOST_QUEUE);
    let (swept, worked) = tokio::join!(
        sweep_loop(&ctx, &targets, &sinks, tx),
        work_loop(&ctx, rx, sinks.clone()),
    );
    drop(sinks);
    let s = &ctx.stats;
    info!(
        "discovery: {}/{} targets swept ({} not probed), {} with NFS, {} exports ({} not walked, \
         {} denied), {} misconfigurations reported",
        s.get(Counter::HostsProbed),
        s.get(Counter::HostsTargeted),
        s.get(Counter::HostsSkipped),
        s.get(Counter::HostsWithNfs),
        s.get(Counter::ExportsFound),
        s.get(Counter::ExportsSkipped),
        s.get(Counter::ExportsDenied),
        s.get(Counter::MisconfigsFound),
    );
    swept.and(worked)
}

/// `SinkClosed` after cancellation is the expected shutdown; anything else stops discovery.
fn fatal(ctx: &DiscoveryCtx, e: DiscoveryError) -> Option<DiscoveryError> {
    if ctx.token.is_cancelled() {
        return None;
    }
    ctx.token.cancel();
    Some(e)
}

fn panicked(ctx: &DiscoveryCtx, label: Option<Arc<str>>, e: JoinError) {
    if !e.is_panic() {
        return;
    }
    ctx.stats.inc(Counter::DiscoveryPanics);
    warn!(
        target = %label.as_deref().unwrap_or("?"),
        "discovery task panicked: {}",
        panic_message(&*e.into_panic())
    );
}

async fn sweep_loop(
    ctx: &Arc<DiscoveryCtx>,
    targets: &Arc<TargetSet>,
    sinks: &DiscoverySinks,
    tx: mpsc::Sender<HostWork>,
) -> Result<(), DiscoveryError> {
    let mut pending = targets.iter();
    let mut set = JoinSet::new();
    let mut labels: HashMap<Id, Arc<str>> = HashMap::new();
    let mut more = true;
    loop {
        while more && set.len() < ctx.limits.probe_concurrency.get() {
            let Some(target) = pending.next() else {
                more = false;
                break;
            };
            let label: Arc<str> = target.host.to_string().into();
            let task = sweep_host(
                Arc::clone(ctx),
                Arc::clone(targets),
                target,
                sinks.sink.clone(),
            );
            labels.insert(set.spawn(task).id(), label);
        }
        if set.is_empty() {
            return Ok(());
        }
        let joined = tokio::select! {
            biased;
            () = ctx.token.cancelled() => None,
            j = set.join_next_with_id() => j,
        };
        let Some(joined) = joined else {
            drain(&mut set).await;
            return Ok(());
        };
        let work = match joined {
            Ok((id, outcome)) => {
                labels.remove(&id);
                ctx.stats.inc(Counter::HostsProbed);
                match outcome {
                    Ok(SweepOutcome::Work(w)) => w,
                    Ok(SweepOutcome::Done) => continue,
                    Err(e) => {
                        let err = fatal(ctx, e);
                        drain(&mut set).await;
                        return err.map_or(Ok(()), Err);
                    }
                }
            }
            Err(e) => {
                ctx.stats.inc(Counter::HostsProbed);
                panicked(ctx, labels.remove(&e.id()), e);
                continue;
            }
        };
        let sent = tokio::select! {
            biased;
            () = ctx.token.cancelled() => false,
            r = tx.send(work) => r.is_ok(),
        };
        if !sent {
            drain(&mut set).await;
            return Ok(());
        }
    }
}

async fn work_loop(
    ctx: &Arc<DiscoveryCtx>,
    mut rx: mpsc::Receiver<HostWork>,
    sinks: DiscoverySinks,
) -> Result<(), DiscoveryError> {
    let mut set = JoinSet::new();
    let mut labels: HashMap<Id, Arc<str>> = HashMap::new();
    let mut open = true;
    loop {
        if !open && set.is_empty() {
            return Ok(());
        }
        let room = set.len() < ctx.limits.host_concurrency.get();
        tokio::select! {
            biased;
            () = ctx.token.cancelled() => {
                drain(&mut set).await;
                return Ok(());
            }
            w = rx.recv(), if open && room => match w {
                Some(w) => {
                    let label = Arc::clone(&w.host.label);
                    let task = discover_host(Arc::clone(ctx), w, sinks.clone());
                    labels.insert(set.spawn(task).id(), label);
                }
                None => open = false,
            },
            Some(joined) = set.join_next_with_id(), if !set.is_empty() => match joined {
                Ok((id, result)) => {
                    labels.remove(&id);
                    if let Err(e) = result {
                        let err = fatal(ctx, e);
                        drain(&mut set).await;
                        return err.map_or(Ok(()), Err);
                    }
                }
                Err(e) => panicked(ctx, labels.remove(&e.id()), e),
            },
        }
    }
}

#[cfg(test)]
mod tests;
