//! Stage A: one cheap probe per target (portmap and port 2049 at once), streaming hosts with an
//! NFS signal to the host stage.

use std::net::IpAddr;
use std::sync::Arc;

use tracing::{debug, warn};

use super::ctx::{DiscoveryCtx, bounded};
use super::error::{DiscoveryError, StepError};
use super::host::HostWork;
use super::registry::{HostServices, PortmapState, ProbeState};
use super::targets::{HostName, HostSpec, HostTarget, NfsHost, TargetSet};
use crate::core::inventory::{DiscoveryEvent, HostOutcome, HostRecord};
use crate::output::{SendError, SinkTx};
use crate::pipeline::Counter;

/// Per name target, in resolver order.
const MAX_NAME_ADDRS: usize = 8;
pub(crate) const NFS_PORT: u16 = 2049;
pub(crate) const NOT_PROBED: &str = "not probed";

pub(crate) enum SweepOutcome {
    Work(HostWork),
    Done,
}

pub(crate) async fn sweep_host(
    ctx: Arc<DiscoveryCtx>,
    targets: Arc<TargetSet>,
    target: HostTarget,
    sink: SinkTx,
) -> Result<SweepOutcome, DiscoveryError> {
    let proxied = ctx.opts.proxy.is_some();
    let name = match &target.host {
        HostSpec::Ip(ip) => return probe_one(&ctx, NfsHost::from_ip(*ip), target).await,
        HostSpec::Name(n) if proxied => {
            return probe_one(&ctx, NfsHost::proxied(n), target).await;
        }
        HostSpec::Name(n) => n.clone(),
    };
    let ips = match bounded(
        &ctx.token,
        ctx.limits.step_timeout,
        "resolve",
        ctx.resolver.resolve(&name),
    )
    .await
    {
        Ok(Ok(ips)) => ips.iter().map(IpAddr::to_canonical).collect::<Vec<_>>(),
        Err(StepError::Cancelled) => return Ok(SweepOutcome::Done),
        Ok(Err(e)) => return resolve_failed(&ctx, &name, e.to_string(), &sink).await,
        Err(e) => return resolve_failed(&ctx, &name, e.to_string(), &sink).await,
    };
    if let Some(ip) = ips.iter().find(|ip| targets.exclusions().contains_ip(**ip)) {
        warn!("{name} resolves to excluded {ip}; skipped");
        ctx.stats.inc(Counter::HostsSkipped);
        return Ok(SweepOutcome::Done);
    }
    let Some(&first) = ips.first() else {
        return resolve_failed(&ctx, &name, "no addresses found".into(), &sink).await;
    };
    let explicit_only = |ip| {
        ctx.stats.inc(Counter::HostsSkipped);
        if target.exports.is_empty() {
            return SweepOutcome::Done;
        }
        SweepOutcome::Work(HostWork {
            host: NfsHost::resolved(&name, ip),
            services: None,
            explicit: target.exports.clone(),
        })
    };
    if !target.discover {
        return Ok(explicit_only(first));
    }
    let candidates: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| !targets.covers(*ip))
        .take(MAX_NAME_ADDRS)
        .collect();
    let claimed = ctx.claim_ips(&candidates);
    if claimed.is_empty() {
        debug!("{name}: every address is already a target");
        return Ok(explicit_only(first));
    }
    let mut first_probed = None;
    for ip in claimed {
        let services = probe(&ctx, &ip.to_string()).await;
        if ctx.token.is_cancelled() {
            return Ok(SweepOutcome::Done);
        }
        if services.has_nfs_signal() {
            ctx.stats.inc(Counter::HostsWithNfs);
            return Ok(SweepOutcome::Work(HostWork {
                host: NfsHost::resolved(&name, ip),
                services: Some(services),
                explicit: target.exports,
            }));
        }
        first_probed.get_or_insert((ip, services));
    }
    debug!("{name}: no NFS service on any address");
    Ok(match first_probed {
        Some((ip, services)) if !target.exports.is_empty() => SweepOutcome::Work(HostWork {
            host: NfsHost::resolved(&name, ip),
            services: Some(services),
            explicit: target.exports,
        }),
        _ => SweepOutcome::Done,
    })
}

async fn probe_one(
    ctx: &DiscoveryCtx,
    host: NfsHost,
    target: HostTarget,
) -> Result<SweepOutcome, DiscoveryError> {
    if !target.discover {
        ctx.stats.inc(Counter::HostsSkipped);
        return Ok(SweepOutcome::Work(HostWork {
            host,
            services: None,
            explicit: target.exports,
        }));
    }
    let services = probe(ctx, &host.addr).await;
    if ctx.token.is_cancelled() {
        return Ok(SweepOutcome::Done);
    }
    let signal = services.has_nfs_signal();
    if signal {
        ctx.stats.inc(Counter::HostsWithNfs);
    } else if target.exports.is_empty() {
        debug!(host = %host.label, "no NFS service");
        return Ok(SweepOutcome::Done);
    }
    Ok(SweepOutcome::Work(HostWork {
        host,
        services: Some(services),
        explicit: target.exports,
    }))
}

/// Portmap is one connection: DUMP, GETPORT where DUMP falls short.
async fn probe(ctx: &DiscoveryCtx, addr: &str) -> HostServices {
    let l = &ctx.limits;
    let (portmap, nfs_port) = tokio::join!(
        bounded(
            &ctx.token,
            l.probe_timeout + l.step_timeout,
            "portmap",
            ctx.probe.rpc_registry(addr),
        ),
        bounded(
            &ctx.token,
            l.probe_timeout,
            "probe 2049",
            ctx.probe.port_open(addr, NFS_PORT),
        ),
    );
    HostServices {
        portmap: PortmapState::of(portmap),
        nfs_port: ProbeState::of(nfs_port),
    }
}

async fn resolve_failed(
    ctx: &DiscoveryCtx,
    name: &HostName,
    detail: String,
    sink: &SinkTx,
) -> Result<SweepOutcome, DiscoveryError> {
    warn!("cannot resolve {name}: {detail}; skipped");
    ctx.stats.inc(Counter::HostsFailed);
    let record = HostRecord {
        host: name.as_str().into(),
        addr: None,
        portmap: NOT_PROBED.into(),
        nfs_port: NOT_PROBED.into(),
        outcome: HostOutcome::ResolveFailed { detail },
    };
    match sink.send(DiscoveryEvent::Host(record), &ctx.token).await {
        Ok(()) | Err(SendError::Cancelled) => Ok(SweepOutcome::Done),
        Err(SendError::Closed) => Err(DiscoveryError::SinkClosed("output")),
    }
}
