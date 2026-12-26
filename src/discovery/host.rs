//! Stage B: list one host's exports, record the host, then process its exports a few at a
//! time.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::task::JoinSet;
use tracing::{debug, warn};

use super::ctx::{DiscoveryCtx, DiscoverySinks, EXPORTS_PER_HOST, bounded, bounded_call, drain};
use super::error::{DiscoveryError, OpError, StepError};
use super::export::{COVERED_BY_ROOT, ExportCandidate, Turn, process_export};
use super::registry::{HostServices, Method, plan_methods};
use super::sweep::NOT_PROBED;
use super::targets::NfsHost;
use crate::core::ServerPath;
use crate::core::display::escape_bytes;
use crate::core::inventory::{DiscoveryEvent, ExportSource, HostOutcome, HostRecord, SkipReason};
use crate::nfs::portmap::RpcRegistry;
use crate::nfs::{NfsError, NfsVersion, RawExport};
use crate::output::SendError;
use crate::pipeline::report::panic_message;
use crate::pipeline::{ConnKey, Counter, HostRef, LeaseError, RetryError};

/// Filesystem boundaries below the pseudo-root inventoried per host.
const MAX_V4_CHILDREN: usize = 64;
const MOUNT_UDP_ONLY: &str = "mountd is registered on UDP only; Niffler speaks MOUNT over TCP; \
                              target a known export as host:/path";

pub(crate) struct HostWork {
    pub host: NfsHost,
    /// `None` for an explicit-only target, which is not probed.
    pub services: Option<HostServices>,
    pub explicit: Vec<ServerPath>,
}

#[derive(Default)]
struct Listing {
    found: Vec<ExportCandidate>,
    errors: Vec<String>,
    unsupported: Vec<String>,
    /// Already logged.
    mount_udp_only: bool,
    cancelled: bool,
}

impl Listing {
    fn add(&mut self, c: ExportCandidate) {
        self.found.retain(|f| f.path != c.path);
        self.found.push(c);
    }
}

enum V4Error {
    Cancelled,
    Unsupported(String),
    Failed(String),
}

pub(crate) async fn discover_host(
    ctx: Arc<DiscoveryCtx>,
    w: HostWork,
    sinks: DiscoverySinks,
) -> Result<(), DiscoveryError> {
    let host_ref = ctx.conns.host(&w.host.addr);
    let mut listing = match &w.services {
        Some(s) => list_host(&ctx, &w.host, &host_ref, s).await,
        None => Listing::default(),
    };
    if listing.cancelled || ctx.token.is_cancelled() {
        return Ok(());
    }
    for path in &w.explicit {
        match listing.found.iter_mut().find(|c| &c.path == path) {
            Some(c) if c.skip.is_some() => {
                c.skip = None;
                c.version = ctx.forced;
            }
            Some(_) => {}
            None => listing
                .found
                .push(ExportCandidate::explicit(path.clone(), ctx.forced)),
        }
    }
    let outcome = outcome(&ctx, &w, &listing);
    let record = HostRecord {
        host: Arc::clone(&w.host.label),
        addr: w.host.ip,
        portmap: w
            .services
            .as_ref()
            .map_or_else(|| NOT_PROBED.into(), |s| s.portmap.to_string()),
        nfs_port: w
            .services
            .as_ref()
            .map_or_else(|| NOT_PROBED.into(), |s| s.nfs_port.to_string()),
        outcome,
    };
    match sinks
        .sink
        .send(DiscoveryEvent::Host(record), &ctx.token)
        .await
    {
        Ok(()) => {}
        Err(SendError::Cancelled) => return Ok(()),
        Err(SendError::Closed) => return Err(DiscoveryError::SinkClosed("output")),
    }
    process_exports(&ctx, &w.host, &host_ref, listing.found, &sinks).await
}

fn outcome(ctx: &DiscoveryCtx, w: &HostWork, l: &Listing) -> HostOutcome {
    let host = &w.host.label;
    if !l.found.is_empty() {
        ctx.stats.inc(Counter::HostsWithExports);
        return HostOutcome::Exports {
            count: u32::try_from(l.found.len()).unwrap_or(u32::MAX),
        };
    }
    if !l.unsupported.is_empty() {
        let detail = l.unsupported.join("; ");
        warn!("{host}: {detail}");
        let detail = if l.mount_udp_only {
            format!("{MOUNT_UDP_ONLY}; {detail}")
        } else {
            detail
        };
        return HostOutcome::Unsupported { detail };
    }
    if l.mount_udp_only {
        return HostOutcome::Unsupported {
            detail: MOUNT_UDP_ONLY.into(),
        };
    }
    if !l.errors.is_empty() {
        let detail = l.errors.join("; ");
        warn!("{host}: export listing failed: {detail}");
        ctx.stats.inc(Counter::HostsFailed);
        return HostOutcome::ListingFailed { detail };
    }
    warn!(
        "{host}: NFS is reachable but no exports were listed (MOUNT EXPORT empty or filtered, \
         NFSv4 pseudo-root unavailable); target a known export as {host}:/path"
    );
    HostOutcome::NoExports
}

async fn list_host(
    ctx: &DiscoveryCtx,
    host: &NfsHost,
    host_ref: &HostRef,
    s: &HostServices,
) -> Listing {
    let mut out = Listing::default();
    let registry = s.registry();
    if registry.is_some_and(RpcRegistry::mount_udp_only) {
        warn!("{}: {MOUNT_UDP_ONLY}", host.label);
        out.mount_udp_only = true;
    }
    let mut walkable_listed = false;
    for method in plan_methods(ctx.forced, s, ctx.factory.v4_available()) {
        match method {
            Method::V3Mount { port } => match mount_listing(ctx, host, port).await {
                Ok(entries) => {
                    let (version, skip) = listed_version(ctx.forced, registry);
                    walkable_listed |= skip.is_none() && !entries.is_empty();
                    for e in entries {
                        out.add(ExportCandidate {
                            path: ServerPath::from_bytes(&e.dir),
                            version: Some(version),
                            source: ExportSource::MountList,
                            groups: Some(
                                e.groups
                                    .iter()
                                    .map(|g| escape_bytes(g).into_owned())
                                    .collect(),
                            ),
                            skip: skip.clone(),
                        });
                    }
                }
                Err(RetryError::Cancelled) => out.cancelled = true,
                Err(RetryError::Exhausted { last, .. } | RetryError::Fatal(last)) => {
                    if last.is_cancelled() {
                        out.cancelled = true;
                    } else {
                        out.errors.push(format!("MOUNT EXPORT: {last}"));
                    }
                }
            },
            Method::V4Root if walkable_listed => {}
            Method::V4Root => {
                let listed = !out.found.is_empty();
                match v4_root(ctx, host_ref, listed).await {
                    Ok(found) => found.into_iter().for_each(|c| out.add(c)),
                    Err(V4Error::Cancelled) => out.cancelled = true,
                    Err(V4Error::Unsupported(e)) => {
                        if !ctx.warned_v4.swap(true, Ordering::Relaxed) {
                            warn!("NFSv4 discovery is unavailable: {e}");
                        }
                        out.unsupported.push(format!("NFSv4 pseudo-root: {e}"));
                    }
                    Err(V4Error::Failed(e)) => out.errors.push(format!("NFSv4 pseudo-root: {e}")),
                }
            }
        }
        if out.cancelled {
            break;
        }
    }
    out
}

/// The version MOUNT-listed exports are mounted with, and why they are not walked themselves.
fn listed_version(
    forced: Option<NfsVersion>,
    registry: Option<&RpcRegistry>,
) -> (NfsVersion, Option<SkipReason>) {
    match forced {
        Some(v) => (v, None),
        None if registry.is_none_or(|r| r.nfs_v3_tcp() || !r.precise()) => (NfsVersion::V3, None),
        None => (
            NfsVersion::V4,
            Some(SkipReason::NotWalkable {
                note: COVERED_BY_ROOT.into(),
            }),
        ),
    }
}

async fn mount_listing(
    ctx: &DiscoveryCtx,
    host: &NfsHost,
    port: u16,
) -> Result<Vec<RawExport>, RetryError<OpError>> {
    ctx.limits
        .listing_retry
        .run(&ctx.token, OpError::is_retryable, |_| async move {
            bounded(
                &ctx.token,
                ctx.limits.step_timeout,
                "mount export",
                ctx.probe.export_list(&host.addr, port),
            )
            .await
            .map_err(OpError::Step)?
            .map_err(OpError::Nfs)
        })
        .await
}

/// Mount + GETATTR of `/` over v4 makes `/` a walk root, even when the primary identity
/// cannot list it (the export stage retries as the owner). With nothing MOUNT-listed, the
/// filesystem boundaries in its first page are inventoried as the exports below it.
async fn v4_root(
    ctx: &DiscoveryCtx,
    host_ref: &HostRef,
    listed: bool,
) -> Result<Vec<ExportCandidate>, V4Error> {
    let root_path = ServerPath::from_raw_str("/");
    let key = ConnKey {
        export: root_path.clone(),
        version: NfsVersion::V4,
        creds: Arc::clone(&ctx.primary),
    };
    let mut lease = match bounded(
        &ctx.token,
        ctx.lease_limit(),
        "nfsv4 pseudo-root",
        ctx.conns.lease(host_ref, key),
    )
    .await
    {
        Ok(Ok(lease)) => lease,
        Err(StepError::Cancelled) | Ok(Err(LeaseError::Cancelled)) => {
            return Err(V4Error::Cancelled);
        }
        Ok(Err(LeaseError::Connect(
            e @ (NfsError::Unsupported(_)
            | NfsError::ProgramUnavailable { .. }
            | NfsError::MountRefused(_)
            | NfsError::AuthRequired(_)
            | NfsError::PermissionDenied
            | NfsError::NotFound),
        ))) => return Err(V4Error::Unsupported(e.to_string())),
        Ok(Err(e)) => return Err(V4Error::Failed(e.to_string())),
        Err(e) => return Err(V4Error::Failed(e.to_string())),
    };
    let root = lease.root().clone();
    let fh = root.clone();
    let attrs = match bounded_call(
        &ctx.token,
        &mut lease,
        ctx.op_limit(),
        "getattr",
        move |o| Box::pin(async move { o.getattr(&fh).await }),
    )
    .await
    {
        Ok(a) => a,
        Err(e) if e.is_cancelled() => return Err(V4Error::Cancelled),
        Err(e) => return Err(V4Error::Failed(e.to_string())),
    };
    let mut found = vec![ExportCandidate::v4_root()];
    if listed || !lease.is_reusable() {
        return Ok(found);
    }
    let dir = root.clone();
    match bounded_call(
        &ctx.token,
        &mut lease,
        ctx.page_limit(),
        "readdir",
        move |o| Box::pin(async move { o.readdir_page(&dir, None).await }),
    )
    .await
    {
        Ok(page) => found.extend(
            page.entries
                .iter()
                .filter(|e| {
                    e.attrs.is_dir()
                        && !e.name.is_dot_or_dotdot()
                        && e.attrs.fsid.is_some()
                        && attrs.fsid.is_some()
                        && e.attrs.fsid != attrs.fsid
                })
                .take(MAX_V4_CHILDREN)
                .map(|e| ExportCandidate {
                    path: root_path.join(e.name.as_bytes()),
                    version: Some(NfsVersion::V4),
                    source: ExportSource::V4PseudoRoot,
                    groups: None,
                    skip: Some(SkipReason::NotWalkable {
                        note: COVERED_BY_ROOT.into(),
                    }),
                }),
        ),
        Err(e) if e.is_cancelled() => return Err(V4Error::Cancelled),
        Err(e) => debug!("NFSv4 pseudo-root listing failed: {e}"),
    }
    Ok(found)
}

/// A panic loses only its own export. The pseudo-root joins the queue once a MOUNT-listed path
/// proves unmountable under forced NFSv4.
///
/// Shallower paths start first and an export reaches the walker only after the exports it is nested
/// in, so a slot never waits on an export that has not started. Only the v4 root does, for the
/// exports the user named below it: it takes one slot, and none of them waits for it.
///
/// The late pseudo-root goes ahead of the candidates not yet started; those already started are
/// only listed as nested in it.
async fn process_exports(
    ctx: &Arc<DiscoveryCtx>,
    host: &NfsHost,
    host_ref: &HostRef,
    mut candidates: Vec<ExportCandidate>,
    sinks: &DiscoverySinks,
) -> Result<(), DiscoveryError> {
    candidates.sort_by_key(|c| c.path.split('/').filter(|s| !s.is_empty()).count());
    let turns = Turn::for_candidates(&candidates);
    let mut pending: VecDeque<_> = candidates.into_iter().zip(turns).collect();
    let mut set = JoinSet::new();
    let mut labels = HashMap::new();
    let mut root_added = false;
    loop {
        while set.len() < EXPORTS_PER_HOST {
            let Some((c, turn)) = pending.pop_front() else {
                break;
            };
            let label = c.path.clone();
            let (ctx, host, host_ref, sinks) = (
                Arc::clone(ctx),
                host.clone(),
                host_ref.clone(),
                sinks.clone(),
            );
            let id = set
                .spawn(async move { process_export(&ctx, &host, &host_ref, c, turn, &sinks).await })
                .id();
            labels.insert(id, label);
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
        match joined {
            Ok((id, result)) => {
                labels.remove(&id);
                match result {
                    Ok(true) if !root_added => {
                        root_added = true;
                        let root = ExportCandidate::v4_root();
                        let waiting = pending.iter_mut().map(|(c, t)| (&*c, t));
                        let turn = Turn::late(&root, labels.values(), waiting);
                        pending.push_front((root, turn));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        set.abort_all();
                        while set.join_next().await.is_some() {}
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                let export = labels.remove(&e.id());
                if e.is_panic() {
                    ctx.stats.inc(Counter::DiscoveryPanics);
                    warn!(
                        host = %host.label,
                        export = export.as_ref().map_or("?", ServerPath::as_str),
                        "discovery task panicked: {}",
                        panic_message(&*e.into_panic())
                    );
                }
            }
        }
    }
}
