//! The misconfiguration checks of one export, each in its own task with its own session,
//! connection slot and budget. Every check that runs leaves a record, whatever its status.

pub mod insecure;
pub mod root_squash;
pub mod subtree;
pub mod world;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tracing::warn;

use super::ctx::{CHECK_SLOT_WAIT, DiscoveryCtx, bounded, drain};
use super::error::StepError;
use super::export::ExportProbe;
use crate::core::inventory::{CheckStatus, MisconfigKind, MisconfigRecord, MountStatus};
use crate::nfs::{NfsError, NfsOps, NfsResult};
use crate::pipeline::report::panic_message;
use crate::pipeline::{Counter, LeaseError, RawPermit};
use insecure::InsecureStep;

type Verdict = (CheckStatus, String);

pub(crate) async fn run_checks(
    ctx: &Arc<DiscoveryCtx>,
    p: Arc<ExportProbe>,
) -> Vec<MisconfigRecord> {
    let record = |kind, (status, evidence): Verdict| MisconfigRecord {
        host: Arc::clone(&p.host.label),
        export: p.export.clone(),
        kind,
        status,
        evidence,
    };
    let mut out = Vec::new();
    if let Some(groups) = &p.groups {
        out.push(record(
            MisconfigKind::WorldExport,
            world::check_world_export(groups),
        ));
    }
    if p.mount == MountStatus::NotAttempted {
        return out;
    }
    let mut kinds = vec![MisconfigKind::InsecurePort];
    if ctx.checks.root_squash {
        kinds.push(MisconfigKind::NoRootSquash);
    }
    if ctx.checks.subtree_escape {
        kinds.push(MisconfigKind::SubtreeEscape);
    }
    let mut set = JoinSet::new();
    let mut spawned = HashMap::new();
    for kind in kinds {
        let (ctx, p) = (Arc::clone(ctx), Arc::clone(&p));
        let id = set.spawn(async move { check(&ctx, &p, kind).await }).id();
        spawned.insert(id, kind);
    }
    loop {
        let joined = tokio::select! {
            biased;
            () = ctx.token.cancelled() => {
                drain(&mut set).await;
                return out;
            }
            j = set.join_next_with_id() => j,
        };
        match joined {
            None => return out,
            Some(Ok((id, verdict))) => {
                if let (Some(kind), Some(v)) = (spawned.remove(&id), verdict) {
                    out.push(record(kind, v));
                }
            }
            Some(Err(e)) if e.is_panic() => {
                let Some(kind) = spawned.remove(&e.id()) else {
                    continue;
                };
                let msg = panic_message(&*e.into_panic());
                ctx.stats.inc(Counter::DiscoveryPanics);
                warn!(
                    host = %p.host.label,
                    export = p.export.as_str(),
                    "{} check panicked: {msg}",
                    kind.as_str()
                );
                out.push(record(
                    kind,
                    (CheckStatus::Inconclusive, format!("check panicked: {msg}")),
                ));
            }
            Some(Err(_)) => {}
        }
    }
}

/// `None` when the check was cancelled.
async fn check(ctx: &DiscoveryCtx, p: &ExportProbe, kind: MisconfigKind) -> Option<Verdict> {
    match kind {
        MisconfigKind::InsecurePort => insecure_port(ctx, p).await,
        MisconfigKind::NoRootSquash => no_root_squash(ctx, p).await,
        MisconfigKind::SubtreeEscape => subtree_escape(ctx, p).await,
        MisconfigKind::WorldExport => None,
    }
}

fn not_mounted(m: &MountStatus) -> Option<Verdict> {
    let detail = match m {
        MountStatus::Mounted { .. } => return None,
        MountStatus::NotAttempted => "not attempted",
        MountStatus::Denied { detail } | MountStatus::Failed { detail } => detail,
    };
    Some((
        CheckStatus::Inconclusive,
        format!("export not mounted: {detail}"),
    ))
}

/// The wait is bounded apart from the check's budget, so a host the walker saturates defers the
/// check instead of failing it.
async fn slot(ctx: &DiscoveryCtx, p: &ExportProbe) -> Result<RawPermit, Option<Verdict>> {
    match bounded(
        &ctx.token,
        CHECK_SLOT_WAIT,
        "slot",
        ctx.conns.acquire_raw(&p.host_ref),
    )
    .await
    {
        Ok(Ok(permit)) => Ok(permit),
        Err(StepError::Cancelled) | Ok(Err(LeaseError::Cancelled)) => Err(None),
        Ok(Err(e)) => Err(Some((
            CheckStatus::Inconclusive,
            format!("no connection slot: {e}"),
        ))),
        Err(StepError::Timeout { .. }) => Err(Some((
            CheckStatus::Inconclusive,
            format!(
                "deferred: no free connection slot for {} within {} s (the walker is using all {})",
                p.host.label,
                CHECK_SLOT_WAIT.as_secs(),
                ctx.conns.limits().max_per_host
            ),
        ))),
    }
}

async fn budgeted(
    ctx: &DiscoveryCtx,
    budget: Duration,
    op: &'static str,
    body: impl Future<Output = Verdict>,
) -> Option<Verdict> {
    match bounded(&ctx.token, budget, op, body).await {
        Ok(v) => Some(v),
        Err(StepError::Cancelled) => None,
        Err(e @ StepError::Timeout { .. }) => Some((CheckStatus::Inconclusive, e.to_string())),
    }
}

/// A raw session as the primary identity, closed when the check ends.
async fn session(ctx: &DiscoveryCtx, p: &ExportProbe) -> NfsResult<Box<dyn NfsOps>> {
    ctx.factory
        .get_unforced(p.version)
        .connect(&p.host.addr, p.export.as_str(), &ctx.primary)
        .await
}

fn session_failed(e: &NfsError) -> Verdict {
    (
        CheckStatus::Inconclusive,
        format!("cannot open a check session: {e}"),
    )
}

fn budget(ctx: &DiscoveryCtx, rpcs: usize) -> Duration {
    ctx.opts.max_connect_time()
        + ctx
            .opts
            .rpc_timeout
            .saturating_mul(u32::try_from(rpcs).unwrap_or(u32::MAX))
}

async fn insecure_port(ctx: &DiscoveryCtx, p: &ExportProbe) -> Option<Verdict> {
    if let Some(v) = not_mounted(&p.mount) {
        return Some(v);
    }
    let step = insecure::insecure_status(p.source_privileged, ctx.opts.proxy.is_some());
    if let InsecureStep::Decided(status, why) = step {
        return Some((status, why));
    }
    let Some(unprivileged) = &ctx.unprivileged else {
        return Some((
            CheckStatus::Inconclusive,
            "no unprivileged connector could be built".into(),
        ));
    };
    let _permit = match slot(ctx, p).await {
        Ok(permit) => permit,
        Err(v) => return v,
    };
    let limit = budget(ctx, 3);
    let connector = unprivileged.get_unforced(p.version);
    budgeted(
        ctx,
        limit + Duration::from_secs(1),
        "insecure_port check",
        insecure::probe_unprivileged(
            connector.as_ref(),
            &p.host.addr,
            p.export.as_str(),
            &ctx.primary,
            limit,
        ),
    )
    .await
}

async fn no_root_squash(ctx: &DiscoveryCtx, p: &ExportProbe) -> Option<Verdict> {
    if let Some(v) = not_mounted(&p.mount) {
        return Some(v);
    }
    let _permit = match slot(ctx, p).await {
        Ok(permit) => permit,
        Err(v) => return v,
    };
    let rpcs = 2 + root_squash::MAX_CANDIDATE_DIRS + 2 * root_squash::MAX_CANDIDATES;
    budgeted(ctx, budget(ctx, rpcs), "no_root_squash check", async {
        let mut s = match session(ctx, p).await {
            Ok(s) => s,
            Err(e) => return session_failed(&e),
        };
        let root = p.root_fh.clone().unwrap_or_else(|| s.root_handle().clone());
        root_squash::check(
            s.as_mut(),
            &root,
            p.root_attrs.as_ref(),
            &p.first_page,
            &ctx.primary,
            ctx.op_limit(),
        )
        .await
    })
    .await
}

async fn subtree_escape(ctx: &DiscoveryCtx, p: &ExportProbe) -> Option<Verdict> {
    if let Some(v) = not_mounted(&p.mount) {
        return Some(v);
    }
    let (Some(root_fh), Some(root_attrs)) = (&p.root_fh, &p.root_attrs) else {
        return Some((
            CheckStatus::Inconclusive,
            "export root attributes unavailable".into(),
        ));
    };
    let forged = match subtree::plan_escape(p.version, root_fh, Some(root_attrs), &p.first_page) {
        Ok(forged) => forged,
        Err(v) => return Some(v),
    };
    let _permit = match slot(ctx, p).await {
        Ok(permit) => permit,
        Err(v) => return v,
    };
    let names: Vec<String> = p
        .first_page
        .iter()
        .map(|e| e.name.to_escaped().into_owned())
        .collect();
    let limit = budget(ctx, subtree::MAX_FORGED + 2);
    budgeted(ctx, limit, "subtree_escape check", async {
        let mut s = match session(ctx, p).await {
            Ok(s) => s,
            Err(e) => return session_failed(&e),
        };
        subtree::try_escape(s.as_mut(), &forged, root_attrs, &names, ctx.op_limit()).await
    })
    .await
}

#[cfg(test)]
mod tests;
