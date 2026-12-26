//! One export: claim, rules, one pooled primary session, inventory, hand-off to the walker,
//! then the checks on sessions of their own.

use std::sync::Arc;

use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{debug, info, warn};

use super::ctx::{DiscoveryCtx, DiscoverySinks, bounded, bounded_call};
use super::error::{DiscoveryError, OpError};
use super::harvest::{MAX_HARVESTED_CREDS, is_anonymous_uid, rank_creds};
use super::misconfig::run_checks;
use super::targets::NfsHost;
use crate::core::ServerPath;
use crate::core::inventory::{
    DiscoveryEvent, ExportRecord, ExportSource, MountStatus, ShareFlag, SkipReason,
};
use crate::nfs::{
    AuthCreds, DirEntry, NfsAttrs, NfsError, NfsExport, NfsFh, NfsResult, NfsVersion, ServiceProbe,
    SourcePorts,
};
use crate::output::SendError;
use crate::pipeline::{ConnKey, Counter, ExportMsg, ExportNamespace, HostRef, Lease, LeaseError};

pub(crate) const COVERED_BY_ROOT: &str = "covered by the NFSv4 pseudo-root walk of /";

#[derive(Debug, Clone)]
pub(crate) struct ExportCandidate {
    pub path: ServerPath,
    /// `None`: an explicit export in Auto mode, tried over v3 and then v4.
    pub version: Option<NfsVersion>,
    pub source: ExportSource,
    pub groups: Option<Vec<String>>,
    pub skip: Option<SkipReason>,
}

impl ExportCandidate {
    pub(crate) const fn explicit(path: ServerPath, forced: Option<NfsVersion>) -> Self {
        Self {
            path,
            version: forced,
            source: ExportSource::Explicit,
            groups: None,
            skip: None,
        }
    }

    pub(crate) fn v4_root() -> Self {
        Self {
            path: ServerPath::from_raw_str("/"),
            version: Some(NfsVersion::V4),
            source: ExportSource::V4PseudoRoot,
            groups: None,
            skip: None,
        }
    }

    fn is_v4_root(&self) -> bool {
        self.source == ExportSource::V4PseudoRoot && self.path.as_str() == "/"
    }
}

/// Holds an export's hand-off to the walker until every export of the host it is nested in
/// was handed off or dropped, so the walker always sees the outer export first. The v4 root
/// goes last instead: it covers what the exports named by the user leave.
pub(crate) struct Turn {
    after: Vec<CancellationToken>,
    /// The walk of the v4 root passes through this export.
    below_v4_root: bool,
    /// The candidates nested in this one, for the walker.
    nested: Vec<ServerPath>,
    _done: DropGuard,
}

fn nested_in(outer: &ExportCandidate, candidates: &[ExportCandidate]) -> Vec<ServerPath> {
    candidates
        .iter()
        .filter(|c| c.path.is_below(&outer.path))
        .map(|c| c.path.clone())
        .collect()
}

impl Turn {
    /// In candidate order.
    pub(crate) fn for_candidates(candidates: &[ExportCandidate]) -> Vec<Self> {
        let done: Vec<_> = candidates
            .iter()
            .map(|_| CancellationToken::new())
            .collect();
        let waits_for = |c: &ExportCandidate, o: &ExportCandidate| {
            if c.is_v4_root() {
                o.skip.is_none() && o.path.is_below(&c.path)
            } else {
                !o.is_v4_root() && c.path.is_below(&o.path)
            }
        };
        let v4_root = candidates.iter().find(|c| c.is_v4_root());
        candidates
            .iter()
            .zip(&done)
            .map(|(c, token)| Self {
                after: candidates
                    .iter()
                    .zip(&done)
                    .filter(|(o, _)| waits_for(c, o))
                    .map(|(_, t)| t.clone())
                    .collect(),
                below_v4_root: v4_root.is_some_and(|r| c.path.is_below(&r.path)),
                nested: nested_in(c, candidates),
                _done: token.clone().drop_guard(),
            })
            .collect()
    }

    /// Added after the others were dealt: `pending` candidates nested in `late` wait for it; those
    /// in `started` may precede it, but the walker is told of them.
    pub(crate) fn late<'a>(
        late: &ExportCandidate,
        started: impl IntoIterator<Item = &'a ServerPath>,
        pending: impl IntoIterator<Item = (&'a ExportCandidate, &'a mut Self)>,
    ) -> Self {
        let token = CancellationToken::new();
        let mut nested: Vec<_> = started
            .into_iter()
            .filter(|path| path.is_below(&late.path))
            .cloned()
            .collect();
        for (c, turn) in pending {
            if c.path.is_below(&late.path) {
                turn.after.push(token.clone());
                nested.push(c.path.clone());
            }
        }
        Self {
            after: Vec::new(),
            below_v4_root: false,
            nested,
            _done: token.drop_guard(),
        }
    }

    /// False when `cancel` fired first.
    async fn wait(&self, cancel: &CancellationToken) -> bool {
        for outer in &self.after {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return false,
                () = outer.cancelled() => {}
            }
        }
        true
    }
}

/// Copied out for the checks before the primary lease is dropped.
#[derive(Debug)]
pub(crate) struct ExportProbe {
    pub host: NfsHost,
    pub host_ref: HostRef,
    pub export: ServerPath,
    pub version: NfsVersion,
    pub groups: Option<Vec<String>>,
    pub root_fh: Option<NfsFh>,
    pub root_attrs: Option<NfsAttrs>,
    pub first_page: Vec<DirEntry>,
    pub mount: MountStatus,
    /// Of the primary session; `None` when unknown (a proxy).
    pub source_privileged: Option<bool>,
}

struct Primary {
    root_fh: NfsFh,
    root_attrs: Option<NfsAttrs>,
    /// `None` when the root could not be listed.
    first_page: Option<Vec<DirEntry>>,
    source_privileged: Option<bool>,
}

/// `Ok(true)`: a MOUNT-listed path could not be mounted under forced NFSv4, so the host's
/// pseudo-root has to be walked instead.
pub(crate) async fn process_export(
    ctx: &Arc<DiscoveryCtx>,
    host: &NfsHost,
    host_ref: &HostRef,
    c: ExportCandidate,
    mut turn: Turn,
    sinks: &DiscoverySinks,
) -> Result<bool, DiscoveryError> {
    let absolute = c.path.as_str().starts_with('/');
    let mut skip = c.skip.clone();
    if !absolute {
        skip = Some(SkipReason::NotWalkable {
            note: "non-absolute export path".into(),
        });
    }
    if !ctx.claim_export(&host.addr, &c.path) {
        return Ok(false);
    }
    let verdict = ctx.rules.classify_export(c.path.as_str());
    if let Some(rule) = verdict.discard {
        let rule = ctx.rules.info(rule).name;
        if skip.is_none() && c.source == ExportSource::Explicit {
            warn!(
                host = %host.label,
                export = c.path.as_str(),
                "not scanned: rule {rule} skips this export path"
            );
        }
        skip.get_or_insert_with(|| SkipReason::Discarded {
            rule: rule.to_owned(),
        });
    }
    let share_flags = verdict
        .hits
        .iter()
        .map(|h| ShareFlag {
            rule: h.rule_name.to_string(),
            triage: h.triage,
        })
        .collect();

    let mut version = c.version.unwrap_or(NfsVersion::V3);
    let mut to_root = false;
    let (mount, primary) = if absolute {
        let mut tried = None;
        for v in versions(ctx, c.version) {
            version = v;
            match open(ctx, host_ref, &c.path, v, skip.is_some()).await {
                Ok(p) => {
                    tried = Some(Ok(p));
                    break;
                }
                Err(e) if e.is_cancelled() => return Ok(false),
                Err(e) => {
                    let denied = denial(&e).is_some();
                    tried = Some(Err(e));
                    if denied {
                        break;
                    }
                }
            }
        }
        match tried {
            Some(Ok(p)) => (mounted(p.root_attrs.as_ref()), Some(p)),
            Some(Err(e)) if outside_v4_namespace(&c, version, &e) => {
                info!(
                    host = %host.label,
                    export = c.path.as_str(),
                    "not mountable over NFSv4: {e}; a MOUNT path can differ from the NFSv4 \
                     namespace, the pseudo-root walk of / covers it"
                );
                skip.get_or_insert_with(|| SkipReason::NotWalkable {
                    note: COVERED_BY_ROOT.into(),
                });
                to_root = ctx.forced == Some(NfsVersion::V4);
                (
                    MountStatus::Failed {
                        detail: e.to_string(),
                    },
                    None,
                )
            }
            Some(Err(e)) => (
                not_mounted(ctx, host, &c, &e, skip.is_none() && sinks.exports.is_some()),
                None,
            ),
            None => (MountStatus::NotAttempted, None),
        }
    } else {
        (MountStatus::NotAttempted, None)
    };

    let mut walk_version = version;
    if let Some(v3) = &primary
        && version == NfsVersion::V3
        && c.version.is_none()
        && skip.is_none()
        && turn.below_v4_root
        && ctx.rules.classify_export("/").discard.is_none()
        && sinks.exports.is_some()
    {
        match open(ctx, host_ref, &c.path, NfsVersion::V4, false).await {
            Ok(v4) if same_dir(v3, &v4) => walk_version = NfsVersion::V4,
            Err(e) if e.is_cancelled() => return Ok(false),
            _ => debug!(
                host = %host.label,
                export = c.path.as_str(),
                "not recognised over NFSv4: walked over NFSv3, and again below /"
            ),
        }
    }

    let harvested = primary.as_ref().map_or_else(Vec::new, |p| {
        rank_creds(
            p.root_attrs.as_ref().map(|a| (a.uid, a.gid)),
            p.first_page.as_deref().unwrap_or_default(),
            &ctx.primary,
            MAX_HARVESTED_CREDS,
        )
    });
    let walker = sinks
        .exports
        .as_ref()
        .filter(|_| skip.is_none() && absolute && !matches!(mount, MountStatus::Denied { .. }));
    let record = ExportRecord {
        host: Arc::clone(&host.label),
        addr: host.ip,
        export: c.path.clone(),
        version: Some(walk_version),
        source: c.source,
        groups: c.groups.clone(),
        share_flags,
        skip: skip.clone(),
        mount: mount.clone(),
        harvested: harvested.iter().map(|h| (h.uid, h.gid)).collect(),
        queued: walker.is_some(),
    };
    ctx.stats.inc(Counter::ExportsFound);
    if skip.is_some() {
        ctx.stats.inc(Counter::ExportsSkipped);
    }
    match sinks
        .sink
        .send(DiscoveryEvent::Export(record), &ctx.token)
        .await
    {
        Ok(()) => {}
        Err(SendError::Cancelled) => return Ok(false),
        Err(SendError::Closed) => return Err(DiscoveryError::SinkClosed("output")),
    }
    if let Some(tx) = walker {
        if !turn.wait(&ctx.token).await {
            return Ok(false);
        }
        let msg = ExportMsg {
            host: Arc::clone(&host.label),
            addr: Arc::clone(&host.addr),
            export: c.path.clone(),
            version: walk_version,
            namespace: if c.is_v4_root() {
                ExportNamespace::V4PseudoRoot
            } else {
                ExportNamespace::Export
            },
            harvested,
            nested: std::mem::take(&mut turn.nested),
        };
        tokio::select! {
            biased;
            () = ctx.token.cancelled() => return Ok(false),
            sent = tx.send(msg) => if sent.is_err() {
                return Err(DiscoveryError::SinkClosed("walker"));
            },
        }
        ctx.stats.inc(Counter::ExportsQueued);
    }
    drop(turn);

    let probe = ExportProbe {
        host: host.clone(),
        host_ref: host_ref.clone(),
        export: c.path,
        version,
        groups: c.groups,
        root_fh: primary.as_ref().map(|p| p.root_fh.clone()),
        root_attrs: primary.as_ref().and_then(|p| p.root_attrs.clone()),
        source_privileged: primary.as_ref().and_then(|p| p.source_privileged),
        first_page: primary.and_then(|p| p.first_page).unwrap_or_default(),
        mount,
    };
    for r in run_checks(ctx, Arc::new(probe)).await {
        let reported = r.triage().is_some();
        match sinks
            .sink
            .send(DiscoveryEvent::Misconfig(r), &ctx.token)
            .await
        {
            Ok(()) if reported => ctx.stats.inc(Counter::MisconfigsFound),
            Ok(()) => {}
            Err(SendError::Cancelled) => return Ok(false),
            Err(SendError::Closed) => return Err(DiscoveryError::SinkClosed("output")),
        }
    }
    Ok(to_root)
}

/// Whether both versions opened one directory with the same owners. Only then does the walk move
/// to v4, whose paths the walk of `/` recognises. The fsids of the two versions are not
/// comparable, and `u32::MAX` stands for an owner name that libnfs could not map. A root that v4
/// cannot list stays on v3, which may still read it.
fn same_dir(v3: &Primary, v4: &Primary) -> bool {
    let bare = |p: &Primary| {
        let attrs = p.root_attrs.clone()?;
        Some(NfsAttrs {
            fsid: None,
            ..attrs
        })
    };
    let known = |a: &NfsAttrs| a.uid != u32::MAX && a.gid != u32::MAX;
    bare(v3).is_some_and(|a| a.is_dir() && a.fileid != 0)
        && bare(v3) == bare(v4)
        && v4
            .first_page
            .as_ref()
            .is_some_and(|page| page.iter().all(|e| known(&e.attrs)))
}

/// An explicit export in Auto mode tries v3, then v4 when v3 failed for another reason than
/// a denial.
fn versions(ctx: &DiscoveryCtx, version: Option<NfsVersion>) -> Vec<NfsVersion> {
    match version {
        Some(v) => vec![v],
        None if ctx.factory.v4_available() => vec![NfsVersion::V3, NfsVersion::V4],
        None => vec![NfsVersion::V3],
    }
}

/// The lease is dropped before anything is sent. For an export nobody will walk it is poisoned, so
/// it is closed instead of pooled.
async fn open(
    ctx: &DiscoveryCtx,
    host_ref: &HostRef,
    path: &ServerPath,
    version: NfsVersion,
    unwalked: bool,
) -> Result<Primary, OpError> {
    let key = ConnKey {
        export: path.clone(),
        version,
        creds: Arc::clone(&ctx.primary),
    };
    let mut lease = bounded(
        &ctx.token,
        ctx.lease_limit(),
        "mount",
        ctx.conns.lease(host_ref, key),
    )
    .await
    .map_err(OpError::Step)?
    .map_err(OpError::Lease)?;
    let root_fh = lease.root().clone();
    let source_privileged = lease.source_privileged();
    let fh = root_fh.clone();
    let root_attrs = match bounded_call(
        &ctx.token,
        &mut lease,
        ctx.op_limit(),
        "getattr",
        move |o| Box::pin(async move { o.getattr(&fh).await }),
    )
    .await
    {
        Ok(a) => Some(a),
        Err(e) if e.is_cancelled() => return Err(e),
        Err(e) => {
            debug!(export = path.as_str(), "root attributes unavailable: {e}");
            lease.root_attrs()
        }
    };
    let first_page = first_page(ctx, &mut lease, &root_fh, root_attrs.as_ref()).await?;
    if unwalked {
        lease.poison();
    }
    Ok(Primary {
        root_fh,
        root_attrs,
        first_page,
        source_privileged,
    })
}

/// One page as the primary identity, or as the root's owner when that is denied (on the
/// same connection). `None` after any other failure.
async fn first_page(
    ctx: &DiscoveryCtx,
    lease: &mut Lease,
    root: &NfsFh,
    root_attrs: Option<&NfsAttrs>,
) -> Result<Option<Vec<DirEntry>>, OpError> {
    let owner = root_attrs
        .map(|a| AuthCreds::new(a.uid, a.gid))
        .filter(|o| o.uid != ctx.primary.uid && !is_anonymous_uid(o.uid));
    match page(ctx, lease, root).await {
        Ok(entries) => return Ok(entries),
        Err(e) if e.is_cancelled() => return Err(e),
        Err(OpError::Nfs(NfsError::PermissionDenied)) if owner.is_some() => {}
        Err(e) => {
            debug!("first listing page unavailable: {e}");
            return Ok(None);
        }
    }
    let Some(owner) = owner else {
        return Ok(None);
    };
    if lease.set_creds(&Arc::new(owner)).is_err() {
        return Ok(None);
    }
    match page(ctx, lease, root).await {
        Ok(entries) => Ok(entries),
        Err(e) if e.is_cancelled() => Err(e),
        Err(e) => {
            debug!("first listing page unavailable as the root's owner: {e}");
            Ok(None)
        }
    }
}

async fn page(
    ctx: &DiscoveryCtx,
    lease: &mut Lease,
    root: &NfsFh,
) -> Result<Option<Vec<DirEntry>>, OpError> {
    if !lease.is_reusable() {
        return Ok(None);
    }
    let dir = root.clone();
    bounded_call(&ctx.token, lease, ctx.page_limit(), "readdir", move |o| {
        Box::pin(async move { o.readdir_page(&dir, None).await })
    })
    .await
    .map(|p| Some(p.entries))
}

fn mounted(attrs: Option<&NfsAttrs>) -> MountStatus {
    MountStatus::Mounted {
        root_uid: attrs.map(|a| a.uid),
        root_gid: attrs.map(|a| a.gid),
        root_mode: attrs.map(|a| a.mode),
    }
}

/// A MOUNT-listed path missing from the server's NFSv4 namespace (ganesha `Pseudo` != `Path`,
/// a knfsd `fsid=0` root). Over v4, `MountRefused` only stands for NOENT or NOTDIR.
fn outside_v4_namespace(c: &ExportCandidate, version: NfsVersion, e: &OpError) -> bool {
    c.source == ExportSource::MountList
        && version == NfsVersion::V4
        && matches!(
            denial(e),
            Some(NfsError::NotFound | NfsError::MountRefused(_))
        )
}

/// The server refused this identity or export; anything else leaves the walker to decide.
fn denial(e: &OpError) -> Option<&NfsError> {
    match e {
        OpError::Nfs(e) | OpError::Lease(LeaseError::Connect(e))
            if matches!(
                e,
                NfsError::MountRefused(_)
                    | NfsError::AuthRequired(_)
                    | NfsError::PermissionDenied
                    | NfsError::NotFound
            ) =>
        {
            Some(e)
        }
        _ => None,
    }
}

fn not_mounted(
    ctx: &DiscoveryCtx,
    host: &NfsHost,
    c: &ExportCandidate,
    e: &OpError,
    walked: bool,
) -> MountStatus {
    let (host, export) = (&host.label, c.path.as_str());
    if denial(e).is_some() {
        ctx.stats.inc(Counter::ExportsDenied);
        ctx.stats.inc(Counter::ExportsMountDenied);
        let ports = ctx.factory.source_ports();
        if ports != SourcePorts::Proxied
            && let Some(advice) = ports.advice()
        {
            warn!(
                %host,
                export,
                "mount denied: {e}; the export may require a reserved source port: {advice}"
            );
        } else if c.source == ExportSource::Explicit {
            warn!(%host, export, "mount denied: {e}");
        } else {
            info!(%host, export, "mount denied: {e}");
        }
        return MountStatus::Denied {
            detail: e.to_string(),
        };
    }
    if walked {
        warn!(%host, export, "mount failed; the walker retries it: {e}");
    } else {
        info!(%host, export, "mount failed: {e}");
    }
    MountStatus::Failed {
        detail: e.to_string(),
    }
}

/// Shell entry point.
pub async fn list_exports(probe: &dyn ServiceProbe, host: &NfsHost) -> NfsResult<Vec<NfsExport>> {
    probe.list_exports(&host.addr).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfs::NfsFileType;

    type Change<'a> = &'a dyn Fn(&mut NfsAttrs);

    #[test]
    fn only_equal_directories_with_known_owners_are_the_same() {
        let dir = NfsAttrs {
            file_type: NfsFileType::Directory,
            size: 4096,
            mode: 0o755,
            uid: 10,
            gid: 20,
            mtime: 1000,
            fileid: 7,
            fsid: Some(1),
        };
        let opened = |root_attrs: Option<NfsAttrs>, owners: &[(u32, u32)]| Primary {
            root_fh: NfsFh::new(vec![1]),
            root_attrs,
            first_page: Some(
                owners
                    .iter()
                    .map(|&(uid, gid)| DirEntry {
                        name: "f".into(),
                        fh: NfsFh::new(vec![2]),
                        attrs: NfsAttrs {
                            uid,
                            gid,
                            ..NfsAttrs::default()
                        },
                    })
                    .collect(),
            ),
            source_privileged: None,
        };
        let same = |change: Change| {
            let mut other = dir.clone();
            change(&mut other);
            same_dir(&opened(Some(dir.clone()), &[]), &opened(Some(other), &[]))
        };
        assert!(same(&|_| {}));
        assert!(same(&|a| a.fsid = Some(2)));
        assert!(same(&|a| a.fsid = None));
        let changes: [(&str, Change); 7] = [
            ("type", &|a| a.file_type = NfsFileType::Regular),
            ("size", &|a| a.size += 1),
            ("mode", &|a| a.mode = 0o700),
            ("uid", &|a| a.uid += 1),
            ("gid", &|a| a.gid += 1),
            ("mtime", &|a| a.mtime += 1),
            ("fileid", &|a| a.fileid += 1),
        ];
        for (what, change) in changes {
            assert!(!same(change), "{what}");
        }

        let twice =
            |attrs: Option<NfsAttrs>| same_dir(&opened(attrs.clone(), &[]), &opened(attrs, &[]));
        assert!(!twice(None));
        let no_id = NfsAttrs {
            fileid: 0,
            ..dir.clone()
        };
        assert!(!twice(Some(no_id)));
        let file = NfsAttrs {
            file_type: NfsFileType::Regular,
            ..dir.clone()
        };
        assert!(!twice(Some(file)));
        for (owners, want) in [
            (&[(0, 0), (1000, 1000)][..], true),
            (&[(0, 0), (u32::MAX, 0)], false),
            (&[(0, u32::MAX)], false),
        ] {
            let v4 = opened(Some(dir.clone()), owners);
            assert_eq!(same_dir(&opened(Some(dir.clone()), &[]), &v4), want);
        }
        let mut unlisted = opened(Some(dir.clone()), &[]);
        unlisted.first_page = None;
        assert!(!same_dir(&opened(Some(dir), &[]), &unlisted));
    }
}
