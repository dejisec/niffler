use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use crate::core::ServerPath;
use crate::nfs::{NfsAttrs, NfsFh};
use crate::pipeline::{ExportCtx, ExportId, HostRef};

/// How a directory is recognised under another name or through another export.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum DirKey {
    Id {
        fsid: u64,
        fileid: u64,
    },
    /// A path in the host's NFSv4 namespace.
    Path(Box<str>),
    /// Only when the attributes carry no identity.
    Fh(Box<[u8]>),
}

impl DirKey {
    /// Recognises a directory again within one walk.
    #[must_use]
    pub(crate) fn of(attrs: &NfsAttrs, fh: &NfsFh) -> Self {
        match attrs.identity() {
            Some((fsid, fileid)) => Self::Id { fsid, fileid },
            None => Self::Fh(fh.as_bytes().into()),
        }
    }

    /// Every v4 export is a view of one namespace, in which a path names one directory: v4 handles
    /// are export-relative paths, libnfs before 6 reports no fsid, and a junction's listed
    /// attributes need not match the export root behind it.
    #[must_use]
    pub(crate) fn across_exports(&self, path: &ServerPath, ctx: &ExportCtx) -> Self {
        if ctx.is_v4() {
            Self::Path(path.as_str().into())
        } else {
            self.clone()
        }
    }
}

/// Directories this deep (absolute components) or shallower are claimed, so an export that
/// arrives after its parent walked through its root is reported covered.
pub(crate) const NEST_DEPTH: usize = 4;
/// Shallow claims of a host outlive its last export by this long.
pub(crate) const NEST_GRACE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Claim {
    New,
    Covered { by: ServerPath },
}

#[derive(Default)]
struct HostClaims {
    roots: HashMap<DirKey, (ExportId, ServerPath)>,
    shallow: HashMap<DirKey, (ExportId, ServerPath)>,
    /// Claims on expected roots: kept past `NEST_GRACE`, since the nested export may arrive
    /// long after the outer walk.
    pinned: HashMap<DirKey, (ExportId, ServerPath)>,
    /// Roots of nested exports, held or listed by discovery, with the exports that expect
    /// them: claimed at any depth.
    expected: HashMap<ServerPath, Vec<ExportId>>,
    busy: usize,
    idle_since: Option<Instant>,
}

impl HostClaims {
    fn owner(&self, key: &DirKey, me: ExportId) -> Option<&ServerPath> {
        self.roots
            .get(key)
            .or_else(|| self.pinned.get(key))
            .or_else(|| self.shallow.get(key))
            .filter(|(id, _)| *id != me)
            .map(|(_, path)| path)
    }
}

/// Which export walked which directory, per host: export roots and shallow directories.
#[derive(Default)]
pub(crate) struct VisitedRegistry {
    hosts: Mutex<HashMap<u64, HostClaims>>,
}

impl VisitedRegistry {
    fn hosts(&self) -> MutexGuard<'_, HashMap<u64, HostClaims>> {
        self.hosts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn claim_root(&self, host: &HostRef, key: DirKey, ctx: &ExportCtx) -> Claim {
        let mut hosts = self.hosts();
        let claims = hosts.entry(host.id()).or_default();
        if let Some(by) = claims.owner(&key, ctx.id) {
            return Claim::Covered { by: by.clone() };
        }
        claims.roots.insert(key, (ctx.id, ctx.export.clone()));
        Claim::New
    }

    /// The other export that walks this directory, if one claimed it.
    pub(crate) fn walked_by(
        &self,
        host: &HostRef,
        key: &DirKey,
        ctx: &ExportCtx,
    ) -> Option<ServerPath> {
        let hosts = self.hosts();
        hosts.get(&host.id())?.owner(key, ctx.id).cloned()
    }

    /// `Covered` when the directory is another export's root, or a shallow or expected
    /// directory another export already walked.
    pub(crate) fn claim_dir(
        &self,
        host: &HostRef,
        key: &DirKey,
        path: &ServerPath,
        abs_depth: usize,
        ctx: &ExportCtx,
    ) -> Claim {
        let mut hosts = self.hosts();
        let claims = hosts.entry(host.id()).or_default();
        if let Some(by) = claims.owner(key, ctx.id) {
            return Claim::Covered { by: by.clone() };
        }
        let claimed = if claims.expected.contains_key(path) {
            &mut claims.pinned
        } else if abs_depth <= NEST_DEPTH {
            &mut claims.shallow
        } else {
            return Claim::New;
        };
        claimed
            .entry(key.clone())
            .or_insert_with(|| (ctx.id, ctx.export.clone()));
        Claim::New
    }

    /// Gives up `ctx`'s claim on a directory it will not walk.
    pub(crate) fn release_dir(&self, host: &HostRef, key: &DirKey, ctx: &ExportCtx) {
        if let Some(claims) = self.hosts().get_mut(&host.id()) {
            for claimed in [&mut claims.shallow, &mut claims.pinned] {
                if claimed.get(key).is_some_and(|(id, _)| *id == ctx.id) {
                    claimed.remove(key);
                }
            }
        }
    }

    /// Gives up every claim of an export whose walk stopped early, so a nested export that
    /// arrives later walks its own tree.
    pub(crate) fn release_export(&self, host: &HostRef, ctx: &ExportCtx) {
        if let Some(claims) = self.hosts().get_mut(&host.id()) {
            claims.roots.retain(|_, (id, _)| *id != ctx.id);
            claims.shallow.retain(|_, (id, _)| *id != ctx.id);
            claims.pinned.retain(|_, (id, _)| *id != ctx.id);
        }
    }

    /// `ctx` waits for an outer walk, which claims its root whatever its depth.
    pub(crate) fn expect_root(&self, host: &HostRef, ctx: &ExportCtx) {
        self.expect(host, ctx, std::slice::from_ref(&ctx.export));
    }

    /// Exports nested in `ctx`, sent after it: its walk claims their roots whatever their
    /// depth, so they are `Covered` however late they arrive.
    pub(crate) fn expect(&self, host: &HostRef, ctx: &ExportCtx, roots: &[ServerPath]) {
        if roots.is_empty() {
            return;
        }
        let mut hosts = self.hosts();
        let expected = &mut hosts.entry(host.id()).or_default().expected;
        for root in roots {
            let ids = expected
                .entry(root.clone().without_trailing_slash())
                .or_default();
            if !ids.contains(&ctx.id) {
                ids.push(ctx.id);
            }
        }
    }

    /// Claims already recorded stay.
    pub(crate) fn unexpect(&self, host: &HostRef, ctx: &ExportCtx) {
        if let Some(claims) = self.hosts().get_mut(&host.id()) {
            claims.expected.retain(|_, ids| {
                ids.retain(|id| *id != ctx.id);
                !ids.is_empty()
            });
        }
    }

    /// The shallow claims of `host` are kept until the export finishes.
    pub(crate) fn export_queued(&self, host: &HostRef) {
        let mut hosts = self.hosts();
        let claims = hosts.entry(host.id()).or_default();
        claims.busy += 1;
        claims.idle_since = None;
    }

    pub(crate) fn export_finished(&self, host: &HostRef) {
        if let Some(claims) = self.hosts().get_mut(&host.id()) {
            claims.busy = claims.busy.saturating_sub(1);
            if claims.busy == 0 {
                claims.idle_since = Some(Instant::now());
            }
        }
    }

    pub(crate) fn prune_idle(&self, now: Instant) {
        for claims in self.hosts().values_mut() {
            if claims
                .idle_since
                .is_some_and(|t| now.saturating_duration_since(t) >= NEST_GRACE)
            {
                claims.shallow = HashMap::new();
                claims.idle_since = None;
            }
        }
    }

    pub(crate) fn clear(&self) {
        self.hosts().clear();
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.hosts().is_empty()
    }
}

/// The directories one export walked, as keyed 64-bit hashes: about 10 bytes per directory.
/// A collision skips one directory, counted as a cycle; the per-run key keeps a server from
/// forcing one.
pub(crate) struct CycleSet {
    seen: HashSet<u64>,
    key: RandomState,
}

impl CycleSet {
    pub(crate) fn new() -> Self {
        Self {
            seen: HashSet::new(),
            key: RandomState::new(),
        }
    }

    /// False when `key` was seen before.
    pub(crate) fn insert(&mut self, key: &DirKey) -> bool {
        self.seen.insert(self.key.hash_one(key))
    }
}
