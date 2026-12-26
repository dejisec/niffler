//! NoRootSquash: a read-only differential ACCESS check. On knfsd and ganesha an unsquashed
//! uid 0 has DAC override, while a squashed root becomes the anonymous id and is denied on
//! private objects it does not own; a `nobody` control on the same object turns servers that
//! grant everything into Inconclusive.

use std::collections::VecDeque;
use std::time::Duration;

use tokio::time::timeout;

use crate::config::defaults;
use crate::core::inventory::CheckStatus;
use crate::discovery::harvest::is_anonymous_uid;
use crate::nfs::types::{ACCESS3_LOOKUP, ACCESS3_READ};
use crate::nfs::{
    AuthCreds, DirEntry, FileName, NfsAttrs, NfsError, NfsFh, NfsFileType, NfsOps, NfsVersion,
};

pub const MAX_CANDIDATES: usize = 4;
/// Listings the search may read below the export root's first page.
pub const MAX_CANDIDATE_DIRS: usize = 8;
const ROOT_OWNED_SLOTS: usize = 2;
const OWNER_SLOTS: usize = MAX_CANDIDATES - ROOT_OWNED_SLOTS;
const MAX_DEPTH: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub fh: NfsFh,
    /// Export-relative, escaped.
    pub path: String,
    pub is_dir: bool,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    Granted,
    Denied,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessProbe {
    /// Owner of the probed object.
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub path: String,
    pub root_owned: bool,
    pub root: Grant,
    pub control: Grant,
    /// The first error of either probe.
    pub error: Option<String>,
}

/// Denies every non-owner read: the owner is not anonymous, the group is not nobody's, and
/// no group or other read (plus search, for directories) bit is set.
#[must_use]
pub fn is_private(a: &NfsAttrs) -> bool {
    let open_bits = match a.file_type {
        NfsFileType::Directory => 0o055,
        NfsFileType::Regular => 0o044,
        _ => return false,
    };
    !is_anonymous_uid(a.uid) && a.gid != defaults::GID && a.mode & open_bits == 0
}

#[derive(Default)]
struct Picker {
    root_owned: Vec<Candidate>,
    owners: Vec<Candidate>,
}

impl Picker {
    fn offer(&mut self, fh: &NfsFh, a: &NfsAttrs, path: impl FnOnce() -> String) {
        if !is_private(a) {
            return;
        }
        let slot = if a.uid == 0 {
            (self.root_owned.len() < ROOT_OWNED_SLOTS).then_some(&mut self.root_owned)
        } else {
            (self.owners.len() < OWNER_SLOTS && !self.owners.iter().any(|c| c.uid == a.uid))
                .then_some(&mut self.owners)
        };
        if let Some(slot) = slot {
            slot.push(Candidate {
                fh: fh.clone(),
                path: path(),
                is_dir: a.is_dir(),
                uid: a.uid,
                gid: a.gid,
                mode: a.mode,
            });
        }
    }

    fn full(&self) -> bool {
        self.root_owned.len() == ROOT_OWNED_SLOTS && self.owners.len() == OWNER_SLOTS
    }

    fn finish(mut self) -> Vec<Candidate> {
        self.root_owned.append(&mut self.owners);
        self.root_owned
    }
}

fn child_path(dir: &str, name: &FileName) -> String {
    let sep = if dir.ends_with('/') { "" } else { "/" };
    format!("{dir}{sep}{}", name.to_escaped())
}

/// `dir` itself if private, then private entries; root-owned first, then distinct non-root owners.
/// `dir_path` prefixes [`Candidate::path`].
#[must_use]
pub fn find_candidates(
    dir: Option<(&NfsFh, &NfsAttrs)>,
    entries: &[DirEntry],
    dir_path: &str,
) -> Vec<Candidate> {
    let mut picker = Picker::default();
    if let Some((fh, a)) = dir {
        picker.offer(fh, a, || dir_path.to_owned());
    }
    for e in entries {
        picker.offer(&e.fh, &e.attrs, || child_path(dir_path, &e.name));
    }
    picker.finish()
}

/// Private directories are candidates, not search paths. Over v4, ACCESS is path-based, so
/// only world-searchable directories are entered: every candidate below the root then has
/// ancestors that uid 0 and nobody can both traverse.
fn descend(a: &NfsAttrs, version: NfsVersion) -> bool {
    a.is_dir() && !is_private(a) && (version == NfsVersion::V3 || a.mode & 0o001 != 0)
}

/// Breadth-first search over [`find_candidates`]: the root and `first_page`, then at most
/// [`MAX_CANDIDATE_DIRS`] one-page listings of directories at most two levels below the root.
/// Listings run as the session's current identity, which the caller sets.
pub async fn collect_candidates(
    s: &mut dyn NfsOps,
    root: &NfsFh,
    root_attrs: Option<&NfsAttrs>,
    first_page: &[DirEntry],
    version: NfsVersion,
    op_limit: Duration,
) -> Vec<Candidate> {
    let mut picker = Picker::default();
    let mut queue = VecDeque::new();
    let visit = |picker: &mut Picker,
                 queue: &mut VecDeque<(NfsFh, String, usize)>,
                 entries: &[DirEntry],
                 dir: &str,
                 depth: usize| {
        for e in entries {
            picker.offer(&e.fh, &e.attrs, || child_path(dir, &e.name));
            if depth < MAX_DEPTH && descend(&e.attrs, version) {
                queue.push_back((e.fh.clone(), child_path(dir, &e.name), depth + 1));
            }
        }
    };

    if let Some(a) = root_attrs {
        picker.offer(root, a, || "/".to_owned());
    }
    visit(&mut picker, &mut queue, first_page, "/", 0);
    let mut listings = 0;
    while !picker.full() && listings < MAX_CANDIDATE_DIRS {
        let Some((fh, path, depth)) = queue.pop_front() else {
            break;
        };
        listings += 1;
        match timeout(op_limit, s.readdir_page(&fh, None)).await {
            Ok(Ok(page)) => visit(&mut picker, &mut queue, &page.entries, &path, depth),
            Ok(Err(e)) => {
                tracing::debug!(dir = %path, error = %e, "root-squash search: listing failed")
            }
            Err(_) => tracing::debug!(dir = %path, "root-squash search: listing timed out"),
        }
        if !s.is_usable() {
            break;
        }
    }
    picker.finish()
}

async fn grant(s: &mut dyn NfsOps, c: &Candidate, op_limit: Duration) -> (Grant, Option<String>) {
    let want = if c.is_dir {
        ACCESS3_READ | ACCESS3_LOOKUP
    } else {
        ACCESS3_READ
    };
    match timeout(op_limit, s.access(&c.fh, want)).await {
        Ok(Ok(got)) if got & want == want => (Grant::Granted, None),
        Ok(Ok(_) | Err(NfsError::PermissionDenied)) => (Grant::Denied, None),
        Ok(Err(e)) => (Grant::Error, Some(format!("ACCESS on {}: {e}", c.path))),
        Err(_) => (
            Grant::Error,
            Some(format!("ACCESS on {} timed out after {op_limit:?}", c.path)),
        ),
    }
}

async fn grant_as(
    s: &mut dyn NfsOps,
    who: &AuthCreds,
    c: &Candidate,
    op_limit: Duration,
) -> (Grant, Option<String>) {
    match s.set_auth(who) {
        Ok(()) => grant(s, c, op_limit).await,
        Err(e) => (
            Grant::Error,
            Some(format!("cannot switch to uid {}: {e}", who.uid)),
        ),
    }
}

fn probe_of(
    c: &Candidate,
    root: (Grant, Option<String>),
    control: (Grant, Option<String>),
) -> AccessProbe {
    AccessProbe {
        uid: c.uid,
        gid: c.gid,
        mode: c.mode,
        path: c.path.clone(),
        root_owned: c.uid == 0,
        root: root.0,
        control: control.0,
        error: root.1.or(control.1),
    }
}

/// Two sessions: `root` authenticates as uid 0, `control` as nobody.
pub async fn root_squash_probe(
    root: &mut dyn NfsOps,
    control: &mut dyn NfsOps,
    candidates: &[Candidate],
    op_limit: Duration,
) -> Vec<AccessProbe> {
    let mut out = Vec::with_capacity(candidates.len());
    for c in candidates {
        let r = grant(root, c, op_limit).await;
        let k = grant(control, c, op_limit).await;
        out.push(probe_of(c, r, k));
        if !root.is_usable() || !control.is_usable() {
            break;
        }
    }
    out
}

/// One session: switches to uid 0 and to nobody around each ACCESS, then back to `restore`.
pub async fn root_squash_probe_switching(
    s: &mut dyn NfsOps,
    candidates: &[Candidate],
    restore: &AuthCreds,
    op_limit: Duration,
) -> Vec<AccessProbe> {
    let (root, nobody) = (AuthCreds::root(), AuthCreds::nobody());
    let mut out = Vec::with_capacity(candidates.len());
    for c in candidates {
        let r = grant_as(s, &root, c, op_limit).await;
        let k = grant_as(s, &nobody, c, op_limit).await;
        out.push(probe_of(c, r, k));
        if !s.is_usable() {
            break;
        }
    }
    if let Err(e) = s.set_auth(restore) {
        tracing::debug!(uid = restore.uid, error = %e, "root-squash probe: cannot restore the identity");
    }
    out
}

/// In order: a granted control, root-owned evidence, the owners uid 0 was granted on, denials,
/// errors. Root `Granted` counts only where the control was `Denied`.
#[must_use]
pub fn decide(probes: &[AccessProbe]) -> (CheckStatus, String) {
    if probes.is_empty() {
        return (
            CheckStatus::Inconclusive,
            format!(
                "no private object found in the export root or {MAX_CANDIDATE_DIRS} directories below it"
            ),
        );
    }
    if let Some(p) = probes.iter().find(|p| p.control == Grant::Granted) {
        return (
            CheckStatus::Inconclusive,
            format!(
                "nobody was also granted READ on {}: ACL or permissive server",
                p.path
            ),
        );
    }
    let granted = |p: &&AccessProbe| p.root == Grant::Granted && p.control == Grant::Denied;
    let denied = |p: &&AccessProbe| p.root == Grant::Denied;

    if let Some(p) = probes.iter().filter(|p| p.root_owned).find(granted) {
        return (
            CheckStatus::Confirmed,
            format!(
                "uid 0 granted READ on {} ({:04o} {}:{}) while nobody was denied",
                p.path, p.mode, p.uid, p.gid
            ),
        );
    }
    if let Some(p) = probes.iter().filter(|p| p.root_owned).find(denied) {
        return (
            CheckStatus::NotDetected,
            format!(
                "uid 0 denied on root-owned private {}: root is squashed",
                p.path
            ),
        );
    }

    let mut owners: Vec<&AccessProbe> = Vec::new();
    for p in probes.iter().filter(|p| !p.root_owned).filter(granted) {
        if !owners.iter().any(|o| o.uid == p.uid) {
            owners.push(p);
        }
    }
    match owners[..] {
        [a, b, ..] => {
            return (
                CheckStatus::Confirmed,
                format!(
                    "uid 0 bypassed permissions on objects owned by uid {} and uid {} ({}, {})",
                    a.uid, b.uid, a.path, b.path
                ),
            );
        }
        [a] => {
            let other = probes
                .iter()
                .filter(|p| !p.root_owned && p.uid != a.uid)
                .find(denied);
            return match other {
                Some(d) => (
                    CheckStatus::NotDetected,
                    format!(
                        "uid 0 granted on {} but denied on {} (uid {}): root appears mapped to uid {} (anonuid)",
                        a.path, d.path, d.uid, a.uid
                    ),
                ),
                None => (
                    CheckStatus::Indicated,
                    format!(
                        "uid 0 granted on {} owned by uid {}; could also mean anonuid={}",
                        a.path, a.uid, a.uid
                    ),
                ),
            };
        }
        [] => {}
    }

    if let Some(p) = probes.iter().find(denied) {
        return (
            CheckStatus::NotDetected,
            format!("uid 0 denied READ on {}: root is squashed", p.path),
        );
    }
    let why = probes
        .iter()
        .find_map(|p| p.error.clone())
        .unwrap_or_else(|| "no conclusive ACCESS answer".to_owned());
    (CheckStatus::Inconclusive, why)
}

/// Searches as the session's current identity and leaves it as `restore`.
pub async fn check(
    s: &mut dyn NfsOps,
    root: &NfsFh,
    root_attrs: Option<&NfsAttrs>,
    first_page: &[DirEntry],
    restore: &AuthCreds,
    op_limit: Duration,
) -> (CheckStatus, String) {
    let version = s.version();
    let candidates = collect_candidates(s, root, root_attrs, first_page, version, op_limit).await;
    decide(&root_squash_probe_switching(s, &candidates, restore, op_limit).await)
}
