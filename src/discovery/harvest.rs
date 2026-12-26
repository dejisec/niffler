use std::collections::HashMap;

use crate::nfs::{AuthCreds, DirEntry, NfsFh, NfsOps, NfsResult};

pub const MAX_HARVESTED_CREDS: usize = 32;

/// `nobody` (65534) and the 32-bit `-2` (4294967294) some servers report for unmapped ids.
#[must_use]
pub const fn is_anonymous_uid(uid: u32) -> bool {
    uid == 65_534 || uid == u32::MAX - 1
}

/// Root owner first, then owners by descending frequency, then (uid, gid) ascending. Drops
/// `exclude` and anonymous uids; uid 0 is kept but moved last.
#[must_use]
pub fn rank_creds(
    root_owner: Option<(u32, u32)>,
    entries: &[DirEntry],
    exclude: &AuthCreds,
    cap: usize,
) -> Vec<AuthCreds> {
    let keep = |&(uid, gid): &(u32, u32)| {
        !is_anonymous_uid(uid) && (uid, gid) != (exclude.uid, exclude.gid)
    };

    let mut counts: HashMap<(u32, u32), usize> = HashMap::new();
    for e in entries {
        *counts.entry((e.attrs.uid, e.attrs.gid)).or_default() += 1;
    }
    let root_owner = root_owner.filter(keep);
    let mut ranked: Vec<((u32, u32), usize)> = counts
        .into_iter()
        .filter(|(owner, _)| keep(owner) && Some(*owner) != root_owner)
        .collect();
    ranked.sort_unstable_by(|(a, na), (b, nb)| nb.cmp(na).then(a.cmp(b)));

    let mut order: Vec<(u32, u32)> = root_owner.into_iter().collect();
    order.extend(ranked.into_iter().map(|(owner, _)| owner));
    order.sort_by_key(|(uid, _)| *uid == 0);
    order.truncate(cap);
    order
        .into_iter()
        .map(|(uid, gid)| AuthCreds::new(uid, gid))
        .collect()
}

/// One READDIRPLUS page (its size is the server's choice), never the whole directory.
pub async fn first_page(ops: &mut dyn NfsOps, dir: &NfsFh) -> NfsResult<Vec<DirEntry>> {
    Ok(ops.readdir_page(dir, None).await?.entries)
}
