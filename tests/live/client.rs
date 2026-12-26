//! What a client session must do on a real server, over either NFS version.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use niffler::nfs::types::ACCESS3_READ;
use niffler::nfs::{
    AuthCreds, ConnectorFactory, CreateMode, NfsAttrs, NfsError, NfsFileType, NfsOps, NfsVersion,
    PrivilegedPort, Rejection, SetAttrs,
};
use niffler::testkit::lab::{self, ANON_ID, Expect, ExpectKind, INVENTORY, Lab};

use crate::support::{factory, mount, read_all};

/// The lab's NFSv4 leases last 10 s, which a session can idle through under valgrind. libnfs renews
/// one only inside a call, and only 5 s after the last renewal.
const IDLE_LIMIT: Duration = Duration::from_secs(2);

/// Export, uid and gid.
type Identity = (&'static str, u32, u32);

/// One mount per identity, renewed after `IDLE_LIMIT`; handles are valid across them.
struct Mounts {
    factory: ConnectorFactory,
    version: NfsVersion,
    host: String,
    sessions: HashMap<Identity, (Instant, Box<dyn NfsOps>)>,
}

impl Mounts {
    async fn get(&mut self, export: &'static str, uid: u32, gid: u32) -> &mut dyn NfsOps {
        let key = (export, uid, gid);
        let ops = match self.sessions.remove(&key) {
            Some((used, ops)) if used.elapsed() < IDLE_LIMIT => ops,
            _ => self
                .factory
                .connect(self.version, &self.host, export, &AuthCreds::new(uid, gid))
                .await
                .unwrap_or_else(|e| panic!("mount {export} as {uid}:{gid}: {e}")),
        };
        let entry = self.sessions.entry(key).insert_entry((Instant::now(), ops));
        entry.into_mut().1.as_mut()
    }

    async fn list(&mut self, export: &'static str, dir: &[u8]) -> Vec<(Vec<u8>, NfsAttrs)> {
        let ops = self.get(export, 0, 0).await;
        let root = ops.root_handle().clone();
        let (dir, _) = ops.lookup(&root, dir).await.expect("lookup");
        let listing = ops.read_dir(&dir).await.expect("list");
        assert!(listing.incomplete.is_none() && !listing.truncated && listing.skipped == 0);
        let entry = |e: niffler::nfs::DirEntry| (e.name.as_bytes().to_vec(), e.attrs);
        listing.entries.into_iter().map(entry).collect()
    }
}

fn may_search(dir: &Expect, (uid, gid): (u32, u32)) -> bool {
    uid == 0
        || (uid == dir.uid && dir.mode & 0o100 != 0)
        || (gid == dir.gid && dir.mode & 0o010 != 0)
        || dir.mode & 0o001 != 0
}

fn assert_attrs(row: &Expect, attrs: &NfsAttrs, what: &str) {
    let (file_type, size) = match row.kind {
        ExpectKind::Dir => (NfsFileType::Directory, None),
        ExpectKind::File { size } => (NfsFileType::Regular, size),
        ExpectKind::Symlink { target } => (NfsFileType::Symlink, Some(target.len() as u64)),
    };
    assert_eq!(
        (attrs.file_type, attrs.mode, attrs.uid, attrs.gid),
        (file_type, row.mode, row.uid, row.gid),
        "{what}"
    );
    assert_eq!(attrs.size, size.unwrap_or(attrs.size), "{what}: size");
    assert!(attrs.identity().is_some(), "{what}: no fsid and fileid");
}

/// Reaches every `INVENTORY` row as the owner of each directory on the way, which the server
/// must refuse where the export's squash takes that identity away. It is also the lab's
/// self-check: the other tests rely on this tree.
pub async fn seeded_tree(version: NfsVersion) {
    let lab = Lab::from_env();
    let mut mounts = Mounts {
        // SECURE refuses other source ports.
        factory: factory(version, PrivilegedPort::Always),
        version,
        host: lab.host.to_string(),
        sessions: HashMap::new(),
    };
    let rows: HashMap<(&str, &[u8]), &Expect> =
        INVENTORY.iter().map(|e| ((e.export, e.path), e)).collect();
    let mut refused = 0;
    'rows: for row in INVENTORY
        .iter()
        .filter(|r| lab.exports().contains(&r.export))
    {
        let export = row.export;
        if export == lab::KRB {
            let mounted = mounts
                .factory
                .connect(version, &mounts.host, export, &AuthCreds::root())
                .await;
            let e = mounted.err().expect("mounted the krb5 export");
            assert!(matches!(e, NfsError::AuthRequired(_)), "{export}: {e:?}");
            continue;
        }
        let squash = lab::squash_of(export).expect("registry export");
        let ops = mounts.get(export, 0, 0).await;
        let mut fh = ops.root_handle().clone();
        let mut attrs = ops.getattr(&fh).await.expect("root attributes");
        let mut above = vec![*rows[&(export, &b""[..])]];
        let mut walked = 0;
        for name in row.path.split(|b| *b == b'/').filter(|n| !n.is_empty()) {
            walked += name.len() + usize::from(walked > 0);
            let path = &row.path[..walked];
            let what = format!("{export}/{}", path.escape_ascii());
            let parent = above[above.len() - 1];
            // A v4 handle is a path, so the server checks every directory on it again.
            let checked = match version {
                NfsVersion::V3 => &above[above.len() - 1..],
                NfsVersion::V4 => &above[..],
            };
            let caller = squash.effective(parent.uid, parent.gid);
            let allowed = checked.iter().all(|dir| may_search(dir, caller));
            let ops = mounts.get(export, parent.uid, parent.gid).await;
            match ops.lookup(&fh, name).await {
                Ok(found) if allowed => (fh, attrs) = found,
                Err(NfsError::PermissionDenied) if !allowed => {
                    refused += 1;
                    continue 'rows;
                }
                other => panic!("{what}: allowed: {allowed}, got {other:?}"),
            }
            above.push(rows.get(&(export, path)).map_or(
                Expect {
                    export,
                    path,
                    kind: ExpectKind::Dir,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                },
                |e| **e,
            ));
        }
        let what = format!("{export}/{}", row.path.escape_ascii());
        assert_attrs(row, &attrs, &what);
        if let ExpectKind::Symlink { target } = row.kind {
            let link = mounts.get(export, 0, 0).await.readlink(&fh).await;
            assert_eq!(link.expect(&what), target, "{what}");
        }
    }
    assert!(refused > 0, "no export squashed anything");

    for (export, dir, count) in [
        (lab::FIXTURES, "wide", lab::WIDE_ENTRIES),
        (lab::HUGE, "d", lab::HUGE_ENTRIES),
    ] {
        let mut names = mounts.list(export, dir.as_bytes()).await;
        names.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        names.dedup_by(|a, b| a.0 == b.0);
        assert_eq!(names.len(), count, "{export}/{dir}");
        assert_eq!(names[count - 1].0, b"zz.env", "{export}/{dir}");
    }
    let mut listed = mounts.list(lab::FIXTURES, b"names").await;
    listed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut seeded: Vec<&[u8]> = rows
        .keys()
        .filter(|(export, _)| *export == lab::FIXTURES)
        .filter_map(|(_, path)| path.strip_prefix(b"names/"))
        .collect();
    seeded.sort_unstable();
    assert!(listed.iter().map(|(name, _)| name).eq(seeded), "{listed:?}");

    let links = mounts.list(lab::FIXTURES, b"links").await;
    assert_eq!(links.len(), 2);
    assert_eq!(
        links[0].1.identity(),
        links[1].1.identity(),
        "two names of one file"
    );
    let outer = mounts.get(lab::FIXTURES, 0, 0).await;
    let root = outer.root_handle().clone();
    let outside = outer.getattr(&root).await.unwrap();
    let (_, nested) = outer.lookup(&root, b"nested").await.unwrap();
    assert_ne!(outside.identity(), nested.identity(), "a nested filesystem");
}

pub async fn large_file(version: NfsVersion) {
    let mut ops = mount(version, lab::FIXTURES, &AuthCreds::root()).await;
    let data = read_all(ops.as_mut(), &[lab::BIG_BIN.as_bytes()]).await;
    assert_eq!(data.len(), lab::BIG_BIN_LEN);
    assert!(data == lab::big_bin_bytes(), "the bytes differ");
}

pub async fn written_file(version: NfsVersion) {
    let mut ops = mount(version, lab::RW, &AuthCreds::root()).await;
    let root = ops.root_handle().clone();
    let name = lab::unique_name("written");
    let name = name.as_bytes();
    let (fh, attrs) = ops
        .create(&root, name, 0o640, CreateMode::Exclusive)
        .await
        .unwrap();
    // An exclusive create keeps its verifier in the times and leaves the mode unset.
    assert_eq!((attrs.mode, attrs.size), (0o640, 0));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    assert!(attrs.mtime.abs_diff(now.as_secs()) <= 120, "{attrs:?}");
    assert_eq!(
        ops.create(&root, name, 0o644, CreateMode::Exclusive)
            .await
            .unwrap_err(),
        NfsError::Rejected(Rejection::Exists)
    );
    // Not a multiple of 4, so the last write is padded.
    let body: Vec<u8> = (0..2_300_001u32).map(|i| (i % 251) as u8).collect();
    let mut written = 0;
    while written < body.len() {
        let n = ops.write(&fh, written as u64, &body[written..]).await;
        written += n.unwrap() as usize;
    }

    let mut other = mount(version, lab::RW, &AuthCreds::root()).await;
    assert!(read_all(other.as_mut(), &[name]).await == body);

    let (again, attrs) = ops
        .create(&root, name, 0o600, CreateMode::Truncate)
        .await
        .unwrap();
    assert_eq!(again, fh);
    assert_eq!((attrs.mode, attrs.size), (0o640, 0), "truncated in place");
    assert_eq!(ops.write(&fh, 0, b"short").await.unwrap(), 5);
    assert_eq!(read_all(ops.as_mut(), &[name]).await, b"short");

    other.remove(&root, name).await.unwrap();
    let gone = match version {
        NfsVersion::V3 => NfsError::StaleHandle,
        NfsVersion::V4 => NfsError::NotFound,
    };
    assert_eq!(ops.getattr(&fh).await.unwrap_err(), gone);
    assert_eq!(
        ops.lookup(&root, name).await.unwrap_err(),
        NfsError::NotFound
    );
}

pub async fn attribute_changes(version: NfsVersion) {
    let mut ops = mount(version, lab::RW, &AuthCreds::root()).await;
    let root = ops.root_handle().clone();
    let parent = ops.getattr(&root).await.unwrap();
    let name = lab::unique_name("attrs");
    let (file, _) = ops
        .create(&root, name.as_bytes(), 0o644, CreateMode::Exclusive)
        .await
        .unwrap();
    let sub = format!("{name}.d");
    let (dir, attrs) = ops.mkdir(&root, sub.as_bytes(), 0o750).await.unwrap();
    assert!(attrs.is_dir());

    for fh in [&file, &dir] {
        let before = ops.getattr(fh).await.unwrap();
        let owner = SetAttrs {
            uid: Some(1234),
            ..SetAttrs::default()
        };
        ops.setattr(fh, owner).await.unwrap();
        let after = ops.getattr(fh).await.unwrap();
        assert_eq!((after.uid, after.gid), (1234, before.gid));
        assert_eq!(after.mode, before.mode);
    }
    let rest = SetAttrs {
        mode: Some(0o600),
        size: Some(5),
        mtime: Some(1_000_000_000),
        ..SetAttrs::default()
    };
    ops.setattr(&file, rest).await.unwrap();
    let after = ops.getattr(&file).await.unwrap();
    assert_eq!(
        (after.mode, after.size, after.mtime),
        (0o600, 5, 1_000_000_000)
    );
    let unchanged = ops.getattr(&root).await.unwrap();
    assert_eq!(
        (unchanged.uid, unchanged.gid, unchanged.mode),
        (parent.uid, parent.gid, parent.mode)
    );
    ops.remove(&root, name.as_bytes()).await.unwrap();
    ops.rmdir(&root, sub.as_bytes()).await.unwrap();
    for name in [&name, &sub] {
        let gone = ops.lookup(&root, name.as_bytes()).await;
        assert_eq!(gone.unwrap_err(), NfsError::NotFound, "{name}");
    }
}

pub async fn identity(version: NfsVersion) {
    let mut ops = mount(version, lab::FIXTURES, &AuthCreds::new(1000, 1000)).await;
    let root = ops.root_handle().clone();
    let (owned, _) = ops.lookup(&root, b"owned").await.unwrap();
    let (fh, _) = ops.lookup(&owned, b"u1001.txt").await.unwrap();
    assert_eq!(
        ops.read(&fh, 0, 64).await.unwrap_err(),
        NfsError::PermissionDenied
    );
    ops.set_auth(&AuthCreds::new(1001, 1001)).unwrap();
    assert_eq!(ops.read(&fh, 0, 64).await.unwrap().data, b"owned by 1001\n");

    // home/carol and its notes.txt are open to group 1004 only.
    let (home, _) = ops.lookup(&root, b"home").await.unwrap();
    let (carol, _) = ops.lookup(&home, b"carol").await.unwrap();
    ops.set_auth(&AuthCreds::new(2000, 2000)).unwrap();
    assert_eq!(
        ops.lookup(&carol, b"notes.txt").await.unwrap_err(),
        NfsError::PermissionDenied
    );
    ops.set_auth(&AuthCreds::new(2000, 2000).with_aux([1004]))
        .unwrap();
    let notes = read_all(ops.as_mut(), &[b"home", b"carol", b"notes.txt"]).await;
    assert!(notes.starts_with(b"password="));

    let mut squashed = mount(version, lab::ROOT_SQUASH, &AuthCreds::root()).await;
    let root = squashed.root_handle().clone();
    let (private, _) = squashed.lookup(&root, b"priv").await.unwrap();
    for (creds, granted) in [
        (AuthCreds::root(), 0),
        (AuthCreds::new(1000, 1000), ACCESS3_READ),
        (AuthCreds::root(), 0),
    ] {
        squashed.set_auth(&creds).unwrap();
        let access = squashed.access(&private, ACCESS3_READ).await.unwrap();
        assert_eq!(access, granted, "{creds:?}");
    }
    let (public, _) = squashed.lookup(&root, b"pub").await.unwrap();
    let name = lab::unique_name("squashed");
    let (_, attrs) = squashed
        .create(&public, name.as_bytes(), 0o644, CreateMode::Exclusive)
        .await
        .unwrap();
    assert_eq!((attrs.uid, attrs.gid), (ANON_ID, ANON_ID));
    squashed.remove(&public, name.as_bytes()).await.unwrap();
}
