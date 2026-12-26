use std::sync::Arc;
use std::time::Duration;

use super::root_squash::{
    self, AccessProbe, Candidate, Grant, MAX_CANDIDATE_DIRS, collect_candidates, decide,
    find_candidates, root_squash_probe,
};
use super::{insecure, run_checks, subtree, world};
use crate::core::ServerPath;
use crate::core::inventory::{CheckStatus, MisconfigKind, MountStatus, NfsVersion};
use crate::discovery::ctx::DiscoveryCtx;
use crate::discovery::export::ExportProbe;
use crate::discovery::harvest::first_page;
use crate::discovery::targets::NfsHost;
use crate::discovery::testing::{A, Setup};
use crate::nfs::fake::{FakeExport, FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::nfs::{
    AuthCreds, DirEntry, NfsAttrs, NfsError, NfsFh, NfsFileType, NfsVersionPref, PortCaps,
    PrivilegedPort,
};
use crate::pipeline::ConnKey;
use crate::pipeline::conn::HostState;
use CheckStatus::{Confirmed, Inconclusive, Indicated, NotApplicable, NotDetected};
use MisconfigKind::{InsecurePort, NoRootSquash, SubtreeEscape, WorldExport};

const V3: NfsVersion = NfsVersion::V3;
const V4: NfsVersion = NfsVersion::V4;
const E: &str = "/srv";
const OP: Duration = Duration::from_secs(5);

fn reserved_ports(fake: &FakeServer) {
    fake.port_caps(PortCaps {
        root: true,
        linux: true,
        reserved_bindable: true,
    });
}

/// What discovery hands the checks for a mounted `E` on `A`.
fn probe(ctx: &DiscoveryCtx, source_privileged: Option<bool>) -> ExportProbe {
    ExportProbe {
        host: NfsHost::from_ip(A.parse().unwrap()),
        host_ref: ctx.conns.host(A),
        export: ServerPath::from_raw_str(E),
        version: V3,
        groups: None,
        root_fh: None,
        root_attrs: None,
        first_page: Vec::new(),
        mount: MountStatus::Mounted {
            root_uid: Some(0),
            root_gid: Some(0),
            root_mode: Some(0o755),
        },
        source_privileged,
    }
}

fn private(e: &FakeExport, path: &str, uid: u32) {
    e.file(path, b"x", Meta::file(0o600).owner(uid, uid));
}

#[test]
fn an_export_is_called_open_only_when_the_list_says_everyone() {
    let status = |groups: &[&str]| {
        let groups: Vec<_> = groups.iter().map(|g| (*g).to_owned()).collect();
        world::check_world_export(&groups)
    };
    for g in ["*", "0.0.0.0/0", "0/0", "::/0", "Everyone", "(EVERYONE)"] {
        let want = (Indicated, format!("open to {g}"));
        assert_eq!(status(&["10.0.0.0/24", &format!(" {g} ")]), want);
    }
    let unrestricted = "no client restriction in MOUNT export list".to_owned();
    assert_eq!(status(&[]), (Indicated, unrestricted));
    for g in [
        "10.0.0.0/24",
        "0.0.0.0/8",
        "0.0.0.0",
        "::1/0x",
        "@everyone",
        "*.corp",
        "**",
        "every",
    ] {
        assert_eq!(status(&[g]), (NotDetected, format!("restricted to: {g}")));
    }
    let many = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    let cut = "restricted to: a, b, c, d, e, f, g, h, …".to_owned();
    assert_eq!(status(&many), (NotDetected, cut));
    let last = [&many[..], &["*"]].concat();
    assert_eq!(status(&last).0, Indicated, "past the names shown");
}

#[tokio::test(start_paused = true)]
async fn insecure_ports_are_confirmed_only_by_a_mount_from_one() {
    let proven = "mounted and read root attrs from an unprivileged source port";
    let second = |op| Fault::on(op).skip(1);
    let lost = "server or firewall reset connections from an unprivileged source port: connection \
                lost: connection dropped by the fake server";
    for (what, reserved, proxy, prepare, want, connects) in [
        (
            "ordinary user",
            false,
            false,
            Box::new(|_: &FakeServer| {}) as Box<dyn Fn(&FakeServer)>,
            (Confirmed, proven),
            1,
        ),
        (
            "open to root and others",
            true,
            false,
            Box::new(|_: &FakeServer| {}),
            (Confirmed, proven),
            2,
        ),
        (
            "reserved ports demanded",
            true,
            false,
            Box::new(|f: &FakeServer| {
                f.host(A).export(E).secure_port();
            }),
            (
                NotDetected,
                "unprivileged source port rejected while privileged accepted: mount refused: \
                 access denied by server: source port is not reserved",
            ),
            1,
        ),
        (
            "reset on connect",
            true,
            false,
            Box::new(move |f: &FakeServer| {
                f.fault(second(FaultOp::Connect).action(FaultAction::DropConnection));
            }),
            (NotDetected, lost),
            1,
        ),
        (
            "reset after the mount",
            true,
            false,
            Box::new(move |f: &FakeServer| {
                f.fault(second(FaultOp::Getattr).action(FaultAction::DropConnection));
            }),
            (NotDetected, lost),
            2,
        ),
        (
            "second mount unanswered",
            true,
            false,
            Box::new(move |f: &FakeServer| {
                f.fault(second(FaultOp::Mount).action(FaultAction::Hang));
            }),
            (Inconclusive, "unprivileged attempt timed out after 315s"),
            1,
        ),
        (
            "out of file descriptors",
            true,
            false,
            Box::new(move |f: &FakeServer| {
                let e = NfsError::LocalResource("no fds".into());
                f.fault(second(FaultOp::Connect).action(FaultAction::Error(e)));
            }),
            (
                Inconclusive,
                "unprivileged attempt failed: local resource exhausted: no fds",
            ),
            1,
        ),
        (
            "through a proxy",
            true,
            true,
            Box::new(|_: &FakeServer| {}),
            (
                Indicated,
                "mounted through the SOCKS proxy; the proxy chose the source port",
            ),
            1,
        ),
    ] {
        let fake = FakeServer::new();
        fake.host(A).export(E);
        if reserved {
            reserved_ports(&fake);
        }
        prepare(&fake);
        let mut s = Setup::new(&fake);
        s.cfg.discovery.root_squash_probe = false;
        s.cfg.nfs.proxy = proxy.then(|| "socks5h://127.0.0.1:1080".parse().unwrap());
        let out = s.run(&[A]).await;
        assert_eq!(out.check(E, InsecurePort), want, "{what}");
        assert_eq!(fake.stats().connects, connects, "{what}");
        let reported = out
            .checks
            .iter()
            .any(|c| c.kind == InsecurePort && c.triage().is_some());
        assert_eq!(reported, want.0 == Confirmed, "{what}");
    }

    // A session whose source port is unknown or reserved after all proves nothing.
    let fake = FakeServer::new();
    fake.host(A).export(E);
    reserved_ports(&fake);
    let ctx = Setup::new(&fake).rig(&[]).await.ctx;
    let unknown = run_checks(&ctx, Arc::new(probe(&ctx, None))).await;
    let v = unknown.iter().find(|c| c.kind == InsecurePort).unwrap();
    assert_eq!(v.status, Inconclusive, "{v:?}");
    let factory = fake.factory();
    let reserved = factory
        .derive(|o| o.privileged_port = PrivilegedPort::Always)
        .unwrap()
        .get_unforced(V3);
    let creds = AuthCreds::nobody();
    let v = insecure::probe_unprivileged(reserved.as_ref(), A, E, &creds, OP).await;
    assert_eq!(v.0, Inconclusive, "{v:?}");
}

fn access(uid: u32, path: &str, root: Grant, control: Grant) -> AccessProbe {
    AccessProbe {
        uid,
        gid: uid,
        mode: 0o600,
        path: path.to_owned(),
        root_owned: uid == 0,
        root,
        control,
        error: (root == Grant::Error || control == Grant::Error).then(|| format!("{path} failed")),
    }
}

#[test]
fn root_squash_verdicts_follow_the_evidence_and_never_outrun_it() {
    use Grant::{Denied as D, Error as X, Granted as G};
    for (probes, status, why) in [
        (
            &[][..],
            Inconclusive,
            "no private object found in the export root or 8 directories below it",
        ),
        // Nobody may read it too: nothing about root.
        (
            &[(0, "/r", G, D), (7, "/u", G, G)],
            Inconclusive,
            "nobody was also granted READ on /u: ACL or permissive server",
        ),
        (
            &[(7, "/u", G, D), (0, "/r", G, D)],
            Confirmed,
            "uid 0 granted READ on /r (0600 0:0) while nobody was denied",
        ),
        (
            &[(0, "/r", D, D), (7, "/u", G, D), (8, "/v", G, D)],
            NotDetected,
            "uid 0 denied on root-owned private /r: root is squashed",
        ),
        (
            &[(7, "/u", G, D), (8, "/v", G, D)],
            Confirmed,
            "uid 0 bypassed permissions on objects owned by uid 7 and uid 8 (/u, /v)",
        ),
        // Root squashed to the owner's own uid looks the same from one owner.
        (
            &[(7, "/u", G, D), (8, "/v", D, D)],
            NotDetected,
            "uid 0 granted on /u but denied on /v (uid 8): root appears mapped to uid 7 (anonuid)",
        ),
        (
            &[(7, "/u", G, D), (7, "/u2", G, D)],
            Indicated,
            "uid 0 granted on /u owned by uid 7; could also mean anonuid=7",
        ),
        (
            &[(7, "/u", G, D), (8, "/v", X, D)],
            Indicated,
            "uid 0 granted on /u owned by uid 7; could also mean anonuid=7",
        ),
        (
            &[(7, "/u", D, D), (8, "/v", X, D)],
            NotDetected,
            "uid 0 denied READ on /u: root is squashed",
        ),
        // A grant counts only next to a denied control.
        (&[(0, "/r", G, X)], Inconclusive, "/r failed"),
        (
            &[(7, "/u", G, X), (8, "/v", G, X)],
            Inconclusive,
            "/u failed",
        ),
        (
            &[(0, "/r", X, X), (7, "/u", X, D)],
            Inconclusive,
            "/r failed",
        ),
        (
            &[(0, "/r", X, D), (7, "/u", G, D), (8, "/v", G, D)],
            Confirmed,
            "uid 0 bypassed permissions on objects owned by uid 7 and uid 8 (/u, /v)",
        ),
    ] {
        let probes: Vec<_> = probes.iter().map(|p| access(p.0, p.1, p.2, p.3)).collect();
        assert_eq!(decide(&probes), (status, why.to_owned()), "{probes:?}");
    }
}

#[test]
fn only_objects_nobody_but_the_owner_can_read_are_evidence() {
    use NfsFileType::{Char, Directory, Regular, Symlink};
    let attrs = |file_type, mode, uid, gid| NfsAttrs {
        file_type,
        mode,
        uid,
        gid,
        ..NfsAttrs::default()
    };
    for (file_type, mode, uid, gid, want) in [
        (Directory, 0o700, 0, 0, true),
        (Directory, 0o722, 7, 7, true),
        (Directory, 0o710, 0, 0, false),
        (Directory, 0o701, 0, 0, false),
        (Directory, 0o740, 0, 0, false),
        (Regular, 0o600, 0, 0, true),
        (Regular, 0o611, 7, 7, true),
        (Regular, 0o000, 7, 7, true),
        (Regular, 0o640, 0, 0, false),
        (Regular, 0o604, 0, 0, false),
        (Regular, 0o600, 65_534, 7, false),
        (Regular, 0o600, u32::MAX - 1, 7, false),
        (Regular, 0o600, 7, 65_534, false),
        (Symlink, 0o600, 7, 7, false),
        (Char, 0o600, 0, 0, false),
    ] {
        let a = attrs(file_type, mode, uid, gid);
        assert_eq!(root_squash::is_private(&a), want, "{a:?}");
    }

    // Two owned by root, then two owners seen for the first time.
    let entries: Vec<_> = [
        ("open", Regular, 0o644, 1),
        ("u1", Regular, 0o600, 1),
        ("u1b", Regular, 0o600, 1),
        ("r1", Regular, 0o600, 0),
        ("u2", Directory, 0o700, 2),
        ("r2", Directory, 0o700, 0),
        ("r3", Regular, 0o600, 0),
        ("u3", Regular, 0o600, 3),
    ]
    .into_iter()
    .map(|(name, file_type, mode, uid)| DirEntry {
        name: name.into(),
        fh: NfsFh::new(name.into()),
        attrs: attrs(file_type, mode, uid, uid),
    })
    .collect();
    let paths = |c: Vec<Candidate>| c.into_iter().map(|c| c.path).collect::<Vec<_>>();
    let got = find_candidates(None, &entries, "/d");
    assert_eq!(paths(got), ["/d/r1", "/d/r2", "/d/u1", "/d/u2"]);
    let own = attrs(Directory, 0o700, 0, 0);
    let got = find_candidates(Some((&NfsFh::default(), &own)), &entries, "/");
    assert_eq!(paths(got), ["/", "/r1", "/u1", "/u2"]);
}

#[tokio::test(start_paused = true)]
async fn the_search_for_a_private_object_is_shallow_and_bounded() {
    let none = "no private object found in the export root or 8 directories below it";
    type Prepare = fn(&FakeExport);
    let eight = ["/d0", "/d1", "/d2", "/d3", "/d4", "/d5", "/d0/e0", "/d0/e1"];
    assert_eq!(eight.len(), MAX_CANDIDATE_DIRS);
    let cases: [(&str, NfsVersion, Prepare, &str, &[&str]); 6] = [
        (
            "breadth first",
            V3,
            |e| {
                for i in 0..18 {
                    e.dir(&format!("/d{}/e{}", i / 3, i % 3), Meta::dir(0o755));
                }
            },
            none,
            &eight,
        ),
        (
            "two levels",
            V3,
            |e| {
                e.dir("/a/b/c", Meta::dir(0o755));
                private(e, "/a/b/c/far", 7);
            },
            none,
            &["/a", "/a/b"],
        ),
        (
            "unlistable",
            V3,
            |e| {
                e.dir("/group", Meta::dir(0o750).owner(7, 7));
                private(e, "/group/in", 7);
                e.dir("/pub", Meta::dir(0o755));
                private(e, "/pub/in", 8);
            },
            "uid 0 denied READ on /pub/in: root is squashed",
            &["/group", "/pub"],
        ),
        (
            "enough at hand",
            V3,
            |e| {
                for (p, uid) in [("/r1", 0), ("/r2", 0), ("/u1", 7), ("/u2", 8)] {
                    private(e, p, uid);
                }
                e.dir("/sub", Meta::dir(0o755));
            },
            "uid 0 denied on root-owned private /r1: root is squashed",
            &[],
        ),
        (
            "group directory over v3",
            V3,
            |e| {
                e.dir("/team", Meta::dir(0o774).owner(7, 7));
                private(e, "/team/in", 8);
            },
            "uid 0 denied READ on /team/in: root is squashed",
            &["/team"],
        ),
        // A v4 path below it could be denied to uid 0 for the directory's sake.
        (
            "group directory over v4",
            V4,
            |e| {
                e.dir("/team", Meta::dir(0o774).owner(7, 7));
                private(e, "/team/in", 8);
            },
            none,
            &[],
        ),
    ];
    for (what, version, prepare, why, listed) in cases {
        let fake = FakeServer::new();
        prepare(&fake.host(A).export(E));
        let mut s = Setup::new(&fake);
        if version == V4 {
            s.cfg.nfs.version = NfsVersionPref::V4;
        }
        let out = s.run(&[A]).await;
        assert_eq!(out.check(E, NoRootSquash).1, why, "{what}");
        let journal = fake.journal();
        let dirs: Vec<_> = journal
            .iter()
            .filter(|r| r.op == FaultOp::ReadDir && r.path != b"/")
            .map(|r| std::str::from_utf8(&r.path).unwrap())
            .collect();
        assert_eq!(dirs, listed, "{what}");
    }
}

/// Every case over v3 and v4 as discovery checks it, and over two sessions as the shell does.
#[tokio::test(start_paused = true)]
async fn no_root_squash_is_confirmed_only_on_servers_that_trust_root() {
    type Prepare = fn(&FakeExport);
    let cases: [(&str, Prepare, CheckStatus); 8] = [
        (
            "root trusted, private directory of root",
            |e| {
                e.squash(Squash::None).dir("/p", Meta::dir(0o700));
            },
            Confirmed,
        ),
        (
            "root trusted, two owners",
            |e| {
                private(e.squash(Squash::None), "/a", 7);
                private(e, "/b", 8);
            },
            Confirmed,
        ),
        (
            "root trusted, one owner",
            |e| private(e.squash(Squash::None), "/a", 7),
            Indicated,
        ),
        (
            "root squashed",
            |e| {
                e.dir("/p", Meta::dir(0o700));
            },
            NotDetected,
        ),
        (
            "root squashed to an owner",
            |e| {
                private(e.anon(7, 7), "/a", 7);
                private(e, "/b", 8);
            },
            NotDetected,
        ),
        (
            "root squashed to the only owner",
            |e| private(e.anon(7, 7), "/a", 7),
            Indicated,
        ),
        (
            "everybody is root",
            |e| {
                e.squash(Squash::All).anon(0, 0);
                e.dir("/p", Meta::dir(0o700));
            },
            Inconclusive,
        ),
        (
            "nothing private",
            |e| {
                e.squash(Squash::None).file("/f", b"x", Meta::file(0o644));
            },
            Inconclusive,
        ),
    ];
    for (what, prepare, want) in cases {
        for version in [NfsVersionPref::V3, NfsVersionPref::V4] {
            let fake = FakeServer::new();
            fake.host(A).v4_path_handles();
            prepare(&fake.host(A).export(E));
            let mut s = Setup::new(&fake);
            s.cfg.nfs.version = version;
            let out = s.run(&[A]).await;
            let (status, why) = out.check(E, NoRootSquash);
            assert_eq!(status, want, "{what} {version:?}: {why}");
        }

        let fake = FakeServer::new();
        prepare(&fake.host(A).export(E));
        let v3 = fake.connector(V3);
        let connect = async |creds| v3.connect(A, E, &creds).await.unwrap();
        let mut nobody = connect(AuthCreds::nobody()).await;
        let mut root = connect(AuthCreds::root()).await;
        let fh = nobody.root_handle().clone();
        let page = first_page(nobody.as_mut(), &fh).await.unwrap();
        let found = collect_candidates(nobody.as_mut(), &fh, None, &page, V3, OP).await;
        let probes = root_squash_probe(root.as_mut(), nobody.as_mut(), &found, OP).await;
        assert_eq!(decide(&probes).0, want, "{what}, two sessions");
    }
}

const FSID: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];

/// A knfsd handle with a 4-byte fsid.
fn knfsd(fileid_type: u8, fileid: &[u8]) -> NfsFh {
    NfsFh::new([&[1, 0, 1, fileid_type], &FSID[..], fileid].concat())
}

fn btrfs(subvolume: u8) -> NfsFh {
    let objectid = [0, 1, 0, 0, 0, 0, 0, 0];
    let root = [subvolume, 0, 0, 0, 0, 0, 0, 0];
    knfsd(0x4d, &[&objectid[..], &root, &[0; 4]].concat())
}

#[test]
fn forged_handles_are_planned_only_for_a_known_filesystem_below_its_root() {
    let ext = |inode: u8| {
        let mut fileid = [0; 16];
        fileid[0] = inode;
        fileid[8] = inode;
        knfsd(2, &fileid)
    };
    let page = |handles: &[NfsFh]| -> Vec<DirEntry> {
        let entry = |fh: &NfsFh| DirEntry {
            name: "x".into(),
            fh: fh.clone(),
            attrs: NfsAttrs::default(),
        };
        handles.iter().map(entry).collect()
    };
    let export_root = knfsd(0, &[]);
    let xfs_child = knfsd(0x81, &[9; 12]);
    let foreign = NfsFh::new(vec![0; 20]);
    let ext_roots = vec![
        ("inode 2".to_owned(), ext(2)),
        ("inode 128".to_owned(), ext(128)),
    ];
    let mut subvolumes = vec![("btrfs root 5".to_owned(), btrfs(5))];
    subvolumes.extend((0..16u8).map(|i| {
        let mut fh = btrfs(i).as_bytes().to_vec();
        fh[17] = 1;
        (format!("btrfs root {}", 256 + u32::from(i)), NfsFh::new(fh))
    }));
    assert!(subvolumes.len() <= subtree::MAX_FORGED);
    let no = |status, why: &str| Err((status, why.to_owned()));
    let not_knfsd = || no(Inconclusive, "file handle is not Linux knfsd format");
    let at_root = |i| {
        let why = format!("export is the root of its filesystem (inode {i})");
        Err((NotApplicable, why))
    };
    let cut_fsid = NfsFh::new(vec![1, 0, 7, 2, 1, 2, 3, 4]);
    for (what, version, root, inode, entries, want) in [
        (
            "ext4",
            V3,
            &export_root,
            5000,
            page(&[ext(9)]),
            Ok(ext_roots.clone()),
        ),
        (
            "xfs",
            V3,
            &export_root,
            5000,
            page(std::slice::from_ref(&xfs_child)),
            Ok(ext_roots.clone()),
        ),
        (
            "root handle only",
            V3,
            &xfs_child,
            5000,
            vec![],
            Ok(ext_roots),
        ),
        (
            "first knfsd entry decides",
            V3,
            &export_root,
            256,
            page(&[foreign.clone(), btrfs(9), ext(9)]),
            Ok(subvolumes),
        ),
        (
            "v4",
            V4,
            &export_root,
            5000,
            page(&[ext(9)]),
            no(
                Inconclusive,
                "requires NFSv3 file handles; not tested over NFSv4",
            ),
        ),
        (
            "another server",
            V3,
            &foreign,
            5000,
            page(&[ext(9)]),
            not_knfsd(),
        ),
        (
            "cut handle",
            V3,
            &cut_fsid,
            5000,
            page(&[ext(9)]),
            not_knfsd(),
        ),
        (
            "empty export",
            V3,
            &export_root,
            5000,
            vec![],
            no(
                Inconclusive,
                "no entry in the export root's first page shows the filesystem's handle type",
            ),
        ),
        (
            "ext4 root",
            V3,
            &export_root,
            2,
            page(&[ext(9)]),
            at_root(2),
        ),
        (
            "xfs root",
            V3,
            &export_root,
            128,
            page(&[ext(9)]),
            at_root(128),
        ),
        (
            "other filesystem",
            V3,
            &export_root,
            5000,
            page(&[knfsd(0x99, &[0; 8])]),
            no(Inconclusive, "unsupported filesystem handle type 0x99"),
        ),
    ] {
        let attrs = NfsAttrs {
            fileid: inode,
            ..NfsAttrs::default()
        };
        let got = subtree::plan_escape(version, root, Some(&attrs), &entries);
        assert_eq!(got, want, "{what}");
        assert!(
            subtree::plan_escape(version, root, None, &entries).is_err(),
            "{what}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_subtree_escape_is_confirmed_only_by_the_listing_of_another_directory() {
    let rejected = "forged filesystem-root handles rejected: subtree_check enabled or layout not \
                    recognised; tried btrfs root 5, btrfs root 256, ";
    let getattr = |n| Fault::on(FaultOp::Getattr).skip(n);
    for (what, leads_to, fault, status, why) in [
        ("rejected", None, None, NotDetected, rejected),
        ("the export itself", Some("/"), None, NotDetected, rejected),
        ("a file", Some("/data"), None, NotDetected, rejected),
        (
            "a directory with the same names",
            Some("/twin"),
            None,
            NotDetected,
            rejected,
        ),
        (
            "a directory that cannot be listed",
            Some("/closed"),
            None,
            NotDetected,
            rejected,
        ),
        (
            "another directory",
            Some("/fsroot"),
            None,
            Confirmed,
            "forged btrfs root 5 handle accepted; filesystem root lists: \
             d0, d1, d2, d3, d4, d5, d6, d7…",
        ),
        (
            "a lost connection",
            Some("/fsroot"),
            Some(getattr(0).action(FaultAction::DropConnection)),
            Inconclusive,
            "connection lost while probing the forged btrfs root 5 handle: connection lost: \
             connection dropped by the fake server",
        ),
        (
            "a hung listing",
            Some("/fsroot"),
            Some(Fault::on(FaultOp::ReadDir).action(FaultAction::Hang)),
            Inconclusive,
            "probing the forged btrfs root 5 handle timed out after 31s",
        ),
    ] {
        let fake = FakeServer::new();
        let e = fake.host(A).export(E);
        let names = ["closed", "data", "fsroot", "twin"];
        e.file("/data", b"x", Meta::file(0o644))
            .mountpoint("/closed", 9, Meta::dir(0o700))
            .mountpoint("/fsroot", 9, Meta::dir(0o755))
            .mountpoint("/twin", 9, Meta::dir(0o755));
        for n in names {
            e.file(&format!("/twin/{n}"), b"", Meta::file(0o644));
        }
        for i in 0..9 {
            e.dir(&format!("/fsroot/d{i}"), Meta::dir(0o755));
        }
        if let Some(path) = leads_to {
            fake.register_handle(A, E, btrfs(5).as_bytes(), path.as_bytes());
        }
        let mut s = Setup::new(&fake);
        s.cfg.discovery.check_subtree_escape = true;
        s.cfg.discovery.root_squash_probe = false;
        let ctx = s.rig(&[]).await.ctx;
        let mut p = probe(&ctx, Some(false));
        {
            let mut ops = fake
                .connector(V3)
                .connect(A, E, &ctx.primary)
                .await
                .unwrap();
            let root = ops.root_handle().clone();
            p.root_attrs = Some(ops.getattr(&root).await.unwrap());
            p.first_page = first_page(ops.as_mut(), &root).await.unwrap();
        }
        p.root_fh = Some(btrfs(9));
        if let Some(f) = fault {
            fake.fault(f);
        }
        let records = run_checks(&ctx, Arc::new(p)).await;
        let got = records.iter().find(|c| c.kind == SubtreeEscape).unwrap();
        assert_eq!(got.status, status, "{what}: {}", got.evidence);
        assert!(got.evidence.starts_with(why), "{what}: {}", got.evidence);
        if status == NotDetected {
            assert!(got.evidence.ends_with(", btrfs root 271"), "{what}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn checks_send_nothing_that_could_change_the_server_and_no_uid_0_unless_allowed() {
    use FaultOp::{Access, Connect, ExportList, Getattr, Mount, PortOpen, Portmap, ReadDir};
    let harmless = [
        Access, Connect, ExportList, Getattr, Mount, PortOpen, Portmap, ReadDir,
    ];
    for (version, root_squash) in [
        (NfsVersionPref::V3, true),
        (NfsVersionPref::V4, true),
        (NfsVersionPref::V3, false),
    ] {
        let fake = FakeServer::new();
        reserved_ports(&fake);
        let e = fake.host(A).export(E);
        e.squash(Squash::None)
            .dir("/", Meta::dir(0o777))
            .dir("/p", Meta::dir(0o700));
        private(&e, "/a", 7);
        let mut s = Setup::new(&fake);
        s.cfg.nfs.version = version;
        s.cfg.discovery.check_subtree_escape = true;
        s.cfg.discovery.root_squash_probe = root_squash;
        let out = s.run(&[A]).await;
        let mut kinds: Vec<_> = out.checks.iter().map(|c| c.kind.as_str()).collect();
        kinds.sort_unstable();
        let mut want = vec![
            "insecure_port",
            "no_root_squash",
            "subtree_escape",
            "world_export",
        ];
        if !root_squash {
            want.remove(1);
        }
        assert_eq!(kinds, want);

        let journal = fake.journal();
        for r in &journal {
            assert!(harmless.contains(&r.op), "{r:?}");
        }
        let mut as_root: Vec<_> = journal
            .iter()
            .filter(|r| r.uid == 0)
            .map(|r| r.op)
            .collect();
        as_root.dedup();
        assert_eq!(as_root, if root_squash { vec![Access] } else { vec![] });
        // The primary connection may be pooled; those of the checks are closed.
        assert_eq!(fake.stats().live, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_check_that_cannot_finish_is_inconclusive_and_holds_up_nothing_else() {
    for (what, action, why) in [
        (
            "hangs",
            FaultAction::Hang,
            "ACCESS on /p timed out after 31s",
        ),
        (
            "panics",
            FaultAction::Panic,
            "check panicked: fake NFS: injected panic in Access",
        ),
        (
            "fails",
            FaultAction::Error(NfsError::Transient("busy".into())),
            "ACCESS on /p: transient server error: busy",
        ),
    ] {
        let fake = FakeServer::new();
        fake.host(A).export(E).dir("/p", Meta::dir(0o700));
        fake.fault(Fault::on(FaultOp::Access).action(action));
        let out = Setup::new(&fake).run(&[A]).await;
        assert_eq!(out.check(E, NoRootSquash), (Inconclusive, why), "{what}");
        assert_eq!(out.check(E, InsecurePort).0, Confirmed, "{what}");
        assert_eq!(out.check(E, WorldExport).0, Indicated, "{what}");
        assert_eq!(out.msgs[0].0, Duration::ZERO, "{what}: queued late");
    }

    // The walker holds the host's only connection.
    let fake = FakeServer::new();
    fake.host(A).export(E);
    let mut s = Setup::new(&fake);
    s.cfg.nfs.max_connections_per_host = 1;
    let ctx = s.rig(&[]).await.ctx;
    let key = ConnKey {
        export: ServerPath::from_raw_str(E),
        version: V3,
        creds: ctx.primary.clone(),
    };
    let _held = ctx.conns.lease(&ctx.conns.host(A), key).await.unwrap();
    let start = tokio::time::Instant::now();
    let records = run_checks(&ctx, Arc::new(probe(&ctx, Some(true)))).await;
    assert_eq!(start.elapsed(), Duration::from_secs(120));
    assert_eq!(records.len(), 2);
    for r in records {
        let why = "deferred: no free connection slot for 192.0.2.1 within 120 s (the walker is \
                   using all 1)";
        assert_eq!((r.status, r.evidence.as_str()), (Inconclusive, why));
    }
}

#[tokio::test(start_paused = true)]
async fn a_firewall_that_resets_the_checks_does_not_mark_the_host_down() {
    let fake = FakeServer::new();
    fake.host(A).export(E);
    fake.fault(Fault::on(FaultOp::Connect).action(FaultAction::DropConnection));
    let mut s = Setup::new(&fake);
    s.cfg.health.min_samples = 1;
    let ctx = s.rig(&[]).await.ctx;
    for _ in 0..3 {
        let records = run_checks(&ctx, Arc::new(probe(&ctx, Some(true)))).await;
        let status = |kind| records.iter().find(|r| r.kind == kind).unwrap().status;
        assert_eq!(status(InsecurePort), NotDetected);
        assert_eq!(status(NoRootSquash), Inconclusive);
        assert_eq!(ctx.conns.host(A).state(), HostState::Closed);
    }
}
