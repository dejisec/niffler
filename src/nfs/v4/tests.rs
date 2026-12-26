//! The whole NFSv4 stack against a scripted server: connector, SOCKS proxy, relay, worker
//! thread, shim and libnfs.

mod peer;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{Nfs4Connector, sys};
use crate::nfs::auth::AuthCreds;
use crate::nfs::connector::NfsConnector;
use crate::nfs::error::{NfsError, NfsResult, Rejection};
use crate::nfs::net::Net;
use crate::nfs::ops::NfsOps;
use crate::nfs::options::ConnectOptions;
use crate::nfs::probe::scripted::{ProxyMode, socks_proxy};
use crate::nfs::types::{ACCESS3_READ, NfsFh, NfsFileType};
use crate::nfs::xdr::{Reader, Writer};
use peer::{
    Answer, BAD_STATEID, CLOSE, GETATTR, LOOKUP, OPEN, Peer, READ, READDIR, READLINK, REMOVE,
    SETCLIENTID, WRITE,
};

const HOST: &str = "nfs.lab";
const LONG: Duration = Duration::from_secs(60);

struct Rig {
    peer: Peer,
    v4: Nfs4Connector,
    /// The CONNECT requests the proxy got.
    dialled: Arc<Mutex<Vec<Vec<u8>>>>,
}

async fn rig() -> Rig {
    rig_with(ConnectOptions::default()).await
}

async fn rig_with(opts: ConnectOptions) -> Rig {
    let peer = Peer::start().await;
    let (proxy, dialled) = socks_proxy(ProxyMode::Relay(peer.addr)).await;
    let opts = ConnectOptions {
        proxy: Some(format!("socks5h://{proxy}").parse().unwrap()),
        connect_timeout: LONG,
        rpc_timeout: LONG,
        ..opts
    };
    Rig {
        peer,
        v4: Nfs4Connector::new(Arc::new(Net::new(Arc::new(opts)))),
        dialled,
    }
}

impl Rig {
    async fn try_mount(&self, export: &str, creds: &AuthCreds) -> NfsResult<Box<dyn NfsOps>> {
        within(self.v4.connect(HOST, export, creds)).await
    }

    async fn mount(&self) -> Box<dyn NfsOps> {
        self.try_mount("/", &AuthCreds::new(1000, 100))
            .await
            .unwrap()
    }

    /// The closer resolves only once the worker thread and both relay sockets are gone.
    async fn close(&self, ops: Box<dyn NfsOps>, what: &str) {
        within(ops.into_closer()).await;
        assert_eq!(self.v4.live_workers(), 0, "{what}: a worker is left");
        within(self.peer.until(|s| s.connections == 0)).await;
    }
}

async fn within<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(LONG, f).await.expect("it never ended")
}

/// Nothing waits for the closer here, so the worker may still be on its way out.
async fn gone(rig: &Rig) {
    within(rig.peer.until(|s| s.connections == 0)).await;
    within(async {
        while rig.v4.live_workers() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

fn fh(path: &str) -> NfsFh {
    NfsFh::new(path.into())
}

fn lost(why: &str) -> NfsError {
    NfsError::ConnectionLost(why.into())
}

/// The connection refuses more calls and sends nothing for them.
async fn assert_dead(rig: &Rig, ops: &mut dyn NfsOps, what: &str) {
    assert!(!ops.is_usable(), "{what}");
    let calls = rig.peer.lock().creds.len();
    let again = within(ops.getattr(&fh("/a"))).await;
    assert!(
        matches!(&again, Err(NfsError::ConnectionLost(m)) if m.contains("no longer usable")),
        "{what}: {again:?}"
    );
    assert!(ops.set_auth(&AuthCreds::root()).is_err(), "{what}");
    assert_eq!(
        rig.peer.lock().creds.len(),
        calls,
        "{what}: a call was sent"
    );
}

#[tokio::test]
async fn every_open_file_is_closed_before_anything_that_could_meet_it() {
    let rig = rig().await;
    rig.peer.file("/a", b"alpha");
    rig.peer.dir("/d", &[]);
    rig.peer.file("/d/b", b"beta");
    let mut ops = rig.mount().await;
    let log = |want: &[(u32, &str)], what: &str| {
        let want: Vec<_> = want.iter().map(|(op, p)| (*op, (*p).to_owned())).collect();
        assert_eq!(rig.peer.take_log(), want, "{what}");
    };

    let first = ops.read(&fh("/a"), 0, 3).await.unwrap();
    assert_eq!((first.data, first.eof), (b"alp".to_vec(), false));
    let rest = ops.read(&fh("/a"), 3, 100).await.unwrap();
    assert_eq!((rest.data, rest.eof), (b"ha".to_vec(), true));
    log(
        &[(OPEN, "/a"), (READ, "/a"), (READ, "/a")],
        "one open serves both reads",
    );
    ops.read(&fh("/d/b"), 0, 9).await.unwrap();
    log(
        &[(CLOSE, "/a"), (OPEN, "/d/b"), (READ, "/d/b")],
        "another file",
    );
    ops.set_auth(&AuthCreds::new(7, 7)).unwrap();
    ops.read(&fh("/d/b"), 0, 9).await.unwrap();
    log(
        &[(CLOSE, "/d/b"), (OPEN, "/d/b"), (READ, "/d/b")],
        "another identity",
    );
    ops.rmdir(&fh("/"), b"d").await.unwrap();
    log(&[(CLOSE, "/d/b"), (REMOVE, "/d")], "a parent removed");
    ops.read(&fh("/a"), 0, 9).await.unwrap();
    assert_eq!(ops.write(&fh("/a"), 0, b"new").await, Ok(3));
    log(
        &[
            (OPEN, "/a"),
            (READ, "/a"),
            (CLOSE, "/a"),
            (OPEN, "/a"),
            (WRITE, "/a"),
            (CLOSE, "/a"),
        ],
        "written",
    );
    ops.read(&fh("/a"), 0, 9).await.unwrap();
    rig.close(ops, "at the end").await;
    log(
        &[(OPEN, "/a"), (READ, "/a"), (CLOSE, "/a")],
        "the session closed",
    );
    assert!(rig.peer.lock().open.is_empty());
}

#[tokio::test]
async fn a_file_the_server_forgot_is_reopened_once_and_then_given_up() {
    let rig = rig().await;
    rig.peer.file("/a", b"alpha");
    let mut ops = rig.mount().await;
    ops.read(&fh("/a"), 0, 9).await.unwrap();
    rig.peer.lock().open.clear();
    rig.peer.take_log();
    assert_eq!(ops.read(&fh("/a"), 0, 9).await.unwrap().data, b"alpha");
    let ops_seen = |rig: &Rig| -> Vec<u32> { rig.peer.take_log().iter().map(|l| l.0).collect() };
    assert_eq!(ops_seen(&rig), [READ, CLOSE, OPEN, READ]);

    rig.peer.answer(READ, Answer::Status(BAD_STATEID));
    assert_eq!(
        ops.read(&fh("/a"), 0, 9).await,
        Err(lost("NFS4ERR_BAD_STATEID"))
    );
    assert_eq!(ops_seen(&rig), [READ, CLOSE, OPEN, READ]);
    assert_dead(&rig, ops.as_mut(), "forgotten twice").await;
    rig.close(ops, "forgotten twice").await;
}

#[tokio::test]
async fn a_session_that_loses_a_call_is_never_used_again_and_leaves_nothing_behind() {
    for (what, answer) in [
        ("cancelled", Answer::Silence),
        ("server gone", Answer::HangUp),
        ("cut reply", Answer::Cut(12)),
        ("lease expired", Answer::Status(10_011)),
    ] {
        for wait in [true, false] {
            let rig = rig().await;
            rig.peer.file("/a", b"alpha");
            let mut ops = rig.mount().await;
            ops.read(&fh("/a"), 0, 1).await.unwrap();
            rig.peer.take_log();
            rig.peer.answer(READ, answer.clone());
            let file = fh("/a");
            let read = ops.read(&file, 0, 9);
            if matches!(answer, Answer::Silence) {
                tokio::select! {
                    r = read => panic!("{what}: {r:?}"),
                    () = rig.peer.until(|s| !s.log.is_empty()) => {}
                }
            } else {
                let r = within(read).await;
                assert!(
                    matches!(r, Err(NfsError::ConnectionLost(_))),
                    "{what}: {r:?}"
                );
            }
            assert_dead(&rig, ops.as_mut(), what).await;
            if wait {
                rig.close(ops, what).await;
            } else {
                drop(ops);
                gone(&rig).await;
            }
            let sent = rig.peer.take_log();
            assert_eq!(sent, [(READ, "/a".into())], "{what}: more was sent");
        }
    }
}

/// Without the relay in between, which may end before it passes on a CLOSE.
#[tokio::test]
async fn a_discarded_file_is_not_closed_on_the_wire() {
    let peer = Peer::start().await;
    peer.file("/a", b"alpha");
    let port = peer.addr.port();
    let client = tokio::task::spawn_blocking(move || {
        let deadline = sys::now_ms() + 60_000;
        let mut ctx = sys::Ctx::new().unwrap();
        ctx.configure(0, 60_000, 60, port, c"niffler", &[7; 8])
            .unwrap();
        ctx.set_identity(c"niffler", 1000, 100, &[]).unwrap();
        ctx.mount_submit(c"127.0.0.1", c"/").unwrap();
        ctx.mount_finish(deadline).unwrap();
        let file = ctx.open(c"/a", sys::O_RDONLY, 0, deadline).unwrap();
        ctx.close(file, 0).unwrap();
    });
    within(client).await.unwrap();
    within(peer.until(|s| s.connections == 0)).await;
    assert_eq!(peer.take_log(), [(OPEN, "/a".into())]);
}

/// Every operation whose reply the shim copies out of libnfs.
async fn run(ops: &mut dyn NfsOps, op: u32) -> NfsResult<String> {
    Ok(match op {
        READ | OPEN => format!("{:?}", ops.read(&fh("/a"), 0, 9).await?.data),
        READDIR => format!("{} names", ops.read_dir(&fh("/d")).await?.entries.len()),
        READLINK => format!("{:?}", ops.readlink(&fh("/l")).await?),
        _ => format!("{} bytes", ops.getattr(&fh("/a")).await?.size),
    })
}

#[tokio::test]
async fn a_reply_cut_short_anywhere_is_an_error_and_frees_the_session() {
    for (op, whole) in [
        (READ, "[97, 108, 112, 104, 97]"),
        (OPEN, "[97, 108, 112, 104, 97]"),
        (READDIR, "2 names"),
        (READLINK, "[116, 111]"),
        (GETATTR, "5 bytes"),
    ] {
        let rig = rig().await;
        rig.peer.file("/a", b"alpha");
        rig.peer.dir("/d", &[b"x", b"name"]);
        rig.peer.link("/l", b"to");
        for len in (0..).step_by(8) {
            assert!(len < 1000, "operation {op} never succeeds");
            rig.peer.lock().rules.clear();
            let mut ops = rig.mount().await;
            rig.peer.answer(op, Answer::Cut(len));
            let r = within(run(ops.as_mut(), op)).await;
            let case = format!("operation {op} cut to {len}: {r:?}");
            assert_eq!(ops.is_usable(), r.is_ok(), "{case}");
            rig.close(ops, &case).await;
            match r {
                Ok(got) => {
                    assert_eq!(got, whole, "{case}");
                    break;
                }
                Err(e) => assert!(e.poisons_connection(), "{case}"),
            }
        }
    }
}

#[tokio::test]
async fn hostile_results_stay_within_what_was_asked() {
    let opaque = |data: &[u8]| {
        let mut w = Writer::new();
        w.opaque(data);
        w.into_bytes()
    };
    let read = |data: &[u8]| [&[0; 4][..], &opaque(data)].concat();
    let huge = u32::MAX.to_be_bytes().to_vec();
    let long_link = NfsError::Rejected(Rejection::NameTooLong);
    let rig = rig().await;
    rig.peer.file("/a", b"alpha");
    rig.peer.link("/l", b"to");
    for (what, op, body, want) in [
        ("more data than asked", READ, read(&[7; 64]), Ok(vec![7; 9])),
        (
            "huge data length",
            READ,
            [vec![0; 4], huge.clone()].concat(),
            Err(None),
        ),
        (
            "longest target",
            READLINK,
            opaque(&[b'x'; 4096]),
            Ok(vec![b'x'; 4096]),
        ),
        (
            "target too long",
            READLINK,
            opaque(&[b'x'; 4097]),
            Err(Some(long_link)),
        ),
        (
            "NUL in a target",
            READLINK,
            opaque(b"to\0/etc"),
            Ok(b"to".to_vec()),
        ),
        (
            "target not UTF-8",
            READLINK,
            opaque(b"\xff\n"),
            Ok(b"\xff\n".to_vec()),
        ),
        ("huge target length", READLINK, huge.clone(), Err(None)),
        ("huge attribute mask", GETATTR, huge.clone(), Err(None)),
        (
            "attributes missing",
            GETATTR,
            [&[0, 0, 0, 1, 0, 0, 0, 2][..], &[0; 4]].concat(),
            Err(None),
        ),
    ] {
        rig.peer.lock().rules.clear();
        let mut ops = rig.mount().await;
        rig.peer.answer(op, Answer::Body(body));
        let got = within(async {
            match op {
                READ => ops.read(&fh("/a"), 0, 9).await.map(|r| r.data),
                READLINK => ops.readlink(&fh("/l")).await,
                _ => ops.getattr(&fh("/a")).await.map(|_| vec![]),
            }
        })
        .await;
        match (&got, &want) {
            (Err(e), Err(Some(want))) => assert_eq!(e, want, "{what}"),
            (Err(_), Err(None)) => {}
            _ => assert_eq!(got.as_ref().ok(), want.as_ref().ok(), "{what}: {got:?}"),
        }
        rig.close(ops, what).await;
    }
}

#[tokio::test]
async fn hostile_names_are_left_out_of_a_listing_and_the_rest_keeps_its_bytes() {
    let rig = rig_with(ConnectOptions {
        max_dir_entries: 8,
        ..ConnectOptions::default()
    })
    .await;
    let hidden: [&[u8]; 4] = [b"a/b", b"/etc", b"", &[b'n'; 256]];
    let mut names = hidden.to_vec();
    names.extend([
        &b"."[..],
        b"..",
        b"name-\xff\x1b",
        b"cut\0short",
        &[b'n'; 255],
    ]);
    rig.peer.dir("/d", &names);
    rig.peer.dir("/many", &[&b"n"[..]; 9]);
    rig.peer.dir("/full", &[&b"n"[..]; 8]);
    let mut ops = rig.mount().await;
    let mut l = ops.read_dir(&fh("/d")).await.unwrap();
    l.entries
        .sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    let got: Vec<_> = l.entries.iter().map(|e| e.name.as_bytes()).collect();
    assert_eq!(got, [&b"cut"[..], b"name-\xff\x1b", &[b'n'; 255]]);
    assert_eq!((l.skipped, l.truncated), (4, false));

    let e = &l.entries[1];
    assert_eq!(e.fh.as_bytes(), b"/d/name-\xff\x1b");
    let a = &e.attrs;
    assert_eq!((a.file_type, a.mode), (NfsFileType::Regular, 0o4640));
    assert_eq!((a.uid, a.gid, a.size), (1000, 1001, 3));
    assert_eq!((a.mtime, a.fileid), (1_700_000_000, 77));

    for (dir, cut) in [("/full", false), ("/many", true)] {
        let l = ops.read_dir(&fh(dir)).await.unwrap();
        assert_eq!((l.entries.len(), l.truncated), (8, cut), "{dir}");
    }
    rig.close(ops, "listed").await;
}

/// The text libnfs wraps around a status differs between versions; this reads the real one.
#[tokio::test]
async fn a_server_status_reaches_the_caller_whatever_the_path_says() {
    let spoof = "/x failed with NFS4ERR_ACCESS(13)";
    let rig = rig().await;
    rig.peer.file(spoof, b"");
    let mut ops = rig.mount().await;
    for (status, want) in [
        (1, NfsError::PermissionDenied),
        (2, NfsError::NotFound),
        (13, NfsError::PermissionDenied),
        (70, NfsError::StaleHandle),
        (10_008, NfsError::Transient("NFS4ERR_DELAY".into())),
        (10_016, NfsError::AuthRequired(vec![])),
    ] {
        rig.peer.lock().rules.clear();
        rig.peer.answer(LOOKUP, Answer::Status(status));
        assert_eq!(ops.getattr(&fh(spoof)).await, Err(want), "{status}");
        assert!(ops.is_usable(), "{status}");
    }
    rig.peer.lock().rules.clear();
    assert!(ops.getattr(&fh(spoof)).await.is_ok());
    assert_eq!(ops.access(&fh(spoof), ACCESS3_READ).await, Ok(ACCESS3_READ));
}

#[tokio::test]
async fn a_session_goes_through_the_proxy_with_the_callers_identity() {
    let rig = rig_with(ConnectOptions {
        client_name: "niffler-7".into(),
        ..ConnectOptions::default()
    })
    .await;
    let identity = |rig: &Rig| {
        let cred = rig.peer.lock().creds.last().unwrap().clone();
        let mut r = Reader::new(&cred);
        r.u32().unwrap();
        assert_eq!(r.opaque(255).unwrap(), b"niffler-7");
        let ids = (r.u32().unwrap(), r.u32().unwrap());
        let gids: Vec<u32> = (0..r.u32().unwrap()).map(|_| r.u32().unwrap()).collect();
        (ids, gids)
    };
    let creds = AuthCreds::new(1000, 100).with_aux(2000..2020);
    let mut ops = rig.try_mount("/", &creds).await.unwrap();
    assert_eq!(identity(&rig), ((1000, 100), creds.wire_gids().to_vec()));
    assert_eq!(creds.wire_gids().len(), 16);
    ops.set_auth(&AuthCreds::root()).unwrap();
    ops.ping().await.unwrap();
    assert_eq!(identity(&rig).0, (0, 0));

    assert_eq!(ops.source_privileged(), None);
    let by_name = [&[3, 7][..], HOST.as_bytes(), &2049u16.to_be_bytes()].concat();
    assert_eq!(*rig.dialled.lock().unwrap(), [by_name]);
}

#[tokio::test]
async fn a_refused_mount_says_why_and_leaves_no_worker() {
    let no_export = NfsError::MountRefused("no such export".into());
    for (what, op, status, want) in [
        ("missing export", LOOKUP, 2, no_export),
        ("not allowed", LOOKUP, 13, NfsError::PermissionDenied),
        (
            "Kerberos only",
            LOOKUP,
            10_016,
            NfsError::AuthRequired(vec![]),
        ),
        ("no handle for the root", GETATTR, 70, NfsError::StaleHandle),
        (
            "busy",
            SETCLIENTID,
            10_008,
            NfsError::Transient("NFS4ERR_DELAY".into()),
        ),
    ] {
        let rig = rig().await;
        rig.peer.dir("/srv", &[]);
        rig.peer.answer(op, Answer::Status(status));
        let refused = rig.try_mount("/srv", &AuthCreds::root()).await.err();
        assert_eq!(refused, Some(want), "{what}");
        gone(&rig).await;
    }

    let rig = rig().await;
    rig.peer.lock().refuse_minors = true;
    let refused = rig.try_mount("/", &AuthCreds::root()).await.err();
    assert!(
        matches!(refused, Some(NfsError::Unsupported(_))),
        "{refused:?}"
    );
    let caps = sys::caps();
    let known = [(1, sys::CAP_NFS4_1), (2, sys::CAP_NFS4_2)];
    let higher = known.iter().filter(|(_, cap)| caps & cap != 0);
    let every: Vec<u32> = std::iter::once(0).chain(higher.map(|(m, _)| *m)).collect();
    assert_eq!(rig.peer.lock().minors, every);
    assert_eq!(rig.dialled.lock().unwrap().len(), 1, "dialled per version");
    gone(&rig).await;
}
