use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::DuplexStream;
use tokio::task::JoinHandle;

use super::codec::reply::{self as nfs, Attr, Entry};
use super::codec::{FsInfo, NFS3ERR_NOTSUPP, NFS3ERR_TOOSMALL};
use super::ops::{Nfs3Ops, REPLY_OVERHEAD, io_limits};
use super::*;
use crate::config::defaults::MAX_REPLY_BYTES;
use crate::nfs::error::Rejection;
use crate::nfs::net::Dialer;
use crate::nfs::options::{ConnectOptions, PrivilegedPort};
use crate::nfs::probe::scripted::{Call, Exchange, ScriptedPeer, TestDialer, reply};
use crate::nfs::types::{
    CreateMode, DirLimits, DirListing, IoLimits, NfsAttrs, NfsFileType, NodeKind, SetAttrs,
};
use crate::nfs::xdr::{Reader, Writer};

const ROOT: &[u8] = &[1];
const NULL: u32 = 0;
const GETATTR: u32 = 1;
const SETATTR: u32 = 2;
const LOOKUP: u32 = 3;
const READ: u32 = 6;
const WRITE: u32 = 7;
const CREATE: u32 = 8;
const MKDIR: u32 = 9;
const SYMLINK: u32 = 10;
const MKNOD: u32 = 11;
const REMOVE: u32 = 12;
const RMDIR: u32 = 13;
const RENAME: u32 = 14;
const LINK: u32 = 15;
const READDIR: u32 = 16;
const READDIRPLUS: u32 = 17;
const FSINFO: u32 = 19;
const COMMIT: u32 = 21;
const DEFAULT_SIZE: u32 = 32 * 1024;

type Ops = Nfs3Ops<DuplexStream>;
type Peer = JoinHandle<Vec<Call>>;

fn ok(body: &[u8]) -> [Exchange; 2] {
    [Exchange::Expect, Exchange::Reply(reply::success(body))]
}

fn script(steps: impl IntoIterator<Item = [Exchange; 2]>) -> Vec<Exchange> {
    steps.into_iter().flatten().collect()
}

fn ops_with(max_entries: usize, steps: Vec<Exchange>) -> (Ops, Peer) {
    let (rpc, peer) = ScriptedPeer::rpc(steps);
    let limits = DirLimits {
        max_entries,
        timeout: Duration::from_secs(3),
    };
    let name = "probe-7".to_owned();
    let ops = Nfs3Ops::new(rpc, root(), limits, Some(false), name, MAX_REPLY_BYTES);
    (ops, peer)
}

fn ops_on(steps: impl IntoIterator<Item = [Exchange; 2]>) -> (Ops, Peer) {
    ops_with(1000, script(steps))
}

async fn finish(ops: Ops, peer: Peer) -> Vec<Call> {
    drop(ops);
    peer.await.unwrap()
}

fn procs(calls: &[Call]) -> Vec<u32> {
    calls.iter().map(|c| c.proc_).collect()
}

fn root() -> NfsFh {
    NfsFh::new(ROOT.to_vec())
}

/// Entry `n` with its own handle and attributes, and `n` as its cookie.
fn entry(name: &[u8], n: u8) -> Entry<'_> {
    Entry {
        name,
        cookie: n.into(),
        fh: Some(b"handle"),
        attrs: Some(Attr::file(n.into(), 1)),
    }
}

fn page(entries: &[Entry<'_>], eof: bool) -> [Exchange; 2] {
    ok(&nfs::listing(true, entries, [9; 8], eof))
}

fn names(listing: &DirListing) -> Vec<String> {
    listing.entries.iter().map(|e| e.name.to_string()).collect()
}

fn encoded(f: impl FnOnce(&mut Writer) -> &mut Writer) -> Vec<u8> {
    let mut w = Writer::new();
    f(&mut w);
    w.into_bytes()
}

/// `(machine, uid, gid, gids)` of an AUTH_SYS credential.
fn identity(call: &Call) -> (String, u32, u32, Vec<u32>) {
    assert_eq!(call.cred_flavor, 1);
    let mut r = Reader::new(&call.cred_body);
    r.u32().unwrap();
    let machine = String::from_utf8(r.opaque(255).unwrap().to_vec()).unwrap();
    let (uid, gid) = (r.u32().unwrap(), r.u32().unwrap());
    let gids = (0..r.u32().unwrap()).map(|_| r.u32().unwrap()).collect();
    (machine, uid, gid, gids)
}

async fn run(ops: &mut Ops, op: &str) -> NfsResult<()> {
    let root = root();
    match op {
        "getattr" => ops.getattr(&root).await.map(drop),
        "lookup" => ops.lookup(&root, b"f").await.map(drop),
        "access" => ops.access(&root, 1).await.map(drop),
        "readlink" => ops.readlink(&root).await.map(drop),
        "read" => ops.read(&root, 0, 4).await.map(drop),
        "write" => ops.write(&root, 0, b"hello").await.map(drop),
        "mkdir" => ops.mkdir(&root, b"d", 0o700).await.map(drop),
        "remove" => ops.remove(&root, b"f").await,
        "readdir" => ops.readdir_page(&root, None).await.map(drop),
        "fsstat" => ops.fsstat(&root).await.map(drop),
        other => unreachable!("{other}"),
    }
}

#[tokio::test]
async fn a_result_cut_short_anywhere_is_an_error_and_the_connection_survives() {
    let file = Attr::file(5, 3);
    let access = encoded(|w| w.u32(0).u32(0).u32(1));
    let link = encoded(|w| w.u32(0).u32(0).opaque(b"/target"));
    let space = encoded(|w| w.u32(0).u32(0).u64(3).u64(2).u64(1));
    let listing = nfs::listing(true, &[entry(b"abc", 1), entry(b"d", 2)], [9; 8], true);
    // The last number is how many trailing bytes of the result are never read.
    for (op, whole, unread) in [
        ("getattr", nfs::getattr(&file), 0),
        ("lookup", nfs::lookup(&[5; 9], Some(&file)), 4),
        ("access", access, 0),
        ("readlink", link, 0),
        ("read", nfs::read(3, true, b"abc"), 0),
        ("write", nfs::write(5, 2, [7; 8]), 0),
        ("mkdir", nfs::created(Some(&[5; 9]), Some(&file)), 8),
        ("remove", nfs::status(0), 4),
        ("readdir", listing, 0),
        ("fsstat", space, 0),
    ] {
        let needed = whole.len() - unread;
        let (mut ops, peer) = ops_on((0..=needed).map(|cut| ok(&whole[..cut])));
        for cut in 0..needed {
            let got = run(&mut ops, op).await;
            assert!(
                matches!(got, Err(NfsError::Protocol(_))),
                "{op} cut at {cut}: {got:?}"
            );
        }
        assert_eq!(run(&mut ops, op).await, Ok(()), "{op}");
        assert_eq!(finish(ops, peer).await.len(), needed + 1, "{op}");
    }
}

#[tokio::test]
async fn an_error_or_contradictory_result_is_reported_and_the_connection_survives() {
    let long_link = encoded(|w| w.u32(0).u32(0).opaque(&[b'a'; 4097]));
    let contradictions = [
        (
            "read",
            nfs::read(4, false, b"abc"),
            "READ count 4 disagrees with 3 data bytes",
        ),
        (
            "read",
            nfs::read(5, false, b"abcde"),
            "READ returned 5 bytes for 4 requested",
        ),
        (
            "read",
            nfs::read(4, false, b"abcde"),
            "XDR: opaque of 5 bytes exceeds 4",
        ),
        (
            "read",
            nfs::read(0, false, b""),
            "empty READ reply without EOF",
        ),
        (
            "write",
            nfs::write(0, 2, [0; 8]),
            "WRITE reported 0 bytes for 5 sent",
        ),
        (
            "write",
            nfs::write(6, 2, [0; 8]),
            "WRITE reported 6 bytes for 5 sent",
        ),
        (
            "lookup",
            nfs::lookup(&[5; 65], None),
            "XDR: opaque of 65 bytes exceeds 64",
        ),
        (
            "readlink",
            long_link,
            "XDR: opaque of 4097 bytes exceeds 4096",
        ),
    ]
    .map(|(op, body, why)| (op, body, NfsError::Protocol(why.into())));
    let unknown = NfsError::Rejected(Rejection::Server("nfsstat3 99999".into()));
    let statuses = [
        ("getattr", nfs::status(70), NfsError::StaleHandle),
        ("remove", nfs::status(99_999), unknown),
    ];
    for (op, body, want) in contradictions.into_iter().chain(statuses) {
        let (mut ops, peer) = ops_on([ok(&body), ok(&[])]);
        let row = format!("{op}: {want}");
        assert_eq!(run(&mut ops, op).await, Err(want), "{row}");
        assert_eq!(ops.ping().await, Ok(()), "{row}");
        finish(ops, peer).await;
    }
}

#[tokio::test]
async fn results_are_decoded_whole() {
    let types = [
        (1, NfsFileType::Regular),
        (2, NfsFileType::Directory),
        (3, NfsFileType::Block),
        (4, NfsFileType::Char),
        (5, NfsFileType::Symlink),
        (6, NfsFileType::Socket),
        (7, NfsFileType::Fifo),
        (99, NfsFileType::Other),
    ];
    let attr = |ftype| Attr {
        ftype,
        mode: 0o177_4755,
        uid: 1000,
        fsid: 77,
        ..Attr::file(4242, 1 << 40)
    };
    let (mut ops, peer) = ops_on(types.map(|(n, _)| ok(&nfs::getattr(&attr(n)))));
    for (n, file_type) in types {
        let want = NfsAttrs {
            file_type,
            size: 1 << 40,
            mode: 0o4755,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_000,
            fileid: 4242,
            fsid: Some(77),
        };
        assert_eq!(ops.getattr(&root()).await.unwrap(), want, "ftype3 {n}");
    }
    finish(ops, peer).await;

    let (mut ops, peer) = ops_on([
        ok(&encoded(|w| w.u32(0).u32(0).u32(0xff))),
        ok(&encoded(|w| w.u32(0).u32(0).opaque(b"../\xff"))),
        ok(&encoded(|w| w.u32(0).u32(0).u64(3).u64(2).u64(1))),
        ok(&nfs::read(3, false, b"a\0b")),
    ]);
    let granted = ops.access(&root(), 0x05).await.unwrap();
    assert_eq!(granted, 0x05, "only what was asked for");
    assert_eq!(ops.readlink(&root()).await.unwrap(), b"../\xff");
    let space = ops.fsstat(&root()).await.unwrap();
    let space = (space.total_bytes, space.free_bytes, space.avail_bytes);
    assert_eq!(space, (3, 2, 1));
    let read = ops.read(&root(), 0, 10).await.unwrap();
    assert_eq!((&read.data[..], read.eof), (&b"a\0b"[..], false));
    finish(ops, peer).await;
}

#[tokio::test]
async fn hostile_names_are_skipped_and_the_next_page_continues_after_them() {
    let long = [b'x'; 256];
    let entries: Vec<Entry<'_>> = [
        &b"."[..],
        b"..",
        b"",
        b"../etc",
        b"nul\0",
        &long,
        b"ok",
        b"\xff\x1b[2J",
    ]
    .into_iter()
    .zip(1..)
    .map(|(name, n)| entry(name, n))
    .collect();
    let (mut ops, peer) = ops_on([page(&entries, false), page(&[], true)]);
    let first = ops.readdir_page(&root(), None).await.unwrap();
    let kept: Vec<&[u8]> = first.entries.iter().map(|e| e.name.as_bytes()).collect();
    assert_eq!(kept, [&b"ok"[..], b"\xff\x1b[2J"]);
    assert_eq!(first.skipped, 4);
    let last = ops.readdir_page(&root(), first.next).await.unwrap();
    assert_eq!(last.next, None);
    let calls = finish(ops, peer).await;
    let args = |cookie, verifier: [u8; 8]| {
        encoded(|w| {
            let w = w.opaque(ROOT).u64(cookie).fixed(&verifier);
            w.u32(DEFAULT_SIZE / 4).u32(DEFAULT_SIZE)
        })
    };
    assert_eq!(calls[0].args, args(0, [0; 8]));
    assert_eq!(calls[1].args, args(8, [9; 8]));
}

#[tokio::test]
async fn an_entry_without_a_usable_handle_or_attributes_is_looked_up() {
    let file = Attr::file(5, 3);
    let found = nfs::lookup(&[5], Some(&file));
    for (fh, attrs, answer, proc_) in [
        (None, true, found.clone(), LOOKUP),
        (Some(&[7; 65][..]), true, found, LOOKUP),
        (Some(&[5][..]), false, nfs::getattr(&file), GETATTR),
    ] {
        let listed = Entry {
            fh,
            attrs: attrs.then(|| file.clone()),
            ..entry(b"a", 1)
        };
        let (mut ops, peer) = ops_on([page(&[listed], true), ok(&answer)]);
        let got = ops.readdir_page(&root(), None).await.unwrap();
        assert_eq!((got.entries.len(), got.skipped), (1, 0), "{fh:?}");
        assert_eq!(got.entries[0].fh.as_bytes(), [5], "{fh:?}");
        assert_eq!(got.entries[0].attrs.size, 3, "{fh:?}");
        assert_eq!(procs(&finish(ops, peer).await), [READDIRPLUS, proc_]);
    }

    let bare = || Entry {
        fh: None,
        attrs: None,
        ..entry(b"gone", 1)
    };
    let (mut ops, peer) = ops_on([page(&[bare(), entry(b"b", 2)], true), ok(&nfs::status(2))]);
    let got = ops.read_dir(&root()).await.unwrap();
    assert_eq!((names(&got), got.skipped), (vec!["b".to_owned()], 1));
    finish(ops, peer).await;

    let mut steps = script([page(&[bare()], true)]);
    steps.extend([Exchange::Expect, Exchange::Close]);
    let (mut ops, _peer) = ops_with(1000, steps);
    let e = ops.readdir_page(&root(), None).await.unwrap_err();
    assert!(e.poisons_connection(), "{e}");
}

#[tokio::test]
async fn a_listing_that_repeats_or_makes_no_progress_is_stopped() {
    let protocol = |why: &str| Some(NfsError::Protocol(why.into()));
    for (what, pages, want, incomplete) in [
        (
            "same cookie",
            vec![
                page(&[entry(b"a", 1)], false),
                page(&[entry(b"b", 1)], false),
            ],
            &["a", "b"][..],
            protocol("directory cookie loop"),
        ),
        (
            "cookie cycle",
            vec![
                page(&[entry(b"a", 1)], false),
                page(&[entry(b"b", 2)], false),
                page(&[entry(b"c", 1)], false),
            ],
            &["a", "b", "c"],
            protocol("directory cookie loop"),
        ),
        (
            "empty pages",
            vec![page(&[], false), page(&[], false)],
            &[],
            protocol("directory cookie loop"),
        ),
        (
            "only dots",
            vec![
                page(&[entry(b"a", 1)], false),
                page(&[entry(b".", 2)], false),
                page(&[entry(b"..", 3)], false),
            ],
            &["a"],
            protocol("no progress"),
        ),
        (
            "one page of dots",
            vec![
                page(&[entry(b".", 1), entry(b"..", 2)], false),
                page(&[entry(b"a", 3)], true),
            ],
            &["a"],
            None,
        ),
    ] {
        let asked = pages.len();
        let (mut ops, peer) = ops_on(pages);
        let got = ops.read_dir(&root()).await.unwrap();
        assert_eq!(names(&got), want, "{what}");
        assert_eq!(got.truncated, incomplete.is_some(), "{what}");
        assert_eq!(got.incomplete, incomplete, "{what}");
        assert_eq!(finish(ops, peer).await.len(), asked, "{what}");
    }
}

#[tokio::test]
async fn a_listing_that_never_ends_is_cut_at_the_entry_limit() {
    let endless = |n: u8| page(&[entry(b"a", 2 * n + 1), entry(b"b", 2 * n + 2)], false);
    for (what, pages, kept, skipped, truncated) in [
        ("endless", (0..9).map(endless).collect(), 4, 0, true),
        (
            "skipped names count",
            vec![page(
                &[
                    entry(b"", 1),
                    entry(b"/", 2),
                    entry(b"a", 3),
                    entry(b"b", 4),
                    entry(b"c", 5),
                ],
                true,
            )],
            2,
            2,
            true,
        ),
        (
            "exactly at the limit",
            vec![endless(0), page(&[entry(b"c", 3), entry(b"d", 4)], true)],
            4,
            0,
            false,
        ),
    ] {
        let mut steps = script(pages);
        steps.push(Exchange::Expect);
        let (mut ops, peer) = ops_with(4, steps);
        let got = ops.read_dir(&root()).await.unwrap();
        assert_eq!((got.entries.len(), got.skipped), (kept, skipped), "{what}");
        assert_eq!((got.truncated, got.incomplete), (truncated, None), "{what}");
        let calls = finish(ops, peer).await.len();
        assert!(calls <= 2, "{what}: {calls} pages read");
    }
}

#[tokio::test]
async fn a_rejected_cookie_restarts_the_listing_once_without_duplicates() {
    let first = || page(&[entry(b"a", 1), entry(b"b", 2)], false);
    let rejected = || ok(&nfs::status(10_003));
    for (steps, want, incomplete) in [
        (
            vec![first(), rejected(), first(), page(&[entry(b"c", 3)], true)],
            &["a", "b", "c"][..],
            None,
        ),
        (
            vec![first(), rejected(), first(), rejected()],
            &["a", "b"],
            Some(NfsError::BadCookie),
        ),
    ] {
        let (mut ops, peer) = ops_on(steps);
        let got = ops.read_dir(&root()).await.unwrap();
        assert_eq!(
            (names(&got), got.incomplete),
            (want.iter().map(|s| (*s).to_owned()).collect(), incomplete)
        );
        let calls = finish(ops, peer).await;
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[2].args, calls[0].args, "not restarted from the top");
    }
}

#[tokio::test]
async fn a_failed_page_loses_only_what_follows_it() {
    let (mut ops, peer) = ops_on([ok(&nfs::status(13))]);
    let first = ops.read_dir(&root()).await.unwrap_err();
    assert_eq!(first, NfsError::PermissionDenied);
    finish(ops, peer).await;

    let (mut ops, peer) = ops_on([page(&[entry(b"a", 1)], false), ok(&nfs::status(13))]);
    let got = ops.read_dir(&root()).await.unwrap();
    assert_eq!(names(&got), ["a"]);
    assert!(got.truncated);
    assert_eq!(got.incomplete, Some(NfsError::PermissionDenied));
    finish(ops, peer).await;
}

#[tokio::test(start_paused = true)]
async fn a_listing_past_its_deadline_ends_and_its_connection_is_never_reused() {
    let mut steps = script([page(&[entry(b"a", 1)], false)]);
    steps.extend([Exchange::Expect, Exchange::Pause(Duration::from_secs(4))]);
    steps.extend(script([page(&[entry(b"b", 2)], true)]).pop());
    steps.push(Exchange::Expect);
    let (mut ops, peer) = ops_with(1000, steps);
    let start = Instant::now();
    let got = ops.read_dir(&root()).await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(3));
    assert_eq!(names(&got), ["a"]);
    assert_eq!(
        got.incomplete,
        Some(NfsError::Timeout {
            op: "directory listing",
            after: Duration::from_secs(3)
        })
    );
    assert!(!ops.is_usable());
    tokio::time::sleep(Duration::from_secs(4)).await;
    let e = ops.ping().await.unwrap_err();
    assert!(matches!(e, NfsError::ConnectionLost(_)), "{e}");
    assert_eq!(finish(ops, peer).await.len(), 2, "a late call was sent");
}

#[tokio::test]
async fn a_server_without_readdirplus_is_listed_with_readdir_from_then_on() {
    let bare = Entry {
        fh: None,
        attrs: None,
        ..entry(b"a", 1)
    };
    let listed = nfs::listing(false, &[bare], [3; 8], false);
    let end = nfs::listing(false, &[], [3; 8], true);
    for refusal in [
        reply::success(&nfs::status(NFS3ERR_NOTSUPP)),
        reply::accept(3, &[]),
    ] {
        let (mut ops, peer) = ops_on([
            [Exchange::Expect, Exchange::Reply(refusal)],
            ok(&listed),
            ok(&nfs::lookup(&[5], Some(&Attr::file(2, 1)))),
            ok(&end),
        ]);
        let got = ops.read_dir(&root()).await.unwrap();
        assert_eq!((names(&got), got.incomplete), (vec!["a".to_owned()], None));
        let calls = finish(ops, peer).await;
        assert_eq!(procs(&calls), [READDIRPLUS, READDIR, LOOKUP, READDIR]);
        let next = encoded(|w| w.opaque(ROOT).u64(1).fixed(&[3; 8]).u32(DEFAULT_SIZE));
        assert_eq!(calls[3].args, next);
    }

    let neither = || ok(&nfs::status(NFS3ERR_NOTSUPP));
    let (mut ops, peer) = ops_on([neither(), neither()]);
    assert_eq!(
        ops.read_dir(&root()).await.unwrap_err(),
        NfsError::Rejected(Rejection::NotSupported("READDIR".into()))
    );
    finish(ops, peer).await;
}

#[tokio::test]
async fn an_entry_too_big_for_the_page_is_asked_for_once_more_with_the_largest_page() {
    let too_small = || ok(&nfs::status(NFS3ERR_TOOSMALL));
    let whole = page(&[entry(b"a", 1)], true);
    for (second, want) in [
        (whole, Ok(1)),
        (
            too_small(),
            Err(NfsError::Rejected(Rejection::Server(
                "directory entry larger than the reply limit".into(),
            ))),
        ),
    ] {
        let (mut ops, peer) = ops_on([too_small(), second]);
        let got = ops.readdir_page(&root(), None).await;
        assert_eq!(got.map(|p| p.entries.len()), want);
        let calls = finish(ops, peer).await;
        let largest = MAX_REPLY_BYTES - REPLY_OVERHEAD;
        let sizes: Vec<&[u8]> = calls.iter().map(|c| &c.args[c.args.len() - 4..]).collect();
        assert_eq!(sizes, [DEFAULT_SIZE.to_be_bytes(), largest.to_be_bytes()]);
    }
}

#[tokio::test]
async fn a_write_is_durable_before_it_is_reported() {
    let restarted = NfsError::Transient("server restarted during write".into());
    for (what, committed, after, want, sent) in [
        ("synced", 2, None, Ok(5), &[WRITE][..]),
        ("unstable", 0, Some([4; 8]), Ok(5), &[WRITE, COMMIT]),
        (
            "restarted",
            1,
            Some([5; 8]),
            Err(restarted),
            &[WRITE, COMMIT],
        ),
    ] {
        let mut steps = vec![ok(&nfs::write(5, committed, [4; 8]))];
        steps.extend(after.map(|verifier| ok(&nfs::commit(verifier))));
        let (mut ops, peer) = ops_on(steps);
        assert_eq!(ops.write(&root(), 7, b"hello").await, want, "{what}");
        let calls = finish(ops, peer).await;
        assert_eq!(procs(&calls), sent, "{what}");
        let file_sync = encoded(|w| w.opaque(ROOT).u64(7).u32(5).u32(2).opaque(b"hello"));
        assert_eq!(calls[0].args, file_sync, "{what}");
        if let Some(commit) = calls.get(1) {
            let range = encoded(|w| w.opaque(ROOT).u64(7).u32(5));
            assert_eq!(commit.args, range, "{what}");
        }
    }
}

#[tokio::test]
async fn one_transfer_never_exceeds_the_negotiated_size() {
    let data = vec![0; 2 * DEFAULT_SIZE as usize];
    let (mut ops, peer) = ops_on([
        ok(&nfs::read(1, true, b"a")),
        ok(&nfs::write(DEFAULT_SIZE, 2, [0; 8])),
    ]);
    ops.read(&root(), 0, u32::MAX).await.unwrap();
    assert_eq!(ops.write(&root(), 0, &data).await, Ok(DEFAULT_SIZE));
    let calls = finish(ops, peer).await;
    assert_eq!(procs(&calls), [READ, WRITE]);
    for call in calls {
        assert_eq!(call.args[16..20], DEFAULT_SIZE.to_be_bytes());
    }
}

#[tokio::test]
async fn creating_a_file_never_replaces_anything_but_a_plain_file() {
    use CreateMode::{Exclusive, Truncate};
    let exists = || ok(&nfs::status(17));
    let found = |a: &Attr| ok(&nfs::lookup(&[4], Some(a)));
    let made = |fh: Option<&[u8]>, a: Option<&Attr>| ok(&nfs::created(fh, a));
    let empty = Attr::file(4, 0);
    let refused = || Err(NfsError::Rejected(Rejection::Exists));
    for (what, how, steps, want, sent) in [
        (
            "new",
            Exclusive,
            vec![made(Some(&[4]), Some(&empty))],
            Ok(()),
            &[CREATE][..],
        ),
        (
            "new, no handle returned",
            Exclusive,
            vec![made(None, None), found(&empty)],
            Ok(()),
            &[CREATE, LOOKUP],
        ),
        (
            "new, no attributes returned",
            Exclusive,
            vec![made(Some(&[4]), None), ok(&nfs::getattr(&empty))],
            Ok(()),
            &[CREATE, GETATTR],
        ),
        ("existing", Exclusive, vec![exists()], refused(), &[CREATE]),
        (
            "existing file",
            Truncate,
            vec![
                exists(),
                found(&Attr::file(4, 99)),
                ok(&nfs::status(0)),
                ok(&nfs::getattr(&empty)),
            ],
            Ok(()),
            &[CREATE, LOOKUP, SETATTR, GETATTR],
        ),
        (
            "existing directory",
            Truncate,
            vec![exists(), found(&Attr::dir(4))],
            refused(),
            &[CREATE, LOOKUP],
        ),
    ] {
        let (mut ops, peer) = ops_on(steps);
        let got = ops.create(&root(), b"f", 0o600, how).await;
        let got = got.map(|(fh, attrs)| {
            assert_eq!((fh.as_bytes(), attrs.size), (&[4][..], 0), "{what}");
        });
        assert_eq!(got, want, "{what}");
        let calls = finish(ops, peer).await;
        assert_eq!(procs(&calls), sent, "{what}");
        let guarded = encoded(|w| {
            let w = w.opaque(ROOT).opaque(b"f").u32(1);
            w.u32(1).u32(0o600).u32(0).u32(0).u32(0).u32(0).u32(0)
        });
        assert_eq!(calls[0].args, guarded, "{what}");
        if let Some(cut) = calls.get(2) {
            // Size only: the file keeps its mode and owner.
            let size = encoded(|w| {
                let w = w.opaque(&[4]).u32(0).u32(0).u32(0);
                w.u32(1).u64(0).u32(0).u32(0).u32(0)
            });
            assert_eq!(cut.args, size, "{what}");
        }
    }
}

#[tokio::test]
async fn every_change_is_encoded_as_the_protocol_defines() {
    fn dirop<'a>(w: &'a mut Writer, dir: &[u8], name: &[u8]) -> &'a mut Writer {
        w.opaque(dir).opaque(name)
    }
    fn mode(w: &mut Writer, mode: u32) -> &mut Writer {
        w.u32(1).u32(mode).u32(0).u32(0).u32(0).u32(0).u32(0)
    }
    let (d, t) = (root(), NfsFh::new(vec![2; 5]));
    let made = || ok(&nfs::created(Some(&[4]), Some(&Attr::file(4, 0))));
    let done = || ok(&nfs::status(0));
    let steps = [
        done(),
        made(),
        done(),
        done(),
        done(),
        done(),
        made(),
        made(),
        made(),
    ];
    let (mut ops, peer) = ops_on(steps);
    let set = SetAttrs {
        mode: Some(0o600),
        uid: None,
        gid: Some(10),
        size: None,
        // Past what NFSv3 can carry, so the latest time it can.
        mtime: Some(u64::from(u32::MAX) + 1),
    };
    ops.setattr(&t, set).await.unwrap();
    ops.mkdir(&d, b"new", 0o700).await.unwrap();
    ops.remove(&d, b"file").await.unwrap();
    ops.rmdir(&d, b"dir").await.unwrap();
    ops.rename(&d, b"old", &t, b"new").await.unwrap();
    ops.link(&t, &d, b"hard").await.unwrap();
    ops.symlink(&d, b"soft", b"../\xff", 0o777).await.unwrap();
    let char_device = (NodeKind::Char, Some((4, 2)));
    for (kind, numbers) in [char_device, (NodeKind::Fifo, None)] {
        ops.mknod(&d, b"n", kind, 0o644, numbers).await.unwrap();
    }
    let sent: Vec<(u32, Vec<u8>)> = finish(ops, peer)
        .await
        .into_iter()
        .map(|c| (c.proc_, c.args))
        .collect();
    let want = [
        (
            SETATTR,
            encoded(|w| {
                let w = w.opaque(&[2; 5]).u32(1).u32(0o600).u32(0).u32(1).u32(10);
                w.u32(0).u32(0).u32(2).u32(u32::MAX).u32(0).u32(0)
            }),
        ),
        (MKDIR, encoded(|w| mode(dirop(w, ROOT, b"new"), 0o700))),
        (REMOVE, encoded(|w| dirop(w, ROOT, b"file"))),
        (RMDIR, encoded(|w| dirop(w, ROOT, b"dir"))),
        (
            RENAME,
            encoded(|w| dirop(dirop(w, ROOT, b"old"), &[2; 5], b"new")),
        ),
        (LINK, encoded(|w| dirop(w.opaque(&[2; 5]), ROOT, b"hard"))),
        (
            SYMLINK,
            encoded(|w| mode(dirop(w, ROOT, b"soft"), 0o777).opaque(b"../\xff")),
        ),
        (
            MKNOD,
            encoded(|w| mode(dirop(w, ROOT, b"n").u32(4), 0o644).u32(4).u32(2)),
        ),
        (MKNOD, encoded(|w| mode(dirop(w, ROOT, b"n").u32(7), 0o644))),
    ];
    assert_eq!(sent, want);
}

#[tokio::test]
async fn an_unsafe_name_or_incomplete_device_is_never_sent() {
    let (d, how) = (root(), CreateMode::Exclusive);
    let (mut ops, peer) = ops_with(1, vec![Exchange::Expect]);
    for name in [&b""[..], b".", b"..", b"a/b", b"a\0", &[b'n'; 256]] {
        let refused = [
            ops.create(&d, name, 0o600, how).await.map(drop),
            ops.mkdir(&d, name, 0o700).await.map(drop),
            ops.remove(&d, name).await,
            ops.rmdir(&d, name).await,
            ops.rename(&d, name, &d, b"ok").await,
            ops.rename(&d, b"ok", &d, name).await,
            ops.link(&d, &d, name).await,
            ops.symlink(&d, name, b"t", 0o777).await.map(drop),
            ops.mknod(&d, name, NodeKind::Fifo, 0o600, None)
                .await
                .map(drop),
        ];
        for (i, got) in refused.into_iter().enumerate() {
            assert!(
                matches!(got, Err(NfsError::Rejected(Rejection::InvalidArgument(_)))),
                "{name:?}, call {i}: {got:?}"
            );
        }
    }
    let slash = ops.lookup(&d, b"a/b").await;
    assert!(matches!(slash, Err(NfsError::Rejected(_))), "{slash:?}");
    for kind in [NodeKind::Char, NodeKind::Block] {
        let got = ops.mknod(&d, b"dev", kind, 0o600, None).await;
        assert!(
            matches!(got, Err(NfsError::Rejected(_))),
            "{kind:?}: {got:?}"
        );
    }
    assert!(finish(ops, peer).await.is_empty());
}

#[test]
fn transfer_sizes_follow_the_server_within_safe_bounds() {
    const K: u32 = 1024;
    const M: u32 = K * K;
    const LIMIT: u32 = 64 * K;
    let sized = (64 * K, 64 * K, 0);
    // (maximum, preferred, multiple) for reads and writes, listing size, reply limit;
    // then the sizes used and whether the server's own had to be changed.
    for (what, read, write, dir, limit, want, adjusted) in [
        (
            "as advertised",
            sized,
            sized,
            64 * K,
            2 * M,
            [64 * K; 3],
            false,
        ),
        (
            "nothing advertised",
            (0, 0, 0),
            (0, 0, 0),
            0,
            2 * M,
            [32 * K; 3],
            true,
        ),
        (
            "maximum or preferred alone",
            (64 * K, 0, 0),
            (0, 64 * K, 0),
            64 * K,
            2 * M,
            [64 * K; 3],
            false,
        ),
        (
            "too small",
            (512, 512, 0),
            (1, 1, 0),
            512,
            2 * M,
            [4 * K, 4 * K, 32 * K],
            true,
        ),
        (
            "too large",
            (8 * M, 8 * M, 0),
            (8 * M, 8 * M, 0),
            8 * M,
            2 * M,
            [M; 3],
            true,
        ),
        (
            "over the reply limit",
            (M, M, 0),
            (M, M, 0),
            M,
            LIMIT,
            [LIMIT - REPLY_OVERHEAD; 3],
            true,
        ),
        (
            "rounded to the multiple",
            (M, 100_000, 4096),
            (M, 64 * K, 100_000),
            64 * K,
            2 * M,
            [98_304, 64 * K, 64 * K],
            false,
        ),
    ] {
        let info = FsInfo {
            rtmax: read.0,
            rtpref: read.1,
            rtmult: read.2,
            wtmax: write.0,
            wtpref: write.1,
            wtmult: write.2,
            dtpref: dir,
        };
        let [read_max, write_max, dir_max] = want;
        let want = IoLimits {
            read_max,
            write_max,
            dir_max,
        };
        assert_eq!(io_limits(Some(&info), limit), (want, adjusted), "{what}");
    }
}

fn port(port: u16) -> [Exchange; 2] {
    ok(&u32::from(port).to_be_bytes())
}

/// The calls a new data connection makes, on a server that advertises 8 MiB reads.
fn session() -> Vec<Exchange> {
    let sizes = nfs::fsinfo([8 << 20, 8 << 20, 0, 65_536, 65_536, 0, 65_536]);
    script([ok(&nfs::getattr(&Attr::dir(1))), ok(&sizes)])
}

/// Answers MNT and UMNT, then waits for the client to close the connection.
fn mounted(flavors: &[u32]) -> Vec<Exchange> {
    let mnt = encoded(|w| {
        let w = w.u32(0).opaque(ROOT).u32(flavors.len() as u32);
        flavors.iter().fold(w, |w, f| w.u32(*f))
    });
    let mut steps = script([ok(&mnt), ok(&[])]);
    steps.push(Exchange::Expect);
    steps
}

fn connector(opts: ConnectOptions, dialer: &Arc<TestDialer>, portmap_port: u16) -> Nfs3Connector {
    let opts = ConnectOptions {
        privileged_port: PrivilegedPort::Never,
        ..opts
    };
    let dialer = Arc::clone(dialer) as Arc<dyn Dialer>;
    Nfs3Connector {
        portmap_port,
        ..Nfs3Connector::new(Arc::new(Net::with_dialer(Arc::new(opts), dialer, false)))
    }
}

type Conversations = JoinHandle<Vec<Vec<Call>>>;

struct Server {
    connector: Nfs3Connector,
    dialer: Arc<TestDialer>,
    mount: Conversations,
    nfs: Conversations,
}

impl Server {
    /// A portmapper that answers once, and MOUNT and NFS services serving one script per
    /// connection.
    async fn start(
        opts: ConnectOptions,
        mounts: Vec<Vec<Exchange>>,
        sessions: Vec<Vec<Exchange>>,
    ) -> Self {
        let (mount_addr, mount) = ScriptedPeer::listen(mounts).await;
        let (nfs_addr, nfs) = ScriptedPeer::listen(sessions).await;
        let ports = script([port(nfs_addr.port()), port(mount_addr.port())]);
        let (portmap, _) = ScriptedPeer::listen(vec![ports]).await;
        let dialer = Arc::new(TestDialer::default());
        Self {
            connector: connector(opts, &dialer, portmap.port()),
            dialer,
            mount,
            nfs,
        }
    }

    async fn connect(&self, export: &str, creds: &AuthCreds) -> NfsResult<Box<dyn NfsOps>> {
        self.connector.connect("127.0.0.1", export, creds).await
    }
}

async fn joined(h: Conversations) -> Vec<Vec<Call>> {
    tokio::time::timeout(Duration::from_secs(30), h)
        .await
        .expect("every scripted connection was made and closed")
        .unwrap()
}

#[tokio::test]
async fn a_session_mounts_the_raw_path_releases_the_mount_and_carries_its_identity() {
    let creds = AuthCreds::new(1001, 1002).with_aux([1002].into_iter().chain(2000..2020));
    let opts = ConnectOptions {
        client_name: "scanner-01".into(),
        ..ConnectOptions::default()
    };
    let mut steps = session();
    steps.extend(ok(&[]));
    let server = Server::start(opts, vec![mounted(&[1])], vec![steps]).await;
    let mut ops = server.connect("/srv/\\xff", &creds).await.unwrap();
    assert_eq!(ops.root_handle(), &root());
    assert_eq!(ops.root_attrs().unwrap().fileid, 1);
    assert_eq!(ops.io_limits().read_max, 1 << 20);
    let mounts = joined(server.mount).await;
    assert_eq!(procs(&mounts[0]), [1, 3], "MNT, UMNT, closed");
    for call in &mounts[0] {
        assert_eq!(call.args, encoded(|w| w.opaque(b"/srv/\xff")));
    }
    ops.set_auth(&AuthCreds::new(7, 8)).unwrap();
    ops.ping().await.unwrap();
    drop(ops);
    let sessions = joined(server.nfs).await;
    assert_eq!(procs(&sessions[0]), [GETATTR, FSINFO, NULL]);
    let gids = std::iter::once(1002).chain(2000..2015).collect();
    let want = ("scanner-01".to_owned(), 1001, 1002, gids);
    for call in mounts[0].iter().chain(&sessions[0][..2]) {
        assert_eq!(identity(call), want, "procedure {}", call.proc_);
    }
    let changed = ("scanner-01".to_owned(), 7, 8, vec![8]);
    assert_eq!(identity(&sessions[0][2]), changed);
}

#[tokio::test]
async fn an_export_that_needs_kerberos_is_refused_and_still_unmounted() {
    let opts = ConnectOptions::default();
    let server = Server::start(opts, vec![mounted(&[390_003, 390_004])], vec![]).await;
    let got = server.connect("/krb", &AuthCreds::root()).await;
    let want = NfsError::AuthRequired(vec![390_003, 390_004]);
    assert_eq!(got.err(), Some(want));
    assert_eq!(procs(&joined(server.mount).await[0]), [1, 3]);
}

#[tokio::test]
async fn a_second_connection_reuses_the_ports_and_the_root_handle() {
    let opts = ConnectOptions::default();
    let mut no_sizes = script([ok(&nfs::getattr(&Attr::dir(1)))]);
    no_sizes.extend(ok(&nfs::status(NFS3ERR_NOTSUPP)));
    let server = Server::start(opts, vec![mounted(&[1])], vec![session(), no_sizes]).await;
    let root = AuthCreds::root();
    server.connect("/srv", &root).await.unwrap();
    let second = server.connect("/srv", &root).await.unwrap();
    assert_eq!(second.root_handle().as_bytes(), ROOT);
    assert_eq!(second.io_limits().read_max, DEFAULT_SIZE, "no FSINFO");
    let dials = server.dialer.recorded().connects.len();
    assert_eq!(dials, 4, "portmap, MOUNT and two NFS connections");
}

#[tokio::test]
async fn a_stale_cached_root_is_mounted_again_only_once() {
    let stale = || script([ok(&nfs::status(70))]);
    for (last, want) in [(session(), None), (stale(), Some(NfsError::StaleHandle))] {
        let mounts = vec![mounted(&[1]), mounted(&[1])];
        let sessions = vec![session(), stale(), last];
        let server = Server::start(ConnectOptions::default(), mounts, sessions).await;
        let root = AuthCreds::root();
        server.connect("/srv", &root).await.unwrap();
        let again = server.connect("/srv", &root).await;
        assert_eq!(again.err(), want);
        assert_eq!(joined(server.mount).await.len(), 2);
        assert_eq!(joined(server.nfs).await.len(), 3);
    }
}

/// The outcome of a connect: `None`, the address that refused, or the error's own text.
fn failure(got: NfsResult<Box<dyn NfsOps>>) -> Option<String> {
    match got.err()? {
        NfsError::Connect {
            addr,
            kind: io::ErrorKind::ConnectionRefused,
            ..
        } => Some(format!("{addr} refused")),
        e => Some(e.to_string()),
    }
}

fn dialled(dialer: &TestDialer) -> Vec<u16> {
    let seen = dialer.recorded();
    seen.connects.iter().map(SocketAddr::port).collect()
}

/// `/a` is mounted while MOUNT is on its first port; then that port refuses and `/b` is mounted.
#[tokio::test]
async fn a_moved_mount_service_is_found_again_and_a_dead_one_stays_a_refused_connection() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Portmap {
        NewPort,
        DeadPorts,
        SamePort,
        Unregistered,
        Refuses,
    }
    for (answer, dials) in [
        (Portmap::NewPort, 7),
        (Portmap::DeadPorts, 6),
        (Portmap::SamePort, 5),
        (Portmap::Unregistered, 5),
        (Portmap::Refuses, 5),
    ] {
        let (old, _) = ScriptedPeer::listen(vec![mounted(&[1])]).await;
        let (new, _) = ScriptedPeer::listen(vec![mounted(&[1])]).await;
        let (nfs_addr, _) = ScriptedPeer::listen(vec![session(), session()]).await;
        let now = match answer {
            Portmap::NewPort | Portmap::DeadPorts => new.port(),
            Portmap::SamePort | Portmap::Refuses => old.port(),
            Portmap::Unregistered => 0,
        };
        let asked = [old.port(), now, old.port()].map(|p| script([port(nfs_addr.port()), port(p)]));
        let (portmap, _) = ScriptedPeer::listen(asked.into()).await;
        let restarted = Arc::new(AtomicBool::new(false));
        let down = Arc::clone(&restarted);
        let dialer = Arc::new(TestDialer {
            connect_error: Some(Box::new(move |peer| {
                let refuses = peer == old
                    || (peer == new && answer == Portmap::DeadPorts)
                    || (peer == portmap && answer == Portmap::Refuses);
                (refuses && down.load(Ordering::Relaxed))
                    .then(|| io::ErrorKind::ConnectionRefused.into())
            })),
            ..TestDialer::default()
        });
        let c = connector(ConnectOptions::default(), &dialer, portmap.port());
        let root = AuthCreds::root();
        c.connect("127.0.0.1", "/a", &root).await.unwrap();
        restarted.store(true, Ordering::Relaxed);
        let got = failure(c.connect("127.0.0.1", "/b", &root).await);
        let want = match answer {
            Portmap::NewPort => None,
            Portmap::DeadPorts => Some(format!("{new} refused")),
            _ => Some(format!("{old} refused")),
        };
        assert_eq!(got, want, "{answer:?}");
        assert_eq!(dialer.recorded().connects.len(), dials, "{answer:?}");
        if answer == Portmap::SamePort {
            let cold = connector(ConnectOptions::default(), &dialer, portmap.port());
            let got = failure(cold.connect("127.0.0.1", "/b", &root).await);
            assert_eq!(got, want, "just asked");
            assert_eq!(dialer.recorded().connects.len(), dials + 2, "just asked");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_refusal_means_no_mount_service_only_when_nfs_itself_still_answers() {
    const PROXY: u16 = 1080;
    const ALWAYS: usize = usize::MAX;
    const ASKED: [u16; 3] = [PORTMAP_PORT, PORTMAP_PORT, NFS_PORT];
    let refused = Some(io::ErrorKind::ConnectionRefused);
    let unreachable = Some(io::ErrorKind::HostUnreachable);
    let down = "127.0.0.1:2049 refused";
    let gone = "cannot connect to 127.0.0.1:2049: host unreachable";
    let no_mount = "RPC program 100005 v3 not available";
    let no_proxy = "SOCKS proxy socks5h://127.0.0.1:1080 refused";
    // the port that refuses and how often, how NFS fails, the failure, the dials and
    // seconds of one attempt, and how long its answer is believed
    for (what, refusing, times, nfs, want, dials, secs, believed) in [
        (
            "all refused",
            111,
            ALWAYS,
            refused,
            Some(down),
            &ASKED[..],
            1,
            0,
        ),
        (
            "no portmapper, then unreachable",
            111,
            ALWAYS,
            unreachable,
            Some(gone),
            &ASKED,
            1,
            0,
        ),
        (
            "no portmapper",
            111,
            ALWAYS,
            None,
            Some(no_mount),
            &ASKED,
            1,
            30,
        ),
        (
            "proxy refused",
            PROXY,
            ALWAYS,
            None,
            Some(no_proxy),
            &[PROXY],
            0,
            0,
        ),
        ("portmapper back", 111, 1, None, None, &ASKED[..2], 0, 0),
    ] {
        let (mount_addr, _) = ScriptedPeer::listen(vec![mounted(&[1])]).await;
        let (nfs_addr, _) = ScriptedPeer::listen(vec![session(), session()]).await;
        let ports = script([port(nfs_addr.port()), port(mount_addr.port())]);
        let (portmap, _) = ScriptedPeer::listen(vec![ports]).await;
        let left = Mutex::new(times);
        let dialer = Arc::new(TestDialer {
            connect_error: Some(Box::new(move |peer| {
                let mut left = left.lock().unwrap();
                if peer.port() == refusing {
                    let refused = *left > 0;
                    *left = left.saturating_sub(1);
                    if !refused {
                        // A real conversation follows, which a paused clock would time out.
                        tokio::time::resume();
                    }
                    refused.then(|| io::ErrorKind::ConnectionRefused.into())
                } else {
                    nfs.filter(|_| peer.port() == NFS_PORT).map(Into::into)
                }
            })),
            redirect: [(PORTMAP_PORT, portmap), (NFS_PORT, nfs_addr)].into(),
            ..TestDialer::default()
        });
        let opts = ConnectOptions {
            proxy: (refusing == PROXY).then(|| format!("127.0.0.1:{PROXY}").parse().unwrap()),
            ..ConnectOptions::default()
        };
        let c = connector(opts, &dialer, PORTMAP_PORT);
        let root = AuthCreds::root();
        if want.is_none() {
            assert_eq!(failure(c.connect("127.0.0.1", "/srv", &root).await), None);
            let dials = [dials, &[mount_addr.port(), nfs_addr.port()]].concat();
            assert_eq!(dialled(&dialer), dials, "{what}");
            continue;
        }
        let mut expected = Vec::new();
        for (wait, asks) in [(0, true), (29, believed <= 29), (1, true)] {
            tokio::time::advance(Duration::from_secs(wait)).await;
            let start = Instant::now();
            let got = failure(c.connect("127.0.0.1", "/srv", &root).await);
            let case = format!("{what}, after {wait} s more");
            assert_eq!(got.as_deref(), want, "{case}");
            if asks {
                expected.extend_from_slice(dials);
            }
            assert_eq!(dialled(&dialer), expected, "{case}");
            let took = Duration::from_secs(if asks { secs } else { 0 });
            assert_eq!(start.elapsed(), took, "{case}");
        }
    }
}
