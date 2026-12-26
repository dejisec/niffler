//! Only what tests elsewhere rely on without checking it themselves.

use std::time::Duration;

use super::*;
use crate::nfs::ops::NfsOps;
use crate::nfs::types::{ACCESS3_MODIFY, ACCESS3_READ, CreateMode, NfsFh};
use crate::nfs::{NfsResult, Rejection};

const H: &str = "192.0.2.10";
const E: &str = "/srv";

async fn mount(fake: &FakeServer, v: NfsVersion, creds: &AuthCreds) -> Box<dyn NfsOps> {
    fake.connector(v).connect(H, E, creds).await.unwrap()
}

async fn v3(fake: &FakeServer) -> Box<dyn NfsOps> {
    mount(fake, NfsVersion::V3, &AuthCreds::root()).await
}

#[tokio::test]
async fn permissions_follow_the_squashed_caller_and_every_directory_on_the_way() {
    const R: u32 = ACCESS3_READ;
    const RW: u32 = ACCESS3_READ | ACCESS3_MODIFY;
    let user = |uid| AuthCreds::new(uid, uid);
    let member = user(2000).with_aux([500]);
    let anon = user(65534);
    use Squash::{All, None, Root};
    for (what, squash, creds, mode, granted) in [
        ("owner", Root, user(1000), 0o600, RW),
        (
            "owner without a bit the others have",
            Root,
            user(1000),
            0o077,
            0,
        ),
        ("group", Root, member.clone(), 0o640, R),
        ("other", Root, user(2000), 0o640, 0),
        ("other", Root, user(2000), 0o604, R),
        ("root squashed", Root, AuthCreds::root(), 0o660, 0),
        ("root trusted", None, AuthCreds::root(), 0o000, RW),
        ("all squashed", All, user(1000), 0o600, 0),
        ("all squashed", All, member, 0o640, 0),
        ("anonymous", Root, anon, 0o606, RW),
    ] {
        for version in [NfsVersion::V3, NfsVersion::V4] {
            let case = format!("{what} {mode:o} {version:?}");
            let fake = FakeServer::new();
            fake.host(H).v4_path_handles();
            let export = fake.host(H).export(E);
            export
                .squash(squash)
                .file("/f", b"data", Meta::file(mode).owner(1000, 500));
            let mut ops = mount(&fake, version, &creds).await;
            let (f, _) = ops.lookup(&ops.root_handle().clone(), b"f").await.unwrap();
            assert_eq!(ops.access(&f, RW).await, Ok(granted), "{case}");
            let read = ops.read(&f, 0, 9).await.map(|r| r.data);
            let written = ops.write(&f, 0, b"new").await;
            let denied = NfsError::PermissionDenied;
            let want = |bit, ok| (granted & bit != 0).then_some(ok).ok_or(denied.clone());
            assert_eq!(read.map(|d| d.len() as u32), want(R, 4), "{case}");
            assert_eq!(written, want(ACCESS3_MODIFY, 3), "{case}");

            export.read_only();
            assert_eq!(ops.access(&f, RW).await, Ok(granted & R), "{case}");
            let read_only = NfsError::Rejected(Rejection::ReadOnly);
            assert_eq!(ops.write(&f, 0, b"x").await, Err(read_only), "{case}");
        }
    }

    // A v3 handle opens a file below a private directory; a v4 path does not.
    let fake = FakeServer::new();
    fake.host(H).v4_path_handles();
    fake.host(H)
        .export(E)
        .dir("/p", Meta::dir(0o700).owner(1000, 1000))
        .file("/p/f", b"data", Meta::file(0o644));
    for (version, want) in [
        (NfsVersion::V3, Ok(4)),
        (NfsVersion::V4, Err(NfsError::PermissionDenied)),
    ] {
        let mut ops = mount(&fake, version, &user(1000)).await;
        let root = ops.root_handle().clone();
        let (p, _) = ops.lookup(&root, b"p").await.unwrap();
        let (f, _) = ops.lookup(&p, b"f").await.unwrap();
        ops.set_auth(&user(2000)).unwrap();
        let denied = NfsError::PermissionDenied;
        assert_eq!(ops.lookup(&p, b"f").await, Err(denied.clone()));
        assert_eq!(ops.read_dir(&p).await.err(), Some(denied));
        let size = ops.getattr(&f).await.map(|a| a.size);
        assert_eq!(size, want, "{version:?}");
    }
}

#[tokio::test]
async fn a_removed_nodes_handle_stays_stale_when_its_number_is_reused() {
    let fake = FakeServer::new();
    fake.host(H).export(E).dir("/", Meta::dir(0o777));
    let mut ops = v3(&fake).await;
    let root = ops.root_handle().clone();
    let make = async |ops: &mut dyn NfsOps| {
        let made = ops.create(&root, b"f", 0o600, CreateMode::Exclusive).await;
        made.unwrap()
    };
    let (old, before) = make(ops.as_mut()).await;
    ops.remove(&root, b"f").await.unwrap();
    assert_eq!(ops.getattr(&old).await, Err(NfsError::StaleHandle));
    let (new, after) = make(ops.as_mut()).await;
    assert_eq!(before.identity(), after.identity(), "the number is reused");
    assert_eq!(ops.read(&old, 0, 1).await, Err(NfsError::StaleHandle));
    assert!(ops.read(&new, 0, 1).await.is_ok());
    let junk = NfsFh::new(vec![1, 2, 3]);
    assert_eq!(ops.getattr(&junk).await, Err(NfsError::StaleHandle));
}

#[tokio::test]
async fn a_fault_fires_only_where_and_as_often_as_scripted() {
    let fake = FakeServer::new();
    fake.host(H)
        .export(E)
        .file("/a", b"a", Meta::file(0o644))
        .file("/b", b"b", Meta::file(0o644));
    let busy = NfsError::Transient("busy".into());
    fake.fault(
        Fault::on(FaultOp::Read)
            .host(H)
            .export(E)
            .path("/a")
            .uid(1000)
            .skip(1)
            .times(2)
            .action(FaultAction::Error(busy.clone())),
    );
    let second = FaultAction::Error(NfsError::NotFound);
    fake.fault(Fault::on(FaultOp::Read).path("/a").times(1).action(second));
    for other in [
        Fault::on(FaultOp::Read).host("other"),
        Fault::on(FaultOp::Read).export("/other"),
        Fault::on(FaultOp::Write),
    ] {
        fake.fault(other.action(FaultAction::DropConnection));
    }

    let mut ops = mount(&fake, NfsVersion::V3, &AuthCreds::new(1000, 1000)).await;
    let root = ops.root_handle().clone();
    let (a, _) = ops.lookup(&root, b"a").await.unwrap();
    let (b, _) = ops.lookup(&root, b"b").await.unwrap();
    let mut seen = Vec::new();
    for (uid, file) in [
        (1000, &b),
        (1000, &a),
        (0, &a),
        (1000, &a),
        (1000, &a),
        (1000, &a),
    ] {
        ops.set_auth(&AuthCreds::new(uid, uid)).unwrap();
        seen.push(ops.read(file, 0, 1).await.err());
    }
    let want = [
        None,                     // another file
        Some(NfsError::NotFound), // skipped by the first rule, so the second fires
        None,                     // another uid, and the second rule is spent
        Some(busy.clone()),
        Some(busy),
        None,
    ];
    assert_eq!(seen, want);
    assert_eq!(fake.stats().ops[&FaultOp::Read], 6);
}

#[tokio::test(start_paused = true)]
async fn a_connection_with_a_hung_call_stays_live_until_the_release_and_is_never_usable() {
    let fake = FakeServer::new();
    fake.host(H).export(E);
    fake.fault(Fault::on(FaultOp::Getattr).action(FaultAction::Hang));
    let live = || (fake.stats().live, fake.host_stats(H).live);
    let hang = async |ops: &mut dyn NfsOps| -> Option<NfsResult<NfsAttrs>> {
        let root = ops.root_handle().clone();
        let call = ops.getattr(&root);
        tokio::time::timeout(Duration::from_secs(5), call)
            .await
            .ok()
    };
    let mut ops = v3(&fake).await;
    assert_eq!(hang(ops.as_mut()).await, None);
    let s = fake.stats();
    assert_eq!((s.in_flight, s.max_in_flight), (0, 1));
    assert!(!ops.is_usable());
    fake.clear_faults();
    let refused = ops.ping().await;
    assert!(matches!(refused, Err(NfsError::ConnectionLost(_))));
    let s = fake.stats();
    assert_eq!((s.ops_after_poison, s.ops_after_cancel), (1, 1));

    let mut closer = ops.into_closer();
    let early = tokio::time::timeout(Duration::from_secs(60), &mut closer).await;
    assert!(early.is_err(), "the server still holds the call");
    assert_eq!(live(), (1, 1));
    fake.release_hangs();
    closer.await;
    assert_eq!(live(), (0, 0));

    // One still waited for fails instead.
    fake.fault(Fault::on(FaultOp::Getattr).action(FaultAction::Hang));
    let mut ops = v3(&fake).await;
    let (got, ()) = tokio::join!(hang(ops.as_mut()), async { fake.release_hangs() });
    assert!(
        matches!(got, Some(Err(NfsError::ConnectionLost(_)))),
        "{got:?}"
    );
    drop(ops);
    assert_eq!(live(), (0, 0));
}
