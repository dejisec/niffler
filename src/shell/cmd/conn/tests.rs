use std::net::IpAddr;
use std::sync::Arc;

use crate::discovery::FakeResolver;
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::nfs::{NfsError, NfsVersion, NfsVersionPref};
use crate::shell::session::Session;
use crate::shell::testing::{
    HOST, changes, config, dialogue, exec, mounted, mounted_with, ops, run, say, session,
    session_resolving,
};

const OTHER: &str = "10.0.0.2";

fn tree() -> FakeServer {
    let fake = FakeServer::new();
    fake.host(HOST)
        .export("/e")
        .squash(Squash::None)
        .file("/a/b/g", b"g\n", Meta::file(0o644))
        .file("/f", b"first\n", Meta::file(0o644));
    fake.host(HOST)
        .export("/e2")
        .file("/f", b"second\n", Meta::file(0o644));
    fake.host(OTHER)
        .export("/other")
        .file("/f", b"third\n", Meta::file(0o644));
    fake
}

/// A session with one connection, so that nothing can hide a second one being needed.
async fn one_connection(fake: &FakeServer, uid: u32, attempts: usize) -> Session {
    let mut c = config(uid);
    c.nfs.max_connections_per_host = 1;
    c.auth.max_uid_attempts = attempts;
    mounted_with(fake, c).await
}

#[tokio::test]
async fn mounting_elsewhere_starts_afresh_and_a_failure_changes_nothing() {
    let fake = tree();
    let nas: IpAddr = OTHER.parse().unwrap();
    let resolver = Arc::new(FakeResolver::new().with("nas", &[nas]));
    let mut s = session_resolving(&fake, config(1000), resolver.clone());
    let no_host = "error: no host set (use `open <host>`)";
    dialogue(
        &mut s,
        &[
            ("mount /e", no_host),
            ("exports", no_host),
            ("umount", "nothing mounted"),
            ("open 10.0.0.1", "host 10.0.0.1 (10.0.0.1)"),
            ("open 10.0.0.1", "already open"),
            ("exports", "/e\n/e2"),
            ("mount /e/", "mounted /e (NFSv3)"),
            ("cd a/b", "/a/b"),
        ],
    )
    .await;
    assert_eq!(resolver.calls(), 0, "an address needs no resolver");

    // None of these may cost the operator the mount.
    let range = say(&mut s, "open 10.0.0.0/24").await;
    assert!(range.starts_with("error: "), "{range}");
    let gone = say(&mut s, "open gone").await;
    assert!(gone.starts_with("error: ") && gone.contains("unknown host"));
    let refused = NfsError::MountRefused("no v4 today".into());
    fake.host(HOST).connect_error(NfsVersion::V4, refused);
    for line in ["mount /nope", "mount ''", r"mount '/a\x00'", "version 4"] {
        let e = say(&mut s, line).await;
        assert!(e.starts_with("error: "), "{line}: {e}");
    }
    dialogue(
        &mut s,
        &[
            ("version", "nfs version: auto (mounted v3)"),
            ("pwd", "/a/b"),
            ("cat g", "g"),
        ],
    )
    .await;
    s.settled().await;
    assert_eq!(fake.stats().live, 1, "a failed mount keeps a connection");

    dialogue(
        &mut s,
        &[
            ("mount /e2", "mounted /e2 (NFSv3)"),
            ("pwd", "/"),
            ("cat f", "second"),
            (
                "open nas",
                "unmounted /e2 from 10.0.0.1\nhost nas (10.0.0.2)",
            ),
            ("pwd", "error: nothing mounted (use `mount <export>`)"),
            ("exports", "/other"),
            ("mount /other", "mounted /other (NFSv3)"),
            ("cat f", "third"),
            ("umount", "unmounted /other"),
            ("open 10.0.0.9", "host 10.0.0.9 (10.0.0.9)"),
        ],
    )
    .await;
    assert_eq!(resolver.calls(), 2, "a name is resolved once");
    let e = say(&mut s, "exports").await;
    assert!(e.starts_with("error: exports 10.0.0.9: "), "{e}");
    s.settled().await;
    let st = fake.stats();
    assert_eq!((st.live, st.umounts), (0, st.connects));

    // Behind a proxy the name is the proxy's to resolve.
    let mut c = config(1000);
    c.nfs.proxy = Some("socks5://127.0.0.1:1080".parse().unwrap());
    let resolver = Arc::new(FakeResolver::new());
    let mut s = session_resolving(&fake, c, resolver.clone());
    assert_eq!(run(&mut s, "open nas").await.unwrap(), "host nas (nas)");
    assert_eq!(resolver.calls(), 0);

    // Exports typed as printed, or with needless escapes, are the same exports.
    for (path, text) in [(r"/d\xff", "ff\n"), ("/dA", "a\n")] {
        let e = fake.host("10.0.0.3").export(path);
        e.file("/f", text.as_bytes(), Meta::file(0o644));
    }
    let mut s = session(&fake, 0);
    dialogue(
        &mut s,
        &[
            ("open 10.0.0.3", "host 10.0.0.3 (10.0.0.3)"),
            (r"mount '/d\xff/'", r"mounted /d\xff (NFSv3)"),
            ("cat f", "ff"),
            (r"mount '/d\x41'", "mounted /dA (NFSv3)"),
            ("cat f", "a"),
        ],
    )
    .await;

    // Another version is another mount, at the same place if that is still there.
    let fake = tree();
    let mut s = mounted(&fake, 1000).await;
    run(&mut s, "cd a/b").await.unwrap();
    dialogue(
        &mut s,
        &[
            ("version 4", "remounted /e over NFSv4"),
            ("version", "nfs version: 4"),
            ("pwd", "/a/b"),
            ("cat g", "g"),
            ("version 4", "nfs version set to 4"),
        ],
    )
    .await;
    s.settled().await;
    assert_eq!(fake.stats().live, 1);
    fake.fault(
        Fault::on(FaultOp::Lookup)
            .path("/a/b")
            .times(1)
            .action(FaultAction::Error(NfsError::NotFound)),
    );
    let lost = "remounted /e over NFSv3\nwarning: cwd /a/b not found over NFSv3; now at /";
    dialogue(&mut s, &[("version 3", lost), ("pwd", "/")]).await;
    // However often the host fails, the next command asks it again.
    s.settled().await;
    fake.invalidate(HOST);
    fake.fault(Fault::on(FaultOp::Connect).times(20));
    let down = "error: cannot connect to 10.0.0.1: connect: transient server error: injected fault";
    let mut said = say(&mut s, "ls").await;
    while said == down {
        said = say(&mut s, "ls").await;
    }
    assert_eq!(said, "a\nf");
    let hex = run(&mut s, "handle").await.unwrap();
    run(&mut s, &format!("handle {hex}")).await.unwrap();
    let e = say(&mut s, "version 4").await;
    assert!(
        e.ends_with("is a handle and cannot carry over; now at /"),
        "{e}"
    );
    assert_eq!(run(&mut s, "pwd").await.unwrap(), "/");

    // `auto` falls back and says why; a chosen version is the only one tried.
    let fake = tree();
    fake.host(HOST).versions(&[NfsVersion::V4]);
    let mut s = session(&fake, 1000);
    run(&mut s, "open 10.0.0.1").await.unwrap();
    let said = say(&mut s, "mount /e").await;
    assert!(
        said.starts_with("mounted /e (NFSv4); v3 failed: "),
        "{said}"
    );
    let mut c = config(1000);
    c.nfs.version = NfsVersionPref::V3;
    let mut s = session_resolving(&fake, c, Arc::new(FakeResolver::new()));
    run(&mut s, "open 10.0.0.1").await.unwrap();
    let said = say(&mut s, "mount /e").await;
    assert!(said.starts_with("error: mount /e failed: v3: "), "{said}");
    assert!(!said.contains("v4"), "{said}");
}

#[tokio::test]
async fn the_identity_asked_for_is_the_one_on_the_wire() {
    let fake = tree();
    fake.host(HOST)
        .export("/e")
        .dir("/open", Meta::dir(0o777))
        .deny_mount_if(|c| c.uid == 3000);
    let mut s = one_connection(&fake, 1000, 5).await;
    let whoami = "uid=2000 gid=1000\nauto-cycle: off\nharvested uids: 0\ncwd owner 0:0 mode 0755; \
                  estimated access r-x (from mode bits)";
    dialogue(
        &mut s,
        &[
            ("mkdir open/first", "created directory open/first"),
            ("uid 2000", "uid = 2000"),
            ("whoami", whoami),
            ("mkdir open/second", "created directory open/second"),
            ("gid 7", "gid = 7"),
            ("mkdir open/third", "created directory open/third"),
        ],
    )
    .await;
    let made = [
        ("first", 1000, 1000),
        ("second", 2000, 1000),
        ("third", 2000, 7),
    ];
    for (name, uid, gid) in made {
        let path = format!("/open/{name}");
        let a = fake.attrs(HOST, "/e", path.as_bytes()).unwrap();
        assert_eq!((a.uid, a.gid), (uid, gid), "{name}");
    }
    assert_eq!(fake.stats().connects, 1);

    // An identity the server refuses is not taken.
    fake.invalidate(HOST);
    let e = say(&mut s, "uid 3000").await;
    assert!(e.starts_with("error: "), "{e}");
    run(&mut s, "ls").await.unwrap();
    assert_eq!(fake.journal().last().unwrap().uid, 2000);
    let now = run(&mut s, "whoami").await.unwrap();
    assert!(now.starts_with("uid=2000 gid=7\n"), "{now}");

    // Set before mounting, it is what mounts.
    let fake = tree();
    let mut s = session(&fake, 0);
    for line in ["uid 42", "gid 43", "open 10.0.0.1", "mount /e", "ls"] {
        run(&mut s, line).await.unwrap();
    }
    assert!(fake.journal().iter().all(|r| r.uid == 42));

    // Over NFSv4 the working directory can become out of reach.
    let fake = tree();
    fake.host(HOST).v4_path_handles();
    fake.host(HOST)
        .export("/e")
        .dir("/priv/sub", Meta::dir(0o755).owner(5, 5))
        .dir("/priv", Meta::dir(0o700).owner(5, 5));
    let mut c = config(5);
    c.nfs.version = NfsVersionPref::V4;
    let mut s = mounted_with(&fake, c).await;
    run(&mut s, "cd priv/sub").await.unwrap();
    let warned = "uid = 3000\nwarning: cwd /priv/sub not accessible as uid 3000";
    assert_eq!(say(&mut s, "uid 3000").await, warned);
}

#[tokio::test]
async fn cycling_tries_each_known_owner_once_and_never_for_a_change() {
    let owned = |uid| Meta::file(0o600).owner(uid, uid);
    let closed = |uid| Meta::dir(0o700).owner(uid, uid);
    let server = || {
        let fake = tree();
        let e = fake.host(HOST).export("/e");
        e.dir("/h", Meta::dir(0o755).owner(50, 50));
        let owners = [8, 7, 7, 0, 1000, 65534, 50];
        for (i, uid) in owners.into_iter().enumerate() {
            e.file(&format!("/h/{i}"), b"h\n", owned(uid));
        }
        e.dir("/priv", closed(5))
            .file("/priv/s", b"secret\n", Meta::file(0o644).owner(6, 6))
            .dir("/own", Meta::dir(0).owner(1000, 1000))
            .dir("/none", closed(99));
        fake
    };
    let fake = server();
    let mut s = one_connection(&fake, 1000, 4).await;
    let harvested = "harvested 4 uid(s): 50:50, 7:7, 8:8, 0:0\ntotal known: 4";
    dialogue(
        &mut s,
        &[
            (
                "ls priv",
                "error: list /priv: permission denied (uid 1000; \"uid auto on\" cycles through \
                 owner and harvested uids)",
            ),
            ("uid auto", "uid auto-cycle: on (max attempts 4)"),
            ("ls priv", "s\n(listed as uid 5)"),
            (
                "ls own",
                "error: list /own: permission denied (uid 1000; no other uid to try (harvest \
                 finds owners))",
            ),
            ("cat h/0", "h\n(read as uid 8)"),
            ("cat f", "first"),
            ("harvest h", harvested),
            ("harvest h", harvested),
            ("harvest a", "harvested 1 uid(s): 0:0\ntotal known: 4"),
            (
                "whoami",
                "uid=1000 gid=1000\nauto-cycle: on\nharvested uids: 4\ncwd owner 0:0 mode \
                        0755; estimated access r-x (from mode bits)",
            ),
        ],
    )
    .await;
    fake.host(HOST).export("/e").squash(Squash::All);
    let all = "error: list /none: permission denied (tried uids 1000, 99, 50, 7)";
    assert_eq!(say(&mut s, "ls none").await, all);
    let journal = fake.journal().into_iter();
    let tried = journal.filter(|r| r.op == FaultOp::ReadDir && r.path == b"/none");
    assert_eq!(tried.map(|r| r.uid).collect::<Vec<_>>(), [1000, 99, 50, 7]);

    let sent = changes(&fake).len();
    let refused = "error: rm /priv/s: permission denied";
    assert_eq!(say(&mut s, "rm priv/s").await, refused);
    let only = [(FaultOp::Remove, "/priv/s".to_owned(), 1000, false)];
    assert_eq!(changes(&fake)[sent..], only);
    assert_eq!(fake.stats().connects, 1);
    dialogue(
        &mut s,
        &[
            ("uid auto off", "uid auto-cycle: off (max attempts 4)"),
            (
                "ls none",
                "error: list /none: permission denied (uid 1000; \"uid auto on\" cycles through \
                 owner and harvested uids)",
            ),
        ],
    )
    .await;

    // A connection refused to one identity is that identity's denial.
    let fake = server();
    let mut s = one_connection(&fake, 1000, 4).await;
    run(&mut s, "uid auto on").await.unwrap();
    fake.invalidate(HOST);
    fake.fault(
        Fault::on(FaultOp::Mount)
            .uid(1000)
            .action(FaultAction::Error(NfsError::PermissionDenied)),
    );
    assert_eq!(say(&mut s, "cd priv").await, "/priv");
    fake.invalidate(HOST);
    assert_eq!(say(&mut s, "rm s").await, refused);
    assert_eq!(changes(&fake), []);
    assert_eq!(say(&mut s, "ls").await, "s\n(listed as uid 5)");

    // An NFSv4 call walks the whole path, so the closed directory's owner is the one to be.
    let fake = server();
    fake.host(HOST).v4_path_handles();
    let mut c = config(1000);
    c.nfs.version = NfsVersionPref::V4;
    c.shell.auto_cycle = true;
    let mut s = mounted_with(&fake, c).await;
    let looks = ops(&fake, FaultOp::Lookup);
    let (out, err, r) = exec(&mut s, "cat priv/s").await;
    r.unwrap();
    assert_eq!((&*out, &*err), ("secret\n", "(read as uid 5)\n"));
    assert_eq!(
        ops(&fake, FaultOp::Lookup) - looks,
        3,
        "one more for /priv/s"
    );
}
