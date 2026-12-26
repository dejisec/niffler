use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::nfs::{NfsError, NfsVersionPref};
use crate::shell::error::ShellError;
use crate::shell::testing::{
    HOST, config, dialogue, exec, mounted, mounted_with, ops, run, say, session,
};

fn tree() -> FakeServer {
    let fake = FakeServer::new();
    let e = fake.host(HOST).export("/e");
    let link = Meta::file(0o777);
    e.squash(Squash::None)
        .dir("/d/sub", Meta::dir(0o755))
        .file("/d/f", b"inside\n", Meta::file(0o644))
        .file("/top", b"top\n", Meta::file(0o644))
        .symlink("/rel", b"d/f", link)
        .symlink("/abs", b"/e/d/f", link)
        .symlink("/self", b"/e", link)
        .symlink("/dirlink", b"d", link)
        .symlink("/d/up", b"../d/f", link)
        .symlink("/clamped", b"../../../top", link)
        .symlink("/passwd", b"/etc/passwd", link)
        .symlink("/near", b"/ee/d/f", link)
        .symlink("/la", b"lb", link)
        .symlink("/lb", b"la", link)
        .symlink("/long", &[b'a'; 5000], link)
        .symlink("/odd", b"d/\xff", link)
        .symlink("/broken", b"gone", link)
        .symlink("/h0", b"top", link);
    for i in 1..=40 {
        e.symlink(&format!("/h{i}"), format!("h{}", i - 1).as_bytes(), link);
    }
    fake
}

fn v4() -> crate::config::NifflerConfig {
    let mut c = config(0);
    c.nfs.version = NfsVersionPref::V4;
    c
}

#[tokio::test]
async fn paths_and_links_stay_inside_the_export() {
    for cfg in [config(0), v4()] {
        let fake = tree();
        fake.host(HOST).v4_path_handles();
        let mut s = mounted_with(&fake, cfg).await;
        dialogue(
            &mut s,
            &[
                ("pwd", "/"),
                ("cat rel", "inside"),
                ("cat abs", "inside"),
                ("cat d/up", "inside"),
                ("cat dirlink/up", "inside"),
                ("cat self/self/rel", "inside"),
                ("cat clamped", "top"),
                ("cat ../../d/./sub/..//f", "inside"),
                ("cd ..", "/"),
                ("cd dirlink/sub", "/d/sub"),
                ("cat ../f", "inside"),
                ("cat ../../../../top", "top"),
                ("cat /top", "top"),
                ("cd ..", "/d"),
                ("ls", "f\nsub\nup"),
                ("ls f", "/d/f"),
                ("cd", "/"),
                ("cat h39", "top"),
                ("cat h40", "error: /h0: too many levels of symbolic links"),
                ("cat la", "error: /la: too many levels of symbolic links"),
                (
                    "cat passwd",
                    "error: /passwd: symbolic link points outside the export (/etc/passwd)",
                ),
                (
                    "cat near",
                    "error: /near: symbolic link points outside the export (/ee/d/f)",
                ),
                ("cat long", "error: /long: symbolic link target is too long"),
                (
                    "cat odd",
                    "error: invalid name \"d/\\\\xff\": symbolic link target is not UTF-8",
                ),
                ("cat broken", "error: lookup /gone: not found"),
                ("cat d/gone", "error: lookup /d/gone: not found"),
                ("cd top", "error: /top: not a directory"),
                ("cat top/x", "error: /top: not a directory"),
                ("cat ''", "error: empty path"),
                ("pwd", "/"),
                // These look at the link itself.
                ("readlink passwd", "/etc/passwd"),
                ("readlink top", "error: /top: not a symbolic link"),
            ],
        )
        .await;
        let stat = run(&mut s, "stat rel").await.unwrap();
        assert!(stat.contains("\ntype:   symbolic link\n"), "{stat}");
        assert!(stat.ends_with("\ntarget: d/f"), "{stat}");
        let one = run(&mut s, "ls -l dirlink").await.unwrap();
        assert!(one.starts_with('l') && one.ends_with(" dirlink -> d"));
        let inside = run(&mut s, "ls -l dirlink/").await.unwrap();
        assert_eq!(inside.lines().count(), 3, "{inside}");

        run(&mut s, "cd d/sub").await.unwrap();
        let (looked, asked) = (ops(&fake, FaultOp::Lookup), fake.journal().len());
        assert_eq!(run(&mut s, "cd ../../..").await.unwrap(), "/");
        assert_eq!(fake.journal().len(), asked, "going up costs nothing");
        run(&mut s, "cat d/f").await.unwrap();
        assert_eq!(ops(&fake, FaultOp::Lookup), looked + 2);
    }

    let mut s = session(&tree(), 0);
    let unmounted = "error: nothing mounted (use `mount <export>`)";
    let lines = [
        "pwd",
        "cd",
        "cd d",
        "ls",
        "ls d",
        "stat d",
        "cat f",
        "get f",
        "rm f",
        "mkdir x",
        "df",
        "handle",
        "handle 00",
        "find x",
        "snaffle f",
        "squash-test",
        "harvest",
    ];
    dialogue(&mut s, &lines.map(|l| (l, unmounted))).await;
}

#[tokio::test]
async fn what_a_hostile_directory_costs_is_bounded_and_said() {
    let fake = FakeServer::new();
    let deep = "/d".repeat(2000);
    let back = format!("/e{deep}/back");
    let link = Meta::file(0o777);
    let e = fake.host(HOST).export("/e");
    e.dir(&deep, Meta::dir(0o755))
        .symlink(&format!("{deep}/back"), back.as_bytes(), link)
        .symlink("/start", &back.as_bytes()[3..], link);
    for i in 0..300 {
        e.symlink(&format!("/links/l{i:03}"), b"t", link);
    }
    let mut s = mounted(&fake, 0).await;
    let e = run(&mut s, "cat start").await.unwrap_err();
    assert!(matches!(e, ShellError::Loop(_)), "{e}");
    let looked = ops(&fake, FaultOp::Lookup);
    assert!((4000..=4096).contains(&looked), "{looked} lookups");
    let read = ops(&fake, FaultOp::Readlink);
    let long = run(&mut s, "ls -l links").await.unwrap();
    assert_eq!(ops(&fake, FaultOp::Readlink) - read, 256);
    let ending = |end: &str| long.lines().filter(|l| l.ends_with(end)).count();
    assert_eq!((ending(" -> t"), ending(" -> ?")), (256, 44));
    fake.fault(Fault::on(FaultOp::Readlink).path("/links/l000"));
    let one = run(&mut s, "ls -l links/l000").await.unwrap();
    assert!(one.ends_with(" l000 -> ?"), "{one}");

    let fake = FakeServer::new();
    fake.host(HOST)
        .export("/e")
        .page_size(2)
        .generated_dir("/many", 10)
        .file("/odd/ok", b"", Meta::file(0o644))
        .raw_name("/odd", b"sl/ash", Meta::file(0o644));
    let mut c = config(1000);
    c.nfs.max_dir_entries = 3;
    let mut s = mounted_with(&fake, c).await;
    let (out, err, _) = exec(&mut s, "ls many").await;
    assert_eq!(out.lines().count(), 3);
    let cut = "warning: listing truncated at 3 entries ([nfs] max_dir_entries)\n";
    assert_eq!(err, cut);
    let hidden = "ok\nwarning: 1 entries with unsafe names hidden";
    assert_eq!(say(&mut s, "ls odd").await, hidden);
    fake.fault(Fault::on(FaultOp::ReadDir).skip(1).times(1));
    let (out, err, r) = exec(&mut s, "ls many").await;
    r.unwrap();
    assert_eq!(out.lines().count(), 2);
    let why = "warning: listing incomplete: transient server error: injected fault\n";
    assert_eq!(err, why);
}

#[tokio::test]
async fn a_typed_handle_becomes_the_directory_and_a_stale_one_is_looked_up_again() {
    let fake = tree();
    let mut s = mounted(&fake, 0).await;
    run(&mut s, "cd d").await.unwrap();
    let hex = run(&mut s, "handle").await.unwrap();
    assert_eq!(hex.len() % 2, 0);
    let at = format!("<fh:{}>", &hex[hex.len() - 8..]);
    run(&mut s, "cd /").await.unwrap();
    dialogue(
        &mut s,
        &[
            (
                &format!("handle {}", hex.to_uppercase()),
                &format!("cwd handle set ({at})"),
            ),
            ("pwd", &at),
            ("cat f", "inside"),
            ("cd sub", &format!("{at}/sub")),
            ("cd ..", &at),
            ("cat rel", &format!("error: lookup {at}/rel: not found")),
            ("handle zz", "error: invalid handle: not hex"),
            ("handle +f", "error: invalid handle: not hex"),
            (
                "handle abc",
                "error: invalid handle: odd number of hex digits",
            ),
            ("handle ''", "error: invalid handle: empty"),
            (
                &format!("handle {}", "00".repeat(65)),
                "error: invalid handle: longer than 64 bytes",
            ),
            ("handle 0A0b", "error: getattr <fh:0a0b>: stale file handle"),
            ("pwd", &at),
        ],
    )
    .await;
    fake.register_handle(HOST, "/e", b"\x01\x02", b"/d/f");
    let not_dir = "error: <fh:0102>: not a directory";
    assert_eq!(say(&mut s, "handle 0102").await, not_dir);
    // Above a handle only the server knows the way.
    let looked = ops(&fake, FaultOp::Lookup);
    let up = run(&mut s, "cd ..").await.unwrap();
    assert_eq!(ops(&fake, FaultOp::Lookup), looked + 1);
    assert!(up.starts_with("<fh:") && !up.contains('/'), "{up}");
    assert_eq!(run(&mut s, "cat rel").await.unwrap(), "inside");

    let stale = |f: Fault| f.action(FaultAction::Error(NfsError::StaleHandle));
    run(&mut s, "cd /d/sub").await.unwrap();
    fake.fault(stale(
        Fault::on(FaultOp::Lookup).path("/d/sub/gone").times(1),
    ));
    let looked = ops(&fake, FaultOp::Lookup);
    let gone = "error: lookup /d/sub/gone: not found";
    assert_eq!(say(&mut s, "cat gone").await, gone);
    assert_eq!(
        ops(&fake, FaultOp::Lookup),
        looked + 4,
        "/d, sub, and gone twice"
    );
    fake.fault(stale(Fault::on(FaultOp::Lookup).path("/d/sub/gone")));
    let still = "error: cwd is stale — use cd /";
    assert_eq!(say(&mut s, "cat gone").await, still);
    fake.fault(stale(Fault::on(FaultOp::Lookup).path("/top")));
    let itself = "error: lookup /top: stale file handle";
    assert_eq!(say(&mut s, "cat /top").await, itself);

    // An NFSv4 handle is a path, and is walked like one.
    let fake = tree();
    fake.host(HOST).v4_path_handles();
    let mut s = mounted_with(&fake, v4()).await;
    let not_path = "error: an NFSv4 handle is a UTF-8 path starting with '/'";
    dialogue(
        &mut s,
        &[
            ("handle", "handle (v4 path): /"),
            ("handle /dirlink", "cwd handle set (/d)"),
            ("handle", "handle (v4 path): /d"),
            ("handle 2f642f737562", "cwd handle set (/d/sub)"),
            ("cd ..", "/d"),
            ("handle 2f61ff", not_path),
            ("handle 6464", not_path),
            ("handle /top", "error: /top: not a directory"),
            ("handle /gone", "error: lookup /gone: not found"),
            (
                &format!("handle /{}", "x/".repeat(2100)),
                "error: an NFSv4 handle is at most 4096 bytes",
            ),
            ("pwd", "/d"),
        ],
    )
    .await;
}
