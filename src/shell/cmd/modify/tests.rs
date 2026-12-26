use crate::nfs::fake::FaultOp::{
    Create, Link, Mkdir, Mknod, Remove, Rename, Rmdir, Setattr, Symlink,
};
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::nfs::{NfsError, NfsFileType};
use crate::shell::testing::{HOST, changes, dialogue, exec, mounted, ops, run, say};

fn server() -> FakeServer {
    let fake = FakeServer::new();
    fake.host(HOST)
        .export("/e")
        .squash(Squash::None)
        .file("/a/b/g", b"inner", Meta::file(0o644))
        .file("/a/g", b"g", Meta::file(0o644))
        .file("/one", b"1", Meta::file(0o644))
        .file("/two", b"2", Meta::file(0o644))
        .file("/f", b"f", Meta::file(0o644).owner(7, 7))
        .symlink("/dirlink", b"a", Meta::file(0o777))
        .symlink("/filelink", b"f", Meta::file(0o777));
    fake
}

#[tokio::test]
async fn each_change_is_made_to_the_object_named() {
    let fake = server();
    let mut s = mounted(&fake, 0).await;
    run(&mut s, "cd a").await.unwrap();
    let steps = [
        ("mkdir new", "created directory new", Mkdir, "/a/new"),
        (
            "mkdir \"/a b\\n\"",
            r"created directory /a b\x0a",
            Mkdir,
            "/a b\n",
        ),
        (
            "mkdir ../dirlink/x/",
            "created directory ../dirlink/x/",
            Mkdir,
            "/a/x",
        ),
        ("rmdir x//", "removed directory x//", Rmdir, "/a/x"),
        ("mv b/ c", "moved b/ -> c", Rename, "/a/b"),
        ("mv c b", "moved c -> b", Rename, "/a/c"),
        ("chmod 04750 g", "mode of g is now 4750", Setattr, "/a/g"),
        (
            "chmod 600 /filelink",
            "mode of /filelink is now 0600",
            Setattr,
            "/f",
        ),
        ("chown :50 /f", "owner of /f is now 7:50", Setattr, "/f"),
        ("chown 9: /f", "owner of /f is now 9:50", Setattr, "/f"),
        ("chown 3:4 /f", "owner of /f is now 3:4", Setattr, "/f"),
        ("mv g new/.", "moved g -> new/.", Rename, "/a/g"),
        (
            "mv new/g ../dirlink",
            "moved new/g -> ../dirlink",
            Rename,
            "/a/new/g",
        ),
        ("mv g h", "moved g -> h", Rename, "/a/g"),
        ("mv h /", "moved h -> /", Rename, "/a/h"),
        ("ln /h hard", "linked hard -> /h", Link, "/a/hard"),
        // Two names of one file: nothing to lose.
        ("mv hard /h", "moved hard -> /h", Rename, "/a/hard"),
        ("mv -f /one /two", "moved /one -> /two", Rename, "/one"),
        (
            "ln /filelink link",
            "linked link -> /filelink",
            Link,
            "/a/link",
        ),
        (
            "symlink ../x sym",
            "symlinked sym -> ../x",
            Symlink,
            "/a/sym",
        ),
        ("mknod pipe p", "created node pipe", Mknod, "/a/pipe"),
        ("mknod sock s", "created node sock", Mknod, "/a/sock"),
        ("mknod null c 1 3", "created node null", Mknod, "/a/null"),
        ("mknod sda b 8 0", "created node sda", Mknod, "/a/sda"),
        ("rm /filelink", "removed /filelink", Remove, "/filelink"),
    ];
    for (line, want, op, path) in steps {
        let before = changes(&fake).len();
        assert_eq!(say(&mut s, line).await, want, "{line}");
        let sent = changes(&fake).split_off(before);
        assert_eq!(sent, [(op, path.to_owned(), 0, true)], "{line}");
    }
    let long = run(&mut s, "ls -l").await.unwrap();
    let types: String = long.lines().map(|l| &l[..1]).collect();
    assert_eq!(types, "d-ldcpbsl", "{long}");
    let kind = |path: &str| fake.attrs(HOST, "/e", path.as_bytes()).unwrap().file_type;
    for (path, want) in [
        ("/a/new", NfsFileType::Directory),
        ("/a/link", NfsFileType::Symlink),
        ("/a/pipe", NfsFileType::Fifo),
        ("/a/sock", NfsFileType::Socket),
        ("/a/null", NfsFileType::Char),
        ("/a/sda", NfsFileType::Block),
    ] {
        assert_eq!(kind(path), want, "{path}");
    }
    assert_eq!(fake.contents(HOST, "/e", b"/h").unwrap(), b"g");
    assert_eq!(fake.contents(HOST, "/e", b"/a/hard").unwrap(), b"g");
    assert_eq!(fake.contents(HOST, "/e", b"/two").unwrap(), b"1");
    assert!(!fake.exists(HOST, "/e", b"/one"));
    let f = fake.attrs(HOST, "/e", b"/f").unwrap();
    assert_eq!((f.uid, f.gid, f.mode & 0o7777), (3, 4, 0o600));
    dialogue(
        &mut s,
        &[
            ("readlink sym", "../x"),
            ("readlink link", "f"),
            ("ls new", ""),
            ("ls", "b\nhard\nlink\nnew\nnull\npipe\nsda\nsock\nsym"),
        ],
    )
    .await;
}

#[tokio::test]
async fn mv_takes_another_name_of_the_source_as_the_new_name() {
    let refused = "error: mv /a: invalid argument: cannot move a directory into itself";
    for (case, version, no_fsid, paths) in [
        ("handle and identity", 3, false, false),
        ("only the identity: a handle is a path", 4, false, true),
        ("only the handle: no fsid", 4, true, false),
    ] {
        let fake = server();
        let host = fake.host(HOST);
        if no_fsid {
            host.v4_without_fsid();
        }
        if paths {
            host.v4_path_handles();
        }
        // What a case-insensitive server answers for `A`.
        host.export("/e")
            .alias_dir("/A", "/a")
            .dir("/d", Meta::dir(0o755))
            .dir("/m", Meta::dir(0o755))
            .alias_dir("/d/M", "/m");
        let mut s = mounted(&fake, 0).await;
        run(&mut s, &format!("version {version}")).await.unwrap();
        for (line, want) in [
            ("ln /one /hard", "linked /hard -> /one"),
            ("mv /hard /one", "moved /hard -> /one"),
            ("mv /one /two", "error: /two: already exists (use mv -f)"),
            ("cat /two", "2"),
            ("ln dirlink DIRLINK", "linked DIRLINK -> dirlink"),
            ("mv dirlink DIRLINK", "moved dirlink -> DIRLINK"),
            ("mv a A/", refused),
            ("mv a A/.", refused),
            ("mv a dirlink", refused),
            ("mv -f a dirlink", refused),
            ("readlink dirlink", "a"),
            ("mv a A", "moved a -> A"),
            ("cat a/g", "error: lookup /a: not found"),
            ("mv m/ d/M", "moved m/ -> d/M"),
            ("rmdir m", "error: rmdir /m: not found"),
            ("rmdir M", "error: rmdir /M: not found"),
            ("rmdir d/M", "removed directory d/M"),
            ("mv A d", "moved A -> d"),
            ("cat d/A/g", "g"),
            ("rm d/A/dirlink", "error: rm /d/A/dirlink: not found"),
        ] {
            assert_eq!(say(&mut s, line).await, want, "{case}: {line}");
        }
    }
}

#[tokio::test]
async fn a_refused_change_says_where_and_changes_nothing() {
    let fake = server();
    let mut s = mounted(&fake, 0).await;
    let asked = fake.journal().len();
    let long = "n".repeat(256);
    let not_own = |n: &str| format!("error: invalid name \"{n}\": not a name of its own");
    for (line, want) in [
        ("rm .", not_own(".")),
        ("rmdir ..", not_own("..")),
        ("mkdir a/..", not_own("..")),
        ("mkdir a/.", not_own(".")),
        ("mkdir a/../", not_own("..")),
        ("mkdir /", "error: invalid name \"\": empty".into()),
        ("mv .. x", not_own("..")),
        ("symlink x ..", not_own("..")),
        ("mknod . p", not_own(".")),
        ("rm a/", "error: invalid name \"\": empty".into()),
        (
            &format!("mkdir {long}"),
            format!("error: invalid name \"{long}\": longer than 255 bytes"),
        ),
    ] {
        assert_eq!(say(&mut s, line).await, want, "{line}");
    }
    assert_eq!(fake.journal().len(), asked, "a bad name reached the server");

    dialogue(
        &mut s,
        &[
            ("rmdir a", "error: rmdir /a: directory not empty"),
            ("rmdir f", "error: rmdir /f: not a directory"),
            ("rm a", "error: rm /a: is a directory"),
            ("rm a/gone", "error: rm /a/gone: not found"),
            ("rm gone/x", "error: lookup /gone: not found"),
            ("rm f/x", "error: /f: not a directory"),
            ("mkdir a", "error: mkdir /a: already exists"),
            ("ln f a", "error: ln /a: already exists"),
            ("symlink x f", "error: symlink /f: already exists"),
            ("mknod f p", "error: mknod /f: already exists"),
            ("chmod 600 gone", "error: lookup /gone: not found"),
            ("mv gone x", "error: mv /gone: not found"),
            ("mv f gone/", "error: lookup /gone: not found"),
            ("mv f a/g/", "error: /a/g: not a directory"),
            ("mv f a/g", "error: /a/g: already exists (use mv -f)"),
            ("mv a/g a/b", "error: /a/b/g: already exists (use mv -f)"),
            (
                "mv f filelink",
                "error: /filelink: already exists (use mv -f)",
            ),
            ("mv f/ x", "error: /f: not a directory"),
            ("mv dirlink/ x", "error: /dirlink: not a directory"),
            (
                "mv a a/b",
                "error: mv /a: invalid argument: cannot move a directory into itself",
            ),
            ("uid 1000", "uid = 1000"),
            ("uid auto on", "uid auto-cycle: on (max attempts 5)"),
            ("rm f", "error: rm /f: permission denied"),
            ("chmod 600 f", "error: setattr /f: permission denied"),
            ("chown 1000: f", "error: setattr /f: permission denied"),
            ("mkdir a/x", "error: mkdir /a/x: permission denied"),
            ("uid 0", "uid = 0"),
        ],
    )
    .await;
    let made: Vec<_> = changes(&fake).into_iter().filter(|c| c.3).collect();
    assert_eq!(made, []);

    // The destination cannot be looked at: nothing is moved.
    fake.fault(
        Fault::on(FaultOp::Lookup)
            .path("/x")
            .skip(1)
            .action(FaultAction::Error(NfsError::StaleHandle)),
    );
    let renames = ops(&fake, Rename);
    let stale = "error: lookup /x: stale file handle";
    assert_eq!(say(&mut s, "mv f x").await, stale);
    assert_eq!(ops(&fake, Rename), renames);
    fake.clear_faults();

    // A lost connection: the lookup is asked again, the change never is.
    let drop_once = |op| Fault::on(op).times(1).action(FaultAction::DropConnection);
    fake.fault(drop_once(FaultOp::Lookup));
    fake.fault(drop_once(Remove));
    let removes = ops(&fake, Remove);
    let e = say(&mut s, "rm a/g").await;
    let unsure = "(connection lost: the operation may or may not have been applied)";
    assert!(
        e.starts_with("error: rm /a/g: ") && e.ends_with(unsure),
        "{e}"
    );
    assert_eq!(ops(&fake, Remove), removes + 1);
    assert!(fake.exists(HOST, "/e", b"/a/g"));

    // The change went through, and only looking at the result failed.
    for (line, want) in [
        (
            "chmod 640 f",
            "chmod 0640 f sent; reading the mode back failed (getattr /f: stale file handle)\n",
        ),
        (
            "chown 1:2 f",
            "chown sent for f; reading the owner back failed (getattr /f: stale file handle)\n",
        ),
    ] {
        fake.fault(
            Fault::on(FaultOp::Getattr)
                .times(1)
                .action(FaultAction::Error(NfsError::StaleHandle)),
        );
        let (out, _, r) = exec(&mut s, line).await;
        r.unwrap();
        assert_eq!(out, want, "{line}");
    }
    let f = fake.attrs(HOST, "/e", b"/f").unwrap();
    assert_eq!((f.mode & 0o7777, f.uid, f.gid), (0o640, 1, 2));
    assert!(changes(&fake).iter().all(|c| c.0 != Create));
}
