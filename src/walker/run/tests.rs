use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use crate::classifier::RuleSet;
use crate::core::{ServerPath, WalkCounts, WalkFailure, WalkStatus};
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta};
use crate::nfs::probe::scripted::capture_logs;
use crate::nfs::{AuthCreds, NfsError, NfsVersion, NodeKind, Rejection};
use crate::pipeline::{CreditLimits, ExportMsg, ExportNamespace};
use crate::walker::testing::{Gone, H, H2, Setup, Walked, covered, embedded, msg, msg_on, secs};

const F: Meta = Meta::file(0o644);
const D: Meta = Meta::dir(0o755);

const NAME_AND_CONTENT: &str = r#"
[[rules]]
name = "EnvName"
scope = "FileEnumeration"
match_location = "FileExtension"
match_type = "Exact"
patterns = ["env"]
action = "Snaffle"
triage = "Yellow"

[[rules]]
name = "Secret"
scope = "ContentsEnumeration"
match_location = "FileContentAsString"
match_type = "Contains"
patterns = ["SECRET"]
action = "Snaffle"
triage = "Red"
"#;

fn rules(toml: &str) -> Arc<RuleSet> {
    Arc::new(RuleSet::from_toml("test.toml", toml).unwrap())
}

fn server_fault() -> NfsError {
    NfsError::Rejected(Rejection::Server("nfsstat3 10006".into()))
}

fn delay(op: FaultOp, by: Duration) -> Fault {
    Fault::on(op).action(FaultAction::Delay(by))
}

fn error(op: FaultOp, e: NfsError) -> Fault {
    Fault::on(op).action(FaultAction::Error(e))
}

fn fatal(why: &str) -> WalkStatus {
    WalkStatus::Failed(WalkFailure::ExportFatal(why.into()))
}

fn listing(outer: &str, nested: &[&str]) -> ExportMsg {
    let mut m = msg(outer);
    m.nested = nested.iter().map(|p| ServerPath::from_raw_str(p)).collect();
    m
}

/// `/srv` holds `files`. Each of `nested` is an export too: another filesystem, whose root is
/// the directory a walk of `/srv` passes through.
fn nest(fake: &FakeServer, nested: &[&str], files: &[&str]) {
    let host = fake.host(H);
    let srv = host.export("/srv");
    for (fsid, export) in (77..).zip(nested) {
        srv.mountpoint(&export["/srv".len()..], fsid, D);
    }
    for file in files {
        srv.file(&file["/srv".len()..], b"", F);
    }
    for (fsid, export) in (77..).zip(nested) {
        let dir = &export.as_bytes()["/srv".len()..];
        let e = host.export(export);
        e.fsid(fsid)
            .root_fileid(fake.attrs(H, "/srv", dir).unwrap().fileid);
        for rel in files.iter().filter_map(|f| f.strip_prefix(export)) {
            e.file(rel, b"", F);
        }
    }
}

const DATA: &str = "/srv/data";
const DEEP: &str = "/srv/a/b/c/d";

#[tokio::test(start_paused = true)]
async fn nested_exports_are_walked_once_whatever_their_order_depth_or_delay() {
    let files = ["/srv/a/b/c/d/x.env", "/srv/data/x.env", "/srv/top.env"];
    for inner in [DATA, DEEP] {
        for (what, exports, outer_wins) in [
            ("together", vec![(0, msg("/srv")), (0, msg(inner))], true),
            (
                "listed, soon after",
                vec![(0, listing("/srv", &[inner])), (5, msg(inner))],
                true,
            ),
            (
                "listed, long after",
                vec![(0, listing("/srv", &[inner])), (600, msg(inner))],
                true,
            ),
            (
                "inner walked first",
                vec![(0, msg(inner)), (5, msg("/srv"))],
                false,
            ),
        ] {
            let fake = FakeServer::new();
            nest(&fake, &[DATA, DEEP], &files);
            // Slow enough for a nested export that does not wait to claim its root first.
            fake.fault(delay(FaultOp::ReadDir, secs(1)).export("/srv").path("/"));
            let mut s = Setup::new(&fake);
            s.cfg.walker.parallel_dirs = 1;
            let w = s.walk_at(exports).await;
            let what = format!("{inner}, {what}");
            assert_eq!(w.paths(), files, "{what}");
            assert_eq!(*w.status("/srv"), WalkStatus::Complete, "{what}");
            let (status, skipped) = if outer_wins {
                (covered("/srv"), 0)
            } else {
                (WalkStatus::Complete, 1)
            };
            assert_eq!(*w.status(inner), status, "{what}");
            assert_eq!(w.report("/srv").counts.skipped_nested, skipped, "{what}");
            assert_eq!(w.stats.exports_covered, u64::from(outer_wins), "{what}");
        }
    }

    let fake = FakeServer::new();
    nest(&fake, &["/srv/a", "/srv/a/b"], &["/srv/a/b/x", "/srv/a/y"]);
    let w = Setup::new(&fake)
        .walk([msg("/srv"), msg("/srv/a"), msg("/srv/a/b")])
        .await;
    assert_eq!(w.paths(), ["/srv/a/b/x", "/srv/a/y"], "three levels");
    for inner in ["/srv/a", "/srv/a/b"] {
        assert_eq!(*w.status(inner), covered("/srv"), "three levels: {inner}");
    }
}

/// Regression: `/` arrives when the exports below it are already walked under their own names,
/// and neither handles nor attributes tell that a directory is another export's root.
#[tokio::test(start_paused = true)]
async fn a_forced_nfsv4_scan_never_walks_a_tree_twice() {
    let v4 = |export: &str| msg_on(H, export, NfsVersion::V4);
    let root = pseudo_root();
    for (inner, no_fsid) in [
        ("/srv/a", true),
        ("/srv/a", false),
        ("/srv/a/b/c/d", true),
        ("/srv/a/b/c/d", false),
    ] {
        let mut root_first = root.clone();
        root_first.nested = vec![ServerPath::from_raw_str(inner)];
        for (what, exports, slow_open, inner_status) in [
            (
                "/ after the export was walked",
                vec![(0, v4(inner)), (30, root.clone())],
                false,
                WalkStatus::Complete,
            ),
            (
                "/ while the export is being opened",
                vec![(0, v4(inner)), (1, root.clone())],
                true,
                WalkStatus::Complete,
            ),
            (
                "/ first",
                vec![(0, root_first.clone()), (30, v4(inner))],
                false,
                covered("/"),
            ),
        ] {
            let what = format!("{inner}, no fsid {no_fsid}, {what}");
            let fake = FakeServer::new();
            let host = fake.host(H);
            if no_fsid {
                host.v4_path_handles().v4_without_fsid();
            }
            let x = format!("{inner}/x.env");
            host.export("/")
                .file(&x, b"", F)
                .file("/srv/other/y.env", b"", F);
            host.export(inner).file("/x.env", b"", F);
            if slow_open {
                fake.fault(
                    delay(FaultOp::Getattr, secs(10))
                        .export(inner)
                        .path("/")
                        .times(1),
                );
            }
            let mut s = Setup::new(&fake);
            s.cfg.walker.parallel_dirs = 1;
            let w = s.walk_at(exports).await;
            assert_eq!(w.paths(), [x.as_str(), "/srv/other/y.env"], "{what}");
            assert_eq!(*w.status("/"), WalkStatus::Complete, "{what}");
            assert_eq!(*w.status(inner), inner_status, "{what}");
        }
    }
}

fn pseudo_root() -> ExportMsg {
    let mut root = msg_on(H, "/", NfsVersion::V4);
    root.namespace = ExportNamespace::V4PseudoRoot;
    root
}

/// `/` waits for `/a`, so `/b` may not wait for `/` while `/` waits for it.
#[tokio::test(start_paused = true)]
async fn an_export_that_arrives_while_the_root_waits_does_not_block_it() {
    let fake = FakeServer::new();
    let host = fake.host(H);
    host.export("/")
        .file("/a/x", b"", F)
        .file("/b/y", b"", F)
        .file("/z", b"", F);
    host.export("/a").file("/x", b"", F);
    host.export("/b").file("/y", b"", F);
    fake.fault(delay(FaultOp::ReadDir, secs(10)).export("/a").path("/"));
    let exports = vec![
        (0, msg_on(H, "/a", NfsVersion::V4)),
        (1, pseudo_root()),
        (1, msg_on(H, "/b", NfsVersion::V4)),
    ];
    let w = Setup::new(&fake).walk_at(exports).await;
    assert_eq!(w.paths(), ["/a/x", "/b/y", "/z"]);
    assert_eq!(*w.status("/a"), WalkStatus::Complete);
    assert_eq!(*w.status("/"), WalkStatus::Complete);
}

/// The root walk skips only what the export itself walked.
#[tokio::test(start_paused = true)]
async fn the_root_walks_the_tree_of_an_export_that_was_stopped_or_could_not_be_read() {
    let on_a = |f: Fault| f.export("/a").path("/");
    for (what, fault, limit) in [
        (
            "root denied",
            Some(on_a(error(FaultOp::Getattr, NfsError::PermissionDenied))),
            None::<fn(&mut Setup)>,
        ),
        (
            "listing denied",
            Some(on_a(error(FaultOp::ReadDir, NfsError::PermissionDenied))),
            None,
        ),
        (
            "listing failed",
            Some(on_a(error(FaultOp::ReadDir, server_fault()))),
            None,
        ),
        (
            "out of time",
            Some(on_a(delay(FaultOp::ReadDir, secs(3600)))),
            Some(|s| s.cfg.walker.max_export_secs = 60),
        ),
        (
            "too many directories",
            None,
            Some(|s| s.cfg.walker.max_dirs_per_export = 5),
        ),
        (
            "too many files",
            None,
            Some(|s| s.cfg.walker.max_files_per_export = 5),
        ),
    ] {
        let fake = FakeServer::new();
        let host = fake.host(H);
        for i in 0..6 {
            host.export("/a").file(&format!("/d{i}/x"), b"", F);
        }
        // Few enough for the limits.
        host.export("/")
            .file("/a/d0/x", b"", F)
            .file("/a/d1/x", b"", F);
        if let Some(f) = fault {
            fake.fault(f);
        }
        let mut s = Setup::new(&fake);
        if let Some(limit) = limit {
            limit(&mut s);
        }
        let w = s
            .walk([msg_on(H, "/a", NfsVersion::V4), pseudo_root()])
            .await;
        assert_ne!(*w.status("/a"), WalkStatus::Complete, "{what}");
        assert_eq!(w.report("/").counts.skipped_nested, 0, "{what}");
        let by_root = w.jobs.iter().filter(|j| j.export.export.as_str() == "/");
        let mut paths: Vec<_> = by_root.map(|j| j.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(paths, ["/a/d0/x", "/a/d1/x"], "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_root_is_not_partial_for_an_export_root_at_the_depth_limit() {
    let fake = FakeServer::new();
    let host = fake.host(H);
    host.export("/").file("/srv/a/x", b"", F);
    host.export("/srv/a").file("/x", b"", F);
    let mut s = Setup::new(&fake);
    s.cfg.walker.max_depth = 2;
    let w = s
        .walk([msg_on(H, "/srv/a", NfsVersion::V4), pseudo_root()])
        .await;
    assert_eq!(w.paths(), ["/srv/a/x"]);
    assert_eq!(*w.status("/"), WalkStatus::Complete);
}

#[tokio::test(start_paused = true)]
async fn a_nested_export_the_outer_walk_did_not_list_is_walked_under_its_own_name() {
    let on_data = |f: Fault| f.export("/srv").path("/data");
    for (what, fault, limit) in [
        (
            "listing failed",
            Some(on_data(error(FaultOp::ReadDir, server_fault()))),
            None::<fn(&mut Setup)>,
        ),
        (
            "listing denied",
            Some(on_data(error(FaultOp::ReadDir, NfsError::PermissionDenied))),
            None,
        ),
        (
            "out of time",
            Some(on_data(delay(FaultOp::ReadDir, secs(3600)))),
            Some(|s| s.cfg.walker.max_export_secs = 60),
        ),
        (
            "too many directories",
            None,
            Some(|s| s.cfg.walker.max_dirs_per_export = 1),
        ),
        (
            "too many files",
            None,
            Some(|s| s.cfg.walker.max_files_per_export = 1),
        ),
        ("too deep", None, Some(|s| s.cfg.walker.max_depth = 1)),
    ] {
        let fake = FakeServer::new();
        nest(&fake, &[DATA], &["/srv/top.env", "/srv/data/x.env"]);
        if let Some(f) = fault {
            fake.fault(f);
        }
        let mut s = Setup::new(&fake);
        if let Some(limit) = limit {
            limit(&mut s);
        }
        let w = s.walk([msg("/srv"), msg(DATA)]).await;
        assert_eq!(*w.status("/srv"), WalkStatus::Partial, "{what}");
        assert_eq!(*w.status(DATA), WalkStatus::Complete, "{what}");
        let under_data = w
            .paths()
            .iter()
            .filter(|p| **p == "/srv/data/x.env")
            .count();
        assert_eq!(under_data, 1, "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_tree_that_contains_itself_is_listed_once() {
    for by_handle in [false, true] {
        let fake = FakeServer::new();
        let host = fake.host(H);
        host.export("/srv")
            .file("/a/b/x.txt", b"", F)
            .alias_dir("/a/b/up", "/a")
            .alias_dir("/a/root", "/");
        let version = if by_handle {
            host.v4_without_fsid();
            NfsVersion::V4
        } else {
            NfsVersion::V3
        };
        let w = Setup::new(&fake).walk([msg_on(H, "/srv", version)]).await;
        assert_eq!(w.paths(), ["/srv/a/b/x.txt"], "{by_handle}");
        let counts = WalkCounts {
            dirs: 3,
            files: 1,
            skipped_cycle: 2,
            ..WalkCounts::default()
        };
        let r = w.report("/srv");
        assert_eq!(
            (&r.status, r.counts),
            (&WalkStatus::Complete, counts),
            "{by_handle}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn symlinks_and_special_files_are_never_followed_or_opened() {
    let fake = FakeServer::new();
    let e = fake.host(H).export("/srv");
    e.file("/real.env", b"SECRET", F)
        .file("/dir/f.txt", b"SECRET", F)
        .symlink("/link.env", b"real.env", Meta::file(0o777))
        .symlink("/out.env", b"/etc/shadow", Meta::file(0o777))
        .symlink("/up", b"..", Meta::file(0o777))
        .symlink("/same", b"dir", Meta::file(0o777));
    for (name, kind) in [
        ("/fifo.env", NodeKind::Fifo),
        ("/sock.env", NodeKind::Socket),
        ("/char.env", NodeKind::Char),
        ("/block.env", NodeKind::Block),
    ] {
        e.special(name, kind, F);
    }
    let w = Setup::scanning(&fake, rules(NAME_AND_CONTENT))
        .walk([msg("/srv")])
        .await;
    assert_eq!(
        w.found(),
        [
            "/srv/dir/f.txt Secret",
            "/srv/link.env EnvName",
            "/srv/out.env EnvName",
            "/srv/real.env EnvName",
            "/srv/real.env Secret",
        ]
    );
    assert_eq!((w.ops(FaultOp::ReadDir), w.ops(FaultOp::Read)), (2, 2));
    assert_eq!((w.ops(FaultOp::Readlink), w.ops(FaultOp::Lookup)), (0, 0));
    assert_eq!((w.stats.symlinks_seen, w.stats.entries_skipped), (4, 4));
    assert_eq!(*w.status("/srv"), WalkStatus::Complete);
}

#[tokio::test(start_paused = true)]
async fn each_limit_stops_the_walk_exactly_and_the_export_is_reported_incomplete() {
    let all = WalkCounts {
        dirs: 7,
        files: 6,
        ..WalkCounts::default()
    };
    let cut = |dirs, files| WalkCounts {
        dirs,
        files,
        budget_exhausted: true,
        ..all
    };
    let deep = |dirs, files| WalkCounts {
        dirs,
        files,
        depth_truncated: 3,
        ..all
    };
    type Limit = fn(&mut Setup);
    let cases: [(&str, Limit, WalkCounts); 10] = [
        ("depth 1", |s| s.cfg.walker.max_depth = 1, deep(1, 0)),
        ("depth 2", |s| s.cfg.walker.max_depth = 2, deep(4, 3)),
        ("depth 3", |s| s.cfg.walker.max_depth = 3, all),
        (
            "6 dirs",
            |s| s.cfg.walker.max_dirs_per_export = 6,
            cut(6, 5),
        ),
        ("7 dirs", |s| s.cfg.walker.max_dirs_per_export = 7, all),
        (
            "5 files",
            |s| s.cfg.walker.max_files_per_export = 5,
            cut(7, 5),
        ),
        ("6 files", |s| s.cfg.walker.max_files_per_export = 6, all),
        ("1 queued", |s| s.cfg.walker.max_queued_dirs = 1, cut(3, 2)),
        ("3 queued", |s| s.cfg.walker.max_queued_dirs = 3, all),
        ("25 s", |s| s.cfg.walker.max_export_secs = 25, cut(2, 1)),
    ];
    for (what, limit, counts) in cases {
        let fake = FakeServer::new();
        let e = fake.host(H).export("/srv");
        for i in 0..3 {
            e.file(&format!("/d{i}/f"), b"", F)
                .file(&format!("/d{i}/s/g"), b"", F);
        }
        fake.fault(delay(FaultOp::ReadDir, secs(10)));
        let mut s = Setup::new(&fake);
        s.cfg.walker.parallel_dirs = 1;
        limit(&mut s);
        let w = s.walk([msg("/srv")]).await;
        let r = w.report("/srv");
        let status = if counts == all {
            WalkStatus::Complete
        } else {
            WalkStatus::Partial
        };
        assert_eq!((&r.status, r.counts), (&status, counts), "{what}");
        assert_eq!(w.jobs.len() as u64, counts.files, "{what}");
        assert_eq!(
            w.stats.exports_partial,
            u64::from(status == WalkStatus::Partial),
            "{what}"
        );
        if what == "25 s" {
            assert_eq!(w.took, secs(25), "stopped in the middle of a listing");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn hostile_names_are_escaped_or_skipped_and_never_change_where_a_file_is() {
    let fake = FakeServer::new();
    let e = fake.host(H).export("/srv");
    for name in [
        &b"new\nline.env"[..],
        b"esc\x1b[2J.env",
        b"\xff\xfe.env",
        "bidi\u{202e}.env".as_bytes(),
        b"back\\slash.env",
        b"...",
    ] {
        e.raw_file("/", name, b"SECRET", F);
    }
    for name in [
        &b".."[..],
        b".",
        b"nul\0.env",
        b"../../etc/x.env",
        b"/abs.env",
    ] {
        e.raw_name("/", name, F);
    }
    e.file("/d\n\\/f.env", b"", F);
    let w = Setup::new(&fake).walk([msg("/srv")]).await;
    let mut want = [
        r"/srv/new\x0aline.env",
        r"/srv/esc\x1b[2J.env",
        r"/srv/\xff\xfe.env",
        r"/srv/bidi\u{202e}.env",
        r"/srv/back\\slash.env",
        "/srv/...",
        r"/srv/d\x0a\\/f.env",
    ];
    want.sort_unstable();
    assert_eq!(w.paths(), want);
    assert_eq!(w.stats.entries_skipped, 3);

    let w = Setup::scanning(&fake, rules(NAME_AND_CONTENT))
        .walk([msg("/srv")])
        .await;
    let read = w.found().iter().filter(|f| f.ends_with(" Secret")).count();
    assert_eq!(read, 6, "every escaped file is still read");
}

#[tokio::test(start_paused = true)]
async fn a_discarded_directory_is_never_listed_but_the_export_itself_always_is() {
    let no_data = || {
        rules(
            r#"
[[rules]]
name = "NoData"
scope = "ShareEnumeration"
match_location = "ExportPath"
match_type = "Exact"
patterns = ["/data"]
action = "Discard"
"#,
        )
    };
    for (what, export, pseudo, rules, kept, pruned) in [
        (
            "bulky children of a credential home",
            "/srv",
            false,
            embedded(),
            &["/.git/config", "/.m2/settings.xml", "/tmp/krb5cc_0"][..],
            &[
                "/.git/objects/x",
                "/.m2/repository/a",
                "/a/node_modules/b/c",
            ][..],
        ),
        (
            "system directories of the server root",
            "/",
            false,
            embedded(),
            &["/devin/x", "/devops/x"],
            &["/dev/x", "/proc/1/environ"],
        ),
        (
            "the same names below another export",
            "/srv/data",
            false,
            embedded(),
            &["/dev/x", "/proc/x"],
            &[],
        ),
        (
            "an export its own rule matches",
            "/srv/node_modules",
            false,
            embedded(),
            &["/pkg/x"],
            &["/pkg/x.dist-info/y"],
        ),
        (
            "share rules inside the v4 root",
            "/",
            true,
            no_data(),
            &["/other/x"],
            &["/data/x"],
        ),
        (
            "share rules inside an export",
            "/",
            false,
            no_data(),
            &["/data/x", "/other/x"],
            &[],
        ),
    ] {
        let fake = FakeServer::new();
        let e = fake.host(H).export(export);
        for f in kept.iter().chain(pruned) {
            e.file(f, b"", F);
        }
        let mut s = Setup::new(&fake);
        s.rules = rules;
        let mut m = msg_on(
            H,
            export,
            if pseudo {
                NfsVersion::V4
            } else {
                NfsVersion::V3
            },
        );
        if pseudo {
            m.namespace = ExportNamespace::V4PseudoRoot;
        }
        let w = s.walk([m]).await;
        let base = export.trim_end_matches('/');
        let want: Vec<_> = kept.iter().map(|f| format!("{base}{f}")).collect();
        assert_eq!(w.paths(), want, "{what}");
        assert_eq!(w.stats.dirs_discarded, pruned.len() as u64, "{what}");
        assert_eq!(w.stats.dirs_walked, w.ops(FaultOp::ReadDir), "{what}");
        assert_eq!(*w.status(export), WalkStatus::Complete, "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_interesting_directory_is_reported_once_even_when_it_cannot_be_listed() {
    for (what, exports, by) in [
        ("inside an export", &["/srv"][..], "/srv"),
        ("the export itself", &["/srv/.ssh"], "/srv/.ssh"),
        ("walked by the outer export", &["/srv", "/srv/.ssh"], "/srv"),
        (
            "walked before the outer export",
            &["/srv/.ssh", "/srv"],
            "/srv/.ssh",
        ),
    ] {
        for private in [false, true] {
            let fake = FakeServer::new();
            nest(&fake, &["/srv/.ssh"], &["/srv/.ssh/x"]);
            if private && exports.len() == 1 {
                fake.fault(
                    error(FaultOp::ReadDir, NfsError::PermissionDenied).path(if by == "/srv" {
                        "/.ssh"
                    } else {
                        "/"
                    }),
                );
            }
            let mut s = Setup::new(&fake);
            s.rules = embedded();
            let w = s
                .walk_at(exports.iter().map(|e| (5, msg(e))).collect())
                .await;
            let what = format!("{what}, private {private}");
            assert_eq!(w.found(), ["/srv/.ssh InterestingSshDir"], "{what}");
            let f = &w.findings[0].1;
            assert_eq!(f.file.export.as_str(), by, "{what}");
            assert_eq!(w.stats.findings_emitted, 1, "{what}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_interesting_directory_exported_under_another_path_is_still_reported() {
    let fake = FakeServer::new();
    let home = fake.host(H).export("/home");
    home.mountpoint("/u/.ssh", 77, D);
    home.file("/u/.ssh/id", b"", F);
    fake.host(H)
        .export("/keys")
        .fsid(77)
        .root_fileid(fake.attrs(H, "/home", b"/u/.ssh").unwrap().fileid)
        .file("/id", b"", F);
    let mut s = Setup::new(&fake);
    s.rules = embedded();
    let w = s.walk_at(vec![(5, msg("/keys")), (5, msg("/home"))]).await;
    assert_eq!(w.found(), ["/home/u/.ssh InterestingSshDir"]);
}

#[tokio::test(start_paused = true)]
async fn a_private_directory_is_tried_as_the_likeliest_owners_and_children_inherit_the_winner() {
    let walk = async |cycle: bool, cap: usize| -> Walked {
        let fake = FakeServer::new();
        fake.host(H)
            .export("/home")
            .dir("/p", Meta::dir(0o700).owner(1000, 1000))
            .file("/p/open/f", b"", F)
            .dir("/p/closed", Meta::dir(0).owner(4000, 4000))
            .dir("/team", Meta::dir(0o700).owner(0, 0))
            .file("/last", b"", F);
        let mut s = Setup::new(&fake);
        s.cfg.auth.uid = 500;
        s.cfg.auth.gid = 500;
        s.cfg.auth.uid_cycle = cycle;
        s.cfg.auth.max_uid_attempts = cap;
        s.cfg.walker.parallel_dirs = 1;
        let mut m = msg("/home");
        m.harvested = [2000, 1000, 3000].map(|id| AuthCreds::new(id, id)).into();
        s.walk([m]).await
    };
    let listed_as = |w: &Walked| {
        let mut out: Vec<_> = w
            .jobs
            .iter()
            .map(|j| (j.path.to_string(), j.listed_as.as_ref().unwrap().uid))
            .collect();
        out.sort_unstable();
        out
    };

    let w = walk(true, 9).await;
    assert_eq!(w.listings("/"), [500]);
    assert_eq!(w.listings("/p"), [500, 1000]);
    assert_eq!(w.listings("/p/open"), [1000]);
    assert_eq!(w.listings("/p/closed"), [1000, 4000, 500, 2000, 3000]);
    assert_eq!(w.listings("/team"), [500, 0, 2000, 1000, 3000]);
    assert_eq!(
        listed_as(&w),
        [("/home/last".into(), 500), ("/home/p/open/f".into(), 1000)]
    );
    let r = w.report("/home");
    assert_eq!((&r.status, r.counts.dirs_denied), (&WalkStatus::Partial, 2));
    assert_eq!(w.fake.stats().connects, 1, "one connection for them all");

    let w = walk(true, 3).await;
    assert_eq!(w.listings("/p/closed"), [1000, 4000, 500], "capped");

    let w = walk(false, 9).await;
    assert_eq!(w.listings("/p"), [500], "cycling off");
    assert_eq!(listed_as(&w), [("/home/last".into(), 500)]);
    assert_eq!(w.report("/home").counts.dirs_denied, 2);
}

#[tokio::test(start_paused = true)]
async fn a_directory_that_cannot_be_listed_is_retried_or_counted_and_costs_only_itself() {
    let ok = WalkCounts::default();
    let failed = WalkCounts {
        dirs_failed: 1,
        ..ok
    };
    let vanished = WalkCounts {
        dirs_vanished: 1,
        ..ok
    };
    let transient = || FaultAction::Error(NfsError::Transient("busy".into()));
    for (what, action, times, counts, tries) in [
        ("busy twice", transient(), Some(2), ok, 3),
        ("always busy", transient(), None, failed, 3),
        ("dropped once", FaultAction::DropConnection, Some(1), ok, 2),
        ("hung once", FaultAction::Hang, Some(1), ok, 2),
        (
            "rejected",
            FaultAction::Error(server_fault()),
            None,
            failed,
            1,
        ),
        (
            "stale handle",
            FaultAction::Error(NfsError::StaleHandle),
            None,
            vanished,
            1,
        ),
        (
            "gone",
            FaultAction::Error(NfsError::NotFound),
            None,
            vanished,
            1,
        ),
        ("panic", FaultAction::Panic, None, failed, 1),
    ] {
        let fake = FakeServer::new();
        fake.host(H)
            .export("/srv")
            .file("/a/f", b"", F)
            .file("/bad/f", b"", F)
            .file("/z/f", b"", F);
        let fault = Fault::on(FaultOp::ReadDir).path("/bad").action(action);
        fake.fault(match times {
            Some(n) => fault.times(n),
            None => fault,
        });
        let mut s = Setup::new(&fake);
        s.cfg.walker.parallel_dirs = 1;
        s.cfg.walker.retries = 2;
        s.cfg.health.min_samples = 1000;
        let w = s.walk([msg("/srv")]).await;
        let listed = counts == ok;
        let (paths, dirs) = if listed {
            (&["/srv/a/f", "/srv/bad/f", "/srv/z/f"][..], 4)
        } else {
            (&["/srv/a/f", "/srv/z/f"][..], 3)
        };
        assert_eq!(w.paths(), paths, "{what}");
        let r = w.report("/srv");
        let counts = WalkCounts {
            dirs,
            files: paths.len() as u64,
            ..counts
        };
        assert_eq!(r.counts, counts, "{what}");
        let status = if counts.dirs_failed > 0 {
            WalkStatus::Partial
        } else {
            WalkStatus::Complete
        };
        assert_eq!(r.status, status, "{what}");
        assert_eq!(w.ops(FaultOp::ReadDir), 3 + tries, "{what}: tries");
        assert_eq!(w.stats.retries, tries - 1, "{what}");
        assert_eq!(w.stats.panics, u64::from(what == "panic"), "{what}");
        assert_eq!(fake.stats().ops_after_poison, 0, "{what}");
        assert_eq!(fake.stats().ops_after_cancel, 0, "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_listing_that_ends_early_keeps_its_entries_and_is_logged_once() {
    for (what, action, connects) in [
        ("hung", Some(FaultAction::Hang), 2),
        ("dropped", Some(FaultAction::DropConnection), 2),
        ("rejected", Some(FaultAction::Error(server_fault())), 1),
        ("too many entries", None, 1),
    ] {
        let fake = FakeServer::new();
        let e = fake.host(H).export("/srv");
        e.page_size(1);
        for dir in ["/one", "/two"] {
            for f in ["a", "b", "c"] {
                e.file(&format!("{dir}/{f}"), b"", F);
            }
        }
        let mut s = Setup::new(&fake);
        s.cfg.walker.parallel_dirs = 1;
        let kept = match action {
            Some(a) => {
                for dir in ["/one", "/two"] {
                    let page = Fault::on(FaultOp::ReadDir).path(dir).skip(1).times(1);
                    fake.fault(page.action(a.clone()));
                }
                1
            }
            None => {
                s.cfg.nfs.max_dir_entries = 2;
                2
            }
        };
        let (_guard, logs) = capture_logs();
        let w = s.walk([msg("/srv")]).await;
        assert_eq!(w.jobs.len(), 2 * kept, "{what}");
        let r = w.report("/srv");
        assert_eq!(r.status, WalkStatus::Partial, "{what}");
        assert_eq!((r.counts.dirs, r.counts.dirs_truncated), (3, 2), "{what}");
        assert_eq!(fake.stats().connects, connects, "{what}");
        assert_eq!(fake.stats().ops_after_poison, 0, "{what}");
        let text = logs.text();
        let warned: Vec<_> = text.lines().filter(|l| l.contains(": listing ")).collect();
        assert!(
            matches!(warned[..], [l] if l.contains("WARN") && l.contains("192.0.2.30:/srv/")),
            "{what}: {text}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_export_whose_root_cannot_be_read_fails_with_the_reason_and_others_go_on() {
    let denied = || WalkStatus::Failed(WalkFailure::Denied);
    let refused = NfsError::MountRefused("no".into());
    let lost = NfsError::ConnectionLost("reset".into());
    let local = NfsError::LocalResource("no sockets".into());
    for (what, fault, status) in [
        ("mount refused", error(FaultOp::Connect, refused), denied()),
        (
            "attributes denied",
            error(FaultOp::Getattr, NfsError::PermissionDenied),
            denied(),
        ),
        (
            "listing denied",
            error(FaultOp::ReadDir, NfsError::PermissionDenied),
            denied(),
        ),
        (
            "unreachable",
            error(FaultOp::Connect, lost.clone()),
            WalkStatus::Failed(WalkFailure::Unreachable),
        ),
        (
            "lost while listing",
            error(FaultOp::ReadDir, lost),
            WalkStatus::Failed(WalkFailure::Unreachable),
        ),
        (
            "listing rejected",
            error(FaultOp::ReadDir, server_fault()),
            fatal(&server_fault().to_string()),
        ),
        (
            "stale root",
            error(FaultOp::ReadDir, NfsError::StaleHandle),
            fatal(&NfsError::StaleHandle.to_string()),
        ),
        (
            "out of sockets",
            error(FaultOp::Connect, local.clone()),
            fatal(&format!("local resources exhausted: {local}")),
        ),
        (
            "panic",
            Fault::on(FaultOp::Getattr).action(FaultAction::Panic),
            fatal("internal error: "),
        ),
    ] {
        let fake = FakeServer::new();
        fake.host(H).export("/bad").file("/x", b"", F);
        fake.host(H2).export("/ok").file("/y", b"", F);
        fake.fault(fault.host(H));
        let w = Setup::new(&fake)
            .walk([msg("/bad"), msg_on(H2, "/ok", NfsVersion::V3)])
            .await;
        match (w.status("/bad"), &status) {
            (
                WalkStatus::Failed(WalkFailure::ExportFatal(got)),
                WalkStatus::Failed(WalkFailure::ExportFatal(want)),
            ) if what == "panic" => assert!(got.starts_with(want.as_str()), "{got}"),
            (got, want) => assert_eq!(got, want, "{what}"),
        }
        assert_eq!(*w.status("/ok"), WalkStatus::Complete, "{what}");
        assert_eq!(w.paths(), ["/ok/y"], "{what}");
        let s = &w.stats;
        assert_eq!((s.exports_walked, s.exports_failed), (1, 1), "{what}");
        assert_eq!(s.exports_denied, u64::from(status == denied()), "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_host_outage_is_waited_out_and_loses_nothing_until_the_host_is_given_up() {
    let build = |e: NfsError, skip, times: Option<u64>| {
        let fake = FakeServer::new();
        for export in ["/a", "/b"] {
            let e = fake.host(H).export(export);
            for i in 0..4 {
                e.file(&format!("/d{i}/f.env"), b"SECRET", F);
            }
        }
        let fault = error(FaultOp::Connect, e).skip(skip);
        fake.fault(match times {
            Some(n) => fault.times(n),
            None => fault,
        });
        let mut s = Setup::scanning(&fake, rules(NAME_AND_CONTENT));
        s.cfg.health.min_samples = 1;
        s.cfg.health.cooldown_secs = 30;
        s.cfg.health.max_down_secs = 60;
        s
    };
    let lost = || NfsError::ConnectionLost("down".into());

    let w = build(lost(), 0, Some(1)).walk([msg("/a"), msg("/b")]).await;
    assert!(w.took >= secs(30), "{:?}", w.took);
    assert_eq!(w.stats.host_cooldowns, 1);
    for export in ["/a", "/b"] {
        assert_eq!(*w.status(export), WalkStatus::Complete, "{export}");
    }
    assert_eq!((w.stats.files_content_scanned, w.findings.len()), (8, 16));

    let w = build(NfsError::LocalResource("no ports".into()), 1, Some(2))
        .walk([msg("/a"), msg("/b")])
        .await;
    assert_eq!(
        w.stats.host_cooldowns, 0,
        "our own limits are not an outage"
    );
    assert_eq!((w.stats.files_content_scanned, w.findings.len()), (8, 16));

    let w = build(lost(), 0, None).walk([msg("/a"), msg("/b")]).await;
    for export in ["/a", "/b"] {
        let gone = WalkStatus::Failed(WalkFailure::HostUnavailable);
        assert_eq!(*w.status(export), gone, "{export}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_host_holds_up_no_other_host() {
    let fake = FakeServer::new();
    for host in [H, H2] {
        for export in ["/a", "/b", "/c"] {
            let e = fake.host(host).export(export);
            for i in 0..40 {
                e.file(&format!("/f{i}.env"), b"SECRET", F);
            }
        }
    }
    fake.fault(delay(FaultOp::Read, secs(100)).host(H));
    let mut s = Setup::scanning(&fake, rules(NAME_AND_CONTENT));
    s.cfg.walker.tasks = 2;
    s.credits = CreditLimits {
        per_host: 16,
        global: 16,
        guaranteed: 4,
    };
    let on = |host| ["/a", "/b", "/c"].map(|e| msg_on(host, e, NfsVersion::V3));
    let w = s.walk(on(H).into_iter().chain(on(H2))).await;
    let secrets = |host: &str| -> Vec<Duration> {
        w.findings
            .iter()
            .filter(|(_, f)| f.file.host == host && f.rule == "Secret")
            .map(|(at, _)| *at)
            .collect()
    };
    assert_eq!((secrets(H).len(), secrets(H2).len()), (120, 120));
    assert!(
        secrets(H2).iter().all(|at| *at < secs(100)),
        "done before the slow host answered one read"
    );
}

#[tokio::test(start_paused = true)]
async fn a_long_walk_shares_the_only_connection_with_another_host() {
    let fake = FakeServer::new();
    for (host, dirs) in [(H, 100), (H2, 2)] {
        let e = fake.host(host).export("/srv");
        for i in 0..dirs {
            e.file(&format!("/d{i}/f"), b"", F);
        }
    }
    fake.fault(delay(FaultOp::ReadDir, secs(1)));
    let mut s = Setup::new(&fake);
    s.cfg.walker.parallel_dirs = 1;
    s.max_conns = NonZeroUsize::MIN;
    let on = |host| msg_on(host, "/srv", NfsVersion::V3);
    let w = s.walk_at(vec![(0, on(H)), (1, on(H2))]).await;
    let ended: Vec<_> = w
        .reports
        .iter()
        .map(|(_, r)| (&*r.host, r.counts.files))
        .collect();
    assert_eq!(ended, [(H2, 2), (H, 100)]);
}

#[tokio::test(start_paused = true)]
async fn a_host_gets_no_more_calls_or_connections_than_allowed_and_all_of_them_are_used() {
    const V3: NfsVersion = NfsVersion::V3;
    let list = &[FaultOp::ReadDir][..];
    let read = &[FaultOp::Read][..];
    let both = &[FaultOp::ReadDir, FaultOp::Read][..];
    for (what, version, slow, limit, busy) in [
        ("v3 listings", V3, list, 8, 8),
        ("v3 listings, fewer", V3, list, 3, 3),
        ("v4 listings", NfsVersion::V4, list, 8, 4),
        ("reads by 5 tasks", V3, read, 8, 5),
        ("listings and reads", V3, both, 3, 3),
        ("one connection for both", V3, both, 1, 1),
    ] {
        let fake = FakeServer::new();
        let e = fake.host(H).export("/srv");
        for i in 0..32 {
            e.file(&format!("/a/b/c/d{i}/f.env"), b"SECRET", F);
        }
        for op in slow {
            fake.fault(delay(*op, secs(1)));
        }
        let mut s = Setup::scanning(&fake, rules(NAME_AND_CONTENT));
        s.scan = slow != list;
        s.cfg.scanner.tasks = 5;
        s.cfg.nfs.max_connections_per_host = limit;
        let w = s.walk([msg_on(H, "/srv", version)]).await;
        assert_eq!(w.stats.dirs_walked, 36, "{what}");
        let host = fake.host_stats(H);
        assert_eq!(host.max_in_flight, busy, "{what}");
        assert!(host.max_live <= limit as u64, "{what}: {}", host.max_live);
        if slow != list {
            assert_eq!(w.stats.files_content_scanned, 32, "{what}");
        }
        if slow == both {
            let journal = fake.journal();
            let read = journal.iter().position(|r| r.op == FaultOp::Read);
            let list = journal.iter().rposition(|r| r.op == FaultOp::ReadDir);
            assert!(read < list, "{what}: reads waited for the whole walk");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn cancelling_reports_every_export_started_waiting_or_held() {
    let fake = FakeServer::new();
    nest(&fake, &[DATA], &["/srv/data/x"]);
    fake.host(H).export("/other").file("/y", b"", F);
    fake.fault(Fault::on(FaultOp::ReadDir).action(FaultAction::Hang));
    let s = Setup::new(&fake);
    let cancel = s.cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(secs(5)).await;
        cancel.cancel();
    });
    let w = s.walk([msg("/srv"), msg(DATA), msg("/other")]).await;
    assert_eq!(w.took, secs(5));
    for export in ["/srv", DATA, "/other"] {
        assert_eq!(*w.status(export), WalkStatus::Cancelled, "{export}");
    }
    let ops = fake.journal();
    assert!(ops.iter().all(|r| r.export == "/srv"), "{ops:?}");
    assert_eq!(fake.stats().ops_after_cancel, 0);
    assert!(w.jobs.is_empty());
}

#[tokio::test(start_paused = true)]
async fn walker_and_scanner_end_with_an_error_when_nobody_takes_their_output() {
    for (gone, scan, walked, scanned) in [
        (Gone::Scanner, false, "scanner stopped", None),
        (Gone::Sink, false, "output sink closed", None),
        (
            Gone::Sink,
            true,
            "output sink closed",
            Some("output sink closed"),
        ),
    ] {
        let fake = FakeServer::new();
        fake.host(H).export("/srv").file("/x.env", b"SECRET", F);
        let mut s = Setup::scanning(&fake, rules(NAME_AND_CONTENT));
        s.scan = scan;
        s.gone = Some(gone);
        let w = s.walk([msg("/srv")]).await;
        assert_eq!(w.result.unwrap_err().to_string(), walked, "{gone:?}");
        let e = w.scanned.err().map(|e| e.to_string());
        assert_eq!(e.as_deref(), scanned, "{gone:?}");
    }
}
