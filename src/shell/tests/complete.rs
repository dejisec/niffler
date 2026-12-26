use std::time::Duration;

use crate::core::display::is_unsafe_char;
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::shell::command::Command;
use crate::shell::completion::{CompletionEnv, MAX_CANDIDATES, QueryKind, RemoteName, complete};
use crate::shell::line_reader::{CompletionQuery, guarded_complete};
use crate::shell::out::Out;
use crate::shell::session::Session;
use crate::shell::testing::{HOST, config, mounted, mounted_with, ops, parse_line, run, session};

const HOSTILE: [&str; 12] = [
    "it's",
    "-rf",
    "#x",
    "a;b c",
    "tab\tx",
    "new\nline",
    "\u{1b}[2J",
    "\u{202e}gpj.exe",
    r"back\slash\x41",
    "\"q\"",
    "$(id)",
    "\u{e9}\u{4e2d}",
];

fn names(list: &[&str]) -> Vec<RemoteName> {
    list.iter()
        .map(|n| RemoteName {
            name: n.trim_end_matches('/').into(),
            is_dir: n.ends_with('/'),
        })
        .collect()
}

struct Env;

impl CompletionEnv for Env {
    fn remote(&self, kind: QueryKind) -> Vec<RemoteName> {
        match kind {
            QueryKind::Exports => names(&["/srv/b", "/srv/My Share", r"/d\xff"]),
            QueryKind::RemoteDir(d) => match d.as_str() {
                "" => names(&["my file", "my dir/", "-x", "notes", "sub/"]),
                "sub/" => names(&["b", "deeper/", "a"]),
                "/hostile/" => names(&HOSTILE),
                "/huge/" => {
                    let odd = "filez z";
                    let many = (0..70_000).map(|i| format!("file{i:07}"));
                    let names = many.chain([odd.to_owned()]);
                    let file = |name| RemoteName {
                        name,
                        is_dir: false,
                    };
                    names.map(file).collect()
                }
                other => panic!("asked for {other:?}"),
            },
        }
    }

    fn local(&self, dir: &str) -> Vec<RemoteName> {
        match dir {
            "" => names(&["key.pem", "out/"]),
            "out/" => names(&["x"]),
            other => panic!("asked for local {other:?}"),
        }
    }
}

/// The line as it reads after each candidate is inserted.
fn completed(line: &str) -> Vec<String> {
    let (start, pairs) = complete(line, line.len(), &Env);
    let with = |p: rustyline::completion::Pair| format!("{}{}", &line[..start], p.replacement);
    pairs.into_iter().map(with).collect()
}

#[test]
fn completion_offers_what_fits_and_what_it_inserts_parses_back() {
    let cases: &[(&str, &[&str])] = &[
        ("sn", &["snaffle "]),
        ("  by", &["  bye "]),
        ("ls; pw", &["ls; pwd "]),
        ("ls\n lp", &["ls\n lpwd "]),
        ("zz", &[]),
        ("frob n", &[]),
        ("# pw", &[]),
        ("scan --max-f", &["scan --max-files "]),
        ("cat -", &["cat -r ", "cat --raw ", "cat -m ", "cat --max "]),
        ("cat -- -", &["cat -- '-x' "]),
        ("cat '-", &["cat '-x' "]),
        ("version ", &["version auto ", "version 3 ", "version 4 "]),
        ("uid auto o", &["uid auto on ", "uid auto off "]),
        ("find -t ", &["find -t f ", "find -t d ", "find -t l "]),
        ("find --type d", &["find --type d "]),
        ("help 'ge", &["help get "]),
        ("open ", &[]),
        ("cat m", &["cat 'my dir'/", "cat 'my file' "]),
        ("cat 'my f", &["cat 'my file' "]),
        ("cat \"no", &["cat notes "]),
        ("cd ", &["cd 'my dir'/", "cd sub/"]),
        (
            "cat -m 4 sub/",
            &["cat -m 4 sub/a ", "cat -m 4 sub/b ", "cat -m 4 sub/deeper/"],
        ),
        ("mv notes s", &["mv notes sub/"]),
        ("get notes k", &["get notes key.pem "]),
        ("put ", &["put key.pem ", "put out/"]),
        ("put out/", &["put out/x "]),
        ("put key.pem n", &["put key.pem notes "]),
        ("lcd ", &["lcd out/"]),
        ("mount /s", &["mount '/srv/My Share' ", "mount /srv/b "]),
        ("mount /d", &[r"mount '/d\xff' "]),
        ("umount ", &[]),
    ];
    for (line, want) in cases {
        assert_eq!(completed(line), *want, "{line:?}");
    }
    let (start, pairs) = complete("ver; ls", 3, &Env);
    assert_eq!((start, pairs[0].replacement.as_str()), (0, "version "));

    let mut got: Vec<String> = completed("cat /hostile/")
        .into_iter()
        .map(|line| {
            assert!(!line.contains(is_unsafe_char), "{line:?}");
            match parse_line(&line) {
                Ok(Command::Cat { path, .. }) => path,
                other => panic!("{line:?}: {other:?}"),
            }
        })
        .collect();
    let mut want = HOSTILE.map(|n| format!("/hostile/{n}"));
    got.sort();
    want.sort();
    assert_eq!(got, want);
    for p in complete("cat /hostile/", 13, &Env).1 {
        assert!(!p.display.contains(is_unsafe_char), "{:?}", p.display);
    }
    let huge = complete("cat /huge/fi", 12, &Env).1;
    assert_eq!(huge.len(), MAX_CANDIDATES);
    let quoted = |p: &rustyline::completion::Pair| p.replacement.starts_with('\'');
    assert!(huge.iter().any(quoted) && !huge.iter().all(quoted));
    let bug = guarded_complete("cat x/y/", 8, &Env);
    assert_eq!((bug.0, bug.1.len()), (8, 0), "a panic offers nothing");
}

async fn ask(s: &mut Session, dir: Option<&str>) -> Vec<String> {
    let kind = dir.map_or(QueryKind::Exports, |d| QueryKind::RemoteDir(d.into()));
    let (reply, answer) = std::sync::mpsc::sync_channel(1);
    let out = Out::buffer();
    s.complete_query(CompletionQuery { kind, reply }, &out)
        .await;
    assert_eq!(out.take(), Default::default(), "the prompt is disturbed");
    let mut names: Vec<String> = answer
        .try_recv()
        .unwrap()
        .into_iter()
        .map(|n| n.name + if n.is_dir { "/" } else { "" })
        .collect();
    names.sort();
    names
}

#[tokio::test(start_paused = true)]
async fn remote_names_are_listed_once_and_a_hung_server_never_holds_up_the_prompt() {
    let fake = FakeServer::new();
    fake.host(HOST).export("/srv/other");
    fake.host(HOST)
        .export("/e")
        .squash(Squash::None)
        .dir("/a/b", Meta::dir(0o755))
        .file("/a/f", b"", Meta::file(0o644))
        .raw_name("/a", b"\xff", Meta::file(0o644));
    let mut s = session(&fake, 0);
    assert!(ask(&mut s, None).await.is_empty(), "no host");
    run(&mut s, "open 10.0.0.1").await.unwrap();
    assert_eq!(ask(&mut s, None).await, ["/e", "/srv/other"]);
    assert!(ask(&mut s, Some("")).await.is_empty(), "nothing mounted");
    run(&mut s, "mount /e").await.unwrap();

    let lists = |fake: &FakeServer| ops(fake, FaultOp::ReadDir);
    for dir in ["a/", "/a/", "a/b/../"] {
        assert_eq!(ask(&mut s, Some(dir)).await, ["b/", "f"], "{dir}");
        assert_eq!(lists(&fake), 1, "{dir}");
    }
    assert!(ask(&mut s, Some("missing/")).await.is_empty());
    assert!(ask(&mut s, Some("a/f/")).await.is_empty());
    for (change, want) in [
        ("mkdir a/new", &["b/", "f", "new/"][..]),
        ("rmdir a/new", &["b/", "f"]),
        ("mv a/f a/g", &["b/", "g"]),
        ("uid 5", &["b/", "g"]),
    ] {
        let before = lists(&fake);
        run(&mut s, change).await.unwrap();
        assert_eq!(ask(&mut s, Some("a/")).await, want, "{change}");
        assert_eq!(lists(&fake), before + 1, "{change}");
    }
    run(&mut s, "cd a").await.unwrap();
    run(&mut s, "ls b").await.unwrap();
    let before = lists(&fake);
    assert!(ask(&mut s, Some("b/")).await.is_empty());
    assert_eq!(lists(&fake), before, "ls already listed it");
    assert_eq!(ask(&mut s, Some("")).await, ["b/", "g"], "the cwd");

    tokio::time::advance(Duration::from_secs(31)).await;
    fake.fault(Fault::on(FaultOp::ReadDir).action(FaultAction::Hang));
    let started = tokio::time::Instant::now();
    assert!(ask(&mut s, Some("")).await.is_empty(), "old names expire");
    let limit = s.config().shell.completion_timeout_ms;
    assert_eq!(started.elapsed(), Duration::from_millis(limit));
    fake.clear_faults();
    assert_eq!(ask(&mut s, Some("")).await, ["b/", "g"], "asked again");

    let mut cfg = config(0);
    cfg.shell.complete_remote = false;
    let mut s = mounted_with(&fake, cfg).await;
    assert!(ask(&mut s, Some("a/")).await.is_empty(), "switched off");
    assert!(ask(&mut s, None).await.is_empty(), "switched off");
    let mut s = mounted(&fake, 0).await;
    fake.fault(Fault::on(FaultOp::ExportList).action(FaultAction::Hang));
    assert!(ask(&mut s, None).await.is_empty(), "hung export list");
}
