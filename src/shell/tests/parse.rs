use std::num::NonZeroU64;
use std::sync::Arc;

use crate::discovery::FakeResolver;
use crate::nfs::fake::{FakeServer, Meta, Squash};
use crate::nfs::{NfsVersionPref, NodeKind};
use crate::shell::command::{Command, EntryKind, WalkOverrides};
use crate::shell::completion::{CompletionEnv, QueryKind, RemoteName, complete};
use crate::shell::lex::{partial, quote_arg, split_statements};
use crate::shell::spec;
use crate::shell::testing::{HOST, config, exec, parse_line, run, session, session_resolving};

#[test]
fn a_line_is_split_into_words_as_a_shell_would() {
    type Words = &'static [&'static [&'static str]];
    let good: &[(&str, &str, Words)] = &[
        ("single quotes", "cat 'My  File'", &[&["cat", "My  File"]]),
        ("double quotes", r#"cat "My File""#, &[&["cat", "My File"]]),
        ("escaped space", r"cat My\ File", &[&["cat", "My File"]]),
        ("empty words", r#"x "" ''"#, &[&["x", "", ""]]),
        ("adjacent parts", r#"ab"c d"'e'\ f"#, &[&["abc de f"]]),
        ("a quote in quotes", r"'it'\''s'", &[&["it's"]]),
        (
            "a regex needs no quotes",
            r"find \.env$ a\\b",
            &[&["find", r"\.env$", r"a\b"]],
        ),
        (
            "escapes in double quotes",
            r#""a\"b\\c\n\t\r\x41\u{e9}\u{202e}\q""#,
            &[&["a\"b\\c\n\t\rA\u{e9}\u{202e}\\q"]],
        ),
        ("none in single quotes", r"'a\nb'", &[&[r"a\nb"]]),
        ("statements", "ls;pwd ; id", &[&["ls"], &["pwd"], &["id"]]),
        (
            "separators in words",
            r#"'a;b' "c;d" e\;f"#,
            &[&["a;b", "c;d", "e;f"]],
        ),
        ("a quoted newline", "ls 'a\nb'", &[&["ls", "a\nb"]]),
        ("nothing at all", ";; ;\n\n # x", &[]),
        (
            "comments",
            "# a; b\nls #no \\#x\n  # c\npwd",
            &[&["ls", "#no", "#x"], &["pwd"]],
        ),
        ("CRLF", "ls a\r\npwd\r\n", &[&["ls", "a"], &["pwd"]]),
        ("a lone CR", "x a\rb", &[&["x", "a\rb"]]),
    ];
    for (case, line, want) in good {
        let got: Vec<Vec<String>> = split_statements(line)
            .unwrap_or_else(|e| panic!("{case}: {e}"))
            .into_iter()
            .map(|s| s.tokens.into_iter().map(|t| t.text).collect())
            .collect();
        assert_eq!(got, *want, "{case}");
    }
    for (line, want) in [
        ("ls\ncat 'abc", "unterminated ' quote starting at column 5"),
        (
            "\u{e9} \"x; ls",
            "unterminated \" quote starting at column 3",
        ),
        (r"ls a\", "trailing backslash"),
        (r#"x "\xff""#, "bad escape non-UTF-8 names cannot be typed"),
        (r#"x "\xg1""#, r"bad escape \xg1"),
        (r#"x "\u{110000}""#, r#"bad escape \u{110000}""#),
        (r#"x "\u{}""#, r#"bad escape \u{}""#),
        (r#"x "\u41""#, r#"bad escape \u41""#),
    ] {
        let e = split_statements(line).expect_err(line);
        assert_eq!(e.to_string(), want, "{line}");
    }
}

struct Names;

impl CompletionEnv for Names {
    fn remote(&self, _: QueryKind) -> Vec<RemoteName> {
        ["-x", "a b", "\u{e9}\u{4e2d}", "\u{1b}"]
            .map(|n| RemoteName {
                name: n.into(),
                is_dir: n == "a b",
            })
            .into()
    }

    fn local(&self, dir: &str) -> Vec<RemoteName> {
        self.remote(QueryKind::RemoteDir(dir.into()))
    }
}

#[test]
fn any_text_quotes_into_one_word_and_no_typed_line_panics() {
    assert_eq!(quote_arg("a/b:c@d%e,f=g+h_1.txt"), "a/b:c@d%e,f=g+h_1.txt");
    let alphabet: Vec<char> =
        "aZ0xu \t\n\r\x01\x1b\x7f'\"\\;#-~$*{}()=/.\u{e9}\u{4e2d}\u{1f600}\u{202e}\u{ad}\u{85}"
            .chars()
            .collect();
    let mut rng = fastrand::Rng::with_seed(0x5eed);
    let words: Vec<&str> = spec::words().collect();
    for _ in 0..5_000 {
        let len = rng.usize(0..16);
        let text: String = (0..len)
            .map(|_| alphabet[rng.usize(..alphabet.len())])
            .collect();
        let quoted = quote_arg(&text);
        assert!(
            !quoted.contains(crate::core::display::is_unsafe_char),
            "{text:?} -> {quoted:?}"
        );
        let stmts = split_statements(&format!("cat {quoted}")).unwrap();
        assert_eq!(stmts.len(), 1, "{text:?} -> {quoted:?}");
        assert_eq!(stmts[0].tokens.len(), 2, "{text:?} -> {quoted:?}");
        assert_eq!(stmts[0].tokens[1].text, text, "{quoted:?}");
        assert!(!stmts[0].tokens[1].flag_eligible, "{quoted:?}");

        let typed = if rng.bool() {
            format!("{} {text}", words[rng.usize(..words.len())])
        } else {
            text
        };
        for s in split_statements(&typed).unwrap_or_default() {
            assert!(typed.get(s.span.clone()).is_some(), "{typed:?}");
        }
        let _ = partial(&typed);
        for at in (0..=typed.len()).filter(|&i| typed.is_char_boundary(i)) {
            let (start, _) = complete(&typed, at, &Names);
            assert!(typed.get(start..at).is_some(), "{typed:?} at {at}");
        }
    }
}

/// A server on which every example of the help can succeed.
fn example_server(example: &str) -> FakeServer {
    let fake = FakeServer::new();
    let host = fake.host(HOST);
    host.export("/srv/share");
    host.export("/srv/My Share");
    let e = host.export("/e");
    e.squash(Squash::None);
    for dir in [
        "sub",
        "home",
        "tmp",
        "dir",
        "-x",
        "old",
        "Backup Files",
        "ssh",
    ] {
        e.dir(&format!("/{dir}"), Meta::dir(0o755));
    }
    for file in [
        "big.log",
        "-r",
        "Q3 Passwords.xlsx",
        "id_rsa",
        "old.txt",
        "tool",
        "f",
        "a",
        "a b",
        ".env",
    ] {
        e.file(&format!("/{file}"), b"x\n", Meta::file(0o644));
    }
    if !example.starts_with("put ") {
        e.file("/notes.txt", b"x\n", Meta::file(0o644));
    }
    e.symlink("/current", b"sub", Meta::file(0o777));
    fake.register_handle(HOST, "/e", &[0x01, 0, 0x07, 0, 0xaa, 0xbb], b"/sub");
    fake
}

#[tokio::test]
async fn every_example_in_the_help_works() {
    let mut s = session(&FakeServer::new(), 0);
    let list = run(&mut s, "help").await.unwrap();
    let resolver = Arc::new(FakeResolver::new().with("nas.example", &[HOST.parse().unwrap()]));
    for name in crate::shell::command_names() {
        let listed = |l: &str| l.starts_with("  ") && l.split_whitespace().next() == Some(name);
        assert!(list.lines().any(listed), "{name} is not in the help");
        let help = run(&mut s, &format!("help {name}")).await.unwrap();
        let (_, examples) = help.split_once("\nExamples:\n").unwrap();
        for example in examples.lines().map(str::trim) {
            // Without a directory it reads HOME, which is not the test's.
            if example == "lcd" {
                parse_line(example).unwrap();
                continue;
            }
            let work = tempfile::tempdir().unwrap();
            std::fs::write(work.path().join("notes.txt"), b"n").unwrap();
            let mut cfg = config(0);
            cfg.output.db_path = work.path().join("n.db");
            let mut s = session_resolving(&example_server(example), cfg, resolver.clone());
            s.set_local_dir(work.path().to_owned());
            run(&mut s, "open 10.0.0.1").await.unwrap();
            run(&mut s, "mount /e").await.unwrap();
            let (_, err, r) = exec(&mut s, example).await;
            r.unwrap_or_else(|e| panic!("{example}: {e}"));
            assert_eq!(err, "", "{example}");
            s.shutdown(crate::store::ScanOutcome::Completed)
                .await
                .unwrap();
        }
    }
}

#[test]
fn arguments_reach_the_command_and_mistakes_show_the_usage() {
    let own = |s: &str| Some(s.to_owned());
    let ls = |path, long, human| Command::Ls { path, long, human };
    let cat = |path: &str, raw, max| Command::Cat {
        path: path.into(),
        raw,
        max,
    };
    let get = |remote: &str, local, force| Command::Get {
        remote: remote.into(),
        local,
        force,
    };
    let put = |local: &str, remote, force| Command::Put {
        local: local.into(),
        remote,
        force,
    };
    let mv = |force| Command::Mv {
        from: "a".into(),
        to: "b".into(),
        force,
    };
    let chmod = |mode| Command::Chmod {
        mode,
        path: "f".into(),
    };
    let chown = |uid, gid| Command::Chown {
        uid,
        gid,
        path: "f".into(),
    };
    let node = |kind, spec| Command::Mknod {
        name: "n".into(),
        kind,
        spec,
    };
    let squash = |path, no_write| Command::SquashTest { path, no_write };
    let version = |set| Command::Version { set };
    let auto = |on| Command::UidAuto { on };
    let no_limits = WalkOverrides::default();
    let good = [
        ("open h", Command::Open { host: "h".into() }),
        ("host h", Command::Open { host: "h".into() }),
        (
            "mount '/My Share'",
            Command::Mount {
                export: "/My Share".into(),
            },
        ),
        ("umount", Command::Umount),
        ("exports", Command::Exports),
        ("df", Command::Df { path: None }),
        ("df a", Command::Df { path: own("a") }),
        ("status", Command::Status),
        ("version", version(None)),
        ("version auto", version(Some(NfsVersionPref::Auto))),
        ("version 3", version(Some(NfsVersionPref::V3))),
        ("version 4", version(Some(NfsVersionPref::V4))),
        ("uid 4294967295", Command::Uid { uid: u32::MAX }),
        ("uid auto", auto(None)),
        ("uid auto on", auto(Some(true))),
        ("uid auto off", auto(Some(false))),
        ("gid 7", Command::Gid { gid: 7 }),
        ("whoami", Command::Whoami),
        ("harvest", Command::Harvest { path: None }),
        ("harvest h", Command::Harvest { path: own("h") }),
        ("squash-test", squash(None, false)),
        ("squash -n tmp", squash(own("tmp"), true)),
        ("squash-test --no-write", squash(None, true)),
        ("pwd", Command::Pwd),
        ("cd", Command::Cd { path: None }),
        ("cd ..", Command::Cd { path: own("..") }),
        ("dir", ls(None, false, false)),
        ("ls -la", ls(None, true, false)),
        ("ls d -h --long --all", ls(own("d"), true, true)),
        ("ls -- -l", ls(own("-l"), false, false)),
        ("ls '-l'", ls(own("-l"), false, false)),
        (r"ls \-l", ls(own("-l"), false, false)),
        ("ls -", ls(own("-"), false, false)),
        ("stat f", Command::Stat { path: "f".into() }),
        ("readlink l", Command::Readlink { path: "l".into() }),
        ("handle", Command::Handle { arg: None }),
        ("handle ab", Command::Handle { arg: own("ab") }),
        ("lcd", Command::Lcd { dir: None }),
        ("lcd /tmp", Command::Lcd { dir: own("/tmp") }),
        ("lpwd", Command::Lpwd),
        (r#"cat "-r""#, cat("-r", false, None)),
        ("cat -r -m 4k -- -r", cat("-r", true, Some(4096))),
        ("cat -m2M --max=1G f", cat("f", false, Some(1 << 30))),
        ("cat -rm0 f", cat("f", true, Some(0))),
        ("get r", get("r", None, false)),
        ("get -f r l", get("r", own("l"), true)),
        ("put l", put("l", None, false)),
        ("put l r --force", put("l", own("r"), true)),
        ("put '~x' '~y'", put("./~x", own("~y"), false)),
        ("put '~/x'", put("~/x", None, false)),
        ("put '~'", put("~", None, false)),
        ("put ~x", put("~x", None, false)),
        ("get '~x' '~y'", get("~x", own("./~y"), false)),
        ("lcd '~x/'", Command::Lcd { dir: own("./~x/") }),
        ("rm 'a;b'", Command::Rm { path: "a;b".into() }),
        ("mkdir d", Command::Mkdir { path: "d".into() }),
        ("rmdir d", Command::Rmdir { path: "d".into() }),
        ("chmod 0 f", chmod(0)),
        ("chmod 644 f", chmod(0o644)),
        ("chmod 04755 f", chmod(0o4755)),
        ("chmod 7777 f", chmod(0o7777)),
        ("chown 5 f", chown(Some(5), None)),
        ("chown 5: f", chown(Some(5), None)),
        ("chown :6 f", chown(None, Some(6))),
        ("chown 5:6 f", chown(Some(5), Some(6))),
        ("rename a b", mv(false)),
        ("mv -f a b", mv(true)),
        (
            "ln t l",
            Command::Ln {
                target: "t".into(),
                link: "l".into(),
            },
        ),
        (
            "symlink t l",
            Command::Symlink {
                target: "t".into(),
                link: "l".into(),
            },
        ),
        ("mknod n b 8 1", node(NodeKind::Block, Some((8, 1)))),
        ("mknod n c 1 3", node(NodeKind::Char, Some((1, 3)))),
        ("mknod n p", node(NodeKind::Fifo, None)),
        ("mknod n s", node(NodeKind::Socket, None)),
        (
            "scan -rv --max-depth 0 --max-files=10 h",
            Command::Scan {
                path: own("h"),
                record: true,
                verbose: true,
                limits: WalkOverrides {
                    max_depth: Some(0),
                    max_files: NonZeroU64::new(10),
                },
            },
        ),
        (
            r"find -p -tl \.env$ 'a b'",
            Command::Find {
                pattern: r"\.env$".into(),
                path: own("a b"),
                full_path: true,
                kind: Some(EntryKind::Link),
                limits: no_limits,
            },
        ),
        (
            "find x --type d",
            Command::Find {
                pattern: "x".into(),
                path: None,
                full_path: false,
                kind: Some(EntryKind::Dir),
                limits: no_limits,
            },
        ),
        ("snaffle f", Command::Snaffle { path: "f".into() }),
        ("?", Command::Help { topic: None }),
        ("help get", Command::Help { topic: own("get") }),
        ("quit", Command::Quit),
        ("exit", Command::Quit),
        ("bye", Command::Quit),
    ];
    for (line, want) in good {
        let got = parse_line(line).unwrap_or_else(|e| panic!("{line}: {e}"));
        assert_eq!(got, want, "{line}");
    }

    for (line, want) in [
        ("open", "missing <host>"),
        ("uid", "missing <n|auto>"),
        ("chmod 644", "missing <path>"),
        ("mv a", "missing <new>"),
        ("umount x", "too many arguments"),
        ("ls a b", "too many arguments"),
        ("uid 5 on", "too many arguments"),
        ("ls -x", "unknown flag -x for ls"),
        ("rm -rf x", "unknown flag -r for rm"),
        ("ls --bogus", "unknown flag --bogus for ls"),
        ("ls --long=yes", "--long takes no value"),
        ("cat -m", "-m needs a value"),
        ("scan --max-depth", "--max-depth needs a value"),
        ("scan --max-files 0", "--max-files must be at least 1"),
        ("scan --max-depth x", "--max-depth must be a number, got x"),
        (
            "cat -m x f",
            "size must be a number such as 4096, 4k or 2M, got x",
        ),
        ("cat -m 99999999999G f", "size 99999999999G is too large"),
        ("version 2", "version must be auto, 3 or 4, got 2"),
        ("uid auto maybe", "expected on or off, got maybe"),
        ("uid +5", "uid must be a plain number, got +5"),
        ("gid 4294967296", "gid must be a number, got 4294967296"),
        ("chown : f", "owner needs a uid, a gid or both"),
        ("chown root f", "uid must be a number, got root"),
        ("chown 1:x f", "gid must be a number, got x"),
        ("mknod n b 8", "b and c need <maj> <min>"),
        ("mknod n p 1 2", "p and s take no device numbers"),
        ("mknod n x", "type must be b, c, p or s, got x"),
        ("find -t x y", "-t must be f, d or l, got x"),
    ] {
        let word = line.split(' ').next().unwrap();
        let usage = spec::lookup(word).unwrap().usage;
        assert_eq!(
            parse_line(line).expect_err(line).to_string(),
            format!("{want}; usage: {usage}")
        );
    }
    for (line, topic) in [
        ("get --help", "get"),
        ("rm x --help", "rm"),
        ("dir --help", "ls"),
        ("mv -h", "mv"),
    ] {
        let topic = Some(topic.to_owned());
        assert_eq!(parse_line(line).unwrap(), Command::Help { topic }, "{line}");
    }
    assert_eq!(parse_line("ls -h").unwrap(), ls(None, false, true));
    let named = Command::Rm {
        path: "--help".into(),
    };
    assert_eq!(parse_line("rm -- --help").unwrap(), named);
    for mode in ["10000", "+644", "888", "0x1f", "77777777", "u+s", "''"] {
        let e = parse_line(&format!("chmod {mode} f")).expect_err(mode);
        assert!(e.to_string().starts_with("mode must be 1-4 octal"), "{e}");
    }
    let e = parse_line("\"rm\\x1b\" x").unwrap_err();
    assert_eq!(e.to_string(), r"unknown command: rm\x1b (try help)");
    let e = parse_line("find '['").unwrap_err();
    assert!(e.to_string().starts_with("invalid regex: "), "{e}");
    let e = parse_line("help frob").unwrap_err();
    assert_eq!(
        e.to_string(),
        "no such command: frob; usage: help [command]"
    );
}
