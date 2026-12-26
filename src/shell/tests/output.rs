use crate::core::display::is_unsafe_char;
use crate::nfs::NodeKind;
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::shell::cmd::dispatch;
use crate::shell::format::local_time;
use crate::shell::out::Out;
use crate::shell::repl::prompt;
use crate::shell::testing::{
    DOTENV, HOST, config, cx, dialogue, exec, mounted, mounted_with, parse_line, run, say, session,
};

const MTIME: u64 = 1_700_000_000;
/// Raw names in byte order, and how each is shown.
const HOSTILE: [(&[u8], &str); 8] = [
    (b"\x1b]52;c;aGk=\x07osc", r"\x1b]52;c;aGk=\x07osc"),
    (
        b"a\r\n-rw-r--r-- 0 0 forged",
        r"a\x0d\x0a-rw-r--r-- 0 0 forged",
    ),
    (br"lit\x1b", r"lit\\x1b"),
    (b"raw\x9b\xff", r"raw\x9b\xff"),
    (b"\xc2\x9b31m", r"\u{9b}31m"),
    (b"\xe2\x80\xaegpj.exe", r"\u{202e}gpj.exe"),
    (b"\xe6\x97\xa5\xe6\x9c\xac", "\u{65e5}\u{672c}"),
    (b"\xf3\xa0\x81\x81tag", r"\u{e0041}tag"),
];

#[tokio::test]
async fn nothing_a_server_names_reaches_the_terminal_raw() {
    let fake = FakeServer::new();
    let export = "/srv/\u{1b}]0;x\u{7}\u{202e}y";
    fake.host(HOST)
        .export(export)
        .allowed_hosts(&["a\nb\u{1b}[31m", "c\u{9b}"]);
    let e = fake.host(HOST).export("/e");
    for (name, _) in HOSTILE {
        e.raw_file("/h", name, DOTENV, Meta::file(0o640).owner(1000, 7));
    }
    let old = Meta {
        mtime: u64::MAX,
        ..Meta::file(0)
    };
    e.dir("/t/dir", Meta::dir(0o1777))
        .file(
            "/t/file",
            &[0; 3 << 10],
            Meta::file(0o4755).owner(12, 123_456),
        )
        .file("/t/old", b"", old)
        .special("/t/pipe", NodeKind::Fifo, Meta::file(0o644))
        .symlink("/t/to", b"/x\x1b[2J\n\xff", Meta::file(0o777))
        .dir("/d\u{1b}[2J", Meta::dir(0o700).owner(5, 5));
    let mut s = mounted(&fake, 1000).await;

    let shown = |line: &dyn Fn(&str) -> String| -> String {
        let lines: Vec<String> = HOSTILE.iter().map(|(_, n)| line(n)).collect();
        lines.join("\n")
    };
    let time = local_time(MTIME);
    let size = DOTENV.len();
    let long = shown(&|n| format!("-rw-r-----   1000      7 {size:>10} {time} {n}"));
    let types = format!(
        "drwxrwxrwt      0      0       4096 {time} dir\n\
         -rwsr-xr-x     12 123456       3072 {time} file\n\
         ----------      0      0          0 ????-??-?? ??:?? old\n\
         prw-r--r--      0      0          0 {time} pipe\n\
         lrwxrwxrwx      0      0          8 {time} to -> /x\\x1b[2J\\x0a\\xff"
    );
    dialogue(
        &mut s,
        &[
            ("ls h", &shown(&|n| (*n).to_owned())),
            ("ls -la h", &long),
            ("ls -l t", &types),
            ("readlink t/to", r"/x\x1b[2J\x0a\xff"),
            (
                "exports",
                r"/srv/\x1b]0;x\x07\u{202e}y  [a\x0ab\x1b[31m, c\u{9b}]
/e",
            ),
            (
                "cat \"h/x\\n\\x1b[2J\"",
                r"error: lookup /h/x\x0a\x1b[2J: not found",
            ),
            (
                "mkdir \"\\x1b[2J\"",
                r"error: mkdir /\x1b[2J: permission denied",
            ),
        ],
    )
    .await;
    let human = say(&mut s, "ls -lh t").await;
    assert!(human.contains("    3.0 KiB "), "{human}");

    for line in [
        "find . h",
        "scan -v",
        "stat t/to",
        "status",
        "cd \"\\x1b\"",
        "open \"a\\x1b\"",
        "lcd \"\\x1b\\n\"",
        "get \"h/\\x1b\"",
    ] {
        let (out, err, r) = exec(&mut s, line).await;
        let error = Out::buffer();
        if let Err(e) = r {
            error.error(&e.to_string());
        }
        let all = out + &err + &error.take().1;
        for l in all.lines() {
            assert!(!l.contains(is_unsafe_char), "{line}: {l:?}");
        }
        for (_, name) in HOSTILE {
            let listed = all.lines().filter(|l| l.contains(&format!("/h/{name}")));
            match line {
                "find . h" => assert_eq!(listed.count(), 1, "{name}: {all}"),
                "scan -v" => {}
                _ => assert_eq!(listed.count(), 0, "{line}"),
            }
        }
    }

    let fake = FakeServer::new();
    let long = "/very/long/export/path/that/keeps/going/and/going";
    fake.host(HOST)
        .export(long)
        .dir("/d\u{1b}]0;x\u{7}", Meta::dir(0o755));
    let mut s = session(&fake, 0);
    run(&mut s, "open 10.0.0.1").await.unwrap();
    run(&mut s, &format!("mount {long}")).await.unwrap();
    run(&mut s, "cd \"d\\x1b]0;x\\x07\"").await.unwrap();
    let p = prompt(&s);
    assert_eq!(p.chars().count(), 60);
    assert!(p.starts_with('\u{2026}'), "{p}");
    assert!(p.ends_with("/going /d\\x1b]0;x\\x07> "), "{p}");
}

#[tokio::test]
async fn cat_prints_text_safely_and_stops_at_its_limit() {
    let text = "a\\b\tc\r\nd\re\u{202e}\u{e9}\u{20ac}\u{1b}]0;x\u{7}\u{1f600}\n".as_bytes();
    let mut broken = text.to_vec();
    broken.extend(b"x\xff\xe2\x82");
    let safe = "a\\b\tc\r\nd\\x0de\\u{202e}\u{e9}\u{20ac}\\x1b]0;x\\x07\u{1f600}\n";
    let fake = FakeServer::new();
    fake.host(HOST)
        .export("/e")
        .squash(Squash::None)
        .file("/broken", &broken, Meta::file(0o644))
        .file("/cr", b"end\r", Meta::file(0o644))
        .file("/empty", b"", Meta::file(0o644))
        .file("/bin", b"\x7fELF\0\x01", Meta::file(0o644))
        .file("/z", &[b'z'; 100], Meta::file(0o644));
    // Every way a character can be split between two reads.
    for chunk in 1..=7 {
        let mut c = config(0);
        c.scanner.read_chunk_size = chunk;
        let mut s = mounted_with(&fake, c).await;
        for (file, want) in [
            ("broken", format!("{safe}x\\xff\\xe2\\x82\n")),
            ("cr", "end\\x0d\n".into()),
            ("empty", String::new()),
        ] {
            let (out, err, r) = exec(&mut s, &format!("cat {file}")).await;
            r.unwrap();
            assert_eq!((out, err), (want, String::new()), "{file} by {chunk}");
        }
        let cx = cx();
        let raw = parse_line("cat -r broken").unwrap();
        dispatch(&mut s, raw, &cx).await.unwrap();
        assert_eq!(cx.out.take().2, broken, "raw by {chunk}");
    }
    let mut c = config(0);
    c.shell.cat_max_bytes = 5;
    let mut s = mounted_with(&fake, c).await;
    let all = "z".repeat(100);
    dialogue(
        &mut s,
        &[
            (
                "cat z",
                "zzzzz\n\u{2026} truncated at 5 of 100 bytes (cat -m 0 for all)",
            ),
            (
                "cat -m 3 z",
                "zzz\n\u{2026} truncated at 3 of 100 bytes (cat -m 0 for all)",
            ),
            ("cat -m 100 z", &all),
            ("cat -m 0 z", &all),
            (
                "cat bin",
                "binary file (6 bytes) \u{2014} use get or cat -r",
            ),
            ("cat .", "error: /: not a regular file"),
        ],
    )
    .await;
    fake.fault(Fault::on(FaultOp::Read).action(FaultAction::EofNever));
    let (out, err, r) = exec(&mut s, "cat -r -m 300 z").await;
    r.unwrap();
    assert_eq!(out.len(), 300, "endless data");
    assert!(err.contains("truncated at 300 of 100 bytes"), "{err}");
}
