use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use tokio::fs::File;

use super::get_with;
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::nfs::{NfsError, NodeKind, Rejection};
use crate::shell::error::ShellError;
use crate::shell::exec::Exec;
use crate::shell::local::{self, LocalSink};
use crate::shell::out::Out;
use crate::shell::session::Session;
use crate::shell::testing::{
    HOST, changes, config, cx, exec, interrupted, mounted_with, ops, say, until,
};
use crate::store::ScanOutcome;

const CHUNK: usize = 64 << 10;

/// The file a transfer made and its text, or why there is none.
type Outcome<'a> = Result<(&'a str, &'a str), &'a str>;

fn local_dir() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().canonicalize().unwrap();
    (tmp, path)
}

/// Everything below `dir` by relative path: files with their mode and text, links with their
/// target.
fn snapshot(dir: &Path) -> BTreeMap<String, String> {
    fn add(dir: &Path, below: &str, all: &mut BTreeMap<String, String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let name = format!("{below}{}", e.file_name().to_str().unwrap());
            let meta = e.path().symlink_metadata().unwrap();
            let is = if meta.is_dir() {
                add(&e.path(), &format!("{name}/"), all);
                "dir".to_owned()
            } else if meta.is_symlink() {
                format!("-> {}", e.path().read_link().unwrap().display())
            } else {
                let text = std::fs::read(e.path()).unwrap();
                let mode = meta.permissions().mode() & 0o777;
                format!("{mode:o} {}", String::from_utf8_lossy(&text))
            };
            all.insert(name, is);
        }
    }
    let mut all = BTreeMap::new();
    add(dir, "", &mut all);
    all
}

#[tokio::test]
async fn a_download_is_private_and_replaces_nothing_unless_forced() {
    let long = "n".repeat(250);
    let fake = FakeServer::new();
    fake.host(HOST)
        .export("/e")
        .squash(Squash::None)
        .file("/f", b"remote\n", Meta::file(0o666))
        .file("/empty", b"", Meta::file(0o666))
        .file("/d/deep", b"deep", Meta::file(0o644))
        .file("/a\nb\u{1b}[2J", b"odd", Meta::file(0o644))
        .file(&format!("/{long}"), b"long", Meta::file(0o644))
        .symlink("/rel", b"d/deep", Meta::file(0o777))
        .symlink("/out", b"/etc/passwd", Meta::file(0o777))
        .symlink("/up", b"../../../f", Meta::file(0o777))
        .special("/pipe", NodeKind::Fifo, Meta::file(0o644));
    let mut c = config(0);
    c.scanner.read_chunk_size = 3;
    c.nfs.max_connections_per_host = 1;
    let mut s = mounted_with(&fake, c).await;

    let forced_long = format!("get -f {long}");
    let work_long = format!("work/{long}");
    // What is written where, or why not. `$` stands for the local directory.
    let cases: &[(&str, Outcome)] = &[
        ("get f", Ok(("work/f", "remote\n"))),
        ("get empty", Ok(("work/empty", ""))),
        ("get /f dir", Ok(("work/dir/f", "remote\n"))),
        ("get f dir/", Ok(("work/dir/f", "remote\n"))),
        ("get f dirlink", Ok(("work/dir/f", "remote\n"))),
        ("get f copy", Ok(("work/copy", "remote\n"))),
        ("get f ../beside", Ok(("beside", "remote\n"))),
        ("get rel", Ok(("work/rel", "deep"))),
        ("get up", Ok(("work/up", "remote\n"))),
        ("get ../../f", Ok(("work/f", "remote\n"))),
        ("get d/../f", Ok(("work/f", "remote\n"))),
        ("get \"a\\nb\\x1b[2J\"", Ok(("work/a\nb\u{1b}[2J", "odd"))),
        ("get -f f old", Ok(("work/old", "remote\n"))),
        ("get -f f link", Ok(("work/link", "remote\n"))),
        ("get -f f new", Ok(("work/new", "remote\n"))),
        (&forced_long, Ok((&work_long, "long"))),
        ("get f old", Err("$/old: file exists (use get -f)")),
        ("get f link", Err("$/link: file exists (use get -f)")),
        (
            "get f dangling",
            Err("$/dangling: file exists (use get -f)"),
        ),
        (
            "get -f f clash",
            Err("$/clash/f: Is a directory (os error 21)"),
        ),
        (
            "get f nodir/",
            Err("$/nodir/f: No such file or directory (os error 2)"),
        ),
        (
            "get f ~nobody",
            Err(
                "~nobody: ~user is not supported; use ~ or a full path, or ./~nobody for a file \
                 of that name",
            ),
        ),
        (
            "get out",
            Err("/out: symbolic link points outside the export (/etc/passwd)"),
        ),
        ("get .", Err("/: not a regular file")),
        ("get d/..", Err("/: not a regular file")),
        ("get pipe", Err("/pipe: not a regular file")),
        ("get gone", Err("lookup /gone: not found")),
    ];
    for (line, want) in cases {
        let (_tmp, top) = local_dir();
        let work = top.join("work");
        std::fs::create_dir_all(work.join("dir")).unwrap();
        std::fs::create_dir_all(work.join("clash/f")).unwrap();
        for (file, text) in [("victim", "victim"), ("work/old", "mine, and longer")] {
            std::fs::write(top.join(file), text).unwrap();
        }
        symlink("../victim", work.join("link")).unwrap();
        symlink("../nowhere", work.join("dangling")).unwrap();
        symlink("dir", work.join("dirlink")).unwrap();
        s.set_local_dir(work.clone());
        let mut expected = snapshot(&top);
        let said = say(&mut s, line).await;
        match want {
            Ok((path, text)) => {
                expected.insert((*path).into(), format!("600 {text}"));
                let to = format!("wrote {} bytes to ", text.len());
                assert!(said.starts_with(&to), "{line}: {said}");
                assert_eq!(said.lines().count(), 1, "{line}: {said}");
            }
            Err(e) => {
                let e = e.replace('$', work.to_str().unwrap());
                assert_eq!(said, format!("error: {e}"), "{line}");
            }
        }
        assert_eq!(snapshot(&top), expected, "{line}");
    }

    let home = std::env::var_os("HOME").filter(|h| !h.is_empty());
    let below = local::resolve(Path::new("/x"), "~//a/b").ok();
    assert_eq!(below, home.map(|h| Path::new(&h).join("a/b")));
}

/// A download's local file that fails at one step.
struct Failing(File, &'static str);

impl Failing {
    fn at(&self, step: &str) -> io::Result<()> {
        if self.1 == step {
            return Err(io::Error::other(format!("{step} failed")));
        }
        Ok(())
    }
}

impl LocalSink for Failing {
    async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.at("write")?;
        LocalSink::write_all(&mut self.0, data).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.at("flush")?;
        LocalSink::flush(&mut self.0).await
    }

    async fn sync_all(&mut self) -> io::Result<()> {
        self.at("sync")?;
        LocalSink::sync_all(&mut self.0).await
    }
}

enum Broken {
    /// From the second READ on.
    Server(FaultAction),
    Local(&'static str),
    Interrupts(usize),
}

#[tokio::test]
async fn a_download_that_fails_leaves_the_local_directory_as_it_was() {
    let body = "0123456789abcdef".repeat(CHUNK / 4);
    let fake = FakeServer::new();
    fake.host(HOST)
        .export("/e")
        .file("/big", body.as_bytes(), Meta::file(0o644));
    let mut c = config(0);
    c.scanner.read_chunk_size = CHUNK as u32;
    let mut s = mounted_with(&fake, c).await;
    let lost = "read /big: connection lost: connection dropped by the fake server";
    let endless = "protocol error: server kept sending data past the reported size";
    let empty = "protocol error: server returned no data before EOF at offset 65536";
    let cases = [
        (Broken::Server(FaultAction::EofNever), endless),
        (Broken::Server(FaultAction::EmptyRead), empty),
        (
            Broken::Server(FaultAction::Error(NfsError::StaleHandle)),
            "read /big: stale file handle",
        ),
        (Broken::Server(FaultAction::DropConnection), lost),
        (Broken::Local("write"), "$/big: write failed"),
        (Broken::Local("flush"), "$/big: flush failed"),
        (Broken::Local("sync"), "$/big: sync failed"),
        (Broken::Interrupts(1), "interrupted"),
        (Broken::Interrupts(2), "aborted"),
    ];
    for (broken, want) in &cases {
        for force in [false, true] {
            let case = format!("{want}, force {force}");
            let (_tmp, dir) = local_dir();
            s.set_local_dir(dir.clone());
            std::fs::write(dir.join("other"), "other").unwrap();
            if force {
                std::fs::write(dir.join("big"), "mine").unwrap();
            }
            let before = snapshot(&dir);
            let second = |a: &FaultAction| Fault::on(FaultOp::Read).skip(1).action(a.clone());
            let line = if force { "get -f big" } else { "get big" };
            let (out, error) = match broken {
                Broken::Server(action) => {
                    fake.fault(second(action));
                    let (out, _, r) = exec(&mut s, line).await;
                    (out, r.unwrap_err().to_string())
                }
                Broken::Local(step) => {
                    let cx = cx();
                    let sink = |f| Failing(f, step);
                    let r = get_with(&mut s, &cx, ("big", None), force, sink).await;
                    (cx.out.take().0, r.unwrap_err().to_string())
                }
                Broken::Interrupts(n) => {
                    fake.fault(second(&FaultAction::Hang));
                    let (out, reads) = (Out::buffer(), ops(&fake, FaultOp::Read));
                    let ready = || ops(&fake, FaultOp::Read) == reads + 2;
                    let error = match interrupted(&mut s, line, &out, *n, ready).await {
                        Exec::Done(r) => r.unwrap_err().to_string(),
                        Exec::Aborted => "aborted".into(),
                    };
                    (out.take().0, error)
                }
            };
            assert_eq!(error, want.replace('$', dir.to_str().unwrap()), "{case}");
            assert_eq!(out, "", "{case}: claims success");
            assert_eq!(snapshot(&dir), before, "{case}");

            fake.clear_faults();
            let (_, err, r) = exec(&mut s, "get -f big").await;
            r.unwrap();
            assert_eq!(err, "", "{case}");
            assert!(std::fs::read(dir.join("big")).unwrap() == body.as_bytes());
        }
    }

    // The server ends the data early, and the size it reports afterwards decides.
    let ends_early = || {
        Fault::on(FaultOp::Read)
            .skip(1)
            .action(FaultAction::ZeroEofWithSize)
    };
    let part = &body[..CHUNK];
    for (line, unknown) in [
        ("get big", false),
        ("get big", true),
        ("get -f big", false),
        ("get -f big", true),
    ] {
        let case = format!("{line}, size unknown {unknown}");
        let (_tmp, dir) = local_dir();
        s.set_local_dir(dir.clone());
        let mut want = BTreeMap::new();
        let end = if line == "get big" {
            want.insert("big".to_owned(), format!("600 {part}"));
            "the part is kept"
        } else {
            std::fs::write(dir.join("big"), "mine").unwrap();
            want = snapshot(&dir);
            "nothing was replaced (get without -f keeps the part)"
        };
        fake.fault(ends_early());
        if unknown {
            let gone = FaultAction::Error(NfsError::StaleHandle);
            fake.fault(Fault::on(FaultOp::Getattr).action(gone));
        }
        let e = format!(
            "error: {}/big: cut off after 65536 of 262144 bytes; {end}",
            dir.display()
        );
        assert_eq!(say(&mut s, line).await, e, "{case}");
        assert!(snapshot(&dir) == want, "{case}");
        fake.clear_faults();
    }

    let (_tmp, dir) = local_dir();
    s.set_local_dir(dir.clone());
    fake.fault(ends_early());
    fake.fault(Fault::on(FaultOp::Getattr).action(FaultAction::Hang));
    let asked = ops(&fake, FaultOp::Getattr);
    let ready = || ops(&fake, FaultOp::Getattr) > asked;
    let end = interrupted(&mut s, "get big", &Out::buffer(), 1, ready).await;
    assert!(matches!(end, Exec::Done(Err(ShellError::Cancelled))));
    assert_eq!(snapshot(&dir), BTreeMap::new());
    fake.release_hangs();
    fake.clear_faults();

    // The file itself shrank after the first READ: all there is was read.
    for force in [false, true] {
        let (_tmp, dir) = local_dir();
        s.set_local_dir(dir.clone());
        let big = |data: &str| {
            let e = fake.host(HOST).export("/e");
            e.file("/big", data.as_bytes(), Meta::file(0o644));
        };
        big(&body);
        let sink = |f| {
            big(part);
            f
        };
        let cx = cx();
        get_with(&mut s, &cx, ("big", None), force, sink)
            .await
            .unwrap();
        let (out, err, _) = cx.out.take();
        let to = dir.join("big");
        assert_eq!(out, format!("wrote 65536 bytes to {}\n", to.display()));
        let short =
            "warning: short file: got 65536 of 262144 bytes (file changed during transfer?)\n";
        assert_eq!(err, short, "force {force}");
        assert!(std::fs::read(to).unwrap() == part.as_bytes());
    }
}

fn uploads() -> (FakeServer, tempfile::TempDir, PathBuf, Vec<u8>) {
    let fake = FakeServer::new();
    fake.host(HOST)
        .export("/e")
        .squash(Squash::None)
        .dir("/a", Meta::dir(0o755))
        .file("/r", &[b'R'; 100], Meta::file(0o644))
        .symlink("/dirlink", b"a", Meta::file(0o777))
        .symlink("/filelink", b"r", Meta::file(0o777))
        .symlink("/dangling", b"nowhere", Meta::file(0o777))
        .symlink("/out", b"/etc", Meta::file(0o777))
        .special("/pipe", NodeKind::Fifo, Meta::file(0o644));
    let (tmp, dir) = local_dir();
    let big: Vec<u8> = (0..5_u32 << 19).map(|i| (i % 251) as u8).collect();
    std::fs::write(dir.join("up"), "0123456789").unwrap();
    std::fs::write(dir.join("it's"), "quoted").unwrap();
    std::fs::write(dir.join("~x"), "tilde").unwrap();
    std::fs::write(dir.join("empty"), "").unwrap();
    std::fs::write(dir.join("big"), &big).unwrap();
    std::fs::create_dir(dir.join("dir")).unwrap();
    symlink("up", dir.join("link")).unwrap();
    let fifo = CString::new(dir.join("fifo").as_os_str().as_bytes()).unwrap();
    // SAFETY: `fifo` is a valid NUL-terminated path for the duration of the call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    (fake, tmp, dir, big)
}

async fn uploader(fake: &FakeServer, dir: &Path) -> Session {
    // A transfer that needed a second connection would wait for ever.
    let mut c = config(0);
    c.nfs.max_connections_per_host = 1;
    let mut s = mounted_with(fake, c).await;
    s.set_local_dir(dir.to_owned());
    s
}

#[tokio::test]
async fn an_upload_arrives_whole_and_replaces_nothing_unless_forced() {
    // The remote file and its text, or why there is none. `$` stands for the local directory.
    let cases: &[(&str, Outcome)] = &[
        ("put up", Ok(("/up", "0123456789"))),
        ("put empty", Ok(("/empty", ""))),
        ("put \"it's\"", Ok(("/it's", "quoted"))),
        ("put '~x'", Ok(("/~x", "tilde"))),
        ("put link", Ok(("/link", "0123456789"))),
        ("put dir/../up", Ok(("/up", "0123456789"))),
        ("put up new", Ok(("/new", "0123456789"))),
        ("put up a", Ok(("/a/up", "0123456789"))),
        ("put up a/", Ok(("/a/up", "0123456789"))),
        ("put up .", Ok(("/up", "0123456789"))),
        ("put up a/..", Ok(("/up", "0123456789"))),
        ("put up a/new", Ok(("/a/new", "0123456789"))),
        ("put up dirlink", Ok(("/a/up", "0123456789"))),
        ("put -f up r", Ok(("/r", "0123456789"))),
        ("put -f empty r", Ok(("/r", ""))),
        ("put -f up a", Ok(("/a/up", "0123456789"))),
        ("put -f up new", Ok(("/new", "0123456789"))),
        ("put up r", Err("/r: remote file exists (use put -f)")),
        (
            "put up filelink",
            Err("/filelink: remote file exists (use put -f)"),
        ),
        (
            "put up dangling",
            Err("/dangling: remote file exists (use put -f)"),
        ),
        ("put -f up filelink", Err("/filelink: not a regular file")),
        ("put -f up pipe", Err("/pipe: not a regular file")),
        (
            "put up out",
            Err("/out: symbolic link points outside the export (/etc)"),
        ),
        ("put up gone/x", Err("lookup /gone: not found")),
        ("put up r/", Err("/r: not a directory")),
        ("put ''", Err("empty local path")),
        ("put fifo", Err("$/fifo: not a regular file")),
        ("put dir", Err("$/dir: not a regular file")),
        (
            "put gone",
            Err("$/gone: No such file or directory (os error 2)"),
        ),
    ];
    for (line, want) in cases {
        let (fake, _tmp, dir, _) = uploads();
        let mut s = uploader(&fake, &dir).await;
        let said = say(&mut s, line).await;
        let changed: Vec<_> = changes(&fake).into_iter().filter(|c| c.3).collect();
        match want {
            Ok((path, text)) => {
                assert_eq!(said, format!("wrote {} bytes to {path}", text.len()));
                let got = fake.contents(HOST, "/e", path.as_bytes()).unwrap();
                assert_eq!(String::from_utf8(got).unwrap(), *text, "{line}");
                assert!(changed.iter().all(|c| c.1 == *path), "{line}: {changed:?}");
            }
            Err(e) => {
                let e = e.replace('$', dir.to_str().unwrap());
                assert_eq!(said, format!("error: {e}"), "{line}");
                assert_eq!(changed, [], "{line}");
            }
        }
    }

    let (fake, _tmp, dir, big) = uploads();
    let mut s = uploader(&fake, &dir).await;
    assert_eq!(say(&mut s, "put big").await, "wrote 2621440 bytes to /big");
    assert!(fake.contents(HOST, "/e", b"/big").unwrap() == big);
    fake.fault(Fault::on(FaultOp::Write).action(FaultAction::ShortWrite));
    assert_eq!(
        say(&mut s, "put -f big r").await,
        "wrote 2621440 bytes to /r"
    );
    assert!(
        fake.contents(HOST, "/e", b"/r").unwrap() == big,
        "short writes"
    );
    let on_r = changes(&fake).into_iter().filter(|c| c.1 == "/r");
    let sent: Vec<FaultOp> = on_r.map(|c| c.0).collect();
    assert_eq!(sent[0], FaultOp::Setattr);
    assert!(!sent.contains(&FaultOp::Create), "a CREATE could truncate");

    // The file appears between the look and the create.
    fake.clear_faults();
    fake.fault(
        Fault::on(FaultOp::Lookup)
            .path("/r")
            .times(2)
            .action(FaultAction::Error(NfsError::NotFound)),
    );
    assert_eq!(say(&mut s, "put -f up r").await, "wrote 10 bytes to /r");
    assert_eq!(fake.contents(HOST, "/e", b"/r").unwrap(), b"0123456789");
}

#[tokio::test]
async fn the_database_being_recorded_to_is_not_uploaded() {
    let (fake, _tmp, dir, _) = uploads();
    fake.host(HOST).export("/e").file(
        "/app/.env",
        b"DB_PASSWORD=MyS3cur3P@ss\n",
        Meta::file(0o644),
    );
    let mut c = config(0);
    c.output.db_path = dir.join("n.db");
    let mut s = mounted_with(&fake, c).await;
    s.set_local_dir(dir.clone());
    let recorded = say(&mut s, "scan -r app").await;
    assert!(recorded.ends_with("recorded"), "{recorded}");
    symlink("n.db", dir.join("n.link")).unwrap();
    for name in ["n.db", "n.db-wal", "n.db-shm", "n.link"] {
        let before = changes(&fake).len();
        assert_eq!(
            say(&mut s, &format!("put {name} copy")).await,
            format!(
                "error: {}: this session is recording to it; exit, then upload it from a new session",
                dir.join(name).display()
            )
        );
        assert_eq!(changes(&fake).len(), before, "{name}");
    }

    s.shutdown(ScanOutcome::Completed).await.unwrap();
    let mut s = uploader(&fake, &dir).await;
    let said = say(&mut s, "put n.db").await;
    assert!(said.ends_with(" bytes to /n.db"), "{said}");
}

#[tokio::test]
async fn an_upload_that_fails_names_the_file_it_left_incomplete() {
    let error = |e| FaultAction::Error(NfsError::Rejected(e));
    let new = "warning: put interrupted: /up may be incomplete\n";
    let big = "warning: put interrupted: /big may be incomplete\n";
    let replaced = "warning: put interrupted: /r was truncated and is incomplete\n";
    let lost = "connection lost: connection dropped by the fake server (connection lost: the \
                operation may or may not have been applied)";
    // The statement, what fails, after how many of those, the error and what is named.
    let cases = [
        (
            "put up",
            FaultOp::Write,
            0,
            FaultAction::OverReportWrite,
            "protocol error: server reported more bytes written than sent",
            new,
        ),
        (
            "put -f up r",
            FaultOp::Write,
            0,
            FaultAction::ZeroWrite,
            "protocol error: server accepted 0 bytes at offset 0",
            replaced,
        ),
        (
            "put big",
            FaultOp::Write,
            1,
            error(Rejection::NoSpace),
            "put /big: no space or quota exceeded",
            big,
        ),
        (
            "put up",
            FaultOp::Write,
            0,
            FaultAction::DropConnection,
            lost,
            new,
        ),
        (
            "put up",
            FaultOp::Create,
            0,
            FaultAction::DropConnection,
            lost,
            new,
        ),
        (
            "put -f up r",
            FaultOp::Setattr,
            0,
            FaultAction::DropConnection,
            lost,
            replaced,
        ),
        (
            "put up",
            FaultOp::Create,
            0,
            error(Rejection::ReadOnly),
            "put /up: read-only filesystem",
            "",
        ),
        (
            "put -f up r",
            FaultOp::Setattr,
            0,
            FaultAction::Error(NfsError::PermissionDenied),
            "put /r: permission denied",
            "",
        ),
    ];
    for (line, op, skip, action, want, named) in cases {
        let case = format!("{line}, {op:?} {action:?}");
        let (fake, _tmp, dir, _) = uploads();
        let mut s = uploader(&fake, &dir).await;
        fake.fault(Fault::on(op).skip(skip).action(action));
        let (out, err, r) = exec(&mut s, line).await;
        let e = r.unwrap_err().to_string();
        assert!(e.ends_with(want), "{case}: {e}");
        assert_eq!((&*out, &*err), ("", named), "{case}");
        if named.is_empty() {
            assert!(!fake.exists(HOST, "/e", b"/up"), "{case}");
            let r = fake.contents(HOST, "/e", b"/r").unwrap();
            assert_eq!(r, [b'R'; 100], "{case}");
        }
    }

    for (line, op, named) in [
        ("put up", FaultOp::Create, new),
        ("put up", FaultOp::Write, new),
        ("put -f up r", FaultOp::Setattr, replaced),
        ("put -f up r", FaultOp::Write, replaced),
    ] {
        for presses in [1, 2] {
            let case = format!("{line}, {op:?} hangs, {presses} presses");
            let (fake, _tmp, dir, _) = uploads();
            let mut s = uploader(&fake, &dir).await;
            fake.fault(Fault::on(op).action(FaultAction::Hang));
            let out = Out::buffer();
            let hung = || ops(&fake, op) == 1;
            let end = interrupted(&mut s, line, &out, presses, hung).await;
            match end {
                Exec::Done(r) => {
                    assert!(matches!(r, Err(ShellError::Cancelled)), "{case}");
                    assert_eq!(presses, 1, "{case}");
                }
                Exec::Aborted => assert_eq!(presses, 2, "{case}"),
            }
            let (said, err, _) = out.take();
            assert_eq!(said, "", "{case}");
            assert!(err.ends_with(&format!("abort)\n{named}")), "{case}: {err}");
            // The only slot is free once the hung call lets the old connection close.
            fake.release_hangs();
            fake.clear_faults();
            let again = say(&mut s, "put -f up").await;
            assert_eq!(again, "wrote 10 bytes to /up", "{case}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_upload_fails_if_the_server_holds_another_size_than_was_sent() {
    let new = |data: &'static [u8]| (FaultOp::Getattr, Some(data));
    let whole = "wrote 10 bytes to /up";
    let other = |n| format!("error: /up: sent 10 bytes but the remote file has {n}; it is kept");
    // What changes while the last question, or the first WRITE, is on its way.
    for (case, line, (op, remote), want) in [
        ("same size", "put up", new(b"9876543210"), whole.to_owned()),
        ("shorter", "put up", new(b"0123"), other(4)),
        ("longer", "put up", new(b"0123456789+"), other(11)),
        (
            "the local file shrank",
            "put big",
            (FaultOp::Write, None),
            "wrote 1048576 bytes to /big\nwarning: size mismatch: sent 1048576 bytes, the \
             local file had 2621440 and the remote file has 1048576"
                .to_owned(),
        ),
    ] {
        let (fake, _tmp, dir, _) = uploads();
        let mut s = uploader(&fake, &dir).await;
        let wait = std::time::Duration::from_secs(1);
        fake.fault(Fault::on(op).times(1).action(FaultAction::Delay(wait)));
        let asked = ops(&fake, op);
        let change = async {
            until(case, || ops(&fake, op) > asked).await;
            match remote {
                Some(data) => {
                    let e = fake.host(HOST).export("/e");
                    e.file("/up", data, Meta::file(0o644));
                }
                None => {
                    let big = File::options().write(true).open(dir.join("big")).await;
                    big.unwrap().set_len(1 << 20).await.unwrap();
                }
            }
        };
        let (said, ()) = tokio::join!(say(&mut s, line), change);
        assert_eq!(said, want, "{case}");
        if let Some(data) = remote {
            assert_eq!(fake.contents(HOST, "/e", b"/up").unwrap(), data, "{case}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn cat_says_when_the_server_ended_the_data_early() {
    let early = || FaultAction::ZeroEofWithSize;
    let cut = "abcd\nwarning: cut off after 4 of 9 bytes";
    let raw = "abcdwarning: cut off after 4 of 9 bytes";
    let limited = "abc\n\u{2026} truncated at 3 of 9 bytes (cat -m 0 for all)";
    let wait = FaultAction::Delay(std::time::Duration::from_secs(1));
    // What the second READ does, and whether the size can be asked again.
    for (case, line, second, unknown, want) in [
        ("whole", "cat t", None, false, "abcdefgh"),
        ("cut off", "cat t", Some(early()), false, cut),
        ("size unknown", "cat t", Some(early()), true, cut),
        ("raw", "cat -r t", Some(early()), false, raw),
        ("own limit", "cat -m 3 t", Some(early()), false, limited),
        ("the file shrank", "cat t", Some(wait), false, "abcd"),
    ] {
        let fake = FakeServer::new();
        let e = fake.host(HOST).export("/e");
        e.file("/t", b"abcdefgh\n", Meta::file(0o644));
        let mut c = config(0);
        c.scanner.read_chunk_size = 4;
        let mut s = mounted_with(&fake, c).await;
        let shrinks = matches!(second, Some(FaultAction::Delay(_)));
        if let Some(action) = second {
            fake.fault(Fault::on(FaultOp::Read).skip(1).action(action));
        }
        if unknown {
            let gone = FaultAction::Error(NfsError::StaleHandle);
            fake.fault(Fault::on(FaultOp::Getattr).action(gone));
        }
        let change = async {
            if shrinks {
                until(case, || ops(&fake, FaultOp::Read) == 2).await;
                e.file("/t", b"abcd", Meta::file(0o644));
            }
        };
        let (said, ()) = tokio::join!(say(&mut s, line), change);
        assert_eq!(said, want, "{case}");
    }
}
