use std::ffi::OsStr;
use std::fmt;
use std::io::Read;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use niffler::store::{FindingQuery, PageRequest, ScanRecord, Scope, Store};
use tempfile::TempDir;

/// Only reached when something hangs.
pub const GUARD: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(5);

pub const SECRET: &[u8] = b"DB_PASSWORD=MyS3cur3P@ss\n";

/// All a child sees of the environment the tests run in, besides `HOME`.
const KEPT_VARS: [&str; 5] = [
    "PATH",
    "TMPDIR",
    "LLVM_PROFILE_FILE",
    "LD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
];

/// Polls until `done` returns something; `on_hang` describes what was seen instead.
pub fn wait_for<T>(
    what: &str,
    mut done: impl FnMut() -> Option<T>,
    on_hang: impl Fn() -> String,
) -> T {
    let deadline = Instant::now() + GUARD;
    loop {
        if let Some(value) = done() {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}\n{}",
            on_hang()
        );
        thread::sleep(POLL);
    }
}

/// One test's files: `data` to scan, `work` to run in, and an empty `home`.
pub struct Sandbox {
    root: PathBuf,
    _dir: TempDir,
}

impl Sandbox {
    pub fn new(files: &[(&str, &[u8])]) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("e2e-")
            .tempdir()
            .expect("create a sandbox");
        let root = std::fs::canonicalize(dir.path()).expect("canonical sandbox");
        let sandbox = Self { root, _dir: dir };
        for name in ["data", "home", "work"] {
            std::fs::create_dir(sandbox.root.join(name)).expect("create a sandbox directory");
        }
        for (name, contents) in files {
            sandbox.write(&format!("data/{name}"), contents);
        }
        sandbox
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    pub fn arg(&self, rel: &str) -> String {
        self.path(rel)
            .into_os_string()
            .into_string()
            .expect("UTF-8")
    }

    pub fn write(&self, rel: &str, contents: &[u8]) -> PathBuf {
        let path = self.path(rel);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("create parents");
        std::fs::write(&path, contents).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        path
    }

    pub fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(self.path("work"))
            .env_clear()
            .envs(
                KEPT_VARS
                    .iter()
                    .filter_map(|k| Some((k, std::env::var_os(k)?))),
            )
            .env("HOME", self.path("home"))
            .stdin(Stdio::null());
        cmd
    }

    pub fn niffler<S: AsRef<OsStr>>(&self, args: impl IntoIterator<Item = S>) -> Command {
        let mut cmd = self.command(env!("CARGO_BIN_EXE_niffler"));
        cmd.args(args);
        cmd
    }

    pub fn run<S: AsRef<OsStr>>(&self, args: impl IntoIterator<Item = S>) -> Run {
        Proc::spawn(self.niffler(args)).finish()
    }

    pub fn scan(&self, extra: &[&str]) -> Run {
        self.run([&["scan", "--plain", "-i", &self.arg("data")], extra].concat())
    }
}

pub struct Run {
    pub what: String,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    #[track_caller]
    pub fn expect(self, code: i32) -> Self {
        assert_eq!(self.code, Some(code), "{self}");
        self
    }

    #[track_caller]
    pub fn expect_error(self, code: i32, message: &str) -> Self {
        let run = self.expect(code);
        assert!(run.stderr.contains(message), "no {message:?}: {run}");
        run
    }
}

impl fmt::Display for Run {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} exited with {:?}\n--- stdout\n{}\n--- stderr\n{}",
            self.what, self.code, self.stdout, self.stderr
        )
    }
}

struct Stream {
    bytes: Arc<Mutex<Vec<u8>>>,
    reader: JoinHandle<()>,
}

impl Stream {
    fn collect(mut pipe: impl Read + Send + 'static) -> Self {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&bytes);
        let reader = thread::spawn(move || {
            let mut buf = [0; 8192];
            while let Ok(n @ 1..) = pipe.read(&mut buf) {
                let mut sink = sink.lock().unwrap_or_else(PoisonError::into_inner);
                sink.extend_from_slice(&buf[..n]);
            }
        });
        Self { bytes, reader }
    }

    fn text(&self) -> String {
        let bytes = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// A child whose output is read while it runs, killed when the test ends before it does.
pub struct Proc {
    child: Reaped,
    what: String,
    stdout: Option<Stream>,
    stderr: Option<Stream>,
}

impl Proc {
    pub fn spawn(cmd: Command) -> Self {
        Self::spawn_with(cmd, None, None)
    }

    /// With a descriptor of the caller's own in place of stdout or stderr.
    pub fn spawn_with(mut cmd: Command, stdout: Option<OwnedFd>, stderr: Option<OwnedFd>) -> Self {
        let or_piped = |own: Option<OwnedFd>| own.map_or_else(Stdio::piped, Stdio::from);
        let _alone = spawning();
        cmd.stdout(or_piped(stdout)).stderr(or_piped(stderr));
        let args: Vec<_> = cmd.get_args().map(OsStr::to_string_lossy).collect();
        let what = format!("`niffler {}`", args.join(" "));
        let mut child = cmd.spawn().unwrap_or_else(|e| panic!("spawn {what}: {e}"));
        Self {
            stdout: child.stdout.take().map(Stream::collect),
            stderr: child.stderr.take().map(Stream::collect),
            child: Reaped(child),
            what,
        }
    }

    pub fn stdout(&self) -> String {
        self.stdout.as_ref().map(Stream::text).unwrap_or_default()
    }

    pub fn stderr(&self) -> String {
        self.stderr.as_ref().map(Stream::text).unwrap_or_default()
    }

    fn seen(&self) -> String {
        format!(
            "{}\n--- stdout\n{}\n--- stderr\n{}",
            self.what,
            self.stdout(),
            self.stderr()
        )
    }

    pub fn wait_stdout(&self, text: &str) {
        let done = || self.stdout().contains(text).then_some(());
        wait_for(&format!("{text:?} on stdout"), done, || self.seen());
    }

    pub fn wait_stderr(&self, text: &str) {
        let done = || self.stderr().contains(text).then_some(());
        wait_for(&format!("{text:?} on stderr"), done, || self.seen());
    }

    pub fn signal(&self, signal: libc::c_int) {
        send_signal(&self.child.0, signal);
    }

    pub fn finish(mut self) -> Run {
        let deadline = Instant::now() + GUARD;
        let status = loop {
            if let Some(status) = self.child.0.try_wait().expect("poll the child") {
                break status;
            }
            assert!(Instant::now() < deadline, "still running: {}", self.seen());
            thread::sleep(POLL);
        };
        let rest = |stream: Option<Stream>| {
            stream.map_or_else(String::new, |s| {
                let Stream { bytes, reader } = s;
                reader.join().expect("read the child's output");
                let bytes = bytes.lock().unwrap_or_else(PoisonError::into_inner);
                String::from_utf8_lossy(&bytes).into_owned()
            })
        };
        Run {
            what: self.what,
            code: status.code(),
            stdout: rest(self.stdout.take()),
            stderr: rest(self.stderr.take()),
        }
    }
}

pub fn send_signal(child: &Child, signal: libc::c_int) {
    let pid = libc::pid_t::try_from(child.id()).expect("a pid");
    // SAFETY: kill has no memory preconditions, and the child is ours and not yet reaped.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0, "signal {signal}");
}

/// Runs every case on a thread of its own, so a table takes as long as its slowest row. The
/// thread is named after the case, and so is its panic message.
pub fn each<T: Sync>(cases: &[T], name: impl Fn(&T) -> String, run: impl Fn(&T) + Sync) {
    let failed: Vec<String> = thread::scope(|scope| {
        let running: Vec<_> = cases
            .iter()
            .map(|case| {
                let name = name(case);
                let builder = thread::Builder::new().name(name.clone());
                let handle = builder.spawn_scoped(scope, || run(case)).expect("a thread");
                (name, handle)
            })
            .collect();
        running
            .into_iter()
            .filter_map(|(name, handle)| {
                let panic = handle.join().err()?;
                let why = panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| panic.downcast_ref::<&str>().map(ToString::to_string));
                Some(format!("case {name}: {}", why.unwrap_or_default()))
            })
            .collect()
    });
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

pub fn block_on<T>(work: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(work)
}

/// The latest scan in `db`, and `host:path [rule]` of each finding it recorded, sorted.
pub fn recorded(db: &Path) -> (ScanRecord, Vec<String>) {
    block_on(async {
        let store = Store::open_ro(db).await.expect("open the database");
        let scan = store.latest_scan().await.unwrap().expect("a scan");
        let query = FindingQuery {
            scope: Scope::Scan(scan.id),
            ..FindingQuery::default()
        };
        let mut found = Vec::new();
        for page in 1.. {
            let request = PageRequest {
                page,
                per_page: 500,
            };
            let rows = store.find_page(&query, request).await.unwrap();
            found.extend(rows.rows.iter().map(|f| {
                let (file, rule) = (&f.finding.file, &f.finding.rule);
                format!("{}:{} [{rule}]", file.host, file.path)
            }));
            if page >= rows.total_pages {
                break;
            }
        }
        store.close().await;
        found.sort();
        (scan, found)
    })
}

/// `host:path [rule]` of each finding line on stdout, sorted.
pub fn printed(stdout: &str) -> Vec<String> {
    let mut lines: Vec<_> = stdout
        .lines()
        .map(|line| {
            let mut parts = line.get(8..).unwrap_or_default().split("  ");
            match (parts.next(), parts.next()) {
                (Some(place), Some(rule)) => format!("{place} {rule}"),
                _ => panic!("not a finding line: {line:?}\n{stdout}"),
            }
        })
        .collect();
    lines.sort();
    lines
}

pub fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    meta.permissions().mode() & 0o7777
}

pub fn side_files(db: &Path) -> Vec<&'static str> {
    let exists = |suffix: &&str| {
        let mut side = db.as_os_str().to_owned();
        side.push(suffix);
        Path::new(&side).exists()
    };
    let all = ["-wal", "-shm", "-journal"];
    all.into_iter().filter(exists).collect()
}

/// Held while a child starts: on macOS a new pipe can be inherited by a child started at the
/// same moment, which would keep it open.
pub fn spawning() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An output whose reader has already left: every write is `EPIPE`, whoever holds the other end.
pub fn closed_output() -> OwnedFd {
    let (ours, _peer) = UnixStream::pair().expect("a socket pair");
    ours.shutdown(Shutdown::Write).expect("close it");
    ours.into()
}
