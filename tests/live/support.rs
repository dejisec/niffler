use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use niffler::core::Triage;
use niffler::nfs::{
    AuthCreds, ConnectOptions, ConnectorFactory, NfsOps, NfsVersion, PrivilegedPort,
};
use niffler::store::{FindingQuery, PageRequest, Store};
use niffler::testkit::lab::{ANON_ID, Lab};
use tempfile::TempDir;

pub const HANG_GUARD: Duration = Duration::from_secs(120);

pub const VERSIONS: &[NfsVersion] = if cfg!(feature = "nfs4") {
    &[NfsVersion::V3, NfsVersion::V4]
} else {
    &[NfsVersion::V3]
};

pub fn factory(version: NfsVersion, privileged_port: PrivilegedPort) -> ConnectorFactory {
    let opts = ConnectOptions {
        privileged_port,
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
        ..ConnectOptions::default()
    };
    ConnectorFactory::new(opts, Some(version)).expect("factory")
}

pub async fn mount(version: NfsVersion, export: &str, creds: &AuthCreds) -> Box<dyn NfsOps> {
    let host = Lab::from_env().host.to_string();
    let ops = factory(version, PrivilegedPort::Never)
        .connect(version, &host, export, creds)
        .await
        .unwrap_or_else(|e| panic!("mount {host}:{export} over {version:?}: {e}"));
    assert_eq!(ops.version(), version);
    ops
}

/// The whole file at `path`, a list of names below the export root.
pub async fn read_all(ops: &mut dyn NfsOps, path: &[&[u8]]) -> Vec<u8> {
    let mut fh = ops.root_handle().clone();
    for name in path {
        fh = ops
            .lookup(&fh, name)
            .await
            .unwrap_or_else(|e| panic!("lookup {}: {e}", name.escape_ascii()))
            .0;
    }
    let max = ops.io_limits().read_max;
    let mut data = Vec::new();
    loop {
        let chunk = ops.read(&fh, data.len() as u64, max).await.expect("read");
        data.extend_from_slice(&chunk.data);
        if chunk.eof {
            return data;
        }
        assert!(!chunk.data.is_empty(), "an empty read before the end");
    }
}

pub fn niffler() -> Command {
    clean(Command::new(env!("CARGO_BIN_EXE_niffler")))
}

fn clean(mut cmd: Command) -> Command {
    for var in [
        "SUDO_UID",
        "SUDO_GID",
        "SUDO_USER",
        "RUST_LOG",
        "CLICOLOR_FORCE",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

/// `cmd` as [`ANON_ID`] without supplementary groups; the runner itself is root.
pub fn as_nobody(cmd: &Command) -> Command {
    let id = ANON_ID.to_string();
    let mut wrapped = clean(Command::new("setpriv"));
    wrapped
        .args(["--reuid", &id, "--regid", &id, "--clear-groups"])
        .arg(cmd.get_program())
        .args(cmd.get_args());
    if let Some(dir) = cmd.get_current_dir() {
        wrapped.current_dir(dir);
    }
    wrapped
}

pub fn work_dir() -> TempDir {
    tempfile::tempdir().expect("create work dir")
}

pub fn nobody_dir() -> TempDir {
    let dir = work_dir();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::chown(dir.path(), Some(ANON_ID), Some(ANON_ID)).unwrap();
    dir
}

/// A child process that does not outlive its test.
pub struct Running(Child);

impl Running {
    pub fn start(cmd: &mut Command) -> Self {
        Self(cmd.spawn().unwrap_or_else(|e| panic!("spawn {cmd:?}: {e}")))
    }

    pub fn pid(&self) -> u32 {
        self.0.id()
    }

    pub fn has_ended(&mut self) -> bool {
        self.0.try_wait().expect("poll child").is_some()
    }

    #[track_caller]
    pub fn exit_code(&mut self) -> Option<i32> {
        let deadline = Instant::now() + HANG_GUARD;
        loop {
            if let Some(status) = self.0.try_wait().expect("poll child") {
                return status.code();
            }
            assert!(Instant::now() < deadline, "still running: {:?}", self.0);
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[track_caller]
pub fn run(cmd: &mut Command, code: i32) -> Output {
    let dir = work_dir();
    let (out, err) = (dir.path().join("out"), dir.path().join("err"));
    let create = |path: &Path| Stdio::from(std::fs::File::create(path).unwrap());
    let mut child = Running::start(
        cmd.stdin(Stdio::null())
            .stdout(create(&out))
            .stderr(create(&err)),
    );
    let got = child.exit_code();
    let output = Output {
        status: child.0.wait().unwrap(),
        stdout: std::fs::read(out).unwrap(),
        stderr: std::fs::read(err).unwrap(),
    };
    assert_eq!(got, Some(code), "{cmd:?}\n{}", text(&output.stderr));
    output
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Rules and triages by absolute escaped path.
pub type Findings = BTreeMap<String, BTreeSet<(String, Triage)>>;

pub async fn findings(db: &Path) -> Findings {
    let store = Store::open_ro(db).await.expect("open the database");
    let mut out = Findings::new();
    let (mut filed, mut page) = (0, 1);
    loop {
        let request = PageRequest {
            page,
            per_page: 500,
        };
        let rows = store
            .find_page(&FindingQuery::default(), request)
            .await
            .expect("list findings");
        for f in rows.rows {
            filed += 1;
            let new = out
                .entry(f.finding.file.path.to_string())
                .or_default()
                .insert((f.finding.rule.clone(), f.effective_triage()));
            assert!(
                new,
                "filed twice: {} {}",
                f.finding.file.path, f.finding.rule
            );
        }
        if rows.page >= rows.total_pages {
            assert_eq!(filed, rows.total);
            return out;
        }
        page += 1;
    }
}
