//! Sessions on `nfs::fake` for the shell's tests.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::config::NifflerConfig;
use crate::discovery::{FakeResolver, Resolve};
use crate::nfs::fake::{FakeServer, FaultOp};
use crate::shell::ShellControl;
use crate::shell::cmd::Cx;
use crate::shell::command::{Command, parse};
use crate::shell::config::ShellConfig;
use crate::shell::error::{ParseError, ShellError};
use crate::shell::exec::{Exec, exec as exec_cmd};
use crate::shell::lex::split_statements;
use crate::shell::out::Out;
use crate::shell::session::Session;

pub(crate) const HOST: &str = "10.0.0.1";
pub(crate) const DOTENV: &[u8] =
    b"DB_PASSWORD=MyS3cur3P@ss\nAPI_KEY=sk1234567890abcdef1234567890abcdef\n";

pub(crate) fn config(uid: u32) -> NifflerConfig {
    let mut c = NifflerConfig::default();
    c.auth.uid = uid;
    c.auth.gid = uid;
    c
}

pub(crate) fn session_resolving(
    fake: &FakeServer,
    cfg: NifflerConfig,
    resolver: Arc<dyn Resolve>,
) -> Session {
    let cfg = Arc::new(ShellConfig::new(cfg));
    let factory = fake.factory_with(cfg.config.nfs.connect_options(), None);
    Session::with_parts(cfg, factory, resolver)
}

pub(crate) fn session(fake: &FakeServer, uid: u32) -> Session {
    session_resolving(fake, config(uid), Arc::new(FakeResolver::new()))
}

/// Opened on [`HOST`] with `/e` mounted as `uid:uid`.
pub(crate) async fn mounted(fake: &FakeServer, uid: u32) -> Session {
    mounted_with(fake, config(uid)).await
}

pub(crate) async fn mounted_with(fake: &FakeServer, cfg: NifflerConfig) -> Session {
    let mut s = session_resolving(fake, cfg, Arc::new(FakeResolver::new()));
    run(&mut s, &format!("open {HOST}")).await.unwrap();
    run(&mut s, "mount /e").await.unwrap();
    s
}

pub(crate) fn cx() -> Cx {
    Cx {
        out: Out::buffer(),
        cancel: CancellationToken::new(),
    }
}

pub(crate) fn parse_line(line: &str) -> Result<Command, ParseError> {
    let mut stmts = split_statements(line)?;
    assert_eq!(stmts.len(), 1, "{line:?}");
    parse(&stmts.remove(0))
}

/// (stdout, stderr, result) of one statement as the REPL runs it, cleanups included.
pub(crate) async fn exec(sh: &mut Session, line: &str) -> (String, String, Result<(), ShellError>) {
    let out = Out::buffer();
    let mut ctl = ShellControl::detached().0;
    let r = match parse_line(line) {
        Ok(cmd) => match exec_cmd(sh, cmd, &out, &mut ctl, Instant::now()).await {
            Exec::Done(r) => r.map(drop),
            Exec::Aborted => panic!("{line}: aborted without an interrupt"),
        },
        Err(e) => Err(e.into()),
    };
    let (stdout, err, _) = out.take();
    (stdout, err, r)
}

/// Stdout of one statement without its final newline; stderr is dropped.
pub(crate) async fn run(sh: &mut Session, line: &str) -> Result<String, ShellError> {
    let (out, _, r) = exec(sh, line).await;
    r.map(|()| out.strip_suffix('\n').map_or(out.clone(), str::to_owned))
}

/// All a statement printed, stdout before stderr, its error as the REPL shows it.
pub(crate) async fn say(sh: &mut Session, line: &str) -> String {
    let (mut said, err, r) = exec(sh, line).await;
    said.push_str(&err);
    if let Err(e) = r {
        said.push_str(&format!("error: {e}\n"));
    }
    said.pop();
    said
}

pub(crate) async fn dialogue(sh: &mut Session, lines: &[(&str, &str)]) {
    for (i, (line, want)) in lines.iter().enumerate() {
        assert_eq!(say(sh, line).await, *want, "{line} (line {i})");
    }
}

/// Runs `line`; once `ready` holds, `presses` interrupts arrive at once.
pub(crate) async fn interrupted(
    sh: &mut Session,
    line: &str,
    out: &Out,
    presses: usize,
    ready: impl Fn() -> bool,
) -> Exec {
    let (mut ctl, interrupts) = ShellControl::detached();
    let cmd = parse_line(line).unwrap();
    let press = async {
        until(line, ready).await;
        for _ in 0..presses {
            interrupts.send(Instant::now()).unwrap();
        }
    };
    tokio::join!(exec_cmd(sh, cmd, out, &mut ctl, Instant::now()), press).0
}

/// Lets everything else run until `done`; a paused clock does not move meanwhile.
pub(crate) async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        tokio::task::yield_now().await;
    }
}

/// Stops the clock without letting it move by itself: the database works on threads of its own,
/// and waiting for them must not look like time passing. Holds until the sender is dropped.
pub(crate) fn freeze() -> std::sync::mpsc::Sender<()> {
    tokio::time::pause();
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    drop(tokio::task::spawn_blocking(move || {
        rx.recv_timeout(Duration::from_secs(120))
    }));
    tx
}

pub(crate) fn ops(fake: &FakeServer, op: FaultOp) -> u64 {
    fake.stats().ops.get(&op).copied().unwrap_or(0)
}

/// Every request that could change the server: its operation, path, uid and whether it worked.
pub(crate) fn changes(fake: &FakeServer) -> Vec<(FaultOp, String, u32, bool)> {
    use FaultOp::{Create, Link, Mkdir, Mknod, Remove, Rename, Rmdir, Setattr, Symlink, Write};
    let changing = [
        Create, Link, Mkdir, Mknod, Remove, Rename, Rmdir, Setattr, Symlink, Write,
    ];
    let journal = fake.journal().into_iter();
    journal
        .filter(|r| changing.contains(&r.op))
        .map(|r| {
            let path = String::from_utf8_lossy(&r.path).into_owned();
            (r.op, path, r.uid, r.error.is_none())
        })
        .collect()
}
