//! Commands write their output to the `Out` sink as they go, and talk NFS only through the
//! session's typed wrappers.

mod classify;
mod conn;
mod modify;
mod nav;
mod squash;
mod xfer;

use tokio_util::sync::CancellationToken;

use crate::shell::command::Command;
use crate::shell::error::{Flow, ShellError};
use crate::shell::out::{Out, Seg, Text};
use crate::shell::path::{self, Follow, Node};
use crate::shell::session::Session;
use crate::shell::spec::render_help;

pub(crate) struct Cx {
    pub out: Out,
    pub cancel: CancellationToken,
}

impl Cx {
    fn say(&self, text: &str) {
        self.out.line(Text::Raw(text));
    }

    /// A line already in display form.
    fn show(&self, text: &str) {
        self.out.line(Text::Safe(text));
    }

    async fn writable(&self) -> Result<(), ShellError> {
        self.out.writable(&self.cancel).await
    }
}

/// `exec` adds signals and cleanup around it.
pub(crate) async fn dispatch(sh: &mut Session, cmd: Command, cx: &Cx) -> Result<Flow, ShellError> {
    if matches!(cmd, Command::Quit) {
        return Ok(Flow::Quit);
    }
    if stales_listings(&cmd) {
        sh.forget_listings();
    }
    run(sh, cmd, cx).await.map(|()| Flow::Continue)
}

/// Commands after which cached names may be wrong: they change names, or who is listing.
const fn stales_listings(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Rm { .. }
            | Command::Mkdir { .. }
            | Command::Rmdir { .. }
            | Command::Mv { .. }
            | Command::Ln { .. }
            | Command::Symlink { .. }
            | Command::Mknod { .. }
            | Command::Put { .. }
            | Command::Chmod { .. }
            | Command::Chown { .. }
            | Command::Uid { .. }
            | Command::Gid { .. }
            | Command::UidAuto { .. }
            | Command::SquashTest { .. }
    )
}

async fn run(sh: &mut Session, cmd: Command, cx: &Cx) -> Result<(), ShellError> {
    match cmd {
        Command::Quit => {}
        Command::Help { topic } => {
            for line in render_help(topic.as_deref())? {
                let segs: Vec<Seg<'_>> = line
                    .iter()
                    .map(|(text, style)| Seg(Text::Safe(text), *style))
                    .collect();
                cx.out.styled(&segs);
            }
        }
        Command::Open { host } => conn::open(sh, cx, &host).await?,
        Command::Mount { export } => conn::mount(sh, cx, &export).await?,
        Command::Umount => conn::umount(sh, cx),
        Command::Exports => conn::exports(sh, cx).await?,
        Command::Df { path } => nav::df(sh, cx, path.as_deref()).await?,
        Command::Status => conn::status(sh, cx),
        Command::Version { set } => conn::version(sh, cx, set).await?,
        Command::Uid { uid } => conn::set_ids(sh, cx, Some(uid), None).await?,
        Command::Gid { gid } => conn::set_ids(sh, cx, None, Some(gid)).await?,
        Command::UidAuto { on } => conn::uid_auto(sh, cx, on),
        Command::Whoami => conn::whoami(sh, cx).await?,
        Command::Harvest { path } => conn::harvest(sh, cx, path.as_deref()).await?,
        Command::Handle { arg } => conn::handle(sh, cx, arg.as_deref()).await?,
        Command::Pwd => cx.show(&sh.mount()?.cwd().node().path.display()),
        Command::Cd { path } => nav::cd(sh, cx, path.as_deref()).await?,
        Command::Ls { path, long, human } => nav::ls(sh, cx, path.as_deref(), long, human).await?,
        Command::Lcd { dir } => nav::lcd(sh, cx, dir.as_deref()).await?,
        Command::Lpwd => cx.say(&sh.local_dir().display().to_string()),
        Command::Stat { path } => nav::stat(sh, cx, &path).await?,
        Command::Readlink { path } => nav::readlink(sh, cx, &path).await?,
        Command::Cat { path, raw, max } => xfer::cat(sh, cx, &path, raw, max).await?,
        Command::Get {
            remote,
            local,
            force,
        } => xfer::get(sh, cx, &remote, local.as_deref(), force).await?,
        Command::Put {
            local,
            remote,
            force,
        } => xfer::put(sh, cx, &local, remote.as_deref(), force).await?,
        Command::Mkdir { path } => modify::mkdir(sh, cx, &path).await?,
        Command::Rmdir { path } => modify::remove(sh, cx, &path, true).await?,
        Command::Rm { path } => modify::remove(sh, cx, &path, false).await?,
        Command::Chmod { mode, path } => modify::chmod(sh, cx, mode, &path).await?,
        Command::Chown { uid, gid, path } => modify::chown(sh, cx, uid, gid, &path).await?,
        Command::Mv { from, to, force } => modify::mv(sh, cx, &from, &to, force).await?,
        Command::Ln { target, link } => modify::ln(sh, cx, &target, &link).await?,
        Command::Symlink { target, link } => modify::symlink(sh, cx, &target, &link).await?,
        Command::Mknod { name, kind, spec } => modify::mknod(sh, cx, &name, kind, spec).await?,
        Command::SquashTest { path, no_write } => {
            squash::squash_test(sh, cx, path.as_deref(), no_write).await?;
        }
        Command::Scan {
            path,
            record,
            verbose,
            limits,
        } => {
            let opts = classify::ScanOpts {
                record,
                verbose,
                limits,
            };
            classify::scan(sh, cx, path.as_deref(), opts).await?;
        }
        Command::Find {
            pattern,
            path,
            full_path,
            kind,
            limits,
        } => {
            let opts = classify::FindOpts {
                full_path,
                kind,
                limits,
            };
            classify::find(sh, cx, &pattern, path.as_deref(), opts).await?;
        }
        Command::Snaffle { path } => classify::snaffle(sh, cx, &path).await?,
    }
    Ok(())
}

/// The frames down to `arg` (links followed), or the cwd's without one.
async fn frames(sh: &mut Session, cx: &Cx, arg: Option<&str>) -> Result<Vec<Node>, ShellError> {
    frames_with(sh, cx, arg, Follow::All).await
}

async fn frames_with(
    sh: &mut Session,
    cx: &Cx,
    arg: Option<&str>,
    follow: Follow,
) -> Result<Vec<Node>, ShellError> {
    match arg {
        None => Ok(sh.mount()?.cwd().frames().to_vec()),
        Some(a) => path::resolve(sh, cx, a, follow).await,
    }
}

fn last(frames: &[Node]) -> &Node {
    frames.last().expect("resolved frames are never empty")
}

fn require_dir(frames: &[Node]) -> Result<&Node, ShellError> {
    let n = last(frames);
    if n.attrs.is_dir() {
        Ok(n)
    } else {
        Err(ShellError::NotDir(n.path.display()))
    }
}

fn require_file(frames: &[Node]) -> Result<&Node, ShellError> {
    let n = last(frames);
    if n.attrs.is_file() {
        Ok(n)
    } else {
        Err(ShellError::NotFile(n.path.display()))
    }
}
