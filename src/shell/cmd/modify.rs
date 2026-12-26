//! Commands that change the export. None of them is retried: a lost reply may or may not
//! have been applied, and the error says so.

use crate::core::display::sanitize;
use crate::nfs::{NfsError, NodeKind, SetAttrs};
use crate::shell::cmd::{Cx, last};
use crate::shell::error::ShellError;
use crate::shell::path::{self, Follow, Node};
use crate::shell::session::Session;

pub(super) async fn mkdir(sh: &mut Session, cx: &Cx, arg: &str) -> Result<(), ShellError> {
    let (dir, leaf) = path::resolve_parent(sh, cx, arg.trim_end_matches('/')).await?;
    sh.mkdir(cx, &dir, &leaf).await?;
    cx.say(&format!("created directory {arg}"));
    Ok(())
}

pub(super) async fn remove(
    sh: &mut Session,
    cx: &Cx,
    arg: &str,
    is_dir: bool,
) -> Result<(), ShellError> {
    let name = if is_dir {
        arg.trim_end_matches('/')
    } else {
        arg
    };
    let (dir, leaf) = path::resolve_parent(sh, cx, name).await?;
    sh.remove(cx, &dir, &leaf, is_dir).await?;
    cx.say(&if is_dir {
        format!("removed directory {arg}")
    } else {
        format!("removed {arg}")
    });
    Ok(())
}

pub(super) async fn chmod(
    sh: &mut Session,
    cx: &Cx,
    mode: u32,
    arg: &str,
) -> Result<(), ShellError> {
    let frames = path::resolve(sh, cx, arg, Follow::All).await?;
    let set = SetAttrs {
        mode: Some(mode),
        ..SetAttrs::default()
    };
    sh.setattr(cx, &frames, set).await?;
    cx.show(&sanitize(&match sh.getattr(cx, &frames).await {
        Ok(a) if a.mode & 0o7777 == mode => format!("mode of {arg} is now {mode:04o}"),
        Ok(a) => format!(
            "mode of {arg} is now {:04o} (asked for {mode:04o}; the server changed it)",
            a.mode & 0o7777
        ),
        Err(ShellError::Cancelled) => return Err(ShellError::Cancelled),
        Err(e) => format!("chmod {mode:04o} {arg} sent; reading the mode back failed ({e})"),
    }));
    Ok(())
}

pub(super) async fn chown(
    sh: &mut Session,
    cx: &Cx,
    uid: Option<u32>,
    gid: Option<u32>,
    arg: &str,
) -> Result<(), ShellError> {
    let frames = path::resolve(sh, cx, arg, Follow::All).await?;
    let set = SetAttrs {
        uid,
        gid,
        ..SetAttrs::default()
    };
    sh.setattr(cx, &frames, set).await?;
    cx.show(&sanitize(&match sh.getattr(cx, &frames).await {
        Ok(a) => {
            let applied = uid.is_none_or(|u| u == a.uid) && gid.is_none_or(|g| g == a.gid);
            let note = if applied {
                ""
            } else {
                " (not what was asked; the server changed it)"
            };
            format!("owner of {arg} is now {}:{}{note}", a.uid, a.gid)
        }
        Err(ShellError::Cancelled) => return Err(ShellError::Cancelled),
        Err(e) => format!("chown sent for {arg}; reading the owner back failed ({e})"),
    }));
    Ok(())
}

pub(super) async fn mv(
    sh: &mut Session,
    cx: &Cx,
    from: &str,
    to: &str,
    force: bool,
) -> Result<(), ShellError> {
    let name = from.trim_end_matches('/');
    let (from_dir, from_leaf) = path::resolve_parent(sh, cx, name).await?;
    let mut source = None;
    if name != from {
        let node = sh.lookup(cx, &from_dir, from_leaf.as_bytes()).await?;
        if !node.attrs.is_dir() {
            return Err(ShellError::NotDir(node.path.display()));
        }
        source = Some(node);
    }
    let (mut to_dir, mut to_leaf) =
        path::resolve_target_dir_or_name(sh, cx, to, &from_leaf).await?;
    let typed = to.rsplit('/').next().unwrap_or(to);
    if to_leaf != typed && !matches!(typed, "" | "." | "..") {
        // `to` may be another name of the source: `mv dir DIR` on a case-insensitive server. A
        // symbolic link to the source is not.
        let node = match source {
            Some(node) => node,
            None => sh.lookup(cx, &from_dir, from_leaf.as_bytes()).await?,
        };
        let (dir, leaf) = path::resolve_parent(sh, cx, to).await?;
        if same_object(&node, &sh.lookup(cx, &dir, leaf.as_bytes()).await?) {
            (to_dir, to_leaf) = (dir, leaf);
        }
        source = Some(node);
    }
    // RENAME replaces what is there and NFS has no variant that refuses, so a file created
    // after this look is still replaced.
    if !force {
        match sh.lookup(cx, &to_dir, to_leaf.as_bytes()).await {
            Err(e) if e.nfs().is_some_and(NfsError::is_not_found) => {}
            Err(e) => return Err(e),
            Ok(there) => {
                let source = match source {
                    Some(node) => node,
                    None => sh.lookup(cx, &from_dir, from_leaf.as_bytes()).await?,
                };
                if !same_object(&source, &there) {
                    return Err(ShellError::Exists(format!(
                        "{}: already exists (use mv -f)",
                        there.path.display()
                    )));
                }
            }
        }
    }
    sh.rename(cx, (&from_dir, &from_leaf), (&to_dir, &to_leaf))
        .await?;
    cx.say(&format!("moved {from} -> {to}"));
    Ok(())
}

/// Another name of the same file, as `a` and `A` are on a case-insensitive server.
fn same_object(a: &Node, b: &Node) -> bool {
    a.fh == b.fh
        || a.attrs
            .identity()
            .is_some_and(|i| b.attrs.identity() == Some(i))
}

pub(super) async fn ln(
    sh: &mut Session,
    cx: &Cx,
    target: &str,
    link: &str,
) -> Result<(), ShellError> {
    let target_frames = path::resolve(sh, cx, target, Follow::NotLast).await?;
    let (dir, leaf) = path::resolve_parent(sh, cx, link).await?;
    sh.link(cx, last(&target_frames), &dir, &leaf).await?;
    cx.say(&format!("linked {link} -> {target}"));
    Ok(())
}

pub(super) async fn symlink(
    sh: &mut Session,
    cx: &Cx,
    text: &str,
    link: &str,
) -> Result<(), ShellError> {
    let (dir, leaf) = path::resolve_parent(sh, cx, link).await?;
    sh.symlink(cx, &dir, &leaf, text).await?;
    cx.say(&format!("symlinked {link} -> {text}"));
    Ok(())
}

pub(super) async fn mknod(
    sh: &mut Session,
    cx: &Cx,
    arg: &str,
    kind: NodeKind,
    spec: Option<(u32, u32)>,
) -> Result<(), ShellError> {
    let (dir, leaf) = path::resolve_parent(sh, cx, arg).await?;
    sh.mknod(cx, &dir, &leaf, kind, spec).await?;
    cx.say(&format!("created node {arg}"));
    Ok(())
}

#[cfg(test)]
mod tests;
