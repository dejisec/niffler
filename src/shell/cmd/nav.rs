use crate::core::display::{escape_bytes, human_size};
use crate::nfs::DirEntry;
use crate::shell::cmd::{Cx, frames, frames_with, last, require_dir};
use crate::shell::error::ShellError;
use crate::shell::format::{long_line, stat_lines};
use crate::shell::local;
use crate::shell::path::{self, Follow, Node};
use crate::shell::session::{Listing, Session};

pub(super) async fn cd(sh: &mut Session, cx: &Cx, arg: Option<&str>) -> Result<(), ShellError> {
    let frames = match arg {
        None => vec![sh.mount()?.root().clone()],
        Some(a) => path::resolve(sh, cx, a, Follow::All).await?,
    };
    require_dir(&frames)?;
    let shown = last(&frames).path.display();
    sh.set_cwd(frames)?;
    cx.show(&shown);
    Ok(())
}

fn warn_listing(cx: &Cx, l: &Listing, max_entries: usize) {
    if let Some(e) = &l.incomplete {
        cx.out.warn(&format!("listing incomplete: {e}"));
    } else if l.truncated {
        cx.out.warn(&format!(
            "listing truncated at {max_entries} entries ([nfs] max_dir_entries)"
        ));
    }
    if l.hidden > 0 {
        cx.out
            .warn(&format!("{} entries with unsafe names hidden", l.hidden));
    }
    if let Some(c) = &l.as_creds {
        cx.out.note(&format!("(listed as uid {})", c.uid));
    }
}

/// `ls -l` reads at most this many link targets per listing; later links show `-> ?`.
const MAX_LINK_READS: usize = 256;

pub(super) async fn ls(
    sh: &mut Session,
    cx: &Cx,
    arg: Option<&str>,
    long: bool,
    human: bool,
) -> Result<(), ShellError> {
    let follow = if long { Follow::NotLast } else { Follow::All };
    let frames = frames_with(sh, cx, arg, follow).await?;
    let node = last(&frames);
    if !node.attrs.is_dir() {
        if long {
            let entry = DirEntry {
                name: node.path.names().last().unwrap_or(b".").into(),
                fh: node.fh.clone(),
                attrs: node.attrs.clone(),
            };
            let target = link_target(sh, cx, &frames).await?;
            cx.show(&long_line(
                &entry,
                human,
                target.as_ref().map(Option::as_deref),
            ));
        } else {
            cx.show(&node.path.display());
        }
        return Ok(());
    }
    let mut l = sh.list(cx, &frames).await?;
    sh.remember_listing(&node.path, &l.entries);
    l.entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut reads = 0usize;
    for e in &l.entries {
        cx.writable().await?;
        if !long {
            cx.show(&e.name.to_escaped());
            continue;
        }
        let target = if !e.attrs.is_symlink() {
            None
        } else if reads < MAX_LINK_READS {
            reads += 1;
            let mut at = frames.clone();
            at.push(Node {
                fh: e.fh.clone(),
                attrs: e.attrs.clone(),
                path: node.path.child(e.name.as_bytes()),
            });
            link_target(sh, cx, &at).await?
        } else {
            Some(None)
        };
        cx.show(&long_line(e, human, target.as_ref().map(Option::as_deref)));
    }
    warn_listing(cx, &l, sh.factory().options().max_dir_entries);
    Ok(())
}

/// `None` for anything but a link; `Some(None)` for a link whose target could not be read.
async fn link_target(
    sh: &Session,
    cx: &Cx,
    at: &[Node],
) -> Result<Option<Option<Vec<u8>>>, ShellError> {
    if !last(at).attrs.is_symlink() {
        return Ok(None);
    }
    match sh.readlink(cx, at).await {
        Ok(t) => Ok(Some(Some(t))),
        Err(ShellError::Cancelled) => Err(ShellError::Cancelled),
        Err(_) => Ok(Some(None)),
    }
}

pub(super) async fn lcd(sh: &mut Session, cx: &Cx, dir: Option<&str>) -> Result<(), ShellError> {
    let target = match dir {
        Some(d) => local::resolve(sh.local_dir(), d)?,
        None => local::home()?,
    };
    let local = |source| ShellError::Local {
        path: target.clone(),
        source,
    };
    let canon = tokio::fs::canonicalize(&target).await.map_err(local)?;
    let meta = tokio::fs::metadata(&canon).await.map_err(local)?;
    if !meta.is_dir() {
        return Err(ShellError::NotDir(canon.display().to_string()));
    }
    cx.say(&format!("local dir: {}", canon.display()));
    sh.set_local_dir(canon);
    Ok(())
}

pub(super) async fn stat(sh: &mut Session, cx: &Cx, arg: &str) -> Result<(), ShellError> {
    let frames = path::resolve(sh, cx, arg, Follow::NotLast).await?;
    let n = last(&frames);
    let target = if n.attrs.is_symlink() {
        Some(sh.readlink(cx, &frames).await?)
    } else {
        None
    };
    for line in stat_lines(&n.path.display(), &n.attrs, target.as_deref()) {
        cx.show(&line);
    }
    Ok(())
}

pub(super) async fn readlink(sh: &mut Session, cx: &Cx, arg: &str) -> Result<(), ShellError> {
    let frames = path::resolve(sh, cx, arg, Follow::NotLast).await?;
    let n = last(&frames);
    if !n.attrs.is_symlink() {
        return Err(ShellError::NotSymlink(n.path.display()));
    }
    let target = sh.readlink(cx, &frames).await?;
    cx.show(&escape_bytes(&target));
    Ok(())
}

pub(super) async fn df(sh: &mut Session, cx: &Cx, arg: Option<&str>) -> Result<(), ShellError> {
    let frames = frames(sh, cx, arg).await?;
    let fs = sh.fsstat(cx, &frames).await?;
    for (k, v) in [
        ("total", fs.total_bytes),
        ("free", fs.free_bytes),
        ("avail", fs.avail_bytes),
    ] {
        cx.say(&format!(
            "{:<7}{} ({v} bytes)",
            format!("{k}:"),
            human_size(v)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
