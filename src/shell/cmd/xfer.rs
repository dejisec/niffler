//! cat, get and put. Every transfer streams in chunks, so memory stays O(chunk) whatever the
//! server claims or sends.

use tokio::fs::File;
use tokio::io::AsyncReadExt;

use crate::shell::cmd::{Cx, last, require_file};
use crate::shell::error::ShellError;
use crate::shell::local::{self, LocalSink};
use crate::shell::out::TextEscaper;
use crate::shell::path::{self, Follow};
use crate::shell::remote_io::{FileReader, PutMode};
use crate::shell::session::Session;

/// How much `get` accepts past the reported size before calling the server broken.
const GET_SLACK: u64 = 1 << 20;
const PUT_CHUNK: usize = 1 << 20;
/// `cat` looks this far for a NUL before printing anything.
const BINARY_SNIFF: usize = 8 << 10;

fn read_as(r: &FileReader) -> String {
    r.as_creds
        .as_ref()
        .map_or_else(String::new, |c| format!(" (read as uid {})", c.uid))
}

pub(super) async fn cat(
    sh: &mut Session,
    cx: &Cx,
    arg: &str,
    raw: bool,
    max: Option<u64>,
) -> Result<(), ShellError> {
    let frames = path::resolve(sh, cx, arg, Follow::All).await?;
    require_file(&frames)?;
    let limit = match max.unwrap_or(sh.config().shell.cat_max_bytes) {
        0 => None,
        n => Some(n),
    };
    let mut r = sh.open_read(cx, &frames).await?;
    let mut text = TextEscaper::default();
    let mut sent = 0u64;
    let mut ends_nl = true;
    let mut cut = false;
    let mut first = true;
    loop {
        let room = limit.map(|l| l.saturating_sub(sent));
        if room == Some(0) {
            break;
        }
        let ask = room.map_or(u32::MAX, |r| u32::try_from(r).unwrap_or(u32::MAX));
        let Some(mut chunk) = r.next(cx, ask).await? else {
            break;
        };
        if std::mem::take(&mut first) && !raw && chunk[..chunk.len().min(BINARY_SNIFF)].contains(&0)
        {
            cx.out.note(&format!(
                "binary file ({} bytes) — use get or cat -r",
                r.size
            ));
            return Ok(());
        }
        if let Some(room) = room.and_then(|r| usize::try_from(r).ok())
            && chunk.len() > room
        {
            chunk.truncate(room);
            cut = true;
        }
        cx.writable().await?;
        sent += chunk.len() as u64;
        if let Some(&b) = chunk.last() {
            ends_nl = b == b'\n';
        }
        if raw {
            cx.out.raw(&chunk);
        } else {
            cx.out.raw(text.push(&chunk).as_bytes());
        }
    }
    if !raw {
        let mut tail = text.finish();
        if !ends_nl {
            tail.push('\n');
        }
        cx.out.raw(tail.as_bytes());
    }
    if cut || (!r.at_eof() && sent < r.size) {
        cx.out.note(&format!(
            "… truncated at {sent} of {} bytes (cat -m 0 for all)",
            r.size
        ));
    } else if let Some(size) = missing(&mut r, cx, sent).await? {
        cx.out
            .warn(&format!("cut off after {sent} of {size} bytes"));
    }
    if let Some(c) = &r.as_creds {
        cx.out.note(&format!("(read as uid {})", c.uid));
    }
    Ok(())
}

/// The size of a file whose data ended after `got` bytes although there is more; `None` when
/// that was all of it, also because the file shrank meanwhile.
async fn missing(r: &mut FileReader, cx: &Cx, got: u64) -> Result<Option<u64>, ShellError> {
    if got >= r.size {
        return Ok(None);
    }
    let size = match r.size_now(cx).await {
        Err(ShellError::Cancelled) => return Err(ShellError::Cancelled),
        Err(_) => r.size,
        Ok(size) => size,
    };
    Ok((size > got).then_some(size))
}

/// The last name the operator typed, else the name the path resolved to.
fn remote_basename(arg: &str, resolved: &[u8]) -> Vec<u8> {
    match arg.rsplit('/').find(|c| !c.is_empty()) {
        Some(c) if c != "." && c != ".." => c.as_bytes().to_vec(),
        _ => resolved.to_vec(),
    }
}

pub(super) async fn get(
    sh: &mut Session,
    cx: &Cx,
    remote: &str,
    local: Option<&str>,
    force: bool,
) -> Result<(), ShellError> {
    get_with(sh, cx, (remote, local), force, |f| f).await
}

/// `get` writing through `sink(file)`. The local file this creates (the destination, or the
/// temp file beside it with `-f`) is removed on any error, cancel or abort, except that a new
/// file the server cut off is kept. The success line is printed only after the data is
/// flushed and synced.
pub(super) async fn get_with<S: LocalSink>(
    sh: &mut Session,
    cx: &Cx,
    (remote, local): (&str, Option<&str>),
    force: bool,
    sink: impl FnOnce(File) -> S + Send,
) -> Result<(), ShellError> {
    let frames = path::resolve(sh, cx, remote, Follow::All).await?;
    let node = require_file(&frames)?;
    let base = remote_basename(remote, node.path.names().last().unwrap_or_default());
    let dest = local::dest_path(sh.local_dir(), local, &base).await?;
    let mut r = sh.open_read(cx, &frames).await?;
    let (file, part) = if force {
        local::create_temp_beside(&dest).await?
    } else {
        local::create_new(&dest).await?
    };
    let mut out = sink(file);
    let local_err = |source| ShellError::Local {
        path: dest.clone(),
        source,
    };
    let cap = r.size.saturating_add(GET_SLACK);
    let mut written = 0u64;
    loop {
        let ask = u32::try_from(cap.saturating_add(1) - written).unwrap_or(u32::MAX);
        let Some(chunk) = r.next(cx, ask).await? else {
            break;
        };
        written += chunk.len() as u64;
        if written > cap {
            return Err(ShellError::Protocol(
                "server kept sending data past the reported size".into(),
            ));
        }
        out.write_all(&chunk).await.map_err(local_err)?;
    }
    out.flush().await.map_err(local_err)?;
    out.sync_all().await.map_err(local_err)?;
    drop(out);
    if let Some(size) = missing(&mut r, cx, written).await? {
        if !force {
            part.commit();
        }
        return Err(ShellError::CutOff {
            dest,
            got: written,
            size,
            kept: !force,
        });
    }
    if written != r.size {
        cx.out.warn(&format!(
            "short file: got {written} of {} bytes (file changed during transfer?)",
            r.size
        ));
    }
    if force {
        local::finalize_replace(part.path(), &dest).await?;
    }
    part.commit();
    cx.say(&format!(
        "wrote {written} bytes to {}{}",
        dest.display(),
        read_as(&r)
    ));
    Ok(())
}

pub(super) async fn put(
    sh: &mut Session,
    cx: &Cx,
    local: &str,
    remote: Option<&str>,
    force: bool,
) -> Result<(), ShellError> {
    let (mut src, src_path, len) =
        local::open_regular(sh.local_dir(), local, sh.database_in_use()).await?;
    let base = src_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ShellError::Usage(format!("name the remote file for {local}")))?
        .to_owned();
    let (dir, leaf) =
        path::resolve_target_dir_or_name(sh, cx, remote.unwrap_or(&base), &base).await?;
    let shown = last(&dir).path.child(leaf.as_bytes()).display();
    let mode = if force {
        PutMode::Replace
    } else {
        PutMode::New
    };
    let mut w = sh.open_write(cx, &dir, &leaf, mode).await?;
    let mut buf = vec![0u8; PUT_CHUNK];
    let mut sent = 0u64;
    loop {
        let n = fill(&mut src, &mut buf)
            .await
            .map_err(|source| ShellError::Local {
                path: src_path.clone(),
                source,
            })?;
        if n == 0 {
            break;
        }
        w.write_all(cx, &buf[..n]).await?;
        sent += n as u64;
    }
    let (attrs, done) = w.finish(cx).await?;
    sh.settle(done);
    if attrs.size != sent {
        return Err(ShellError::PutSize {
            path: shown,
            sent,
            size: attrs.size,
        });
    }
    if sent != len {
        cx.out.warn(&format!(
            "size mismatch: sent {sent} bytes, the local file had {len} and the remote file has {}",
            attrs.size
        ));
    }
    cx.show(&format!("wrote {sent} bytes to {shown}"));
    Ok(())
}

async fn fill(src: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match src.read(&mut buf[n..]).await? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests;
