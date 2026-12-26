//! The operator's side of a transfer: paths relative to `lcd` (with `~`), private files
//! created through `core::fs::create_private`, and the sink a download is written through.
//! Every filesystem call runs off the runtime threads.

use std::ffi::OsStr;
use std::fs::Metadata;
use std::future::Future;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use tokio::fs::File;
use tokio::io::AsyncWriteExt;

use crate::core::display::escape;
use crate::core::fs::{CheckError, CreateMode, OwnerPolicy, create_private};
use crate::shell::cleanup::PartialFile;
use crate::shell::error::ShellError;

/// A name longer than this is refused by every common local filesystem.
const MAX_NAME: usize = 255;
/// `.` + `.` + 8 hex digits + `.part` around the destination's name.
const TEMP_OVERHEAD: usize = 15;
const TEMP_ATTEMPTS: usize = 4;

/// `arg` as a local path: `~` and `~/x` under `$HOME`, absolute as given, anything else
/// relative to `local_dir` (the process cwd never matters). `~user` is refused.
pub(crate) fn resolve(local_dir: &Path, arg: &str) -> Result<PathBuf, ShellError> {
    if arg.is_empty() {
        return Err(ShellError::Usage("empty local path".into()));
    }
    match arg.strip_prefix('~') {
        Some("") => home(),
        Some(rest) if rest.starts_with('/') => Ok(home()?.join(rest.trim_start_matches('/'))),
        Some(_) => Err(ShellError::Usage(format!(
            "{arg}: ~user is not supported; use ~ or a full path, or ./{arg} for a file of that name"
        ))),
        None => Ok(local_dir.join(arg)),
    }
}

pub(crate) fn home() -> Result<PathBuf, ShellError> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| ShellError::Usage("HOME is not set".into()))
}

/// Where `get` writes: `local` (relative to `local_dir`), or `base` inside it when `local` is
/// an existing directory or ends with `/`; `base` in `local_dir` without `local`.
pub(crate) async fn dest_path(
    local_dir: &Path,
    local: Option<&str>,
    base: &[u8],
) -> Result<PathBuf, ShellError> {
    let base = OsStr::from_bytes(base);
    let Some(local) = local else {
        return Ok(local_dir.join(base));
    };
    let p = resolve(local_dir, local)?;
    let is_dir = local.ends_with('/') || tokio::fs::metadata(&p).await.is_ok_and(|m| m.is_dir());
    Ok(if is_dir { p.join(base) } else { p })
}

fn local_error(path: &Path, e: CheckError) -> ShellError {
    let source = match e {
        CheckError::Io(e) => e,
        CheckError::Insecure(i) => io::Error::new(io::ErrorKind::PermissionDenied, i.reason),
    };
    ShellError::Local {
        path: path.to_owned(),
        source,
    }
}

fn join_error(path: &Path, e: tokio::task::JoinError) -> ShellError {
    ShellError::Local {
        path: path.to_owned(),
        source: io::Error::other(e),
    }
}

/// A new 0600 file at `path` (never through a symlink, never over anything), removed again
/// unless the caller commits it. Under sudo it belongs to the invoking user.
pub(crate) async fn create_new(path: &Path) -> Result<(File, PartialFile), ShellError> {
    let owned = path.to_owned();
    // The guard is made on the blocking thread, so a command dropped mid-create still
    // removes the file once the create finishes.
    let made = tokio::task::spawn_blocking(move || {
        create_private(&owned, CreateMode::New, OwnerPolicy::current())
            .map(|f| (f, PartialFile::new(owned)))
    })
    .await
    .map_err(|e| join_error(path, e))?;
    match made {
        Ok((f, part)) => Ok((File::from_std(f), part)),
        Err(CheckError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists => Err(
            ShellError::Exists(format!("{}: file exists (use get -f)", path.display())),
        ),
        Err(e) => Err(local_error(path, e)),
    }
}

/// `.<name>.<8 hex>.part` beside `dest`, the name cut (on a character boundary when it is
/// UTF-8) so the whole stays within 255 bytes.
fn temp_name(dest_name: &[u8], tag: u32) -> Vec<u8> {
    let room = MAX_NAME - TEMP_OVERHEAD;
    let stem = match std::str::from_utf8(dest_name) {
        Ok(s) => s.as_bytes()[..s.floor_char_boundary(room)].to_vec(),
        Err(_) => dest_name[..dest_name.len().min(room)].to_vec(),
    };
    let mut name = Vec::with_capacity(stem.len() + TEMP_OVERHEAD);
    name.push(b'.');
    name.extend_from_slice(&stem);
    name.extend_from_slice(format!(".{tag:08x}.part").as_bytes());
    name
}

/// A new private temp file beside `dest` for `get -f`, renamed over `dest` once complete.
pub(crate) async fn create_temp_beside(dest: &Path) -> Result<(File, PartialFile), ShellError> {
    let name = dest
        .file_name()
        .ok_or_else(|| ShellError::Usage(format!("{}: not a file name", dest.display())))?;
    let dir = dest.parent().unwrap_or(Path::new("."));
    let mut last = None;
    for _ in 0..TEMP_ATTEMPTS {
        let temp = dir.join(OsStr::from_bytes(&temp_name(
            name.as_bytes(),
            fastrand::u32(..),
        )));
        match create_new(&temp).await {
            Err(ShellError::Exists(msg)) => last = Some(msg),
            r => return r,
        }
    }
    Err(ShellError::Exists(last.unwrap_or_default()))
}

/// Puts the finished temp file in `dest`'s place (a symlink there is replaced, never
/// followed), then makes the rename durable as far as the directory allows.
pub(crate) async fn finalize_replace(temp: &Path, dest: &Path) -> Result<(), ShellError> {
    let (t, d) = (temp.to_owned(), dest.to_owned());
    tokio::task::spawn_blocking(move || {
        std::fs::rename(&t, &d)?;
        if let Some(parent) = d.parent()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    })
    .await
    .map_err(|e| join_error(dest, e))?
    .map_err(|source| ShellError::Local {
        path: dest.to_owned(),
        source,
    })
}

/// A local regular file to upload, its path and its size. The open cannot block on a FIFO or
/// a terminal (`O_NONBLOCK`, harmless on a regular file); symlinks are followed on purpose,
/// since the operator names their own file. The database files `in_use` are refused unopened:
/// closing one would drop the locks of the connections this process has to it, and without its
/// WAL the upload would lack findings.
pub(crate) async fn open_regular(
    local_dir: &Path,
    arg: &str,
    in_use: Option<[PathBuf; 4]>,
) -> Result<(File, PathBuf, u64), ShellError> {
    let path = resolve(local_dir, arg)?;
    let p = path.clone();
    let opened = tokio::task::spawn_blocking(move || {
        let named = std::fs::metadata(&p)?;
        let same = |m: Metadata| (m.dev(), m.ino()) == (named.dev(), named.ino());
        if in_use.is_some_and(|files| files.iter().any(|f| std::fs::metadata(f).is_ok_and(same))) {
            return Ok(None);
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&p)?;
        let meta = f.metadata()?;
        Ok::<_, io::Error>(Some((f, meta.is_file(), meta.len())))
    })
    .await
    .map_err(|e| join_error(&path, e))?;
    match opened {
        Ok(None) => Err(ShellError::Usage(format!(
            "{}: this session is recording to it; exit, then upload it from a new session",
            escape(&path.display().to_string())
        ))),
        Ok(Some((f, true, len))) => Ok((File::from_std(f), path, len)),
        Ok(Some(_)) => Err(ShellError::NotFile(path.display().to_string())),
        Err(source) => Err(ShellError::Local { path, source }),
    }
}

/// Where a download goes. Errors from a write may only surface at `flush` or `sync_all`, so a
/// transfer succeeds only after both.
pub(crate) trait LocalSink: Send {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> impl Future<Output = io::Result<()>> + Send + 'a;
    fn flush(&mut self) -> impl Future<Output = io::Result<()>> + Send;
    fn sync_all(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

impl LocalSink for File {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> impl Future<Output = io::Result<()>> + Send + 'a {
        AsyncWriteExt::write_all(self, data)
    }

    fn flush(&mut self) -> impl Future<Output = io::Result<()>> + Send {
        AsyncWriteExt::flush(self)
    }

    fn sync_all(&mut self) -> impl Future<Output = io::Result<()>> + Send {
        Self::sync_all(self)
    }
}
