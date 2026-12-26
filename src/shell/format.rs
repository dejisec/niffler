use std::fmt::Write as _;

use chrono::{DateTime, Local, TimeZone};

use crate::core::display::{escape_bytes, human_size, mode_octal, mode_string};
use crate::nfs::{DirEntry, NfsAttrs, NfsFh, NfsFileType};
use crate::shell::error::ShellError;

/// The `ls -l` type column.
pub(crate) const fn type_char(ft: NfsFileType) -> char {
    match ft {
        NfsFileType::Directory => 'd',
        NfsFileType::Symlink => 'l',
        NfsFileType::Regular => '-',
        NfsFileType::Block => 'b',
        NfsFileType::Char => 'c',
        NfsFileType::Fifo => 'p',
        NfsFileType::Socket => 's',
        NfsFileType::Other => '?',
    }
}

const fn type_name(ft: NfsFileType) -> &'static str {
    match ft {
        NfsFileType::Regular => "regular file",
        NfsFileType::Directory => "directory",
        NfsFileType::Symlink => "symbolic link",
        NfsFileType::Block => "block device",
        NfsFileType::Char => "character device",
        NfsFileType::Fifo => "fifo",
        NfsFileType::Socket => "socket",
        NfsFileType::Other => "other",
    }
}

/// `-rwsr-xr-x`: the type and the permission bits, suid/sgid/sticky included.
pub(crate) fn mode_column(a: &NfsAttrs) -> String {
    let mut s = String::with_capacity(10);
    s.push(type_char(a.file_type));
    s.push_str(&mode_string(a.mode));
    s
}

/// `%Y-%m-%d %H:%M` in the local time zone.
pub(crate) fn local_time(secs: u64) -> String {
    time_in(secs, &Local)
}

fn time_in<Tz: TimeZone>(secs: u64, tz: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    i64::try_from(secs)
        .ok()
        .and_then(|s| DateTime::from_timestamp(s, 0))
        .map_or_else(
            || "????-??-?? ??:??".to_owned(),
            |t| t.with_timezone(tz).format("%Y-%m-%d %H:%M").to_string(),
        )
}

/// One `ls -l` line, display-safe: mode, uid, gid, size (`human`: `1.2 KiB`), local mtime,
/// name and, for a link, `-> target` (`None` when it could not be read: `-> ?`).
pub(crate) fn long_line(entry: &DirEntry, human: bool, target: Option<Option<&[u8]>>) -> String {
    long_line_at(entry, human, target, local_time)
}

fn long_line_at(
    entry: &DirEntry,
    human: bool,
    target: Option<Option<&[u8]>>,
    when: impl Fn(u64) -> String,
) -> String {
    let a = &entry.attrs;
    let size = if human {
        human_size(a.size)
    } else {
        a.size.to_string()
    };
    let mut line = format!(
        "{} {:>6} {:>6} {:>10} {} {}",
        mode_column(a),
        a.uid,
        a.gid,
        size,
        when(a.mtime),
        entry.name.to_escaped()
    );
    match target {
        Some(Some(t)) => {
            line.push_str(" -> ");
            line.push_str(&escape_bytes(t));
        }
        Some(None) => line.push_str(" -> ?"),
        None => {}
    }
    line
}

/// `path` is a display path; the lines are display-safe.
pub(crate) fn stat_lines(path: &str, a: &NfsAttrs, target: Option<&[u8]>) -> Vec<String> {
    stat_lines_at(path, a, target, local_time)
}

fn stat_lines_at(
    path: &str,
    a: &NfsAttrs,
    target: Option<&[u8]>,
    when: impl Fn(u64) -> String,
) -> Vec<String> {
    let mut lines = vec![
        format!("path:   {path}"),
        format!("type:   {}", type_name(a.file_type)),
        format!("mode:   {} ({})", mode_octal(a.mode), mode_column(a)),
        format!("uid:    {}", a.uid),
        format!("gid:    {}", a.gid),
        format!("size:   {} ({})", a.size, human_size(a.size)),
        format!("mtime:  {} ({})", when(a.mtime), a.mtime),
        format!("fileid: {}", a.fileid),
    ];
    if let Some(fsid) = a.fsid {
        lines.push(format!("fsid:   {fsid}"));
    }
    if let Some(t) = target {
        lines.push(format!("target: {}", escape_bytes(t)));
    }
    lines
}

pub(crate) fn handle_to_hex(fh: &NfsFh) -> String {
    let mut s = String::with_capacity(fh.as_bytes().len() * 2);
    for b in fh.as_bytes() {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Takes an even number of hex digits, 1..=`max_len` bytes.
pub(crate) fn handle_from_hex(hex: &str, max_len: usize) -> Result<NfsFh, ShellError> {
    let bad = |why: &str| ShellError::Usage(format!("invalid handle: {why}"));
    if hex.is_empty() {
        return Err(bad("empty"));
    }
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("not hex"));
    }
    if !hex.len().is_multiple_of(2) {
        return Err(bad("odd number of hex digits"));
    }
    if hex.len() / 2 > max_len {
        return Err(bad(&format!("longer than {max_len} bytes")));
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'A' + 10,
    };
    let bytes = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| (digit(hi) << 4) | digit(lo))
        .collect::<Vec<u8>>();
    Ok(NfsFh::new(bytes))
}
