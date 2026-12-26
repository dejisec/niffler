//! Opening a database: path and owner checks, read-only classification before any write or
//! chmod, mode changes while no connection is open, then the writer and initialization.

use std::ffi::OsString;
use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, MAIN_DB, OpenFlags, TransactionBehavior, ffi};
use tracing::{debug, warn};

use super::schema::{APPLICATION_ID, SCHEMA_VERSION, apply_migrations};
use super::{OpenMode, StoreError};
use crate::core::fs::{
    CheckError, CreateMode, OwnerPolicy, access, check_existing, create_private, verify,
};

pub(crate) const WRITER_BUSY: Duration = Duration::from_secs(10);
pub(crate) const READER_BUSY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreTuning {
    pub writer_busy: Duration,
    pub reader_busy: Duration,
}

impl Default for StoreTuning {
    fn default() -> Self {
        Self {
            writer_busy: WRITER_BUSY,
            reader_busy: READER_BUSY,
        }
    }
}

const SIDE_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

pub(crate) struct Opened {
    pub path: PathBuf,
    /// The pool's first reader.
    pub reader: Connection,
    pub writer: Option<Connection>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DbKind {
    Fresh,
    Niffler { version: i64 },
    LegacyV1,
    Foreign,
}

pub(crate) fn open_sync(
    path: &Path,
    mode: OpenMode,
    policy: OwnerPolicy,
    tuning: StoreTuning,
) -> Result<Opened, StoreError> {
    // An absolute path never starts with `file:`, which SQLite would parse as a URI even
    // without SQLITE_OPEN_URI.
    let path = std::path::absolute(path).map_err(|e| StoreError::io("resolve", path, e))?;
    match mode {
        OpenMode::ReadWrite => open_rw(path, policy, tuning),
        OpenMode::Existing => open_existing(path, policy, tuning),
        OpenMode::ReadOnly => open_ro(path, policy, tuning),
    }
}

fn open_rw(path: PathBuf, policy: OwnerPolicy, tuning: StoreTuning) -> Result<Opened, StoreError> {
    check_parent(&path, policy)?;
    ensure_main(&path, policy)?;
    refuse_unwritable(&path)?;
    if refuses_writes(&path) {
        return Err(access_denied(&path, policy));
    }
    precheck_sides(&path, policy)?;
    drop(open_recovered(&path, OpenMode::ReadWrite, policy, tuning)?);
    fix_modes(&path, OpenMode::ReadWrite, true, policy)?;
    let reader = open_classified(&path, OpenMode::ReadWrite, tuning)?;
    let mut writer =
        open_writer(&path, tuning.writer_busy)?.ok_or_else(|| access_denied(&path, policy))?;
    initialize(&mut writer, &path)?;
    postcheck_sides(&path, policy)?;
    Ok(Opened {
        path,
        reader,
        writer: Some(writer),
    })
}

fn open_existing(
    path: PathBuf,
    policy: OwnerPolicy,
    tuning: StoreTuning,
) -> Result<Opened, StoreError> {
    let path = resolve_existing(&path)?;
    let meta = std::fs::metadata(&path).map_err(|e| StoreError::io("inspect", &path, e))?;
    if !meta.is_file() {
        return Err(insecure(&path, "it is not a regular file"));
    }
    if !policy.accepts(meta.uid()) {
        return Err(insecure(
            &path,
            format!(
                "it is owned by uid {}, not by this user or root",
                meta.uid()
            ),
        ));
    }
    precheck_sides(&path, policy)?;
    refuse_unwritable(&path)?;
    drop(open_recovered(&path, OpenMode::Existing, policy, tuning)?);
    fix_modes(&path, OpenMode::Existing, meta.uid() == policy.euid, policy)?;
    let reader = open_classified(&path, OpenMode::Existing, tuning)?;
    let writer = open_writer(&path, tuning.writer_busy)?;
    Ok(Opened {
        path,
        reader,
        writer,
    })
}

fn open_ro(path: PathBuf, policy: OwnerPolicy, tuning: StoreTuning) -> Result<Opened, StoreError> {
    let path = resolve_existing(&path)?;
    let meta = std::fs::metadata(&path).map_err(|e| StoreError::io("inspect", &path, e))?;
    if !meta.is_file() {
        return Err(insecure(&path, "it is not a regular file"));
    }
    precheck_sides(&path, policy)?;
    refuse_unwritable(&path)?;
    let reader = open_recovered(&path, OpenMode::ReadOnly, policy, tuning)?;
    Ok(Opened {
        path,
        reader,
        writer: None,
    })
}

pub(crate) fn open_reader(path: &Path, busy: Duration) -> Result<Connection, StoreError> {
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| open_error(path, e, "open"))?;
    c.busy_timeout(busy)?;
    c.pragma_update(None, "foreign_keys", true)?;
    c.pragma_update(None, "query_only", true)?;
    Ok(c)
}

/// [`open_classified`], after undoing the write of a process that was killed in the middle of
/// it, if the database is ours to change.
fn open_recovered(
    path: &Path,
    mode: OpenMode,
    policy: OwnerPolicy,
    tuning: StoreTuning,
) -> Result<Connection, StoreError> {
    match open_classified(path, mode, tuning) {
        Err(StoreError::Unfinished(_)) => {
            recover(path, mode, policy, tuning)?;
            open_classified(path, mode, tuning)
        }
        result => result,
    }
}

fn open_classified(
    path: &Path,
    mode: OpenMode,
    tuning: StoreTuning,
) -> Result<Connection, StoreError> {
    let mut reader = open_reader(path, tuning.reader_busy)?;
    // One snapshot: a database that another process is just creating is new or complete.
    let kind = reader
        .transaction()
        .and_then(|tx| classify(&tx))
        .map_err(|e| classify_error(path, e, mode))?;
    refuse(kind, path, mode)?;
    Ok(reader)
}

/// `Ok(None)` when SQLite can only open the file read-only for us.
fn open_writer(path: &Path, busy: Duration) -> Result<Option<Connection>, StoreError> {
    let c = match Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(e) => {
            return match open_error(path, e, "open") {
                StoreError::AccessDenied { .. } => Ok(None),
                other => Err(other),
            };
        }
    };
    // SQLite silently falls back to O_RDONLY when O_RDWR is refused.
    if c.is_readonly(MAIN_DB)? {
        return Ok(None);
    }
    c.busy_timeout(busy)?;
    c.pragma_update(None, "foreign_keys", true)?;
    c.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(Some(c))
}

fn initialize(c: &mut Connection, path: &Path) -> Result<(), StoreError> {
    let journal: String = c.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
    if !journal.eq_ignore_ascii_case("wal") {
        warn!(
            path = %path.display(),
            journal,
            "WAL unavailable on this filesystem; serve and a running scan will block each other"
        );
    }
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Re-classified under the write lock: a concurrent creator may have won.
    let kind = classify(&tx).map_err(|e| classify_error(path, e, OpenMode::ReadWrite))?;
    match kind {
        DbKind::Fresh => apply_migrations(&tx, 0)?,
        DbKind::Niffler { version } if version < SCHEMA_VERSION => {
            apply_migrations(&tx, version)?;
        }
        other => refuse(other, path, OpenMode::ReadWrite)?,
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn classify(c: &Connection) -> rusqlite::Result<DbKind> {
    let app: i32 = c.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if app == APPLICATION_ID {
        return Ok(DbKind::Niffler { version });
    }
    if app != 0 || version != 0 {
        return Ok(DbKind::Foreign);
    }
    let objects: i64 = c.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
    if objects == 0 {
        return Ok(DbKind::Fresh);
    }
    let v1_tables: i64 = c.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type = 'table' \
         AND name IN ('scans', 'findings', 'annotations')",
        [],
        |r| r.get(0),
    )?;
    Ok(if v1_tables == 3 {
        DbKind::LegacyV1
    } else {
        DbKind::Foreign
    })
}

fn classify_error(path: &Path, e: rusqlite::Error, mode: OpenMode) -> StoreError {
    let code = e.sqlite_error().map(|e| e.extended_code.get());
    if code == Some(ffi::SQLITE_READONLY_ROLLBACK) {
        return StoreError::Unfinished(path.to_owned());
    }
    match e.sqlite_error_code() {
        Some(ErrorCode::NotADatabase) => StoreError::NotSqlite(path.to_owned()),
        Some(ErrorCode::CannotOpen | ErrorCode::ReadOnly) if mode == OpenMode::ReadOnly => {
            StoreError::Io {
                op: "open read-only",
                path: path.to_owned(),
                source: io::Error::other(format!(
                    "{e}; a WAL database needs a writable directory for its -shm file, \
                 so copy it to a writable directory first"
                )),
            }
        }
        Some(ErrorCode::CannotOpen) => open_error(path, e, "read"),
        _ => e.into(),
    }
}

fn refuse(kind: DbKind, path: &Path, mode: OpenMode) -> Result<(), StoreError> {
    let path = path.to_owned();
    match kind {
        DbKind::Niffler { version } if version == SCHEMA_VERSION => Ok(()),
        DbKind::Niffler { version } if version > SCHEMA_VERSION => Err(StoreError::TooNew {
            path,
            found: version,
            supported: SCHEMA_VERSION,
        }),
        DbKind::Niffler { .. } | DbKind::Fresh if mode == OpenMode::ReadWrite => Ok(()),
        DbKind::Fresh => Err(StoreError::Empty(path)),
        DbKind::LegacyV1 => Err(StoreError::LegacyV1(path)),
        DbKind::Niffler { .. } | DbKind::Foreign => Err(StoreError::Foreign(path)),
    }
}

fn resolve_existing(path: &Path) -> Result<PathBuf, StoreError> {
    std::fs::canonicalize(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            StoreError::NotFound(path.to_owned())
        } else {
            StoreError::io("resolve", path, e)
        }
    })
}

fn check_parent(path: &Path, policy: OwnerPolicy) -> Result<(), StoreError> {
    let parent = path.parent().unwrap_or(Path::new("/"));
    let meta = std::fs::metadata(parent).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => StoreError::NoDirectory {
            path: path.to_owned(),
            dir: parent.to_owned(),
        },
        _ => StoreError::io("create", path, e),
    })?;
    if meta.mode() & 0o1002 == 0o002 {
        return Err(insecure(
            path,
            format!(
                "its directory {} is world-writable without the sticky bit",
                parent.display()
            ),
        ));
    }
    if !policy.accepts(meta.uid()) {
        warn!(
            dir = %parent.display(),
            owner = meta.uid(),
            "the database directory belongs to another user, who can replace the file"
        );
    }
    Ok(())
}

fn ensure_main(path: &Path, policy: OwnerPolicy) -> Result<(), StoreError> {
    for _ in 0..3 {
        match check_existing(path, policy) {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => match create_private(path, CreateMode::New, policy) {
                Ok(_) => return Ok(()),
                Err(CheckError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(StoreError::from_check(path, "create", e)),
            },
            Err(e) => return Err(StoreError::from_check(path, "inspect", e)),
        }
    }
    Err(insecure(path, "it keeps appearing and disappearing"))
}

pub(super) fn side_paths(path: &Path) -> [PathBuf; 3] {
    SIDE_SUFFIXES.map(|suffix| {
        let mut s = OsString::from(path.as_os_str());
        s.push(suffix);
        PathBuf::from(s)
    })
}

fn precheck_sides(path: &Path, policy: OwnerPolicy) -> Result<(), StoreError> {
    // Running as root, SQLite chowns the sides it creates to the database's owner, who already
    // controls what the database holds.
    let db_owner = std::fs::symlink_metadata(path)
        .ok()
        .filter(|_| policy.euid == 0)
        .map(|m| OwnerPolicy {
            euid: 0,
            sudo: Some((m.uid(), m.gid())),
        });
    for side in side_paths(path) {
        check_existing(&side, policy)
            .or_else(|e| db_owner.map_or(Err(e), |owner| check_existing(&side, owner)))
            .map_err(|e| StoreError::from_check(&side, "inspect", e))?;
    }
    Ok(())
}

/// After SQLite created `-wal`/`-shm` and before any secret is written: a side file planted
/// since the pre-check must not survive.
fn postcheck_sides(path: &Path, policy: OwnerPolicy) -> Result<(), StoreError> {
    for side in side_paths(path) {
        let Some(meta) = check_existing(&side, policy)
            .map_err(|e| StoreError::from_check(&side, "inspect", e))?
        else {
            continue;
        };
        if meta.mode() & 0o077 != 0 {
            return Err(insecure(
                &side,
                format!(
                    "it is accessible to other users (mode {:04o})",
                    meta.mode() & 0o7777
                ),
            ));
        }
    }
    Ok(())
}

/// Removes the `-wal`/`-shm` files when no connection has the database open: reading opens the
/// WAL, and a read-write close checkpoints and unlinks it only under an EXCLUSIVE lock, which
/// any other connection prevents. Without `had_writer` a WAL holding frames is left alone, so a
/// read-only store never writes to the database file. A database of ours that is read-only gets
/// its owner write bit for as long as SQLite takes to open it.
pub(crate) fn tidy(path: &Path, policy: OwnerPolicy, had_writer: bool) {
    let [wal, shm, _] = side_paths(path);
    let wal_len = std::fs::symlink_metadata(&wal).ok().map(|m| m.len());
    if wal_len.is_none() && std::fs::symlink_metadata(&shm).is_err() {
        return;
    }
    if (!had_writer && wal_len.is_some_and(|n| n > 0)) || precheck_sides(path, policy).is_err() {
        return;
    }
    let result = tidy_connection(path, policy).and_then(|c| {
        c.query_row("SELECT count(*) FROM sqlite_schema", [], |r| {
            r.get::<_, i64>(0)
        })?;
        c.close().map_err(|(_, e)| e.into())
    });
    if let Err(e) = result {
        debug!(path = %path.display(), "the side files stay: {e}");
    }
}

fn tidy_connection(path: &Path, policy: OwnerPolicy) -> Result<Connection, StoreError> {
    let unlocked = if refuses_writes(path) {
        Some(Unlocked::new(path, policy)?)
    } else {
        None
    };
    let [wal, shm, _] = side_paths(path);
    for side in [wal, shm] {
        fix_mode(&side, false, policy, |m| restored(m, policy))?;
    }
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    // Before the first query, when this connection has no locks yet that closing the descriptor
    // would drop.
    drop(unlocked);
    if c.is_readonly(MAIN_DB)? {
        return Err(StoreError::ReadOnly);
    }
    Ok(c)
}

/// Our own read-only file with its owner write bit set until this is dropped.
pub(super) struct Unlocked {
    file: File,
    mode: u32,
}

impl Unlocked {
    pub(super) fn new(path: &Path, policy: OwnerPolicy) -> Result<Self, StoreError> {
        let failed = |e| StoreError::io("unlock", path, e);
        let file = open_plain(path).map_err(failed)?;
        let meta = file.metadata().map_err(failed)?;
        verify(path, &meta, policy).map_err(|e| StoreError::from_check(path, "unlock", e))?;
        let mode = meta.mode() & 0o7777;
        if meta.uid() != policy.euid || mode & 0o200 != 0 {
            return Err(access_denied(path, policy));
        }
        file.set_permissions(Permissions::from_mode(mode | 0o200))
            .map_err(failed)?;
        Ok(Self { file, mode })
    }
}

impl Drop for Unlocked {
    fn drop(&mut self) {
        let set = self.mode | 0o200;
        let Ok(now) = self.file.metadata().map(|m| m.mode() & 0o7777) else {
            return;
        };
        // Another niffler may have removed the group and other bits. Any other mode was set by
        // someone else and stays.
        if (now == set || now == set & 0o700)
            && let Err(e) = self
                .file
                .set_permissions(Permissions::from_mode(now & !0o200))
        {
            warn!("cannot make the database read-only again: {e}");
        }
    }
}

/// Removes group and other bits when `tighten`, and gives us back read and write access to our
/// own `-wal` and `-shm` when we may write to the database: SQLite made them as read-only as the
/// database once was, and would then only read. The database keeps its owner bits.
///
/// Only while this process has no connection to the database: closing any descriptor of a file
/// drops all POSIX locks the process holds on it, and SQLite does not take them again.
fn fix_modes(
    path: &Path,
    mode: OpenMode,
    tighten: bool,
    policy: OwnerPolicy,
) -> Result<(), StoreError> {
    let keep = if tighten { 0o700 } else { 0o7777 };
    fix_mode(path, mode == OpenMode::Existing, policy, |m| {
        m.mode() & keep
    })?;
    let writable = access(path, libc::W_OK).is_ok();
    for side in side_paths(path) {
        fix_mode(&side, false, policy, |m| {
            let mode = if writable {
                restored(m, policy)
            } else {
                m.mode()
            };
            mode & keep
        })?;
    }
    Ok(())
}

fn restored(m: &Metadata, policy: OwnerPolicy) -> u32 {
    let ours = m.uid() == policy.euid;
    m.mode() | if ours { 0o600 } else { 0 }
}

fn fix_mode(
    path: &Path,
    links_ok: bool,
    policy: OwnerPolicy,
    wanted: impl Fn(&Metadata) -> u32,
) -> Result<(), StoreError> {
    let modes = |m: &Metadata| (m.mode() & 0o7777, wanted(m) & 0o7777);
    let cannot = |e: io::Error| insecure(path, format!("cannot change its mode to 0600: {e}"));
    let (mode, want) = match std::fs::symlink_metadata(path) {
        Ok(meta) => modes(&meta),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(cannot(e)),
    };
    if mode == want {
        return Ok(());
    }
    let file = match open_plain(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(cannot(e)),
    };
    let meta = file.metadata().map_err(cannot)?;
    if !(links_ok && meta.is_file() && policy.accepts(meta.uid())) {
        verify(path, &meta, policy).map_err(|e| StoreError::from_check(path, "inspect", e))?;
    }
    let (mode, want) = modes(&meta);
    if mode != want {
        file.set_permissions(Permissions::from_mode(want))
            .map_err(cannot)?;
        if mode & !want == 0 {
            debug!(path = %path.display(), "changed permissions from {mode:04o} to {want:04o}");
        } else {
            warn!(path = %path.display(), "restricted permissions from {mode:04o} to {want:04o}");
        }
    }
    Ok(())
}

/// A FIFO or symlink swapped in after the checks neither blocks nor is followed.
fn open_plain(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// Only `EACCES` counts: a libc that emulates `faccessat` can fail in other ways, and
/// `open_writer` still notices a database it cannot write to.
fn refuses_writes(path: &Path) -> bool {
    access(path, libc::W_OK).is_err_and(|e| e.raw_os_error() == Some(libc::EACCES))
}

const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

/// Rolls back the hot `-journal` that made classification fail, if the write was ours. The
/// journal may also be left from an earlier file of this name, and would then destroy this one.
/// That of a database still being created empties the file, so there must be nothing to lose;
/// any other must hold the first page of this very database.
fn recover(
    path: &Path,
    mode: OpenMode,
    policy: OwnerPolicy,
    tuning: StoreTuning,
) -> Result<(), StoreError> {
    let [wal, _, journal] = side_paths(path);
    let log = match header(&journal) {
        Ok(log) => log,
        // Another process has just rolled it back.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(access_denied(&journal, policy));
        }
        Err(e) => return Err(StoreError::io("read", &journal, e)),
    };
    let head = header(path).map_err(|e| StoreError::io("read", path, e))?;
    // SQLite never writes to both, so one of them is from another database.
    let has_wal = std::fs::symlink_metadata(&wal).is_ok_and(|m| m.len() > 0);
    let created = log.starts_with(&JOURNAL_MAGIC) && be32(&log, 16) == Some(0);
    let undoable = if created {
        holds_nothing(path, &head)
    } else {
        be32(&head, 68) == Some(APPLICATION_ID as u32)
            && belongs_to(&journal, path).unwrap_or(false)
    };
    if (has_wal || !undoable) && !journal.exists() {
        // Rolled back by another process while this one was looking.
        return Ok(());
    }
    match mode {
        _ if has_wal || !undoable => Err(StoreError::StrayJournal(path.to_owned())),
        OpenMode::Existing | OpenMode::ReadOnly if created => {
            Err(StoreError::Empty(path.to_owned()))
        }
        OpenMode::ReadOnly => Err(StoreError::Unfinished(path.to_owned())),
        OpenMode::ReadWrite | OpenMode::Existing => roll_back(path, mode, policy, tuning),
    }
}

/// Whether the journal was written for this database as it is now. If it has page 1, that must
/// be the page the database has, or the one it had a commit ago. A big transaction can reach the
/// database before it changes page 1, but only until it needs another page: the size is then
/// still the one in the journal.
fn belongs_to(journal: &Path, path: &Path) -> io::Result<bool> {
    let journal = open_plain(journal)?;
    let mut log = [0; 28];
    journal.read_exact_at(&mut log, 0)?;
    let db = open_plain(path)?;
    let old = match journaled_page_1(&journal) {
        // The end was not written, and so not used either.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => None,
        result => result?,
    };
    let Some(old) = old else {
        let mut head = [0; 100];
        db.read_exact_at(&mut head, 0)?;
        let (pages, page) = (be32(&log, 16), be32(&log, 24));
        let size = u64::from(pages.unwrap_or(0)) * u64::from(page.unwrap_or(0));
        return Ok(be32(&head, 28) == pages && db.metadata()?.len() == size);
    };
    let mut now = vec![0; old.len()];
    db.read_exact_at(&mut now, 0)?;
    if now == old {
        return Ok(true);
    }
    let counter = |page: &[u8]| be32(page, 24).unwrap_or(0);
    // A commit changes the version of the file format, the counter and page counts, and the
    // counter's copy with the SQLite version.
    let rest = |page: &[u8]| [&page[..18], &page[20..24], &page[40..92], &page[100..]].concat();
    Ok(counter(&now) == counter(&old).wrapping_add(1) && rest(&now) == rest(&old))
}

/// A journal is a list of segments: a header padded to a sector, then as many records of page
/// number, page and checksum as the header says.
fn journaled_page_1(journal: &File) -> io::Result<Option<Vec<u8>>> {
    let len = journal.metadata()?.len();
    let mut at = 0;
    let mut sizes = None;
    while at < len {
        let mut head = [0; 28];
        journal.read_exact_at(&mut head, at)?;
        let field = |at| u64::from(be32(&head, at).unwrap_or(0));
        // The sizes in the first header count for all.
        let (sector, page) = *sizes.get_or_insert((field(20), field(24)));
        if !head.starts_with(&JOURNAL_MAGIC)
            || !(32..=0x10000).contains(&sector)
            || !(512..=0x10000).contains(&page)
        {
            return Ok(None);
        }
        let first = at + sector;
        let records = match field(8) {
            0xffff_ffff => len.saturating_sub(first) / (page + 8),
            n => n,
        };
        for n in 0..records {
            let record = first + n * (page + 8);
            let mut number = [0; 4];
            journal.read_exact_at(&mut number, record)?;
            if number == [0, 0, 0, 1] {
                let mut old = vec![0; page as usize];
                journal.read_exact_at(&mut old, record + 4)?;
                return Ok(Some(old));
            }
        }
        at = (first + records * (page + 8)).next_multiple_of(sector);
    }
    Ok(None)
}

/// Whether the file is what creating a database can leave: no header yet, no tables, or our
/// tables without a scan.
fn holds_nothing(path: &Path, head: &[u8]) -> bool {
    if head.iter().all(|b| *b == 0) {
        return true;
    }
    let empty = |c: Connection| match classify(&c)? {
        DbKind::Fresh => Ok(true),
        DbKind::Niffler { .. } => {
            c.query_row("SELECT NOT EXISTS (SELECT 1 FROM scans)", [], |r| r.get(0))
        }
        DbKind::LegacyV1 | DbKind::Foreign => Ok(false),
    };
    open_immutable(path).and_then(empty).unwrap_or(false)
}

/// The first query of a writer rolls back a hot journal, once SQLite has made sure under its
/// own lock that no process is still writing it.
fn roll_back(
    path: &Path,
    mode: OpenMode,
    policy: OwnerPolicy,
    tuning: StoreTuning,
) -> Result<(), StoreError> {
    if refuses_writes(path) {
        return Err(access_denied(path, policy));
    }
    let [_, _, journal] = side_paths(path);
    fix_mode(&journal, false, policy, |m| restored(m, policy))?;
    let writer =
        open_writer(path, tuning.writer_busy)?.ok_or_else(|| access_denied(path, policy))?;
    writer
        .query_row("SELECT count(*) FROM sqlite_schema", [], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(|e| classify_error(path, e, mode))?;
    warn!(path = %path.display(), "undid a write that was interrupted");
    writer.close().map_err(|(_, e)| e.into())
}

/// The first 100 bytes, which hold the header of a database and of a journal. Not while a
/// connection is open, as for [`fix_modes`].
fn header(path: &Path) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    open_plain(path)?.take(100).read_to_end(&mut head)?;
    Ok(head)
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let field = bytes.get(at..at + 4)?;
    Some(u32::from_be_bytes(field.try_into().ok()?))
}

/// Refuses a file that no permission would make usable. An ordinary read-only connection would
/// leave side files as read-only as the file, and its own application could then not write to it.
fn refuse_unwritable(path: &Path) -> Result<(), StoreError> {
    if !refuses_writes(path) {
        return Ok(());
    }
    let Ok(c) = open_immutable(path) else {
        return Ok(());
    };
    match classify(&c) {
        Ok(kind) => refuse(kind, path, OpenMode::ReadWrite),
        Err(e) if e.sqlite_error_code() == Some(ErrorCode::NotADatabase) => {
            Err(StoreError::NotSqlite(path.to_owned()))
        }
        Err(_) => Ok(()),
    }
}

/// Reads the database file alone: no locks, no side files, and nothing of a WAL or a journal.
fn open_immutable(path: &Path) -> rusqlite::Result<Connection> {
    let mut uri = String::from("file://");
    for b in path.as_os_str().as_bytes() {
        match b {
            b'/' | b'.' | b'-' | b'_' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' => {
                uri.push(char::from(*b));
            }
            _ => uri.push_str(&format!("%{b:02X}")),
        }
    }
    uri.push_str("?immutable=1");
    Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
    )
}

fn insecure(path: &Path, reason: impl Into<String>) -> StoreError {
    StoreError::Insecure {
        path: path.to_owned(),
        reason: reason.into(),
    }
}

fn access_denied(path: &Path, policy: OwnerPolicy) -> StoreError {
    let (owner, mode) = std::fs::metadata(path)
        .map(|m| (m.uid(), m.mode() & 0o7777))
        .unwrap_or_default();
    StoreError::AccessDenied {
        path: path.to_owned(),
        owner,
        mode,
        euid: policy.euid,
    }
}

/// SQLite reports EACCES as CANTOPEN without the errno; the filesystem tells us which it was.
fn open_error(path: &Path, e: rusqlite::Error, op: &'static str) -> StoreError {
    if e.sqlite_error_code() != Some(ErrorCode::CannotOpen) {
        return e.into();
    }
    match access(path, libc::R_OK) {
        Err(io) if io.kind() == io::ErrorKind::PermissionDenied => {
            access_denied(path, OwnerPolicy::current())
        }
        _ => StoreError::Io {
            op,
            path: path.to_owned(),
            source: io::Error::other(e),
        },
    }
}
