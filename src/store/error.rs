use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::ErrorCode;

use super::types::{FindingId, ScanId};
use crate::core::fs::CheckError;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(
        "database {} does not exist; create it with niffler scan, or name another one with --db",
        .0.display()
    )]
    NotFound(PathBuf),
    #[error("{} is not an SQLite database", .0.display())]
    NotSqlite(PathBuf),
    #[error("{} is an SQLite database that niffler did not create; refusing to use it", .0.display())]
    Foreign(PathBuf),
    #[error(
        "{} was created by niffler 1.x, which this version cannot read; the file was not changed. \
         Scan again into a new one: niffler scan <TARGET> --db new.db",
        .0.display()
    )]
    LegacyV1(PathBuf),
    #[error("{} uses schema v{found}; this niffler supports v{supported}; upgrade niffler", path.display())]
    TooNew {
        path: PathBuf,
        found: i64,
        supported: i64,
    },
    #[error(
        "{} contains no niffler data; run niffler scan first, or name another database with --db",
        .0.display()
    )]
    Empty(PathBuf),
    #[error(
        "a write to {} was interrupted and must be undone before the database can be read; \
         run niffler scan or niffler serve on it once",
        .0.display()
    )]
    Unfinished(PathBuf),
    #[error(
        "{db} has a -journal file with a write that niffler cannot safely undo; both were left \
         unchanged. Copy both files first. If another program or niffler 1.x created the \
         database, open it with that one; only if you copied the database there, move the older \
         {db}-journal away",
        db = .0.display()
    )]
    StrayJournal(PathBuf),
    #[error("refusing to use {}: {reason}", path.display())]
    Insecure { path: PathBuf, reason: String },
    #[error(
        "cannot open {}: permission denied (owner uid {owner}, mode {mode:04o}, you are uid {euid}); \
         if it was created with sudo, run `sudo chown $(id -u):$(id -g)` on it and its -wal/-shm files",
        path.display()
    )]
    AccessDenied {
        path: PathBuf,
        owner: u32,
        mode: u32,
        euid: u32,
    },
    #[error("finding {0} not found")]
    FindingNotFound(FindingId),
    #[error("scan {0} not found")]
    ScanNotFound(ScanId),
    #[error("database is open read-only")]
    ReadOnly,
    #[error("database is locked by another writer")]
    Busy(#[source] rusqlite::Error),
    #[error("all database readers are busy")]
    ReadersExhausted,
    #[error("export stream stalled: the consumer did not read for {0:?}")]
    StreamStalled(Duration),
    #[error(
        "cannot create {}: directory {} does not exist; create it or choose another path with --db",
        path.display(),
        dir.display()
    )]
    NoDirectory { path: PathBuf, dir: PathBuf },
    #[error("{op} {}: {source}", path.display())]
    Io {
        op: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("database connection closed")]
    Closed,
    #[error(transparent)]
    Sqlite(rusqlite::Error),
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::Busy(e),
            Some(ErrorCode::ReadOnly) => Self::ReadOnly,
            _ => Self::Sqlite(e),
        }
    }
}

impl From<tokio_rusqlite::Error<StoreError>> for StoreError {
    fn from(e: tokio_rusqlite::Error<StoreError>) -> Self {
        match e {
            tokio_rusqlite::Error::Error(e) => e,
            _ => Self::Closed,
        }
    }
}

impl StoreError {
    pub(crate) fn from_check(path: &Path, op: &'static str, e: CheckError) -> Self {
        match e {
            CheckError::Insecure(i) => Self::Insecure {
                path: i.path,
                reason: i.reason,
            },
            CheckError::Io(source) => Self::Io {
                op,
                path: path.to_owned(),
                source,
            },
        }
    }

    pub(crate) fn io(op: &'static str, path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            op,
            path: path.to_owned(),
            source,
        }
    }

    #[must_use]
    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Busy(_) | Self::ReadersExhausted)
    }

    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            Self::NotFound(_) | Self::FindingNotFound(_) | Self::ScanNotFound(_)
        )
    }

    /// The only exit-code classifier for store errors: the database the user named cannot be
    /// used as is (exit 2).
    #[must_use]
    pub fn is_usage(&self) -> bool {
        matches!(
            self,
            Self::NotFound(_)
                | Self::NotSqlite(_)
                | Self::Foreign(_)
                | Self::LegacyV1(_)
                | Self::TooNew { .. }
                | Self::Empty(_)
                | Self::Unfinished(_)
                | Self::StrayJournal(_)
                | Self::Insecure { .. }
                | Self::AccessDenied { .. }
        )
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::ffi;

    use super::*;

    fn sqlite(code: i32) -> StoreError {
        rusqlite::Error::SqliteFailure(ffi::Error::new(code), None).into()
    }

    #[test]
    fn a_database_that_cannot_be_used_as_it_is_is_a_usage_error() {
        let p = || PathBuf::from("/x");
        let io = || std::io::Error::other("x");
        let too_new = StoreError::TooNew {
            path: p(),
            found: 3,
            supported: 2,
        };
        let insecure = StoreError::Insecure {
            path: p(),
            reason: String::new(),
        };
        let denied = StoreError::AccessDenied {
            path: p(),
            owner: 0,
            mode: 0,
            euid: 1,
        };
        let no_directory = StoreError::NoDirectory {
            path: p(),
            dir: p(),
        };
        let stalled = StoreError::StreamStalled(Duration::ZERO);
        for (e, usage, busy, not_found) in [
            (StoreError::NotFound(p()), true, false, true),
            (StoreError::NotSqlite(p()), true, false, false),
            (StoreError::Foreign(p()), true, false, false),
            (StoreError::LegacyV1(p()), true, false, false),
            (too_new, true, false, false),
            (StoreError::Empty(p()), true, false, false),
            (StoreError::Unfinished(p()), true, false, false),
            (StoreError::StrayJournal(p()), true, false, false),
            (insecure, true, false, false),
            (denied, true, false, false),
            (
                StoreError::FindingNotFound(FindingId(1)),
                false,
                false,
                true,
            ),
            (StoreError::ScanNotFound(ScanId(1)), false, false, true),
            (StoreError::ReadOnly, false, false, false),
            (sqlite(ffi::SQLITE_READONLY), false, false, false),
            (sqlite(ffi::SQLITE_BUSY), false, true, false),
            (sqlite(ffi::SQLITE_LOCKED), false, true, false),
            (sqlite(ffi::SQLITE_FULL), false, false, false),
            (StoreError::ReadersExhausted, false, true, false),
            (stalled, false, false, false),
            (StoreError::io("create", &p(), io()), false, false, false),
            (no_directory, false, false, false),
            (StoreError::Closed, false, false, false),
        ] {
            let got = (e.is_usage(), e.is_busy(), e.is_not_found());
            assert_eq!(got, (usage, busy, not_found), "{e:?}");
        }
        let read_only = sqlite(ffi::SQLITE_READONLY);
        assert!(matches!(read_only, StoreError::ReadOnly), "{read_only:?}");
    }
}
