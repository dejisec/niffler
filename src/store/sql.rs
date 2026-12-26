//! Conversions at the SQLite boundary. `u64` never crosses it directly: writes clamp to
//! `i64::MAX` and reads clamp negatives to 0.

use chrono::{DateTime, Utc};
use rusqlite::types::{Assign, FromSql, FromSqlError, FromSqlResult, Type, ValueRef};
use rusqlite::{Row, ToSql};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::types::{FindingId, ScanId, ScanKind, ScanStatus, WalkState};
use crate::core::{ServerPath, Triage};

pub(crate) fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

pub(crate) fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

pub(crate) fn epoch(t: DateTime<Utc>) -> i64 {
    t.timestamp()
}

pub(crate) fn now() -> i64 {
    epoch(Utc::now())
}

pub(crate) fn from_epoch(secs: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(secs, 0)
}

/// Like `from_epoch`, for NOT NULL columns: an unrepresentable value reads as the epoch.
pub(crate) fn from_epoch_or_zero(secs: i64) -> DateTime<Utc> {
    from_epoch(secs).unwrap_or_default()
}

/// Like `from_epoch`, for NOT NULL columns: an unrepresentable value reads as the nearest
/// representable time.
pub(crate) fn clamp_epoch(secs: i64) -> DateTime<Utc> {
    let secs = secs.clamp(
        DateTime::<Utc>::MIN_UTC.timestamp(),
        DateTime::<Utc>::MAX_UTC.timestamp(),
    );
    from_epoch(secs).unwrap_or_default()
}

/// A TEXT column that may hold invalid UTF-8 (or, outside STRICT tables, any type), read
/// lossily instead of failing the row.
pub(crate) fn text_lossy(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<String>> {
    Ok(match row.get_ref(idx)? {
        ValueRef::Null => None,
        ValueRef::Text(b) | ValueRef::Blob(b) => Some(String::from_utf8_lossy(b).into_owned()),
        ValueRef::Integer(i) => Some(i.to_string()),
        ValueRef::Real(f) => Some(f.to_string()),
    })
}

pub(crate) fn to_json<T: Serialize + ?Sized>(v: &T) -> rusqlite::Result<String> {
    serde_json::to_string(v).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
}

pub(crate) fn json_col<T: DeserializeOwned>(row: &Row<'_>, idx: usize) -> rusqlite::Result<T> {
    let text: String = row.get(idx)?;
    serde_json::from_str(&text)
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(idx, Type::Text, Box::new(e)))
}

pub(crate) fn opt_json_col<T: DeserializeOwned>(
    row: &Row<'_>,
    idx: usize,
) -> rusqlite::Result<Option<T>> {
    let text: Option<String> = row.get(idx)?;
    text.map(|t| {
        serde_json::from_str(&t)
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(idx, Type::Text, Box::new(e)))
    })
    .transpose()
}

/// The serde name of a unit variant, e.g. `MisconfigKind::NoRootSquash` → `no_root_squash`.
pub(crate) fn enum_text<T: Serialize>(v: T) -> rusqlite::Result<String> {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => Ok(s),
        Ok(other) => Err(rusqlite::Error::ToSqlConversionFailure(
            format!("not a unit variant: {other}").into(),
        )),
        Err(e) => Err(rusqlite::Error::ToSqlConversionFailure(Box::new(e))),
    }
}

pub(crate) fn enum_col<T: DeserializeOwned>(row: &Row<'_>, idx: usize) -> rusqlite::Result<T> {
    let text: String = row.get(idx)?;
    serde_json::from_value(serde_json::Value::String(text))
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(idx, Type::Text, Box::new(e)))
}

pub(crate) fn opt_enum_col<T: DeserializeOwned>(
    row: &Row<'_>,
    idx: usize,
) -> rusqlite::Result<Option<T>> {
    let text: Option<String> = row.get(idx)?;
    text.map(|t| {
        serde_json::from_value(serde_json::Value::String(t))
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(idx, Type::Text, Box::new(e)))
    })
    .transpose()
}

pub(crate) fn u32_col(v: Option<i64>) -> u32 {
    v.and_then(|v| u32::try_from(v).ok()).unwrap_or(0)
}

/// `None` for NULL or a value outside `u32`.
pub(crate) fn opt_u32_col(v: Option<i64>) -> Option<u32> {
    v.and_then(|v| u32::try_from(v).ok())
}

fn bad_text(what: &'static str, s: &str) -> FromSqlError {
    FromSqlError::Other(format!("invalid {what} {s:?}").into())
}

impl ToSql for Triage {
    fn to_sql(&self, a: Assign<'_>) -> rusqlite::Result<()> {
        a.assign_int(i64::from(self.rank()))
    }
}

impl FromSql for Triage {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let rank = i64::column_result(value)?;
        Self::from_rank(rank).ok_or(FromSqlError::OutOfRange(rank))
    }
}

impl ToSql for ServerPath {
    fn to_sql(&self, a: Assign<'_>) -> rusqlite::Result<()> {
        a.assign_transient_text(self.as_str())
    }
}

macro_rules! id_sql {
    ($t:ty) => {
        impl ToSql for $t {
            fn to_sql(&self, a: Assign<'_>) -> rusqlite::Result<()> {
                a.assign_int(self.0)
            }
        }

        impl FromSql for $t {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                i64::column_result(value).map(Self)
            }
        }
    };
}
id_sql!(ScanId);
id_sql!(FindingId);

macro_rules! text_enum_sql {
    ($t:ty, $what:literal) => {
        impl ToSql for $t {
            fn to_sql(&self, a: Assign<'_>) -> rusqlite::Result<()> {
                a.assign_transient_text(self.as_str())
            }
        }

        impl FromSql for $t {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                let s = value.as_str()?;
                Self::parse(s).ok_or_else(|| bad_text($what, s))
            }
        }
    };
}
text_enum_sql!(ScanKind, "scan kind");
text_enum_sql!(ScanStatus, "scan status");
text_enum_sql!(WalkState, "walk state");

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::*;
    use crate::core::{CheckStatus, ExportSource, MisconfigKind, NfsVersion};

    /// Databases and exports hold these texts, so none of them may ever change.
    #[test]
    fn every_stored_name_is_fixed_and_reads_back() {
        let db = Connection::open_in_memory().unwrap();
        macro_rules! names {
            ($t:ident, $as_str:expr; $($v:ident $text:literal),+) => {$(
                assert_eq!($as_str($t::$v), $text);
                assert_eq!(enum_text($t::$v).unwrap(), $text);
                let back = |r: &Row<'_>| Ok((enum_col(r, 0)?, opt_enum_col(r, 0)?));
                let back: ($t, Option<$t>) = db.query_row("SELECT ?1", [$text], back).unwrap();
                assert_eq!(back, ($t::$v, Some($t::$v)));
            )+};
        }
        macro_rules! columns {
            ($t:ident: $($v:ident $text:literal),+) => {$(
                assert_eq!($t::$v.as_str(), $text);
                assert_eq!(enum_text($t::$v).unwrap(), $text);
                let sql = "SELECT ?1, typeof(?1)";
                let (back, kind): ($t, String) =
                    db.query_row(sql, [$t::$v], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
                assert_eq!((back, kind.as_str()), ($t::$v, "text"));
            )+
                let unknown = db.query_row("SELECT 'x'", [], |r| r.get::<_, $t>(0));
                assert!(unknown.is_err(), "unknown {}", stringify!($t));
            };
        }
        names!(MisconfigKind, MisconfigKind::as_str; NoRootSquash "no_root_squash",
            InsecurePort "insecure_port", SubtreeEscape "subtree_escape",
            WorldExport "world_export");
        names!(CheckStatus, CheckStatus::as_str; Confirmed "confirmed", Indicated "indicated",
            NotDetected "not_detected", Inconclusive "inconclusive",
            NotApplicable "not_applicable");
        names!(NfsVersion, NfsVersion::as_str; V3 "v3", V4 "v4");
        names!(ExportSource, |v| enum_text(v).unwrap(); MountList "mount_list",
            V4PseudoRoot "v4_pseudo_root", Explicit "explicit");
        columns!(ScanKind: Recon "recon", Enumerate "enumerate", Scan "scan", Shell "shell");
        columns!(ScanStatus: Running "running", Completed "completed",
            Interrupted "interrupted", Failed "failed");
        columns!(WalkState: Complete "complete", Partial "partial", Covered "covered",
            Denied "denied", Unreachable "unreachable", HostUnavailable "host_unavailable",
            Failed "failed", Cancelled "cancelled", NotWalked "not_walked", Unknown "unknown");
    }

    #[test]
    fn a_triage_is_stored_as_its_rank() {
        let db = Connection::open_in_memory().unwrap();
        for (triage, rank) in [
            (Triage::Green, 0),
            (Triage::Yellow, 1),
            (Triage::Red, 2),
            (Triage::Black, 3),
        ] {
            let (stored, back): (i64, Triage) = db
                .query_row("SELECT ?1, ?1", [triage], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap();
            assert_eq!((stored, back), (rank, triage));
        }
        for bad in ["4", "-1", "'red'", "NULL"] {
            let read = db.query_row(&format!("SELECT {bad}"), [], |r| r.get::<_, Triage>(0));
            assert!(read.is_err(), "{bad}: {read:?}");
        }
    }
}
