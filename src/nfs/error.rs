use std::fmt;
use std::io;
use std::time::Duration;

use crate::core::display::sanitize;

pub type NfsResult<T> = Result<T, NfsError>;

/// Longest server- or library-supplied text kept in an error.
pub(crate) const MAX_TEXT: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NfsError {
    #[error("permission denied")]
    PermissionDenied,
    #[error("mount refused: {0}")]
    MountRefused(String),
    #[error(
        "export requires an authentication flavor Niffler does not speak ({})",
        fmt_flavors(.0)
    )]
    AuthRequired(Vec<u32>),
    #[error("not found")]
    NotFound,
    #[error("stale file handle")]
    StaleHandle,
    #[error("rejected by server: {0}")]
    Rejected(Rejection),
    #[error("transient server error: {0}")]
    Transient(String),
    #[error("{op} timed out after {after:?}")]
    Timeout { op: &'static str, after: Duration },
    #[error("connection lost: {0}")]
    ConnectionLost(String),
    #[error("cannot connect to {addr}: {detail}")]
    Connect {
        addr: String,
        kind: io::ErrorKind,
        detail: String,
    },
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("RPC program {prog} v{vers} not available")]
    ProgramUnavailable { prog: u32, vers: u32 },
    #[error("cannot resolve {host}: {detail}")]
    Resolve { host: String, detail: String },
    #[error("privileged source port unavailable: {0}")]
    PrivilegedPort(String),
    #[error("local resource exhausted: {0}")]
    LocalResource(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("directory cookie rejected by server")]
    BadCookie,
    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Rejection {
    #[error("already exists")]
    Exists,
    #[error("not a directory")]
    NotDir,
    #[error("is a directory")]
    IsDir,
    #[error("directory not empty")]
    NotEmpty,
    #[error("read-only filesystem")]
    ReadOnly,
    #[error("no space or quota exceeded")]
    NoSpace,
    #[error("name too long")]
    NameTooLong,
    #[error("file too large")]
    TooLarge,
    #[error("cross-device link")]
    CrossDevice,
    #[error(
        "NFSv4 directory listing exceeds {0} bytes; use --nfs-version 3 to page large directories"
    )]
    ListingTooLarge(u64),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("not supported: {0}")]
    NotSupported(String),
    #[error("{0}")]
    Server(String),
}

fn fmt_flavors(flavors: &[u32]) -> String {
    if flavors.is_empty() {
        return "server requires a stronger flavor".to_owned();
    }
    let names: Vec<String> = flavors.iter().map(|f| flavor_name(*f)).collect();
    format!("offered: {}", names.join(", "))
}

fn flavor_name(flavor: u32) -> String {
    match flavor {
        0 => "AUTH_NONE".to_owned(),
        1 => "AUTH_SYS".to_owned(),
        3 => "AUTH_DH".to_owned(),
        6 => "RPCSEC_GSS".to_owned(),
        390_003 => "krb5".to_owned(),
        390_004 => "krb5i".to_owned(),
        390_005 => "krb5p".to_owned(),
        other => format!("flavor {other}"),
    }
}

/// Server or library text made display-safe and capped at [`MAX_TEXT`] bytes.
pub(crate) fn text(raw: &str) -> String {
    let clean = sanitize(raw);
    if clean.len() <= MAX_TEXT {
        return clean.into_owned();
    }
    let mut end = MAX_TEXT;
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean[..end].to_owned()
}

impl NfsError {
    pub(crate) fn invalid_argument(why: impl fmt::Display) -> Self {
        Self::Rejected(Rejection::InvalidArgument(text(&why.to_string())))
    }

    /// Worth another attempt, possibly on a fresh connection.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Transient(_)
                | Self::Timeout { .. }
                | Self::ConnectionLost(_)
                | Self::Connect { .. }
                | Self::LocalResource(_)
        )
    }

    /// The connection that produced this error must not be used again.
    #[must_use]
    pub const fn poisons_connection(&self) -> bool {
        matches!(
            self,
            Self::Timeout { .. } | Self::ConnectionLost(_) | Self::Internal(_)
        )
    }

    /// The only errors a host-health breaker counts.
    #[must_use]
    pub const fn is_connectivity(&self) -> bool {
        matches!(
            self,
            Self::Timeout { .. }
                | Self::ConnectionLost(_)
                | Self::Connect { .. }
                | Self::Resolve { .. }
        )
    }

    /// The whole export is unusable with these settings.
    #[must_use]
    pub const fn is_export_level(&self) -> bool {
        matches!(
            self,
            Self::MountRefused(_)
                | Self::AuthRequired(_)
                | Self::ProgramUnavailable { .. }
                | Self::PrivilegedPort(_)
        )
    }

    #[must_use]
    pub const fn should_cycle_uid(&self) -> bool {
        matches!(self, Self::PermissionDenied)
    }

    #[must_use]
    pub const fn is_permission_denied(&self) -> bool {
        matches!(self, Self::PermissionDenied)
    }

    #[must_use]
    pub const fn is_local_resource(&self) -> bool {
        matches!(self, Self::LocalResource(_))
    }

    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound)
    }

    #[must_use]
    pub const fn is_stale(&self) -> bool {
        matches!(self, Self::StaleHandle)
    }
}

/// Decoded as a plain `u32` so an unknown value never reaches an enum decoder.
pub(crate) fn from_nfsstat3(status: u32) -> NfsError {
    use Rejection as R;
    match status {
        1 | 13 => NfsError::PermissionDenied,
        2 => NfsError::NotFound,
        70 | 10_001 => NfsError::StaleHandle,
        17 => NfsError::Rejected(R::Exists),
        20 => NfsError::Rejected(R::NotDir),
        21 => NfsError::Rejected(R::IsDir),
        66 => NfsError::Rejected(R::NotEmpty),
        30 => NfsError::Rejected(R::ReadOnly),
        63 => NfsError::Rejected(R::NameTooLong),
        27 => NfsError::Rejected(R::TooLarge),
        18 => NfsError::Rejected(R::CrossDevice),
        28 | 69 => NfsError::Rejected(R::NoSpace),
        22 => NfsError::Rejected(R::InvalidArgument("NFS3ERR_INVAL".into())),
        10_007 => NfsError::Rejected(R::InvalidArgument("NFS3ERR_BADTYPE".into())),
        10_004 => NfsError::Rejected(R::NotSupported("NFS3ERR_NOTSUPP".into())),
        10_003 => NfsError::BadCookie,
        10_008 => NfsError::Transient("NFS3ERR_JUKEBOX".into()),
        5 => NfsError::Transient("NFS3ERR_IO".into()),
        10_002 => NfsError::Transient("NFS3ERR_NOT_SYNC".into()),
        n => NfsError::Rejected(R::Server(format!("nfsstat3 {n}"))),
    }
}

/// Everything but IO and SERVERFAULT is export-level.
pub(crate) fn from_mntstat3(status: u32) -> NfsError {
    let refused = |why: &str| NfsError::MountRefused(why.to_owned());
    match status {
        1 | 13 => refused("access denied by server"),
        2 => refused("no such export"),
        20 => refused("export is not a directory"),
        22 => refused("invalid export path"),
        63 => refused("export path too long"),
        10_004 => refused("operation not supported"),
        5 => NfsError::Transient("MNT3ERR_IO".into()),
        10_006 => NfsError::Transient("MNT3ERR_SERVERFAULT".into()),
        n => NfsError::MountRefused(format!("mount status {n}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_nfs3_status_has_its_meaning() {
        use NfsError as E;
        use Rejection as R;
        let transient = |s: &str| E::Transient(s.into());
        for (status, want) in [
            (1, E::PermissionDenied),
            (13, E::PermissionDenied),
            (2, E::NotFound),
            (70, E::StaleHandle),
            (10_001, E::StaleHandle),
            (17, E::Rejected(R::Exists)),
            (20, E::Rejected(R::NotDir)),
            (21, E::Rejected(R::IsDir)),
            (66, E::Rejected(R::NotEmpty)),
            (30, E::Rejected(R::ReadOnly)),
            (63, E::Rejected(R::NameTooLong)),
            (27, E::Rejected(R::TooLarge)),
            (18, E::Rejected(R::CrossDevice)),
            (28, E::Rejected(R::NoSpace)),
            (69, E::Rejected(R::NoSpace)),
            (22, E::invalid_argument("NFS3ERR_INVAL")),
            (10_007, E::invalid_argument("NFS3ERR_BADTYPE")),
            (
                10_004,
                E::Rejected(R::NotSupported("NFS3ERR_NOTSUPP".into())),
            ),
            (10_003, E::BadCookie),
            (10_008, transient("NFS3ERR_JUKEBOX")),
            (5, transient("NFS3ERR_IO")),
            (10_002, transient("NFS3ERR_NOT_SYNC")),
            (10_006, E::Rejected(R::Server("nfsstat3 10006".into()))),
            (
                u32::MAX,
                E::Rejected(R::Server("nfsstat3 4294967295".into())),
            ),
        ] {
            assert_eq!(from_nfsstat3(status), want, "nfsstat3 {status}");
        }
    }

    #[test]
    fn a_mount_status_refuses_the_export_unless_the_server_is_failing() {
        for (status, why) in [
            (1, "access denied by server"),
            (13, "access denied by server"),
            (2, "no such export"),
            (20, "export is not a directory"),
            (22, "invalid export path"),
            (63, "export path too long"),
            (10_004, "operation not supported"),
            (4242, "mount status 4242"),
        ] {
            assert_eq!(
                from_mntstat3(status),
                NfsError::MountRefused(why.into()),
                "{status}"
            );
        }
        for status in [5, 10_006] {
            let e = from_mntstat3(status);
            assert!(matches!(e, NfsError::Transient(_)), "{status}: {e:?}");
        }
    }

    #[test]
    fn each_error_leads_to_the_right_reaction() {
        let classes = |e: &NfsError| {
            [
                ("retry", e.is_retryable()),
                ("poison", e.poisons_connection()),
                ("host", e.is_connectivity()),
                ("export", e.is_export_level()),
                ("uid", e.should_cycle_uid()),
                ("denied", e.is_permission_denied()),
                ("local", e.is_local_resource()),
                ("missing", e.is_not_found()),
                ("stale", e.is_stale()),
            ]
            .into_iter()
            .filter_map(|(class, is)| is.then_some(class))
            .collect::<Vec<_>>()
        };
        let s = String::new;
        let rows: [(NfsError, &[&str]); 18] = [
            (NfsError::PermissionDenied, &["uid", "denied"]),
            (NfsError::MountRefused(s()), &["export"]),
            (NfsError::AuthRequired(vec![6]), &["export"]),
            (NfsError::NotFound, &["missing"]),
            (NfsError::StaleHandle, &["stale"]),
            (NfsError::Rejected(Rejection::Exists), &[]),
            (NfsError::Transient(s()), &["retry"]),
            (
                NfsError::Timeout {
                    op: "READ",
                    after: Duration::ZERO,
                },
                &["retry", "poison", "host"],
            ),
            (NfsError::ConnectionLost(s()), &["retry", "poison", "host"]),
            (
                NfsError::Connect {
                    addr: s(),
                    kind: io::ErrorKind::ConnectionRefused,
                    detail: s(),
                },
                &["retry", "host"],
            ),
            (NfsError::Protocol(s()), &[]),
            (
                NfsError::ProgramUnavailable { prog: 1, vers: 2 },
                &["export"],
            ),
            (
                NfsError::Resolve {
                    host: s(),
                    detail: s(),
                },
                &["host"],
            ),
            (NfsError::PrivilegedPort(s()), &["export"]),
            (NfsError::LocalResource(s()), &["retry", "local"]),
            (NfsError::Unsupported(s()), &[]),
            (NfsError::BadCookie, &[]),
            (NfsError::Internal(s()), &["poison"]),
        ];
        for (e, want) in rows {
            assert_eq!(classes(&e), want, "{e:?}");
        }
    }

    #[test]
    fn server_text_is_escaped_and_capped() {
        assert_eq!(text("bad\x1b[2J\u{202e}txt"), "bad\\x1b[2J\\u{202e}txt");
        assert_eq!(text(&"x".repeat(4096)), "x".repeat(256));
        let odd = format!("x{}", "é".repeat(2048));
        assert_eq!(text(&odd), format!("x{}", "é".repeat(127)), "no split char");
    }
}
