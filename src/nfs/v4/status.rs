//! Shim return codes, libnfs error text and errnos to [`NfsError`].
//!
//! The libnfs status text is `"NFS4: <op> (path <path>) failed with NFS4ERR_<NAME>(<errno>)"`.
//! The path is server-influenced, so the status is read after the last `" failed with "` and only
//! from untruncated text; the errno (whose convention changed in libnfs 8) is the fallback.

use std::io;
use std::time::Duration;

use super::sys;
use crate::nfs::error::{NfsError, Rejection, text};

/// libnfs formats errors into a 1024-byte buffer; 1023 bytes of text means it may be cut.
const TRUNCATED_LEN: usize = 1023;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mapped {
    pub err: NfsError,
    /// A stateid error: the session reopens the file once.
    pub reopen: bool,
}

impl From<NfsError> for Mapped {
    fn from(err: NfsError) -> Self {
        Self { err, reopen: false }
    }
}

pub(crate) fn map(rc: i32, raw: &str, op: &'static str, after: Duration) -> Mapped {
    let shim = match rc {
        sys::E_DEADLINE => Some(NfsError::Timeout { op, after }),
        sys::E_DISCONN => Some(NfsError::ConnectionLost(text(raw))),
        sys::E_OVERFLOW => Some(NfsError::ConnectionLost(
            "protocol desync: reply larger than requested".into(),
        )),
        sys::E_SUBMIT => Some(NfsError::ConnectionLost(text(&format!(
            "libnfs refused the call: {raw}"
        )))),
        sys::E_NOMEM => Some(NfsError::LocalResource(text(raw))),
        sys::E_TOOLONG => Some(NfsError::Rejected(Rejection::NameTooLong)),
        sys::E_INVAL => Some(NfsError::Rejected(Rejection::InvalidArgument(text(raw)))),
        sys::E_VERSION => Some(NfsError::Unsupported("minor version".into())),
        _ => None,
    };
    if let Some(err) = shim {
        return err.into();
    }
    match raw {
        "Command timed out" => return NfsError::Timeout { op, after }.into(),
        "Command was cancelled" => return NfsError::ConnectionLost("call cancelled".into()).into(),
        _ => {}
    }
    if let Some(mapped) = status_name(raw).and_then(by_name) {
        return mapped;
    }
    from_errno(rc.saturating_neg(), raw, op, after).into()
}

/// The `NFS4ERR_*` token of an untruncated libnfs status message.
fn status_name(raw: &str) -> Option<&str> {
    if !raw.starts_with("NFS4: ") || raw.len() >= TRUNCATED_LEN || !raw.ends_with(')') {
        return None;
    }
    let tail = &raw[raw.rfind(" failed with ")? + " failed with ".len()..];
    let name = &tail[..tail.find('(')?];
    name.starts_with("NFS4ERR_").then_some(name)
}

fn by_name(name: &str) -> Option<Mapped> {
    use NfsError as E;
    use Rejection as R;
    let short = &name["NFS4ERR_".len()..];
    let err = match short {
        "PERM" | "ACCESS" => E::PermissionDenied,
        "NOENT" => E::NotFound,
        "STALE" | "BADHANDLE" | "FHEXPIRED" => E::StaleHandle,
        "EXIST" => E::Rejected(R::Exists),
        "NOTDIR" => E::Rejected(R::NotDir),
        "ISDIR" => E::Rejected(R::IsDir),
        "NOTEMPTY" => E::Rejected(R::NotEmpty),
        "ROFS" => E::Rejected(R::ReadOnly),
        "NAMETOOLONG" => E::Rejected(R::NameTooLong),
        "FBIG" => E::Rejected(R::TooLarge),
        "XDEV" => E::Rejected(R::CrossDevice),
        "NOSPC" | "DQUOT" => E::Rejected(R::NoSpace),
        "INVAL" => E::Rejected(R::InvalidArgument(name.into())),
        "IO" | "DELAY" | "GRACE" | "RESOURCE" | "LOCKED" | "DEADLOCK" | "FILE_OPEN"
        | "LOCKS_HELD" | "CB_PATH_DOWN" => E::Transient(name.into()),
        "BAD_COOKIE" => E::BadCookie,
        "NOTSUPP" | "ATTRNOTSUPP" | "OP_ILLEGAL" | "LOCK_NOTSUPP" => {
            E::Rejected(R::NotSupported(name.into()))
        }
        "WRONGSEC" => E::AuthRequired(vec![]),
        "STALE_STATEID" | "BAD_STATEID" | "OLD_STATEID" => {
            return Some(Mapped {
                err: E::ConnectionLost(name.into()),
                reopen: true,
            });
        }
        "EXPIRED"
        | "STALE_CLIENTID"
        | "CLID_INUSE"
        | "BAD_SEQID"
        | "LEASE_MOVED"
        | "ADMIN_REVOKED"
        | "BADSESSION"
        | "BADSLOT"
        | "DEADSESSION"
        | "SEQ_MISORDERED"
        | "CONN_NOT_BOUND_TO_SESSION" => E::ConnectionLost(name.into()),
        "MINOR_VERS_MISMATCH" => E::Unsupported("minor version".into()),
        "BADOWNER" | "BADNAME" | "BADCHAR" | "BAD_RANGE" | "BADTYPE" | "SYMLINK" => {
            E::Rejected(R::InvalidArgument(name.into()))
        }
        "MOVED" => E::Rejected(R::NotSupported("referral".into())),
        "BADXDR" => E::Protocol("server could not decode the request".into()),
        _ => E::Rejected(R::Server(text(name))),
    };
    Some(err.into())
}

/// Both libnfs errno conventions (`nfsstat3_to_errno` before 8.x, `nfsstat4_to_errno` in 8.1)
/// agree where they overlap.
pub(crate) fn from_errno(errno: i32, raw: &str, op: &'static str, after: Duration) -> NfsError {
    use Rejection as R;
    let detail = text(raw);
    match errno {
        libc::EPERM | libc::EACCES => NfsError::PermissionDenied,
        libc::ENOENT => NfsError::NotFound,
        libc::ESTALE => NfsError::StaleHandle,
        libc::EEXIST => NfsError::Rejected(R::Exists),
        libc::ENOTDIR => NfsError::Rejected(R::NotDir),
        libc::EISDIR => NfsError::Rejected(R::IsDir),
        libc::ENOTEMPTY => NfsError::Rejected(R::NotEmpty),
        libc::EROFS => NfsError::Rejected(R::ReadOnly),
        libc::ENAMETOOLONG => NfsError::Rejected(R::NameTooLong),
        libc::EFBIG => NfsError::Rejected(R::TooLarge),
        libc::EXDEV => NfsError::Rejected(R::CrossDevice),
        libc::ENOSPC | libc::EDQUOT => NfsError::Rejected(R::NoSpace),
        libc::EINVAL => NfsError::Rejected(R::InvalidArgument(detail)),
        libc::EAGAIN | libc::EIO => NfsError::Transient(detail),
        // RPC_STATUS_ERROR: the transport failed (socket error, undecodable reply).
        libc::ENOTCONN | libc::ECONNRESET | libc::EPIPE | libc::ESHUTDOWN | libc::EFAULT => {
            NfsError::ConnectionLost(detail)
        }
        libc::ETIMEDOUT => NfsError::Timeout { op, after },
        libc::ELOOP => NfsError::Rejected(R::InvalidArgument(
            "too many levels of symbolic links".into(),
        )),
        libc::ENOMEM => NfsError::LocalResource(detail),
        libc::ERANGE => NfsError::Transient("unclassified NFSv4 error".into()),
        e if e == libc::ENOTSUP || e == libc::EOPNOTSUPP => {
            NfsError::Rejected(R::NotSupported(detail))
        }
        n => NfsError::Rejected(R::Server(text(&format!("errno {n}: {raw}")))),
    }
}

/// A mount that failed before any RPC: libnfs reports the socket errno inside its text.
pub(crate) fn connect_error(raw: &str, addr: &str) -> Option<NfsError> {
    if !(raw.contains("while connecting")
        || raw.contains("connect() to server failed")
        || raw.contains("Failed to start connection"))
    {
        return None;
    }
    let open = raw.rfind('(')?;
    let close = open + raw[open..].find(')')?;
    let errno: i32 = raw[open + 1..close].parse().ok()?;
    Some(NfsError::Connect {
        addr: text(addr),
        kind: io::Error::from_raw_os_error(errno).kind(),
        detail: text(raw),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const AFTER: Duration = Duration::from_secs(2);

    fn mapped(rc: i32, raw: &str) -> (NfsError, bool) {
        let m = map(rc, raw, "op", AFTER);
        (m.err, m.reopen)
    }

    /// The error number of a status differs between libnfs versions, so the name decides and
    /// the number only stands in for it.
    #[test]
    fn every_failure_maps_to_what_callers_branch_on() {
        use NfsError as E;
        use Rejection as R;
        let lost = |m: &str| E::ConnectionLost(m.into());
        let again = |m: &str| E::Transient(m.into());
        let timeout = || E::Timeout {
            op: "op",
            after: AFTER,
        };
        let server = |m: &str| E::Rejected(R::Server(m.into()));
        let invalid = |m: &str| E::Rejected(R::InvalidArgument(m.into()));
        let unsupported = |m: &str| E::Rejected(R::NotSupported(m.into()));
        let minor = || E::Unsupported("minor version".into());

        for (rc, raw, want) in [
            (sys::E_DEADLINE, "x", timeout()),
            (sys::E_DISCONN, "hup", lost("hup")),
            (
                sys::E_OVERFLOW,
                "x",
                lost("protocol desync: reply larger than requested"),
            ),
            (sys::E_SUBMIT, "x", lost("libnfs refused the call: x")),
            (sys::E_NOMEM, "x", E::LocalResource("x".into())),
            (sys::E_TOOLONG, "x", E::Rejected(R::NameTooLong)),
            (sys::E_INVAL, "x", invalid("x")),
            (sys::E_VERSION, "x", minor()),
            (-libc::EINTR, "Command timed out", timeout()),
            (
                -libc::EINTR,
                "Command was cancelled",
                lost("call cancelled"),
            ),
            (-libc::EPERM, "x", E::PermissionDenied),
            (-libc::EACCES, "x", E::PermissionDenied),
            (-libc::ENOENT, "x", E::NotFound),
            (-libc::ESTALE, "x", E::StaleHandle),
            (-libc::EEXIST, "x", E::Rejected(R::Exists)),
            (-libc::ENOTDIR, "x", E::Rejected(R::NotDir)),
            (-libc::EISDIR, "x", E::Rejected(R::IsDir)),
            (-libc::ENOTEMPTY, "x", E::Rejected(R::NotEmpty)),
            (-libc::EROFS, "x", E::Rejected(R::ReadOnly)),
            (-libc::ENAMETOOLONG, "x", E::Rejected(R::NameTooLong)),
            (-libc::EFBIG, "x", E::Rejected(R::TooLarge)),
            (-libc::EXDEV, "x", E::Rejected(R::CrossDevice)),
            (-libc::ENOSPC, "x", E::Rejected(R::NoSpace)),
            (-libc::EDQUOT, "x", E::Rejected(R::NoSpace)),
            (-libc::EINVAL, "x", invalid("x")),
            (-libc::EAGAIN, "x", again("x")),
            (-libc::EIO, "x", again("x")),
            (-libc::ENOTCONN, "x", lost("x")),
            (-libc::ECONNRESET, "x", lost("x")),
            (-libc::EPIPE, "x", lost("x")),
            (-libc::EFAULT, "x", lost("x")),
            (-libc::ETIMEDOUT, "x", timeout()),
            (
                -libc::ELOOP,
                "x",
                invalid("too many levels of symbolic links"),
            ),
            (-libc::ENOMEM, "x", E::LocalResource("x".into())),
            (-libc::ERANGE, "x", again("unclassified NFSv4 error")),
            (-libc::EOPNOTSUPP, "x", unsupported("x")),
            (-9999, "x\x1b[2J", server("errno 9999: x\\x1b[2J")),
            // A bare -1 from libnfs is not EPERM: no other uid would do better.
            (1, "x", server("errno -1: x")),
        ] {
            assert_eq!(mapped(rc, raw), (want, false), "{rc} {raw}");
        }

        let named = |n: &str| format!("NFS4ERR_{n}");
        type Row = (&'static [&'static str], fn(String) -> E);
        let rows: [Row; 16] = [
            (&["PERM", "ACCESS"], |_| E::PermissionDenied),
            (&["NOENT"], |_| E::NotFound),
            (&["STALE", "BADHANDLE", "FHEXPIRED"], |_| E::StaleHandle),
            (&["WRONGSEC"], |_| E::AuthRequired(vec![])),
            (&["BAD_COOKIE"], |_| E::BadCookie),
            (&["MINOR_VERS_MISMATCH"], |_| {
                E::Unsupported("minor version".into())
            }),
            (&["BADXDR"], |_| {
                E::Protocol("server could not decode the request".into())
            }),
            (&["MOVED"], |_| {
                E::Rejected(R::NotSupported("referral".into()))
            }),
            (&["NOTDIR"], |_| E::Rejected(R::NotDir)),
            (&["ROFS"], |_| E::Rejected(R::ReadOnly)),
            (&["NOSPC", "DQUOT"], |_| E::Rejected(R::NoSpace)),
            (&["INVAL", "BADOWNER", "BADNAME", "SYMLINK"], |n| {
                E::Rejected(R::InvalidArgument(n))
            }),
            (&["NOTSUPP", "ATTRNOTSUPP", "OP_ILLEGAL"], |n| {
                E::Rejected(R::NotSupported(n))
            }),
            (
                &["IO", "DELAY", "GRACE", "RESOURCE", "LOCKED"],
                E::Transient,
            ),
            (
                &[
                    "EXPIRED",
                    "STALE_CLIENTID",
                    "CLID_INUSE",
                    "ADMIN_REVOKED",
                    "BADSESSION",
                    "DEADSESSION",
                    "SEQ_MISORDERED",
                ],
                E::ConnectionLost,
            ),
            (&["FROBNICATED"], |n| E::Rejected(R::Server(n))),
        ];
        for (names, want) in rows {
            for name in names.iter().map(|n| named(n)) {
                for rc in [-libc::EIO, -libc::ERANGE, -libc::ENOENT] {
                    let raw = format!("NFS4: OPEN (path /f) failed with {name}({rc})");
                    assert_eq!(mapped(rc, &raw), (want(name.clone()), false), "{raw}");
                }
            }
        }
        for name in ["STALE_STATEID", "BAD_STATEID", "OLD_STATEID"].map(named) {
            let raw = format!("NFS4: READ (path /f) failed with {name}(-5)");
            assert_eq!(mapped(-libc::EIO, &raw), (lost(&name), true), "{raw}");
        }
    }

    #[test]
    fn a_path_cannot_choose_the_status_even_when_it_cuts_the_text() {
        let message = |path: &str, status: &str| {
            let mut m = format!("NFS4: OPEN (path {path}) failed with {status}");
            m.truncate(TRUNCATED_LEN);
            m
        };
        let spoof = "/x failed with NFS4ERR_NOENT(-2)";
        // Cut exactly after the spoofed status, so the text ends like a real one.
        let head = "NFS4: OPEN (path /".len();
        let tail = " failed with NFS4ERR_NOENT(-2)";
        let filler = "a".repeat(TRUNCATED_LEN - head - tail.len());
        for (what, raw) in [
            ("spoofed", message(spoof, "NFS4ERR_ACCESS(-13)")),
            ("spoofed, unnamed status", message(spoof, "Unknown(-13)")),
            (
                "cut",
                message(&format!("/{filler}{tail}"), "NFS4ERR_ACCESS(-13)"),
            ),
            ("only the spoof", format!("Command was cancelled {spoof}")),
        ] {
            let (e, _) = mapped(-libc::EACCES, &raw);
            assert_eq!(e, NfsError::PermissionDenied, "{what}: {raw}");
        }
    }

    #[test]
    fn a_mount_that_never_connected_carries_the_socket_error() {
        for (raw, errno, kind) in [
            (
                "rpc_service: socket error Connection refused(@) while connecting.",
                libc::ECONNREFUSED,
                io::ErrorKind::ConnectionRefused,
            ),
            (
                "Failed to start connection. connect() to server failed. No route to host(@)",
                libc::EHOSTUNREACH,
                io::ErrorKind::HostUnreachable,
            ),
        ] {
            let raw = raw.replace('@', &errno.to_string());
            let want = NfsError::Connect {
                addr: "192.0.2.1".into(),
                kind,
                detail: raw.clone(),
            };
            assert_eq!(connect_error(&raw, "192.0.2.1"), Some(want));
        }
        for raw in [
            "NFS4: CONNECT (path /) failed with NFS4ERR_IO(-5)",
            "while connecting (x)",
            "while connecting (",
        ] {
            assert_eq!(connect_error(raw, "h"), None, "{raw}");
        }
    }
}
