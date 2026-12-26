//! Process capabilities the connection policy depends on.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;

use crate::nfs::options::PortCaps;

/// Lowest reserved source port `nfs::net` binds.
const PROBE_PORT: u16 = 300;

#[must_use]
pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// Lossy UTF-8; `"localhost"` when the name cannot be read.
#[must_use]
pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buf is valid for writes of buf.len() bytes.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    match String::from_utf8_lossy(&buf[..end]) {
        name if rc == 0 && !name.is_empty() => name.into_owned(),
        _ => "localhost".to_owned(),
    }
}

#[must_use]
pub fn reserved_port_bindable() -> bool {
    static BINDABLE: OnceLock<bool> = OnceLock::new();
    *BINDABLE.get_or_init(|| probe_result(bind_probe()))
}

#[must_use]
pub fn port_caps() -> PortCaps {
    PortCaps {
        root: is_root(),
        linux: cfg!(target_os = "linux"),
        reserved_bindable: reserved_port_bindable(),
    }
}

/// Binds the wildcard address like `nfs::net`, never listens. If port 300 binds, every
/// reserved port `nfs::net` picks binds too.
fn bind_probe() -> io::Result<()> {
    match tokio::net::TcpSocket::new_v4() {
        Ok(s) => s.bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, PROBE_PORT))),
        Err(_) => tokio::net::TcpSocket::new_v6()?
            .bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, PROBE_PORT))),
    }
}

/// Linux checks bind permission before port availability, so `AddrInUse` proves permission.
pub(crate) fn probe_result(r: io::Result<()>) -> bool {
    match r {
        Ok(()) => true,
        Err(e) => e.kind() == io::ErrorKind::AddrInUse,
    }
}

/// Most open files a scan asks for; enough for every default pool with headroom.
const NOFILE_WANTED: u64 = 65_536;
#[cfg(target_os = "macos")]
const MACOS_OPEN_MAX: u64 = 10_240;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NofileLimit {
    pub soft: u64,
    pub hard: u64,
    pub previous_soft: u64,
}

/// Raises the soft `RLIMIT_NOFILE` towards the hard limit (at most 65 536, and on macOS at
/// most `kern.maxfilesperproc`). Never lowers it.
pub fn raise_nofile_limit() -> io::Result<NofileLimit> {
    let current = nofile_limit()?;
    let Some(target) = nofile_target(current.soft, current.hard, platform_max()) else {
        return Ok(current);
    };
    let limit = libc::rlimit {
        rlim_cur: target,
        rlim_max: current.hard,
    };
    // SAFETY: `limit` is a valid rlimit for the duration of the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(NofileLimit {
        soft: target,
        ..current
    })
}

pub fn nofile_limit() -> io::Result<NofileLimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, writable rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (soft, hard) = (limit.rlim_cur, limit.rlim_max);
    Ok(NofileLimit {
        soft,
        hard,
        previous_soft: soft,
    })
}

/// The soft limit to set, if it is higher than `soft`.
pub(crate) fn nofile_target(soft: u64, hard: u64, platform_max: Option<u64>) -> Option<u64> {
    let target = hard
        .min(NOFILE_WANTED)
        .min(platform_max.unwrap_or(u64::MAX));
    (target > soft).then_some(target)
}

/// `setrlimit` above `kern.maxfilesperproc` fails with EINVAL on macOS.
#[cfg(target_os = "macos")]
fn platform_max() -> Option<u64> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated and `value`/`len` describe a writable c_int.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut value).cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    Some(match u64::try_from(value) {
        Ok(v) if rc == 0 && v > 0 => v,
        _ => MACOS_OPEN_MAX,
    })
}

#[cfg(not(target_os = "macos"))]
const fn platform_max() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reserved_port_in_use_still_proves_permission() {
        assert!(probe_result(Ok(())));
        for (kind, want) in [
            (io::ErrorKind::AddrInUse, true),
            (io::ErrorKind::PermissionDenied, false),
            (io::ErrorKind::AddrNotAvailable, false),
        ] {
            assert_eq!(probe_result(Err(kind.into())), want, "{kind}");
        }
    }

    #[test]
    fn the_open_file_limit_is_raised_within_bounds_and_never_lowered() {
        for (soft, hard, platform, want) in [
            (256, u64::MAX, None, Some(65_536)),
            (256, 512, None, Some(512)),
            (256, u64::MAX, Some(10_240), Some(10_240)),
            (65_536, u64::MAX, None, None),
            (1_048_576, u64::MAX, Some(122_880), None),
        ] {
            assert_eq!(
                nofile_target(soft, hard, platform),
                want,
                "soft {soft} hard {hard} platform {platform:?}"
            );
        }
    }
}
