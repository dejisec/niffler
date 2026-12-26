//! InsecurePort: decided on the source port the primary session actually used
//! (`NfsOps::source_privileged`), with one unprivileged attempt only when that port was
//! reserved.

use std::io;
use std::time::Duration;

use tokio::time::timeout;

use crate::core::inventory::CheckStatus;
use crate::nfs::{AuthCreds, NfsConnector, NfsError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsecureStep {
    Decided(CheckStatus, String),
    /// The primary mount came from a reserved port: run [`probe_unprivileged`].
    ProbeUnprivileged,
}

/// For a mounted export. `source_privileged` is the primary session's; `proxied` says the
/// connection went through `--proxy`, whose own source port Niffler cannot see.
#[must_use]
pub fn insecure_status(source_privileged: Option<bool>, proxied: bool) -> InsecureStep {
    let decided = |s, why: &str| InsecureStep::Decided(s, why.to_owned());
    match source_privileged {
        None if proxied => decided(
            CheckStatus::Indicated,
            "mounted through the SOCKS proxy; the proxy chose the source port",
        ),
        None => decided(
            CheckStatus::Inconclusive,
            "the primary session's source port is unknown",
        ),
        Some(false) => decided(
            CheckStatus::Confirmed,
            "mounted and read root attrs from an unprivileged source port",
        ),
        Some(true) => InsecureStep::ProbeUnprivileged,
    }
}

enum Attempt {
    Accepted,
    NotUnprivileged(Option<bool>),
}

/// `unprivileged` must never bind a reserved port (a factory derived with `PrivilegedPort::Never`,
/// slot `get_unforced` of the export's version); a session that still reports one proves nothing.
pub async fn probe_unprivileged(
    unprivileged: &dyn NfsConnector,
    host: &str,
    export: &str,
    creds: &AuthCreds,
    limit: Duration,
) -> (CheckStatus, String) {
    let attempt = async {
        let mut s = unprivileged.connect(host, export, creds).await?;
        if s.source_privileged() != Some(false) {
            return Ok(Attempt::NotUnprivileged(s.source_privileged()));
        }
        let root = s.root_handle().clone();
        s.getattr(&root).await.map(|_| Attempt::Accepted)
    };
    match timeout(limit, attempt).await {
        Ok(Ok(Attempt::Accepted)) => (
            CheckStatus::Confirmed,
            "mounted and read root attrs from an unprivileged source port".to_owned(),
        ),
        Ok(Ok(Attempt::NotUnprivileged(p))) => (
            CheckStatus::Inconclusive,
            format!("the unprivileged attempt did not use an unprivileged source port ({p:?})"),
        ),
        Ok(Err(e)) => from_error(&e),
        Err(_) => (
            CheckStatus::Inconclusive,
            format!("unprivileged attempt timed out after {limit:?}"),
        ),
    }
}

fn from_error(e: &NfsError) -> (CheckStatus, String) {
    match e {
        NfsError::MountRefused(_) | NfsError::PermissionDenied | NfsError::AuthRequired(_) => (
            CheckStatus::NotDetected,
            format!("unprivileged source port rejected while privileged accepted: {e}"),
        ),
        NfsError::ConnectionLost(_)
        | NfsError::Connect {
            kind: io::ErrorKind::ConnectionReset,
            ..
        } => (
            CheckStatus::NotDetected,
            format!("server or firewall reset connections from an unprivileged source port: {e}"),
        ),
        _ => (
            CheckStatus::Inconclusive,
            format!("unprivileged attempt failed: {e}"),
        ),
    }
}
