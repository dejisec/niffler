//! What the sweep learned about a host, and which listing methods that allows.

use std::fmt;

use super::error::StepError;
use crate::nfs::portmap::RpcRegistry;
use crate::nfs::{NfsError, NfsResult, NfsVersion};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeState {
    Open,
    /// Refused, unreachable or filtered.
    Closed,
    Timeout,
    Error(String),
}

impl ProbeState {
    pub(crate) fn of(r: Result<NfsResult<bool>, StepError>) -> Self {
        match r {
            Ok(Ok(true)) => Self::Open,
            Ok(Ok(false)) => Self::Closed,
            Ok(Err(e)) => Self::Error(e.to_string()),
            Err(StepError::Timeout { .. }) => Self::Timeout,
            Err(StepError::Cancelled) => Self::Error("cancelled".into()),
        }
    }
}

impl fmt::Display for ProbeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open => f.write_str("open"),
            Self::Closed => f.write_str("closed or filtered"),
            Self::Timeout => f.write_str("timeout"),
            Self::Error(e) => write!(f, "error: {e}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortmapState {
    Closed,
    Timeout,
    Registry(RpcRegistry),
    Failed(String),
}

impl PortmapState {
    pub(crate) fn of(r: Result<NfsResult<RpcRegistry>, StepError>) -> Self {
        match r {
            Ok(Ok(reg)) => Self::Registry(reg),
            Ok(Err(NfsError::Timeout { .. })) | Err(StepError::Timeout { .. }) => Self::Timeout,
            Ok(Err(NfsError::Connect { .. })) => Self::Closed,
            Ok(Err(e)) => Self::Failed(e.to_string()),
            Err(StepError::Cancelled) => Self::Failed("cancelled".into()),
        }
    }
}

impl fmt::Display for PortmapState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("closed"),
            Self::Timeout => f.write_str("timeout"),
            Self::Registry(r) => f.write_str(&r.summary()),
            Self::Failed(e) => write!(f, "failed: {e}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostServices {
    pub portmap: PortmapState,
    pub nfs_port: ProbeState,
}

impl HostServices {
    #[must_use]
    pub fn registry(&self) -> Option<&RpcRegistry> {
        match &self.portmap {
            PortmapState::Registry(r) => Some(r),
            _ => None,
        }
    }

    /// Port 2049 accepts connections or the portmapper knows NFS or MOUNT.
    #[must_use]
    pub fn has_nfs_signal(&self) -> bool {
        self.nfs_port == ProbeState::Open || self.registry().is_some_and(RpcRegistry::has_nfs)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// MOUNT EXPORT on the registered MOUNT v3 TCP port.
    V3Mount { port: u16 },
    /// Mount the NFSv4 pseudo-root `/`.
    V4Root,
}

/// In the order to try. `Some(V3)` never mounts over v4; `Some(V4)` still asks mountd for export
/// names (one EXPORT call, no MNT) but mounts only over v4, and falls back to the pseudo-root when
/// nothing is listed.
#[must_use]
pub fn plan_methods(
    forced: Option<NfsVersion>,
    s: &HostServices,
    v4_available: bool,
) -> Vec<Method> {
    let mount = s.registry().and_then(RpcRegistry::mount_v3_tcp);
    let v4 = v4_available
        && (s.nfs_port == ProbeState::Open || s.registry().is_some_and(RpcRegistry::nfs_v4));
    let mut methods: Vec<Method> = mount
        .map(|port| Method::V3Mount { port })
        .into_iter()
        .collect();
    if v4 && forced != Some(NfsVersion::V3) {
        methods.push(Method::V4Root);
    }
    methods
}
