use std::borrow::Cow;
use std::path::PathBuf;
use std::time::Duration;

use super::targets::{ResolveError, SpecOrigin};
use crate::nfs::NfsError;
use crate::pipeline::LeaseError;

#[derive(Debug, thiserror::Error)]
pub enum TargetError {
    #[error("{origin}: invalid target '{spec}': {reason}")]
    InvalidSpec {
        origin: SpecOrigin,
        spec: String,
        reason: Cow<'static, str>,
    },
    #[error("cannot read {what} file '{}': {source}", path.display())]
    File {
        what: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the {what} list {from} contains no entries")]
    NoTargets { what: &'static str, from: String },
    #[error("exclusions cannot name exports: '{spec}'")]
    ExportInExclusion { spec: String },
    #[error(
        "targets expand to {count} addresses, above --max-targets {limit}; narrow the ranges or raise the limit"
    )]
    TooLarge { count: u64, limit: u64 },
    #[error("all targets were excluded by --exclude/--exclude-file")]
    AllExcluded,
    #[error("cannot resolve exclusion '{name}': {source}")]
    ExcludeResolve {
        name: String,
        #[source]
        source: ResolveError,
    },
    #[error("cannot resolve '{name}': {source}")]
    Resolve {
        name: String,
        #[source]
        source: ResolveError,
    },
    #[error(
        "cannot check {count} name target(s) such as '{name}' against IP exclusions: --proxy disables local DNS; pass --unchecked-proxy-names to scan them anyway"
    )]
    ProxyNameUnverifiable { name: String, count: usize },
}

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("invalid discovery configuration: {0}")]
    Config(String),
    #[error("{0} channel closed")]
    SinkClosed(&'static str),
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum StepError {
    #[error("{op} timed out after {after:?}")]
    Timeout { op: &'static str, after: Duration },
    #[error("cancelled")]
    Cancelled,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum OpError {
    #[error(transparent)]
    Nfs(NfsError),
    #[error(transparent)]
    Lease(LeaseError),
    #[error(transparent)]
    Step(StepError),
}

impl OpError {
    /// Only an unanswered server is worth another try.
    pub(crate) const fn is_retryable(&self) -> bool {
        match self {
            Self::Step(StepError::Timeout { .. }) | Self::Lease(LeaseError::ConnectTimeout(_)) => {
                true
            }
            Self::Nfs(e) | Self::Lease(LeaseError::Connect(e)) => e.is_connectivity(),
            Self::Step(StepError::Cancelled) | Self::Lease(_) => false,
        }
    }

    pub(crate) const fn is_cancelled(&self) -> bool {
        matches!(
            self,
            Self::Step(StepError::Cancelled) | Self::Lease(LeaseError::Cancelled)
        )
    }
}
