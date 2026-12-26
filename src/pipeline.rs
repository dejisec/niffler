#![forbid(unsafe_code)]

pub(crate) mod channels;
pub(crate) mod conn;
pub(crate) mod creds;
pub(crate) mod error;
pub(crate) mod prepare;
pub(crate) mod queues;
pub(crate) mod report;
pub(crate) mod retry;
mod run;
pub(crate) mod stats;

pub use crate::scanner::ScannerError;
pub use crate::walker::WalkError;
pub(crate) use channels::{ExportCtx, ExportId, ExportKind, FileHandle, FileJob};
pub use channels::{ExportMsg, ExportNamespace};
pub use conn::{BreakerConfig, ConnLimits, ConnectionManager, HealthPolicy, LeaseError};
pub(crate) use conn::{ConnError, ConnKey, HostRef, Lease, RawPermit};
pub(crate) use creds::{CredConfig, CredentialSet};
pub use error::PhaseError;
#[cfg(any(test, feature = "test-support"))]
pub use prepare::prepare;
pub use prepare::{PrepareError, Prepared, ScanHeader, prepare_until};
pub(crate) use queues::{CreditLimits, FileCredits};
pub use report::{
    FailReason, Phase, PhaseFailure, RunReport, RunStatus, at_or_above, exit_code, scan_exit_code,
};
pub use retry::{RetryError, RetryPolicy, Verdict};
pub use run::run;
pub use stats::{Counter, PipelineStats, StatsSnapshot};
