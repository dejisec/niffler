use crate::discovery::DiscoveryError;
use crate::output::OutputError;
use crate::scanner::ScannerError;
use crate::walker::WalkError;

#[derive(Debug, thiserror::Error)]
pub enum PhaseError {
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    #[error(transparent)]
    Walk(#[from] WalkError),
    #[error(transparent)]
    Scan(#[from] ScannerError),
    #[error(transparent)]
    Output(#[from] OutputError),
    #[error("output did not finish saving in time; {dropped} findings were not saved")]
    OutputStalled { dropped: u64 },
    #[error("panicked: {message}")]
    Panicked { message: String },
}

impl PhaseError {
    /// A consequence of another phase ending (its channel closed), never a root cause.
    #[must_use]
    pub const fn is_secondary(&self) -> bool {
        matches!(
            self,
            Self::Discovery(DiscoveryError::SinkClosed(_))
                | Self::Walk(WalkError::SinkClosed | WalkError::FilesClosed)
                | Self::Scan(ScannerError::SinkClosed)
        )
    }
}
