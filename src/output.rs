pub mod export;
pub mod sink;

pub use sink::*;

use std::path::PathBuf;
use std::time::Duration;

use crate::store::StoreError;

#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("could not save findings to {}: {source} ({lost} findings not saved)", path.display())]
    Persist {
        path: PathBuf,
        #[source]
        source: StoreError,
        lost: u64,
    },
    #[error("timed out after {0:?} while finalizing the scan record")]
    FinishTimeout(Duration),
}
