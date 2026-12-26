/// Ends the walker phase; everything else is counted per directory or per export.
#[derive(Debug, thiserror::Error)]
pub enum WalkError {
    #[error("output sink closed")]
    SinkClosed,
    #[error("scanner stopped")]
    FilesClosed,
}
