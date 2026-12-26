#[derive(Debug, thiserror::Error)]
pub enum ScannerError {
    #[error("output sink closed")]
    SinkClosed,
}
