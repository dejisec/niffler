#![forbid(unsafe_code)]

mod context;
mod core;
mod error;
mod fetch;
pub(crate) mod keys;
mod run;
#[cfg(test)]
pub(crate) mod testing;

pub(crate) use core::finding;
pub(crate) use core::{CoreLimits, FileOutcome, FileStatus, ScanCore};
pub use error::ScannerError;
pub(crate) use fetch::{FetchError, NfsFetcher, UnreadableKind};
pub(crate) use run::{ScanEnv, ScanLimits, ScanMode, run};
