//! Niffler: find secrets on NFS shares. The `niffler` binary is the supported interface;
//! this crate exposes what it and the integration tests compose.

pub mod classifier;
pub mod config;
pub mod core;
pub mod discovery;
pub mod logging;
pub mod nfs;
pub mod output;
pub mod pipeline;
pub(crate) mod scanner;
pub mod shell;
pub mod shutdown;
pub mod store;
pub mod sys;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod testkit;
pub mod tui;
pub(crate) mod walker;
pub mod web;
