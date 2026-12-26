#![forbid(unsafe_code)]

mod error;
mod export;
mod local;
mod queue;
mod report;
mod run;
#[cfg(test)]
mod testing;
mod visited;

pub use error::WalkError;
pub(crate) use export::{
    DirFailure, SubtreeRoot, WalkEnv, WalkLimits, WalkNotice, WalkTap, walk_subtree,
};
pub(crate) use local::{LocalEnv, LocalRoot, SkipSet, local_host, run_local};
pub(crate) use report::WalkSummary;
pub(crate) use run::run;
pub(crate) use visited::VisitedRegistry;
