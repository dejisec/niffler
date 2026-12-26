//! Rule loading, validation and the two-phase classifier: a metadata phase that plans the read
//! before any I/O, and a content phase over one decoded view of the bytes read.
//!
//! Discard exists only at export, directory and file scope: it prunes before anything is read.
//! Bytes rules (`FileContentAsBytes`) compile with Unicode off, so `\xNN` matches the raw byte
//! and `(?i)` is ASCII-only.

mod bits;
mod comments;
mod content;
mod error;
mod eval;
mod lines;
mod load;
mod pattern;
mod ruleset;
mod schema;
mod subject;
mod validate;

pub use crate::core::Triage;
pub use bits::RuleMask;
pub use content::{ContentView, DecodeHint, Encoding};
pub use error::{RuleError, RuleIssue, RuleIssues};
pub use eval::{
    ContentPlan, ContentVerdict, Coverage, HitSpan, MetaVerdict, Plan, RuleHit, ScopeVerdict,
    SpanBase,
};
pub use load::RuleSources;
pub use ruleset::{RuleId, RuleInfo, RuleSet};
pub use schema::{
    EnumerationScope, MatchAction, MatchLocation, MatchType, RawRule, Report, RuleFile,
};
pub use subject::{DirSubject, FileSubject};

/// Thread-local work counters, so tests assert bounds instead of timings.
#[cfg(test)]
pub(crate) mod probe {
    use std::cell::Cell;
    use std::thread::LocalKey;

    thread_local! {
        pub(crate) static SEARCHES: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn bump(key: &'static LocalKey<Cell<usize>>, n: usize) {
        key.with(|c| c.set(c.get() + n));
    }

    pub(crate) fn get(key: &'static LocalKey<Cell<usize>>) -> usize {
        key.with(Cell::get)
    }

    pub(crate) fn reset(key: &'static LocalKey<Cell<usize>>) {
        key.with(|c| c.set(0));
    }
}
