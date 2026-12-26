use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use crate::core::{WalkCounts, WalkStatus};
use crate::pipeline::{Counter, PipelineStats};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WalkSummary {
    pub exports_received: u64,
    /// Exports that ended `Complete`, `Partial` or `Covered`.
    pub exports_walked: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Budget {
    Dirs,
    Files,
    Queue,
    Time,
}

impl Budget {
    const fn bit(self) -> u8 {
        match self {
            Self::Dirs => 1,
            Self::Files => 2,
            Self::Queue => 4,
            Self::Time => 8,
        }
    }
}

impl fmt::Display for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dirs => "the directory limit (walker.max_dirs_per_export)",
            Self::Files => "the file limit (walker.max_files_per_export)",
            Self::Queue => "the queued-directory limit (walker.max_queued_dirs)",
            Self::Time => "the time limit (walker.max_export_secs)",
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Tick {
    Listed,
    File,
    Denied,
    Failed,
    Vanished,
    Truncated,
    DepthTruncated,
    Cycle,
    Nested,
}

/// One export's `WalkCounts`, updated by every worker and mirrored into the run counters.
pub(crate) struct Tally {
    stats: Arc<PipelineStats>,
    dirs: AtomicU64,
    files: AtomicU64,
    dirs_denied: AtomicU64,
    dirs_failed: AtomicU64,
    dirs_vanished: AtomicU64,
    dirs_truncated: AtomicU64,
    depth_truncated: AtomicU64,
    skipped_cycle: AtomicU64,
    skipped_nested: AtomicU64,
    budgets: AtomicU8,
    partial: AtomicBool,
}

impl Tally {
    pub(crate) fn new(stats: Arc<PipelineStats>) -> Self {
        Self {
            stats,
            dirs: AtomicU64::new(0),
            files: AtomicU64::new(0),
            dirs_denied: AtomicU64::new(0),
            dirs_failed: AtomicU64::new(0),
            dirs_vanished: AtomicU64::new(0),
            dirs_truncated: AtomicU64::new(0),
            depth_truncated: AtomicU64::new(0),
            skipped_cycle: AtomicU64::new(0),
            skipped_nested: AtomicU64::new(0),
            budgets: AtomicU8::new(0),
            partial: AtomicBool::new(false),
        }
    }

    pub(crate) fn tick(&self, t: Tick) {
        let (field, counter, partial) = match t {
            Tick::Listed => (&self.dirs, Counter::DirsWalked, false),
            Tick::File => (&self.files, Counter::FilesDiscovered, false),
            Tick::Denied => (&self.dirs_denied, Counter::DirsDenied, true),
            Tick::Failed => (&self.dirs_failed, Counter::DirsFailed, true),
            Tick::Vanished => (&self.dirs_vanished, Counter::DirsVanished, false),
            Tick::Truncated => (&self.dirs_truncated, Counter::DirsTruncated, true),
            Tick::DepthTruncated => (&self.depth_truncated, Counter::DirsDepthTruncated, true),
            Tick::Cycle => (&self.skipped_cycle, Counter::DirsSkippedCycle, false),
            Tick::Nested => (&self.skipped_nested, Counter::DirsSkippedNested, false),
        };
        field.fetch_add(1, Ordering::Relaxed);
        self.stats.inc(counter);
        if partial {
            self.mark_partial();
        }
    }

    pub(crate) fn mark_partial(&self) {
        self.partial.store(true, Ordering::Relaxed);
    }

    /// True the first time `b` runs out in this export.
    pub(crate) fn exhausted(&self, b: Budget) -> bool {
        self.mark_partial();
        self.budgets.fetch_or(b.bit(), Ordering::Relaxed) & b.bit() == 0
    }

    pub(crate) fn is_partial(&self) -> bool {
        self.partial.load(Ordering::Relaxed)
    }

    pub(crate) fn counts(&self) -> WalkCounts {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        WalkCounts {
            dirs: get(&self.dirs),
            files: get(&self.files),
            dirs_denied: get(&self.dirs_denied),
            dirs_failed: get(&self.dirs_failed),
            dirs_vanished: get(&self.dirs_vanished),
            dirs_truncated: get(&self.dirs_truncated),
            depth_truncated: get(&self.depth_truncated),
            skipped_cycle: get(&self.skipped_cycle),
            skipped_nested: get(&self.skipped_nested),
            budget_exhausted: self.budgets.load(Ordering::Relaxed) != 0,
        }
    }
}

/// True when the export counts as walked.
pub(crate) fn account(stats: &PipelineStats, status: &WalkStatus) -> bool {
    use crate::core::WalkFailure;
    let extra = match status {
        WalkStatus::Complete => None,
        WalkStatus::Partial => Some(Counter::ExportsPartial),
        WalkStatus::Covered { .. } => Some(Counter::ExportsCovered),
        WalkStatus::Failed(f) => {
            stats.inc(Counter::ExportsFailed);
            if *f == WalkFailure::Denied {
                stats.inc(Counter::ExportsDenied);
            }
            return false;
        }
        WalkStatus::Cancelled => return false,
    };
    stats.inc(Counter::ExportsWalked);
    if let Some(c) = extra {
        stats.inc(c);
    }
    true
}
