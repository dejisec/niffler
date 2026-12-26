//! Each counter is declared once, in `counters!` below.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::output::{SinkCounters, SinkCountsSnapshot};
use crate::store::ScanTotals;

macro_rules! counters {
    ($($(#[$doc:meta])* $variant:ident => $field:ident),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Counter {
            $($(#[$doc])* $variant),*
        }

        impl Counter {
            pub const ALL: &'static [Self] = &[$(Self::$variant),*];

            /// The snapshot field (and `stats` JSON key) of this counter.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => stringify!($field)),*
                }
            }
        }

        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
        pub struct StatsSnapshot {
            $($(#[$doc])* pub $field: u64,)*
            pub sink: SinkCountsSnapshot,
        }

        impl StatsSnapshot {
            #[must_use]
            pub const fn get(&self, c: Counter) -> u64 {
                match c {
                    $(Counter::$variant => self.$field),*
                }
            }
        }

        impl PipelineStats {
            #[must_use]
            pub fn snapshot(&self) -> StatsSnapshot {
                StatsSnapshot {
                    $($field: self.get(Counter::$variant),)*
                    sink: self.sink.snapshot(),
                }
            }
        }
    };
}

counters! {
    /// Gauge: addresses and names the target set holds.
    HostsTargeted => hosts_targeted,
    /// Targets the sweep finished with, probed or not; reaches `hosts_targeted`.
    HostsProbed => hosts_probed,
    /// Of the probed targets: not probed on the network (explicit-only, covered, excluded).
    HostsSkipped => hosts_skipped,
    /// Port 2049 open, or portmap lists NFS or MOUNT.
    HostsWithNfs => hosts_with_nfs,
    HostsWithExports => hosts_with_exports,
    /// Hosts whose name did not resolve or whose export listing failed.
    HostsFailed => hosts_failed,
    /// Exports inventoried, walked or not.
    ExportsFound => exports_found,
    ExportsQueued => exports_queued,
    /// Exports not walked: discarded by a share rule or covered by another walk root.
    ExportsSkipped => exports_skipped,
    /// Misconfiguration records worth reporting (`MisconfigRecord::triage` is set).
    MisconfigsFound => misconfigs_found,
    /// Panics caught in a discovery host, export or check task.
    DiscoveryPanics => discovery_panics,

    /// Exports whose walk ended Complete, Partial or Covered.
    ExportsWalked => exports_walked,
    /// Of the walked exports: some directories were not listed or a walk limit was reached.
    ExportsPartial => exports_partial,
    /// Of the walked exports: another export of the same host already walked this one.
    ExportsCovered => exports_covered,
    /// Exports whose walk failed, denials included.
    ExportsFailed => exports_failed,
    /// Exports whose mount (discovery: never queued) or root (walker: also failed) was denied.
    ExportsDenied => exports_denied,
    /// Of the denied exports: refused at mount by discovery, so never queued or failed.
    ExportsMountDenied => exports_mount_denied,

    /// Times a host's circuit breaker opened.
    HostCooldowns => host_cooldowns,
    /// Hosts given up after `health.max_down_secs` of unavailability.
    HostsUnavailable => hosts_unavailable,

    DirsWalked => dirs_walked,
    DirsDenied => dirs_denied,
    /// Listing failed, but not denied or vanished.
    DirsFailed => dirs_failed,
    DirsVanished => dirs_vanished,
    /// Pruned by a Discard directory rule.
    DirsDiscarded => dirs_discarded,
    /// Listing cut short or returned incomplete.
    DirsTruncated => dirs_truncated,
    /// Not entered because of `max_depth`.
    DirsDepthTruncated => dirs_depth_truncated,
    /// Not entered because an export budget ran out.
    DirsBudgetSkipped => dirs_budget_skipped,
    /// Already visited in this export (cycles, hard-linked directories).
    DirsSkippedCycle => dirs_skipped_cycle,
    /// The root of another export of the same host.
    DirsSkippedNested => dirs_skipped_nested,

    /// Directory entries ignored: invalid names, devices, sockets and FIFOs.
    EntriesSkipped => entries_skipped,
    /// Symlinks found; each is also a discovered file that ends name-only.
    SymlinksSeen => symlinks_seen,

    /// Files handed to the scanner. Each ends in exactly one terminal counter below.
    FilesDiscovered => files_discovered,
    /// Terminal: discarded by a file rule before any read.
    FilesDiscarded => files_discarded,
    /// Terminal: classified by name and metadata only (enumerate mode, symlinks, files no
    /// content rule wants).
    FilesNameOnly => files_name_only,
    /// Terminal: content read and classified, possibly only a prefix (`files_truncated`).
    FilesContentScanned => files_content_scanned,
    /// Terminal.
    FilesDenied => files_denied,
    /// Terminal: the file disappeared or changed type before it was read.
    FilesVanished => files_vanished,
    /// Terminal: the read failed for another reason.
    FilesFailed => files_failed,
    /// Terminal.
    FilesTimedOut => files_timed_out,
    /// Terminal: the host was given up before the file could be read.
    FilesHostUnavailable => files_host_unavailable,

    /// Detail of a scanned file: only the first `max_scan_size` bytes were read.
    FilesTruncated => files_truncated,
    /// Detail of a scanned file: the content is binary, so only bytes rules ran.
    FilesBinary => files_binary,
    /// Detail of a scanned file.
    FilesUtf16 => files_utf16,
    BytesRead => bytes_read,

    /// Findings the engine handed to the sink. Progress only: the user-facing total is the
    /// sink's `written`.
    FindingsEmitted => findings_emitted,

    ConnsOpened => conns_opened,
    /// Connections discarded because an operation left them unusable.
    ConnsPoisoned => conns_poisoned,
    ErrorsConnection => errors_connection,
    Retries => retries,
    /// Panics caught in a file or export task.
    Panics => panics,
}

const TERMINAL: [Counter; 8] = [
    Counter::FilesDiscarded,
    Counter::FilesNameOnly,
    Counter::FilesContentScanned,
    Counter::FilesDenied,
    Counter::FilesVanished,
    Counter::FilesFailed,
    Counter::FilesTimedOut,
    Counter::FilesHostUnavailable,
];

pub struct PipelineStats {
    values: [AtomicU64; Counter::ALL.len()],
    pub sink: Arc<SinkCounters>,
}

// `[T; N]: Default` stops at 32 elements.
impl Default for PipelineStats {
    fn default() -> Self {
        Self {
            values: std::array::from_fn(|_| AtomicU64::new(0)),
            sink: Arc::default(),
        }
    }
}

impl fmt::Debug for PipelineStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PipelineStats")
            .field(&self.snapshot())
            .finish()
    }
}

impl PipelineStats {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc(&self, c: Counter) {
        self.add(c, 1);
    }

    pub fn add(&self, c: Counter, n: u64) {
        self.values[c as usize].fetch_add(n, Ordering::Relaxed);
    }

    /// For gauges.
    pub fn set(&self, c: Counter, v: u64) {
        self.values[c as usize].store(v, Ordering::Relaxed);
    }

    #[must_use]
    pub fn get(&self, c: Counter) -> u64 {
        self.values[c as usize].load(Ordering::Relaxed)
    }

    /// Findings newly stored for this scan.
    #[must_use]
    pub fn findings_written(&self) -> u64 {
        self.sink.snapshot().written
    }
}

impl StatsSnapshot {
    #[must_use]
    pub fn files_done(&self) -> u64 {
        TERMINAL.iter().map(|&c| self.get(c)).sum()
    }

    /// Holds for every completed run.
    #[must_use]
    pub fn files_accounted(&self) -> bool {
        self.files_discovered == self.files_done()
    }

    #[must_use]
    pub const fn scan_totals(&self) -> ScanTotals {
        ScanTotals {
            hosts_probed: self.hosts_probed,
            exports_found: self.exports_found,
            files_seen: self.files_discovered,
            files_read: self.files_content_scanned,
            errors: self.errors_connection
                + self.dirs_failed
                + self.files_failed
                + self.files_timed_out
                + self.exports_failed,
            findings_dropped: self.sink.dropped,
        }
    }

    /// The scan record's `stats` column: every counter by name, plus `sink`.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("a struct of integers always serializes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_totals_add_up_and_leave_out_what_is_counted_twice() {
        let stats = PipelineStats::new();
        for (i, c) in (0..).zip(Counter::ALL) {
            stats.add(*c, 1000 + i);
        }
        let snap = stats.snapshot();
        let json = snap.to_json();
        for (i, c) in (0..).zip(Counter::ALL) {
            assert_eq!(json[c.name()], 1000 + i, "{}", c.name());
        }

        let stats = PipelineStats::new();
        let ends = [
            Counter::FilesDiscarded,
            Counter::FilesNameOnly,
            Counter::FilesContentScanned,
            Counter::FilesDenied,
            Counter::FilesVanished,
            Counter::FilesFailed,
            Counter::FilesTimedOut,
            Counter::FilesHostUnavailable,
        ];
        for (i, end) in (1..).zip(ends) {
            stats.inc(Counter::FilesDiscovered);
            assert!(
                !stats.snapshot().files_accounted(),
                "{} missing",
                end.name()
            );
            stats.inc(end);
            assert!(stats.snapshot().files_accounted(), "{}", end.name());
            assert_eq!(stats.snapshot().files_done(), i);
        }
        for detail in [
            Counter::FilesTruncated,
            Counter::FilesBinary,
            Counter::FilesUtf16,
            Counter::SymlinksSeen,
            Counter::DirsDenied,
            Counter::ExportsDenied,
        ] {
            stats.add(detail, 1000);
        }
        assert!(stats.snapshot().files_accounted(), "details are not files");

        // One failed and one timed-out file above, and one bit for each other kind of error.
        stats.add(Counter::ErrorsConnection, 4);
        stats.add(Counter::DirsFailed, 8);
        stats.add(Counter::ExportsFailed, 16);
        stats.set(Counter::HostsProbed, 3);
        stats.set(Counter::ExportsFound, 5);
        stats.sink.add_dropped(7);
        let want = ScanTotals {
            hosts_probed: 3,
            exports_found: 5,
            files_seen: 8,
            files_read: 1,
            errors: 2 + 4 + 8 + 16,
            findings_dropped: 7,
        };
        assert_eq!(stats.snapshot().scan_totals(), want);
    }
}
