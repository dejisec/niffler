use std::any::Any;
use std::fmt;
use std::time::Duration;

use crate::core::Triage;
use crate::output::SinkReport;
use crate::store::SeverityCounts;

use super::error::PhaseError;
use super::stats::StatsSnapshot;

pub mod exit_code {
    pub const OK: u8 = 0;
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const FINDINGS: u8 = 3;
    pub const INTERRUPTED: u8 = 130;
}

#[derive(Debug)]
pub struct RunReport {
    pub status: RunStatus,
    /// Root causes only: errors that followed the first failure are logged, not kept.
    pub phase_errors: Vec<PhaseFailure>,
    /// Phase errors that followed a failure or a stop (a closed channel), counted only.
    pub follow_on_errors: usize,
    pub stats: StatsSnapshot,
    /// `None` when the sink failed or was cut off, so results were not fully saved.
    pub sink: Option<SinkReport>,
    pub elapsed: Duration,
    pub exports_queued: u64,
    /// `None` when the remote walker did not run (recon, local scope).
    pub exports_walked: Option<u64>,
    /// This scan's findings by effective triage; `Some` only when `output.fail_on` is set and
    /// the count succeeded.
    pub found: Option<SeverityCounts>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunStatus {
    Completed,
    Interrupted,
    Failed(FailReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailReason {
    Phases,
    NothingReachable { exports: u64 },
}

impl RunStatus {
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Completed => exit_code::OK,
            Self::Interrupted => exit_code::INTERRUPTED,
            Self::Failed(_) => exit_code::FAILURE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Discovery,
    Walker,
    Scanner,
    Output,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Discovery => "discovery",
            Self::Walker => "walker",
            Self::Scanner => "scanner",
            Self::Output => "output",
        })
    }
}

#[derive(Debug)]
pub struct PhaseFailure {
    pub phase: Phase,
    pub error: PhaseError,
}

impl fmt::Display for PhaseFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} phase failed: {}", self.phase, self.error)
    }
}

pub(crate) fn status_of(
    failures: &[PhaseFailure],
    interrupted: bool,
    exports_queued: u64,
    exports_walked: Option<u64>,
) -> RunStatus {
    if interrupted {
        RunStatus::Interrupted
    } else if !failures.is_empty() {
        RunStatus::Failed(FailReason::Phases)
    } else if exports_queued > 0 && exports_walked == Some(0) {
        RunStatus::Failed(FailReason::NothingReachable {
            exports: exports_queued,
        })
    } else {
        RunStatus::Completed
    }
}

/// Callers pass `&*boxed`.
pub(crate) fn panic_message(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_owned())
}

/// Precedence: 130 > 1 > 3 > 0. `found` is `RunReport::found`.
#[must_use]
pub fn scan_exit_code(
    status: &RunStatus,
    fail_on: Option<Triage>,
    found: Option<&SeverityCounts>,
) -> u8 {
    match (status, fail_on, found) {
        (RunStatus::Interrupted, ..) => exit_code::INTERRUPTED,
        (RunStatus::Failed(_), ..) | (RunStatus::Completed, Some(_), None) => exit_code::FAILURE,
        (RunStatus::Completed, None, _) => exit_code::OK,
        (RunStatus::Completed, Some(t), Some(c)) => {
            if at_or_above(c, t) > 0 {
                exit_code::FINDINGS
            } else {
                exit_code::OK
            }
        }
    }
}

#[must_use]
pub fn at_or_above(c: &SeverityCounts, t: Triage) -> u64 {
    Triage::ALL_DESC
        .into_iter()
        .filter(|x| *x >= t)
        .map(|x| c.get(x))
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interrupt_outranks_a_failure_which_outranks_findings() {
        let red = Some(Triage::Red);
        let counts = |black, red, yellow, green| {
            Some(SeverityCounts {
                black,
                red,
                yellow,
                green,
            })
        };
        /// What; phase failed, interrupted, exports queued, walked; --fail-on, found; exit code.
        type Case = (
            &'static str,
            (bool, bool, u64, Option<u64>),
            (Option<Triage>, Option<SeverityCounts>),
            u8,
        );
        let ok = (false, false, 3, Some(1));
        let cases: [Case; 15] = [
            ("completed", ok, (None, None), 0),
            (
                "nothing to walk",
                (false, false, 0, Some(0)),
                (None, None),
                0,
            ),
            ("no walker", (false, false, 3, None), (None, None), 0),
            (
                "nothing reachable",
                (false, false, 3, Some(0)),
                (None, None),
                1,
            ),
            ("phase failed", (true, false, 3, Some(1)), (None, None), 1),
            ("interrupted", (false, true, 3, Some(0)), (None, None), 130),
            (
                "interrupted, failed",
                (true, true, 3, Some(1)),
                (None, None),
                130,
            ),
            ("found just below", ok, (red, counts(0, 0, 9, 9)), 0),
            ("found that severe", ok, (red, counts(0, 1, 0, 0)), 3),
            ("found more severe", ok, (red, counts(1, 0, 0, 0)), 3),
            (
                "the least severe",
                ok,
                (Some(Triage::Green), counts(0, 0, 0, 1)),
                3,
            ),
            (
                "the most severe",
                ok,
                (Some(Triage::Black), counts(0, 9, 9, 9)),
                0,
            ),
            ("findings not counted", ok, (red, None), 1),
            (
                "failed with findings",
                (true, false, 3, Some(1)),
                (red, counts(0, 1, 0, 0)),
                1,
            ),
            (
                "interrupted with findings",
                (false, true, 3, Some(1)),
                (red, counts(0, 1, 0, 0)),
                130,
            ),
        ];
        for (what, (failed, interrupted, queued, walked), (fail_on, found), code) in cases {
            let failures: Vec<_> = failed
                .then(|| PhaseFailure {
                    phase: Phase::Walker,
                    error: PhaseError::OutputStalled { dropped: 1 },
                })
                .into_iter()
                .collect();
            let status = status_of(&failures, interrupted, queued, walked);
            assert_eq!(
                scan_exit_code(&status, fail_on, found.as_ref()),
                code,
                "{what}"
            );
            if fail_on.is_none() {
                assert_eq!(status.exit_code(), code, "{what}");
            }
        }
    }
}
