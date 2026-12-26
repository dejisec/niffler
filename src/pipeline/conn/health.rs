//! Per-host circuit breaker. It counts only connectivity: a server answer of any kind is a
//! success. A tripped host defers its work until the manager's own probe succeeds, and is given
//! up only after `max_down` of continuous unavailability.

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::config::HealthConfig;

const WINDOW: Duration = Duration::from_secs(60);
const FAILURE_RATIO: f32 = 0.8;
const MAX_COOLDOWN_FACTOR: u32 = 64;
const MIN_LOG: usize = 1024;

#[derive(Debug, Clone)]
pub enum HealthPolicy {
    Enabled(BreakerConfig),
    /// Never trips (the shell).
    Disabled,
}

#[derive(Debug, Clone)]
pub struct BreakerConfig {
    pub window: Duration,
    pub min_samples: NonZeroU32,
    pub failure_ratio: f32,
    /// Base cooldown; doubles per consecutive trip up to `max_cooldown_factor`.
    pub cooldown: Duration,
    pub max_cooldown_factor: u32,
    pub max_down: Duration,
}

impl BreakerConfig {
    #[must_use]
    pub fn from_config(h: &HealthConfig) -> Self {
        Self {
            window: WINDOW,
            min_samples: NonZeroU32::new(h.min_samples).unwrap_or(NonZeroU32::MIN),
            failure_ratio: FAILURE_RATIO,
            cooldown: Duration::from_secs(h.cooldown_secs),
            max_cooldown_factor: MAX_COOLDOWN_FACTOR,
            max_down: Duration::from_secs(h.max_down_secs),
        }
    }

    /// The cooldown after the `consecutive`-th trip in a row (from 1).
    pub(crate) fn cooldown_for(&self, consecutive: u32) -> Duration {
        let factor = 2u32
            .checked_pow(consecutive.saturating_sub(1))
            .unwrap_or(u32::MAX)
            .min(self.max_cooldown_factor.max(1));
        self.cooldown.checked_mul(factor).unwrap_or(Duration::MAX)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostState {
    Closed,
    Open {
        until: Instant,
    },
    Probing,
    /// Given up after `max_down`; its remaining work is drained, not run.
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AfterProbe {
    Reopened,
    Unavailable { down_for: Duration },
}

#[derive(Debug)]
struct Inner {
    state: HostState,
    /// `(when, successes counted at that moment)`, oldest first, within the window.
    failures: VecDeque<(Instant, u64)>,
    consecutive: u32,
    closed_since: Instant,
    down_since: Option<Instant>,
    /// The running probe task and its claim number.
    probe: Option<(u64, AbortHandle)>,
    probe_claims: u64,
}

#[derive(Debug)]
pub(crate) struct Health {
    successes: AtomicU64,
    trips: AtomicU64,
    inner: Mutex<Inner>,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            successes: AtomicU64::new(0),
            trips: AtomicU64::new(0),
            inner: Mutex::new(Inner {
                state: HostState::Closed,
                failures: VecDeque::new(),
                consecutive: 0,
                closed_since: Instant::now(),
                down_since: None,
                probe: None,
                probe_claims: 0,
            }),
        }
    }
}

fn later(now: Instant, d: Duration) -> Instant {
    now.checked_add(d)
        .unwrap_or_else(|| now + Duration::from_secs(86_400 * 365))
}

impl Health {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn state(&self) -> HostState {
        self.lock().state
    }

    pub(crate) fn trips(&self) -> u64 {
        self.trips.load(Ordering::Relaxed)
    }

    /// Lock-free.
    pub(crate) fn success(&self) {
        self.successes.fetch_add(1, Ordering::Relaxed);
    }

    /// `Some(until)` when it tripped the breaker.
    pub(crate) fn failure(&self, cfg: &BreakerConfig, now: Instant) -> Option<Instant> {
        let successes = self.successes.load(Ordering::Relaxed);
        let mut g = self.lock();
        if g.state != HostState::Closed {
            return None;
        }
        let cutoff = now.checked_sub(cfg.window);
        while g
            .failures
            .front()
            .is_some_and(|&(at, _)| cutoff.is_some_and(|c| at < c))
        {
            g.failures.pop_front();
        }
        if g.failures.len() >= (cfg.min_samples.get() as usize).max(MIN_LOG) {
            g.failures.pop_front();
        }
        g.failures.push_back((now, successes));
        let failed = g.failures.len() as u64;
        let succeeded = g
            .failures
            .front()
            .map_or(0, |&(_, at)| successes.saturating_sub(at));
        let total = failed + succeeded;
        #[allow(clippy::cast_precision_loss)]
        let ratio = failed as f32 / total as f32;
        if total < u64::from(cfg.min_samples.get()) || ratio < cfg.failure_ratio {
            return None;
        }
        if now.saturating_duration_since(g.closed_since) >= cfg.window {
            g.consecutive = 0;
        }
        g.consecutive = g.consecutive.saturating_add(1);
        let until = later(now, cfg.cooldown_for(g.consecutive));
        g.state = HostState::Open { until };
        g.down_since.get_or_insert(now);
        g.failures.clear();
        self.trips.fetch_add(1, Ordering::Relaxed);
        Some(until)
    }

    pub(crate) fn begin_probe(&self, now: Instant) -> bool {
        let mut g = self.lock();
        match g.state {
            HostState::Open { until } if now >= until => {
                g.state = HostState::Probing;
                true
            }
            _ => false,
        }
    }

    /// Also releases claim `probe`, under the same lock, so a trip right after it starts a
    /// new probe instead of finding the ending one.
    pub(crate) fn probe_succeeded(&self, now: Instant, probe: u64) {
        let mut g = self.lock();
        if g.probe.as_ref().is_some_and(|(n, _)| *n == probe) {
            g.probe = None;
        }
        g.state = HostState::Closed;
        g.failures.clear();
        g.down_since = None;
        g.closed_since = now;
    }

    pub(crate) fn probe_failed(&self, cfg: &BreakerConfig, now: Instant) -> AfterProbe {
        let mut g = self.lock();
        let down_for = g
            .down_since
            .map_or(Duration::ZERO, |d| now.saturating_duration_since(d));
        if down_for >= cfg.max_down {
            g.state = HostState::Unavailable;
            return AfterProbe::Unavailable { down_for };
        }
        g.consecutive = g.consecutive.saturating_add(1);
        g.state = HostState::Open {
            until: later(now, cfg.cooldown_for(g.consecutive)),
        };
        AfterProbe::Reopened
    }

    /// A probe that proved nothing (local resources, or the probe task went away) retries
    /// after one base cooldown without advancing the backoff.
    pub(crate) fn probe_inconclusive(&self, cfg: &BreakerConfig, now: Instant) -> bool {
        let mut g = self.lock();
        if g.state != HostState::Probing {
            return false;
        }
        g.state = HostState::Open {
            until: later(now, cfg.cooldown),
        };
        true
    }

    /// `start` gets the claim number. False when a probe already runs.
    pub(crate) fn claim_probe(&self, start: impl FnOnce(u64) -> AbortHandle) -> bool {
        let mut g = self.lock();
        if g.probe.as_ref().is_some_and(|(_, p)| !p.is_finished()) {
            return false;
        }
        g.probe_claims += 1;
        let claim = g.probe_claims;
        g.probe = Some((claim, start(claim)));
        true
    }

    /// Releases claim `probe` as its task exits and, if that probe never finished (`Probing`),
    /// reopens like [`Self::probe_inconclusive`]. True when it reopened. A stale claim changes
    /// nothing.
    pub(crate) fn probe_exited(
        &self,
        probe: u64,
        cfg: Option<&BreakerConfig>,
        now: Instant,
    ) -> bool {
        let mut g = self.lock();
        if g.probe.as_ref().is_none_or(|(n, _)| *n != probe) {
            return false;
        }
        g.probe = None;
        match cfg {
            Some(cfg) if g.state == HostState::Probing => {
                g.state = HostState::Open {
                    until: later(now, cfg.cooldown),
                };
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(min_samples: u32) -> BreakerConfig {
        BreakerConfig::from_config(&HealthConfig {
            min_samples,
            cooldown_secs: 10,
            max_down_secs: 1800,
        })
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_trips_when_enough_of_its_last_minute_failed() {
        #[derive(Debug, Clone, Copy)]
        enum Step {
            Ok(u32),
            Fail(u32),
            Wait(u64),
        }
        use Step::{Fail, Ok, Wait};
        for (what, min_samples, steps, trips_on) in [
            ("too few samples", 5, &[Fail(4)][..], None),
            ("enough samples", 5, &[Fail(9)], Some(5)),
            (
                "answers count as samples",
                5,
                &[Fail(1), Ok(1), Fail(9)],
                Some(4),
            ),
            ("mostly answers", 5, &[Fail(1), Ok(10), Fail(30)], None),
            (
                "four of five failed",
                5,
                &[Fail(1), Ok(2), Fail(9)],
                Some(8),
            ),
            ("only answers", 1, &[Ok(1000)], None),
            (
                "within the minute",
                3,
                &[Fail(2), Wait(60), Fail(1)],
                Some(3),
            ),
            (
                "older than a minute",
                3,
                &[Fail(2), Wait(61), Fail(2)],
                None,
            ),
            ("a huge minimum", 5000, &[Fail(6000)], Some(5000)),
        ] {
            let (h, c) = (Health::default(), cfg(min_samples));
            let (mut now, mut failures, mut tripped) = (Instant::now(), 0, None);
            for step in steps {
                match *step {
                    Ok(n) => (0..n).for_each(|_| h.success()),
                    Wait(n) => now += secs(n),
                    Fail(n) => {
                        for _ in 0..n {
                            failures += 1;
                            if let Some(until) = h.failure(&c, now) {
                                assert_eq!(until, now + secs(10), "{what}");
                                assert_eq!(tripped.replace(failures), None, "{what}: twice");
                            }
                        }
                    }
                }
            }
            assert_eq!(tripped, trips_on, "{what}");
            assert_eq!(h.trips(), u64::from(trips_on.is_some()), "{what}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_backoff_outlasts_a_short_recovery_but_not_a_quiet_minute() {
        let (h, c) = (Health::default(), cfg(1));
        let mut now = Instant::now();
        for (what, up_for, cooldown) in [
            ("first trip", 0, 10),
            ("again at once", 1, 20),
            ("and again", 59, 40),
            ("after a quiet minute", 60, 10),
        ] {
            now += secs(up_for);
            assert_eq!(h.failure(&c, now), Some(now + secs(cooldown)), "{what}");
            now += secs(cooldown);
            assert!(h.begin_probe(now), "{what}");
            h.probe_succeeded(now, 0);
        }
        let longest = [1, 7, 8, u32::MAX].map(|n| c.cooldown_for(n).as_secs());
        assert_eq!(longest, [10, 640, 640, 640]);
    }

    /// Regression: a trip right after a recovery found the old probe's task still ending, so
    /// nothing ever probed the host again.
    #[tokio::test(start_paused = true)]
    async fn an_ending_probe_never_stands_in_for_the_next_one() {
        let (h, c) = (Health::default(), cfg(1));
        let claim = || {
            let mut claimed = None;
            h.claim_probe(|n| {
                claimed = Some(n);
                tokio::spawn(std::future::pending::<()>()).abort_handle()
            });
            claimed
        };
        let now = Instant::now();
        h.failure(&c, now);
        let first = claim().unwrap();
        assert_eq!(claim(), None, "one probe per host");
        let now = now + secs(10);
        assert!(h.begin_probe(now));
        h.probe_succeeded(now, first);
        h.failure(&c, now);
        let second = claim().expect("the first probe is over");
        let now = now + secs(20);
        assert!(h.begin_probe(now));
        assert!(!h.probe_exited(first, Some(&c), now));
        assert_eq!(h.state(), HostState::Probing, "the second probe still runs");
        assert!(h.probe_exited(second, Some(&c), now));
        let until = now + secs(10);
        assert_eq!(h.state(), HostState::Open { until });
        assert!(claim().is_some());
    }
}
