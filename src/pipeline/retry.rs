use std::future::Future;
use std::ops::ControlFlow;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

/// Retries after an outage tripped the host's breaker, per item. They spend no retry
/// attempt, so this cap is what stops an item that never succeeds.
pub(crate) const OUTAGE_RETRY_CAP: u32 = 16;

pub(crate) const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Exponential backoff with full jitter: retry `n` (from 0) sleeps a uniform random time
/// in `[0, min(max_delay, base * 2^n)]`.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    base: Duration,
    max_delay: Duration,
    max_retries: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Fatal,
    /// Spend a retry attempt and back off first.
    Retry,
    /// Try again without spending an attempt or sleeping: the next attempt waits on the
    /// host's breaker instead. Capped at 16 per call.
    RetryAfterOutage,
}

#[derive(Debug)]
pub enum RetryError<E> {
    /// `attempts` counts the calls made.
    Exhausted {
        last: E,
        attempts: u32,
    },
    Fatal(E),
    Cancelled,
}

impl RetryPolicy {
    #[must_use]
    pub const fn new(base: Duration, max_delay: Duration, max_retries: u32) -> Self {
        Self {
            base,
            max_delay,
            max_retries,
        }
    }

    #[must_use]
    pub fn from_config(retries: usize, retry_delay_ms: u64) -> Self {
        Self::new(
            Duration::from_millis(retry_delay_ms),
            MAX_RETRY_DELAY,
            u32::try_from(retries).unwrap_or(u32::MAX),
        )
    }

    #[must_use]
    pub const fn max_retries(&self) -> u32 {
        self.max_retries
    }

    #[must_use]
    pub fn delay(&self, attempt: u32) -> Duration {
        let window = 2u32
            .checked_pow(attempt)
            .and_then(|factor| self.base.checked_mul(factor))
            .map_or(self.max_delay, |d| d.min(self.max_delay));
        let cap = u64::try_from(window.as_nanos()).unwrap_or(u64::MAX);
        Duration::from_nanos(fastrand::u64(0..=cap))
    }

    /// A cancelled token wins even when the delay is zero.
    pub async fn sleep(&self, attempt: u32, cancel: &CancellationToken) -> ControlFlow<()> {
        tokio::select! {
            biased;
            () = cancel.cancelled() => ControlFlow::Break(()),
            () = tokio::time::sleep(self.delay(attempt)) => ControlFlow::Continue(()),
        }
    }

    pub async fn run<T, E, F, Fut>(
        &self,
        cancel: &CancellationToken,
        mut retryable: impl FnMut(&E) -> bool,
        op: F,
    ) -> Result<T, RetryError<E>>
    where
        F: FnMut(u32) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        self.run_with(
            cancel,
            |e| {
                if retryable(e) {
                    Verdict::Retry
                } else {
                    Verdict::Fatal
                }
            },
            op,
        )
        .await
    }

    /// `op` gets the number of calls before this one.
    pub async fn run_with<T, E, F, Fut>(
        &self,
        cancel: &CancellationToken,
        mut classify: impl FnMut(&E) -> Verdict,
        mut op: F,
    ) -> Result<T, RetryError<E>>
    where
        F: FnMut(u32) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let mut attempt = 0u32;
        let mut retries = 0u32;
        let mut outages = 0u32;
        loop {
            let err = match op(attempt).await {
                Ok(value) => return Ok(value),
                Err(e) => e,
            };
            attempt = attempt.saturating_add(1);
            match classify(&err) {
                Verdict::Fatal => return Err(RetryError::Fatal(err)),
                Verdict::Retry => {
                    if retries >= self.max_retries {
                        return Err(RetryError::Exhausted {
                            last: err,
                            attempts: attempt,
                        });
                    }
                    if self.sleep(retries, cancel).await.is_break() {
                        return Err(RetryError::Cancelled);
                    }
                    retries += 1;
                }
                Verdict::RetryAfterOutage => {
                    if outages >= OUTAGE_RETRY_CAP {
                        return Err(RetryError::Exhausted {
                            last: err,
                            attempts: attempt,
                        });
                    }
                    if cancel.is_cancelled() {
                        return Err(RetryError::Cancelled);
                    }
                    outages += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use tokio::time::Instant;

    use super::*;

    const SEC: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn an_operation_is_repeated_as_often_as_its_errors_allow() {
        use Verdict::{Fatal, Retry, RetryAfterOutage as Outage};
        /// What, the errors in order (the last one repeats), then the outcome and calls made.
        type Case = (
            &'static str,
            &'static [Verdict],
            Option<usize>,
            &'static str,
            u32,
        );
        // `Some(n)`: the call after `n` failures succeeds.
        let cases: [Case; 7] = [
            ("works", &[Retry], Some(0), "ok", 1),
            ("recovers", &[Retry], Some(3), "ok", 4),
            ("never recovers", &[Retry], None, "exhausted after 4", 4),
            ("fatal", &[Fatal], None, "fatal", 1),
            ("fatal later", &[Retry, Fatal], None, "fatal", 2),
            (
                "outages are capped",
                &[Outage],
                None,
                "exhausted after 17",
                17,
            ),
            (
                "outages spend no retry",
                &[Outage, Retry, Outage, Retry, Outage, Retry, Outage],
                Some(7),
                "ok",
                8,
            ),
        ];
        for (what, errors, recovers, outcome, calls) in cases {
            let made = Cell::new(0);
            let start = Instant::now();
            let got = RetryPolicy::new(SEC, SEC, 3)
                .run_with(
                    &CancellationToken::new(),
                    |v: &Verdict| *v,
                    |attempt| {
                        assert_eq!(attempt, made.replace(made.get() + 1), "{what}");
                        let n = attempt as usize;
                        let r = if recovers == Some(n) {
                            Ok(())
                        } else {
                            Err(errors[n.min(errors.len() - 1)])
                        };
                        std::future::ready(r)
                    },
                )
                .await;
            let got = match got {
                Ok(()) => "ok".to_owned(),
                Err(RetryError::Fatal(_)) => "fatal".to_owned(),
                Err(RetryError::Exhausted { attempts, .. }) => {
                    format!("exhausted after {attempts}")
                }
                Err(RetryError::Cancelled) => "cancelled".to_owned(),
            };
            assert_eq!((got.as_str(), made.get()), (outcome, calls), "{what}");
            if errors == [Outage] {
                assert_eq!(start.elapsed(), Duration::ZERO, "{what}: no backoff");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancel_ends_the_retries_at_once() {
        for (what, verdict, delay, cancel_after) in [
            ("while backing off", Verdict::Retry, SEC * 3600, 1),
            ("without a backoff", Verdict::Retry, Duration::ZERO, 0),
            ("during an outage", Verdict::RetryAfterOutage, SEC, 0),
        ] {
            let cancel = CancellationToken::new();
            let calls = Cell::new(0);
            // Jitter may pick almost no delay, but out of a day practically never does.
            let policy = RetryPolicy::new(delay * 24, delay * 24, 5);
            let start = Instant::now();
            let run = policy.run_with(
                &cancel,
                |_: &()| verdict,
                |_| {
                    calls.set(calls.get() + 1);
                    if cancel_after == 0 {
                        cancel.cancel();
                    }
                    std::future::ready(Err::<(), _>(()))
                },
            );
            let later = async {
                tokio::time::sleep(Duration::from_millis(cancel_after)).await;
                cancel.cancel();
            };
            let (got, ()) = tokio::join!(run, later);
            assert!(matches!(got, Err(RetryError::Cancelled)), "{what}: {got:?}");
            assert_eq!(calls.get(), 1, "{what}");
            assert!(start.elapsed() <= Duration::from_millis(1), "{what}");
        }
    }

    #[test]
    fn the_backoff_is_random_in_a_window_that_doubles_up_to_its_limit() {
        let ms = Duration::from_millis;
        let p = RetryPolicy::new(ms(100), SEC, 5);
        for (attempt, window) in [
            (0, ms(100)),
            (1, ms(200)),
            (3, ms(800)),
            (4, SEC),
            (32, SEC),
            (u32::MAX, SEC),
        ] {
            let delays: Vec<_> = (0..2000).map(|_| p.delay(attempt)).collect();
            let (low, high) = (delays.iter().min().unwrap(), delays.iter().max().unwrap());
            assert!(*high <= window, "retry {attempt}: {high:?}");
            assert!(*high > window * 3 / 4, "retry {attempt}: at most {high:?}");
            assert!(*low < window / 4, "retry {attempt}: at least {low:?}");
        }
        assert_eq!(RetryPolicy::from_config(3, 0).delay(9), Duration::ZERO);
        let day = RetryPolicy::from_config(3, 86_400_000);
        assert!((0..100).all(|_| day.delay(0) <= MAX_RETRY_DELAY));
    }
}
