//! The one stop request shared by signals and the dashboard's keys: the first request stops
//! gracefully, a second one forces the exit; hangups never count.

use std::future::Future;
use std::sync::Arc;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownStage {
    Graceful,
    Force,
}

#[derive(Debug, Clone, Default)]
pub struct Shutdown {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    token: CancellationToken,
    changed: watch::Sender<Progress>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Progress {
    /// Hangups included.
    requests: u32,
    asked: bool,
    forced: bool,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            token: CancellationToken::new(),
            changed: watch::Sender::new(Progress::default()),
        }
    }
}

impl Shutdown {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancelled by the first request.
    #[must_use]
    pub fn token(&self) -> CancellationToken {
        self.inner.token.clone()
    }

    /// Graceful the first time, `Force` after that, however many hangups came before.
    /// Callable from any thread.
    pub fn request(&self) -> ShutdownStage {
        let mut stage = ShutdownStage::Graceful;
        self.inner.changed.send_modify(|p| {
            p.requests += 1;
            if std::mem::replace(&mut p.asked, true) {
                p.forced = true;
                stage = ShutdownStage::Force;
            }
        });
        self.inner.token.cancel();
        stage
    }

    /// Stops too, but never counts towards forcing: closing one terminal can bring several
    /// hangups, from the shell, the kernel and the dashboard, and an interactive shell also sends
    /// a stopped job a SIGTERM right after its SIGHUP. True when it is the one that starts the stop.
    pub fn hang_up(&self) -> bool {
        let mut first = false;
        self.inner.changed.send_modify(|p| {
            first = p.requests == 0;
            p.requests += 1;
        });
        self.inner.token.cancel();
        first
    }

    #[must_use]
    pub fn is_requested(&self) -> bool {
        self.inner.token.is_cancelled()
    }

    /// Resolves once a request has returned `Force`, whoever made it.
    pub async fn forced(&self) {
        let mut rx = self.inner.changed.subscribe();
        let _ = rx.wait_for(|p| p.forced).await;
    }

    /// Resolves on the first request made after this call.
    pub fn next_request(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.inner.changed.subscribe();
        let seen = rx.borrow_and_update().requests;
        async move {
            let _ = rx.wait_for(|p| p.requests > seen).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// Under paused time this ends once every task is idle.
    async fn stays_pending(f: impl Future<Output = ()>) -> bool {
        tokio::time::timeout(Duration::from_secs(1), f)
            .await
            .is_err()
    }

    async fn wakes(f: impl Future<Output = ()>) -> bool {
        !stays_pending(f).await
    }

    #[test]
    fn the_first_request_is_graceful_and_later_ones_force() {
        let s = Shutdown::new();
        let other = s.clone();
        assert!(!s.is_requested());
        assert_eq!(other.request(), ShutdownStage::Graceful);
        assert!(s.is_requested() && s.token().is_cancelled());
        assert_eq!(s.request(), ShutdownStage::Force);
        assert_eq!(other.request(), ShutdownStage::Force);
    }

    #[tokio::test(start_paused = true)]
    async fn a_hangup_stops_gracefully_and_never_counts_towards_forcing() {
        let s = Shutdown::new();
        assert!(s.hang_up());
        assert!(s.is_requested());
        assert!(!s.hang_up());
        assert_eq!(s.request(), ShutdownStage::Graceful, "only hangups before");
        assert!(stays_pending(s.forced()).await, "one request");
        assert!(!s.hang_up());
        assert_eq!(s.request(), ShutdownStage::Force);
        assert!(wakes(s.forced()).await);

        let s = Shutdown::new();
        assert_eq!(s.request(), ShutdownStage::Graceful);
        assert!(!s.hang_up());
        assert!(stays_pending(s.forced()).await, "a hangup after a request");
        assert_eq!(s.request(), ShutdownStage::Force);
    }

    #[tokio::test(start_paused = true)]
    async fn waiters_wake_on_force_whoever_asks() {
        let s = Shutdown::new();
        let waiter = tokio::spawn({
            let s = s.clone();
            async move { s.forced().await }
        });
        s.request();
        assert!(stays_pending(s.forced()).await, "one request is graceful");
        assert!(!waiter.is_finished());
        let keys = s.clone();
        std::thread::spawn(move || keys.request()).join().unwrap();
        assert!(wakes(async { waiter.await.unwrap() }).await);
        assert!(wakes(s.forced()).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiter_for_the_next_request_ignores_earlier_ones() {
        let s = Shutdown::new();
        s.request();
        let next = s.next_request();
        tokio::pin!(next);
        assert!(stays_pending(&mut next).await);
        s.request();
        assert!(wakes(next).await);

        let next = s.next_request();
        s.hang_up();
        assert!(wakes(next).await);
    }
}
