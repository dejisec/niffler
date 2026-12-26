//! Per-host FIFO queues with a round-robin over the hosts that may run another job, so one
//! slow or cooling host never blocks the others, and the file credits that bound how many
//! walked files wait for the scanner.

use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use super::conn::{HostRef, HostState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ready {
    Run,
    /// The host was given up: account for the job without running it.
    Drain,
}

struct Entry<J> {
    host: HostRef,
    active: usize,
    jobs: VecDeque<J>,
    in_ring: bool,
}

pub(crate) struct HostQueues<J> {
    hosts: HashMap<u64, Entry<J>>,
    ring: VecDeque<u64>,
    per_host: usize,
    len: usize,
}

impl<J> HostQueues<J> {
    pub(crate) fn new(per_host: NonZeroUsize) -> Self {
        Self {
            hosts: HashMap::new(),
            ring: VecDeque::new(),
            per_host: per_host.get(),
            len: 0,
        }
    }

    fn entry(&mut self, host: &HostRef) -> &mut Entry<J> {
        self.hosts.entry(host.id()).or_insert_with(|| Entry {
            host: host.clone(),
            active: 0,
            jobs: VecDeque::new(),
            in_ring: false,
        })
    }

    fn enqueue(&mut self, host: &HostRef, job: J, front: bool) {
        let id = host.id();
        let e = self.entry(host);
        if front {
            e.jobs.push_front(job);
        } else {
            e.jobs.push_back(job);
        }
        let join = !e.in_ring;
        e.in_ring = true;
        if join {
            self.ring.push_back(id);
        }
        self.len += 1;
    }

    pub(crate) fn push(&mut self, host: &HostRef, job: J) {
        self.enqueue(host, job, false);
    }

    pub(crate) fn push_front(&mut self, host: &HostRef, job: J) {
        self.enqueue(host, job, true);
    }

    /// The next job of a host below its cap, round-robin. Hosts cooling down are skipped;
    /// an unavailable host yields its jobs for draining.
    pub(crate) fn next(&mut self) -> Option<(HostRef, J, Ready)> {
        for _ in 0..self.ring.len() {
            let id = self.ring.pop_front()?;
            let Some(e) = self.hosts.get_mut(&id) else {
                continue;
            };
            let ready = match e.host.state() {
                HostState::Unavailable => Ready::Drain,
                HostState::Open { .. } | HostState::Probing => {
                    self.ring.push_back(id);
                    continue;
                }
                HostState::Closed if e.active >= self.per_host => {
                    e.in_ring = false;
                    continue;
                }
                HostState::Closed => Ready::Run,
            };
            let Some(job) = e.jobs.pop_front() else {
                e.in_ring = false;
                self.forget_idle(id);
                continue;
            };
            self.len -= 1;
            if ready == Ready::Run {
                e.active += 1;
            }
            let host = e.host.clone();
            if e.jobs.is_empty() {
                e.in_ring = false;
                self.forget_idle(id);
            } else {
                self.ring.push_back(id);
            }
            return Some((host, job, ready));
        }
        None
    }

    /// A job taken with `Ready::Run` ended.
    pub(crate) fn done(&mut self, host: &HostRef) {
        let id = host.id();
        let Some(e) = self.hosts.get_mut(&id) else {
            return;
        };
        e.active = e.active.saturating_sub(1);
        if !e.jobs.is_empty() && !e.in_ring {
            e.in_ring = true;
            self.ring.push_back(id);
        }
        self.forget_idle(id);
    }

    fn forget_idle(&mut self, id: u64) {
        if self
            .hosts
            .get(&id)
            .is_some_and(|e| e.active == 0 && e.jobs.is_empty())
        {
            self.hosts.remove(&id);
        }
    }

    /// Every queued job, whatever its host's state; running jobs stay counted.
    pub(crate) fn take_all(&mut self) -> Vec<J> {
        let mut out = Vec::with_capacity(self.len);
        for e in self.hosts.values_mut() {
            out.extend(e.jobs.drain(..));
            e.in_ring = false;
        }
        self.ring.clear();
        self.hosts.retain(|_, e| e.active > 0);
        self.len = 0;
        out
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }
}

/// Bounds on file jobs between the walker and the end of their scan.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CreditLimits {
    /// Jobs one host may have in flight, so a slow host throttles only its own walks.
    pub per_host: u32,
    pub global: u32,
    /// Jobs a host may hold without a global credit, so every walking host keeps making
    /// progress when slow hosts hold the global pool.
    pub guaranteed: u32,
}

impl Default for CreditLimits {
    fn default() -> Self {
        Self {
            per_host: 4096,
            global: 65_536,
            guaranteed: 256,
        }
    }
}

/// One file job's share of the credits; released when the job is dropped.
#[derive(Debug)]
pub(crate) struct FileCredit {
    _host: OwnedSemaphorePermit,
    _global: Option<OwnedSemaphorePermit>,
}

#[derive(Debug)]
pub(crate) struct FileCredits {
    global: Arc<Semaphore>,
    hosts: Mutex<HashMap<u64, Arc<Semaphore>>>,
    limits: CreditLimits,
}

impl FileCredits {
    #[must_use]
    pub(crate) fn new(limits: CreditLimits) -> Self {
        let limits = CreditLimits {
            per_host: limits.per_host.max(1),
            global: limits.global.max(1),
            guaranteed: limits.guaranteed.min(limits.per_host),
        };
        Self {
            global: Arc::new(Semaphore::new(limits.global as usize)),
            hosts: Mutex::new(HashMap::new()),
            limits,
        }
    }

    fn host(&self, host: &HostRef) -> Arc<Semaphore> {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            hosts
                .entry(host.id())
                .or_insert_with(|| Arc::new(Semaphore::new(self.limits.per_host as usize))),
        )
    }

    /// Within the guaranteed share once `sem`'s permit is held.
    fn guaranteed(&self, sem: &Semaphore) -> bool {
        let held = (self.limits.per_host as usize).saturating_sub(sem.available_permits());
        held <= self.limits.guaranteed as usize
    }

    #[must_use]
    pub(crate) fn try_acquire(&self, host: &HostRef) -> Option<FileCredit> {
        let sem = self.host(host);
        let permit = Arc::clone(&sem).try_acquire_owned().ok()?;
        let global = if self.guaranteed(&sem) {
            None
        } else {
            Some(Arc::clone(&self.global).try_acquire_owned().ok()?)
        };
        Some(FileCredit {
            _host: permit,
            _global: global,
        })
    }

    /// `None` once `cancel` fires.
    pub(crate) async fn acquire(
        &self,
        host: &HostRef,
        cancel: &CancellationToken,
    ) -> Option<FileCredit> {
        let sem = self.host(host);
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            p = Arc::clone(&sem).acquire_owned() => p.ok()?,
        };
        let global = if self.guaranteed(&sem) {
            None
        } else {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return None,
                p = Arc::clone(&self.global).acquire_owned() => Some(p.ok()?),
            }
        };
        Some(FileCredit {
            _host: permit,
            _global: global,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::config::NifflerConfig;
    use crate::core::ServerPath;
    use crate::nfs::fake::FakeServer;
    use crate::nfs::{AuthCreds, NfsVersion};
    use crate::pipeline::conn::{ConnKey, ConnLimits, ConnectionManager};

    fn nz(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    fn manager() -> ConnectionManager {
        let mut cfg = NifflerConfig::default();
        cfg.health.min_samples = 1;
        let limits = ConnLimits::from_config(&cfg, nz(8));
        ConnectionManager::new(
            FakeServer::new().factory(),
            limits,
            CancellationToken::new(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn hosts_take_turns_within_their_limit_and_only_while_they_answer() {
        let m = manager();
        let [a, b, down] = ["a", "b", "down"].map(|h| m.host(h));
        let mut q = HostQueues::new(nz(2));
        let next = |q: &mut HostQueues<&'static str>| {
            std::iter::from_fn(|| q.next())
                .map(|(_, job, ready)| (job, ready))
                .collect::<Vec<_>>()
        };
        let run = |jobs: &[&'static str]| jobs.iter().map(|j| (*j, Ready::Run)).collect::<Vec<_>>();

        for job in ["d1", "d2", "d3"] {
            q.push(&down, job);
        }
        for job in ["a2", "a3", "a4"] {
            q.push(&a, job);
        }
        q.push_front(&a, "a1");
        q.push(&b, "b1");
        let key = ConnKey {
            export: ServerPath::from_raw_str("/e"),
            version: NfsVersion::V3,
            creds: Arc::new(AuthCreds::new(1, 1)),
        };
        assert!(m.lease(&down, key).await.is_err());
        assert!(matches!(down.state(), HostState::Open { .. }));
        assert_eq!(next(&mut q), run(&["a1", "b1", "a2"]));
        q.done(&a);
        assert_eq!(next(&mut q), run(&["a3"]), "one ended, one starts");
        assert_eq!(q.len(), 4);

        tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
        assert_eq!(down.state(), HostState::Unavailable);
        let drained = ["d1", "d2", "d3"].map(|j| (j, Ready::Drain));
        assert_eq!(next(&mut q), drained, "all of them, past the limit");

        q.push(&b, "b2");
        let mut left = q.take_all();
        left.sort_unstable();
        assert_eq!((left, q.len()), (vec!["a4", "b2"], 0));
        q.done(&a);
        q.push(&a, "a5");
        assert_eq!(next(&mut q), run(&["a5"]), "usable after it was emptied");
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_that_holds_every_shared_credit_leaves_the_others_their_own() {
        let m = manager();
        let [a, b] = ["a", "b"].map(|h| m.host(h));
        let credits = FileCredits::new(CreditLimits {
            per_host: 6,
            global: 3,
            guaranteed: 2,
        });
        let take = |host| -> Vec<_> { std::iter::from_fn(|| credits.try_acquire(host)).collect() };
        let mut held = take(&a);
        assert_eq!(held.len(), 5, "its own two and all three shared");
        let own = take(&b);
        assert_eq!(own.len(), 2, "its own two");

        let cancel = CancellationToken::new();
        let wait = Duration::from_secs(3600);
        let blocked = tokio::time::timeout(wait, credits.acquire(&b, &cancel)).await;
        assert!(blocked.is_err(), "nothing shared is left");
        held.pop();
        let more = credits.acquire(&b, &cancel).await;
        assert!(more.is_some(), "one shared credit came back");
        drop((held, more, own));
        assert_eq!(take(&b).len(), 5, "every credit came back");

        let credits = FileCredits::new(CreditLimits {
            per_host: 2,
            global: 100,
            guaranteed: 0,
        });
        let _held = [credits.try_acquire(&a), credits.try_acquire(&a)].map(Option::unwrap);
        assert!(credits.try_acquire(&a).is_none(), "the host's own limit");
        let (got, ()) = tokio::join!(credits.acquire(&a, &cancel), async { cancel.cancel() });
        assert!(got.is_none(), "cancelled while waiting");
    }
}
