use std::num::NonZeroU32;
use std::sync::atomic::AtomicUsize;

use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::*;
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::nfs::{NfsResult, Rejection};

const H: &str = "192.0.2.10";
const H2: &str = "192.0.2.11";
const H3: &str = "192.0.2.12";
const E: &str = "/srv";
const E2: &str = "/other";
const E3: &str = "/third";
const V3: NfsVersion = NfsVersion::V3;

struct Pool {
    fake: FakeServer,
    m: ConnectionManager,
    stats: Arc<PipelineStats>,
    cancel: CancellationToken,
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// A host cools down for 10 s at first and is given up after 100 s.
fn limits(per_host: usize, total: usize, min_samples: u32) -> ConnLimits {
    let nz = |n| NonZeroUsize::new(n).unwrap();
    ConnLimits {
        max_per_host: nz(per_host),
        max_total: nz(total),
        idle_timeout: IDLE_TIMEOUT,
        validate_after: VALIDATE_AFTER,
        max_idle_total: total,
        health: HealthPolicy::Enabled(BreakerConfig {
            window: secs(60),
            min_samples: NonZeroU32::new(min_samples).unwrap(),
            failure_ratio: 0.8,
            cooldown: secs(10),
            max_cooldown_factor: 64,
            max_down: secs(100),
        }),
    }
}

fn pool(limits: ConnLimits) -> Pool {
    let fake = FakeServer::new();
    for h in [H, H2, H3] {
        for e in [E, E2, E3] {
            fake.host(h)
                .export(e)
                .squash(Squash::None)
                .file("/f", b"data", Meta::file(0o644));
        }
    }
    let (stats, cancel) = (Arc::default(), CancellationToken::new());
    let m =
        ConnectionManager::with_stats(fake.factory(), limits, cancel.clone(), Arc::clone(&stats));
    Pool {
        fake,
        m,
        stats,
        cancel,
    }
}

fn key(export: &str, version: NfsVersion, uid: u32) -> ConnKey {
    ConnKey {
        export: ServerPath::from_raw_str(export),
        version,
        creds: Arc::new(AuthCreds::new(uid, uid)),
    }
}

impl Pool {
    async fn lease(&self, host: &str, export: &str) -> Result<Lease, LeaseError> {
        let host = self.m.host(host);
        self.m.lease(&host, key(export, V3, 1000)).await
    }

    fn spawn_lease(&self, host: &str) -> JoinHandle<(Duration, Result<(), LeaseError>)> {
        let (m, host, start) = (self.m.clone(), self.m.host(host), Instant::now());
        tokio::spawn(async move {
            let r = m.lease(&host, key(E, V3, 1000)).await.map(drop);
            (start.elapsed(), r)
        })
    }

    fn fault(&self, op: FaultOp, times: u64, action: FaultAction) {
        self.fake.fault(Fault::on(op).times(times).action(action));
    }

    fn count(&self, op: FaultOp) -> u64 {
        self.fake.stats().ops.get(&op).copied().unwrap_or(0)
    }

    fn idle(&self, host: &str) -> usize {
        self.m.snapshot().hosts.get(host).map_or(0, |h| h.idle)
    }

    fn waiters(&self, host: &str) -> usize {
        self.m.snapshot().hosts.get(host).map_or(0, |h| h.waiters)
    }

    /// Leases on `host` for 1 s again and again until `stop`; returns the longest wait.
    fn spawn_busy(&self, host: &str, stop: &CancellationToken) -> JoinHandle<Duration> {
        let (m, host, stop) = (self.m.clone(), self.m.host(host), stop.clone());
        tokio::spawn(async move {
            let mut longest = Duration::ZERO;
            while !stop.is_cancelled() {
                let start = Instant::now();
                let _lease = m.lease(&host, key(E, V3, 1000)).await.unwrap();
                longest = longest.max(start.elapsed());
                sleep(secs(1)).await;
            }
            longest
        })
    }
}

async fn read(lease: &mut Lease) -> NfsResult<usize> {
    let root = lease.root().clone();
    lease
        .call(|ops| {
            Box::pin(async move {
                let (fh, _) = ops.lookup(&root, b"f").await?;
                Ok(ops.read(&fh, 0, 64).await?.data.len())
            })
        })
        .await
}

fn lost() -> NfsError {
    NfsError::ConnectionLost("reset".into())
}

/// Two requests with a pause in between, during which the connection itself looks fine.
async fn ping_and_hang(lease: &mut Lease) -> NfsResult<usize> {
    lease
        .call(|ops| {
            Box::pin(async move {
                ops.ping().await?;
                std::future::pending().await
            })
        })
        .await
}

/// Lets every task that can run do so; the paused clock moves only once none can.
async fn settle() {
    sleep(Duration::from_millis(1)).await;
}

#[tokio::test(start_paused = true)]
async fn the_limits_per_host_and_in_total_are_reached_but_never_exceeded() {
    const JOBS: usize = 12;
    for (what, hosts, per_host, total, busy) in [
        ("one host", &[H][..], 3, 8, 3),
        ("two hosts below the total", &[H, H2], 2, 8, 4),
        ("two hosts at the total", &[H, H2], 4, 4, 4),
        ("more hosts than connections", &[H, H2, H3], 4, 2, 2),
    ] {
        for raw in [false, true] {
            let what = format!("{what}, raw permits {raw}");
            let p = pool(limits(per_host, total, 3));
            let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let start = Instant::now();
            let mut tasks = Vec::new();
            for i in 0..JOBS {
                let (m, host) = (p.m.clone(), p.m.host(hosts[i % hosts.len()]));
                let (now, most) = (Arc::clone(&now), Arc::clone(&most));
                tasks.push(tokio::spawn(async move {
                    // Exports differ, so connections must also be closed to make room.
                    let export = [E, E2][i / hosts.len() % 2];
                    let held = if raw && i % 4 < 2 {
                        (Some(m.acquire_raw(&host).await.unwrap()), None)
                    } else {
                        let lease = m.lease(&host, key(export, V3, 1000)).await;
                        (None, Some(lease.unwrap()))
                    };
                    most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    sleep(secs(1)).await;
                    now.fetch_sub(1, Ordering::SeqCst);
                    drop(held);
                }));
            }
            for t in tasks {
                timeout(secs(3600), t)
                    .await
                    .expect("a waiter was lost")
                    .unwrap();
            }
            assert_eq!(most.load(Ordering::SeqCst), busy, "{what}");
            assert_eq!(start.elapsed().as_secs(), (JOBS / busy) as u64, "{what}");
            assert!(p.fake.stats().max_live <= total as u64, "{what}");
            for h in hosts {
                assert!(p.fake.host_stats(h).max_live <= per_host as u64, "{what}");
                assert_eq!(p.waiters(h), 0, "{what}");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn waiters_go_in_order_hosts_take_turns_and_one_that_gave_up_is_skipped() {
    let p = pool(limits(4, 1, 3));
    let held = p.m.acquire_raw(&p.m.host(H3)).await.unwrap();
    let host = p.m.host(H);
    let left = timeout(secs(1), p.m.acquire_raw(&host)).await;
    assert!(left.is_err() && p.waiters(H) == 0, "still in the queue");
    let served = Arc::new(Mutex::new(Vec::new()));
    let mut tasks = Vec::new();
    for (host, name) in [
        (H, "a1"),
        (H, "a2 gives up"),
        (H, "a3"),
        (H2, "b1"),
        (H2, "b2"),
    ] {
        let (m, host, served) = (p.m.clone(), p.m.host(host), Arc::clone(&served));
        tasks.push(tokio::spawn(async move {
            let _slot = m.acquire_raw(&host).await.unwrap();
            lock(&served).push(name);
            sleep(secs(1)).await;
        }));
        settle().await;
    }
    tasks[1].abort();
    settle().await;
    drop(held);
    sleep(secs(10)).await;
    assert_eq!(*lock(&served), ["a1", "b1", "a3", "b2"]);
    assert_eq!(p.m.snapshot().total, 0);
}

/// Each host has more tasks than its share of the connections, so its connections are always
/// wanted by its own tasks too.
#[tokio::test(start_paused = true)]
async fn a_busy_host_makes_room_for_a_waiting_one_after_its_turn_without_needless_reconnects() {
    for (what, per_host, total, hosts, connects, longest) in [
        ("alone", 4, 2, &[(H, 4)][..], 2, 2),
        ("a newcomer", 4, 2, &[(H, 4), (H2, 3)], 3, 7),
        ("shares of 3 and 2", 4, 5, &[(H, 6), (H2, 4)], 6, 3),
        (
            "more hosts than connections",
            1,
            1,
            &[(H, 2), (H2, 2), (H3, 2)],
            12,
            12,
        ),
    ] {
        let p = pool(limits(per_host, total, 3));
        // The first host to connect is the last one in the order of turns.
        let _ = [H3, H2, H].map(|h| p.m.host(h));
        let stop = CancellationToken::new();
        let mut tasks = Vec::new();
        for &(host, n) in hosts {
            for _ in 0..n {
                tasks.push(p.spawn_busy(host, &stop));
            }
            settle().await;
        }
        sleep(secs(59)).await;
        assert_eq!(p.fake.stats().connects, connects, "{what}");
        stop.cancel();
        for t in tasks {
            let waited = timeout(secs(3600), t).await.expect("a waiter was lost");
            let waited = waited.unwrap();
            assert!(waited <= secs(longest), "{what}: {waited:?}");
        }
        settle().await;
        let s = p.fake.stats();
        assert!(s.max_live <= total as u64, "{what}");
        assert_eq!(p.m.snapshot().total as u64, s.live, "{what}");
    }

    for (what, total) in [("a holder", 1), ("a holder that got a second one", 2)] {
        let p = pool(limits(4, total, 3));
        let host = p.m.host(H);
        let start = Instant::now();
        let mut held = vec![p.lease(H, E).await.unwrap()];
        sleep(secs(3)).await;
        if total == 2 {
            held.push(p.lease(H, E).await.unwrap());
        }
        let next = p.spawn_lease(H2);
        settle().await;
        while !p.m.should_yield(&host) {
            assert!(start.elapsed() < secs(60), "{what} is never asked");
            sleep(secs(1)).await;
        }
        assert_eq!(start.elapsed().as_secs(), 5, "{what}");
        held.pop();
        next.await.unwrap().1.unwrap();
        assert_eq!(start.elapsed().as_secs(), 5, "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_connection_is_reused_only_for_its_own_host_export_and_version() {
    let p = pool(limits(4, 8, 3));
    for (what, host, export, version, uid, connects) in [
        ("first", H, E, V3, 1000, 1),
        ("same again", H, E, V3, 1000, 1),
        ("as another user", H, E, V3, 2000, 1),
        ("another export", H, E2, V3, 1000, 2),
        ("another version", H, E, NfsVersion::V4, 1000, 3),
        ("another host", H2, E, V3, 1000, 4),
        ("the first after all", H, E, V3, 1000, 4),
    ] {
        let host = p.m.host(host);
        let mut lease = p.m.lease(&host, key(export, version, uid)).await.unwrap();
        assert_eq!(read(&mut lease).await, Ok(4), "{what}");
        assert_eq!(p.fake.stats().connects, connects, "{what}");
        let last = p.fake.journal().pop().unwrap();
        assert_eq!(
            (last.host.as_str(), last.export.as_str()),
            (&**host.addr(), export),
            "{what}"
        );
        assert_eq!(last.uid, uid, "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_least_recently_used_idle_connection_is_closed_to_make_room() {
    /// Leaves H idle since 2 s ago, H2 since 1 s ago although it connected first.
    async fn two_idle(p: &Pool) {
        drop(p.lease(H2, E).await.unwrap());
        sleep(secs(1)).await;
        drop(p.lease(H, E).await.unwrap());
        sleep(secs(1)).await;
        drop(p.lease(H2, E).await.unwrap());
        sleep(secs(1)).await;
    }

    let mut l = limits(4, 8, 3);
    l.max_idle_total = 2;
    let p = pool(l);
    two_idle(&p).await;
    drop(p.lease(H3, E).await.unwrap());
    settle().await;
    let idle = [H, H2, H3].map(|h| p.idle(h));
    assert_eq!(idle, [0, 1, 1], "over the idle limit");
    assert_eq!((p.m.snapshot().total, p.fake.stats().live), (2, 2));

    let p = pool(limits(4, 2, 3));
    two_idle(&p).await;
    let start = Instant::now();
    let _lease = p.lease(H3, E).await.unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO, "at the total limit");
    assert_eq!([p.idle(H), p.idle(H2)], [0, 1], "at the total limit");

    for raw in [false, true] {
        let what = format!("at the host's limit, raw permit {raw}");
        let p = pool(limits(2, 8, 3));
        drop(p.lease(H2, E).await.unwrap());
        for export in [E, E2] {
            sleep(secs(1)).await;
            let _both = p.lease(H, export).await.unwrap();
        }
        let start = Instant::now();
        if raw {
            drop(p.m.acquire_raw(&p.m.host(H)).await.unwrap());
        } else {
            drop(p.lease(H, E3).await.unwrap());
        }
        assert_eq!(start.elapsed(), Duration::ZERO, "{what}");
        let connects = p.fake.stats().connects;
        drop((p.lease(H2, E).await.unwrap(), p.lease(H, E2).await.unwrap()));
        assert_eq!(p.fake.stats().connects, connects, "{what}: kept");
        drop(p.lease(H, E).await.unwrap());
        assert_eq!(p.fake.stats().connects, connects + 1, "{what}: closed");
    }
}

#[tokio::test(start_paused = true)]
async fn a_timed_out_cancelled_or_broken_connection_is_never_used_again() {
    let error = FaultAction::Error;
    let timed_out = || NfsError::Timeout {
        op: "read",
        after: secs(1),
    };
    for (what, action, reused) in [
        ("answer too late", FaultAction::Delay(secs(20)), false),
        ("no answer", FaultAction::Hang, false),
        ("timed out below", error(timed_out()), false),
        ("lost", error(lost()), false),
        ("dropped", FaultAction::DropConnection, false),
        (
            "client failed",
            error(NfsError::Internal("bug".into())),
            false,
        ),
        ("denied", error(NfsError::PermissionDenied), true),
        ("busy", error(NfsError::Transient("jukebox".into())), true),
    ] {
        let p = pool(limits(1, 4, 9));
        p.fault(FaultOp::Read, 1, action);
        let mut lease = p.lease(H, E).await.unwrap();
        let failed = timeout(secs(1), read(&mut lease)).await;
        assert!(!matches!(failed, Ok(Ok(_))), "{what}: {failed:?}");
        assert_eq!(lease.is_reusable(), reused, "{what}");
        drop(lease);
        let next = p.spawn_lease(H);
        settle().await;
        p.fake.release_hangs();
        next.await.unwrap().1.unwrap();
        let mut lease = p.lease(H, E).await.unwrap();
        assert_eq!(read(&mut lease).await, Ok(4), "{what}");
        sleep(secs(60)).await;
        let s = p.fake.stats();
        assert_eq!(s.connects, if reused { 1 } else { 2 }, "{what}");
        assert_eq!((s.ops_after_cancel, s.ops_after_poison), (0, 0), "{what}");
        assert_eq!(s.max_live, 1, "{what}");
        assert_eq!(
            p.stats.get(Counter::ConnsPoisoned),
            u64::from(!reused),
            "{what}"
        );
    }

    let p = pool(limits(1, 4, 9));
    let mut lease = p.lease(H, E).await.unwrap();
    assert!(timeout(secs(1), ping_and_hang(&mut lease)).await.is_err());
    drop(lease);
    p.lease(H, E).await.unwrap();
    assert_eq!(p.fake.stats().connects, 2, "stopped between two requests");
}

#[tokio::test(start_paused = true)]
async fn a_hung_connection_holds_its_slot_until_it_closes_or_its_grace_ends() {
    async fn hang(p: &Pool) {
        p.fault(FaultOp::Read, 1, FaultAction::Hang);
        let mut lease = p.lease(H, E).await.unwrap();
        assert!(timeout(secs(1), read(&mut lease)).await.is_err());
    }

    let p = pool(limits(1, 4, 3));
    hang(&p).await;
    let next = p.spawn_lease(H);
    sleep(secs(20)).await;
    assert!(
        !next.is_finished(),
        "two connections to a host that allows one"
    );
    p.fake.release_hangs();
    let (waited, r) = next.await.unwrap();
    r.unwrap();
    assert_eq!(waited, secs(20));

    let p = pool(limits(1, 4, 3));
    hang(&p).await;
    let (waited, r) = p.spawn_lease(H).await.unwrap();
    r.unwrap();
    assert_eq!(waited, p.m.inner.watchdogs.zombie_grace);

    let p = pool(limits(1, 2, 3));
    hang(&p).await;
    let (held, _next) = (p.lease(H2, E).await.unwrap(), p.spawn_lease(H));
    sleep(secs(20)).await;
    assert!(
        !p.m.should_yield(&p.m.host(H2)),
        "another host's slot does not help one at its own limit"
    );
    drop(held);

    // The hung connection does not count as room being made: idle ones are closed for waiters.
    let p = pool(limits(2, 3, 3));
    hang(&p).await;
    let both = (p.lease(H2, E).await, p.lease(H2, E).await);
    drop(both);
    let start = Instant::now();
    let _both = (p.lease(H3, E).await.unwrap(), p.lease(H3, E).await.unwrap());
    assert_eq!(start.elapsed(), Duration::ZERO);

    let p = pool(limits(2, 2, 3));
    hang(&p).await;
    let (_held, _next) = (p.lease(H2, E).await.unwrap(), p.spawn_lease(H3));
    sleep(secs(5)).await;
    assert!(
        p.m.should_yield(&p.m.host(H2)),
        "a hung connection is no room for the waiting host"
    );

    // It counts toward its host's share, from the start of the host's turn on.
    let p = pool(limits(4, 2, 3));
    hang(&p).await;
    let held = p.lease(H2, E).await.unwrap();
    let _next = p.spawn_lease(H);
    sleep(secs(20)).await;
    assert!(!p.m.should_yield(&p.m.host(H2)), "one connection each");
    drop(held);
    let _held = p.lease(H, E).await.unwrap();
    let _next = p.spawn_lease(H2);
    settle().await;
    assert!(
        p.m.should_yield(&p.m.host(H)),
        "two, and its turn is long over"
    );

    let p = pool(limits(4, 4, 3));
    hang(&p).await;
    let _held = [
        p.lease(H, E).await.unwrap(),
        p.lease(H, E).await.unwrap(),
        p.lease(H2, E).await.unwrap(),
    ];
    let _next = p.spawn_lease(H2);
    sleep(secs(5)).await;
    assert!(p.m.should_yield(&p.m.host(H)), "three against one");

    let p = pool(limits(4, 5, 3));
    hang(&p).await;
    let _held = [
        p.lease(H, E).await.unwrap(),
        p.lease(H2, E).await.unwrap(),
        p.lease(H2, E).await.unwrap(),
        p.lease(H2, E).await.unwrap(),
    ];
    let _next = p.spawn_lease(H);
    sleep(secs(6)).await;
    assert!(!p.m.should_yield(&p.m.host(H2)), "three against two");

    let p = pool(limits(4, 2, 3));
    // The host whose connection hangs is the next one in the order of turns.
    let _ = p.m.host(H3);
    hang(&p).await;
    let held = p.lease(H3, E).await.unwrap();
    let _next = p.spawn_lease(H);
    settle().await;
    let free = async {
        settle().await;
        drop(held);
    };
    let (_held, ()) = tokio::join!(p.lease(H2, E), free);
    assert_eq!(p.fake.host_stats(H).connects, 1, "one that has none first");
}

#[tokio::test(start_paused = true)]
async fn a_host_whose_connections_hang_does_not_take_those_of_a_healthy_one() {
    for (total, longest) in [(2, 7), (4, 3), (8, 1)] {
        let p = pool(limits(8, total, 3));
        p.fake
            .fault(Fault::on(FaultOp::Read).host(H2).action(FaultAction::Hang));
        let stop = CancellationToken::new();
        let busy: Vec<_> = (0..8).map(|_| p.spawn_busy(H, &stop)).collect();
        sleep(secs(10)).await;
        let mut hanging = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let (m, host) = (p.m.clone(), p.m.host(H2));
            hanging.spawn(async move {
                loop {
                    let mut lease = m.lease(&host, key(E, V3, 1000)).await.unwrap();
                    let _ = timeout(secs(10), read(&mut lease)).await;
                }
            });
        }
        sleep(secs(500)).await;
        assert!(p.fake.host_stats(H2).connects > 0, "of {total}");
        hanging.shutdown().await;
        stop.cancel();
        for t in busy {
            let waited = timeout(secs(3600), t).await.expect("a waiter was lost");
            let waited = waited.unwrap();
            assert!(waited <= secs(longest), "of {total}: {waited:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_is_checked_before_reuse_and_closed_after_a_minute() {
    let ping_time = FakeServer::new().factory().options().rpc_timeout;
    for (what, idle_for, ping, pings, connects, took) in [
        ("fresh", 14, None, 0, 1, Duration::ZERO),
        ("answers", 15, None, 1, 1, Duration::ZERO),
        (
            "lost",
            15,
            Some(FaultAction::Error(lost())),
            1,
            2,
            Duration::ZERO,
        ),
        ("silent", 15, Some(FaultAction::Hang), 1, 2, ping_time),
    ] {
        let p = pool(limits(2, 4, 3));
        if let Some(action) = ping {
            p.fault(FaultOp::Ping, 1, action);
        }
        drop(p.lease(H, E).await.unwrap());
        sleep(secs(idle_for)).await;
        let start = Instant::now();
        let mut lease = p.lease(H, E).await.unwrap();
        assert_eq!(start.elapsed(), took, "{what}");
        assert_eq!(read(&mut lease).await, Ok(4), "{what}");
        assert_eq!(p.count(FaultOp::Ping), pings, "{what}");
        assert_eq!(p.fake.stats().connects, connects, "{what}");
    }

    let p = pool(limits(2, 4, 3));
    drop(p.lease(H, E).await.unwrap());
    p.fake.invalidate(H);
    assert_eq!(read(&mut p.lease(H, E).await.unwrap()).await, Ok(4));
    let s = p.fake.stats();
    assert_eq!((s.connects, s.ops_after_poison), (2, 0), "known unusable");

    let p = pool(limits(2, 4, 3));
    p.m.spawn_reaper();
    drop(p.lease(H, E).await.unwrap());
    sleep(secs(59)).await;
    assert_eq!(p.idle(H), 1);
    sleep(secs(7)).await;
    assert_eq!((p.m.snapshot().total, p.fake.stats().live), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn connects_start_alone_get_their_full_time_and_outlive_a_caller_that_left() {
    let p = pool(limits(4, 4, 3));
    p.fault(FaultOp::Connect, 99, FaultAction::Delay(secs(1)));
    let mut took = Vec::new();
    for t in [(); 4].map(|()| p.spawn_lease(H)) {
        let (at, r) = t.await.unwrap();
        r.unwrap();
        took.push(at.as_secs());
    }
    took.sort_unstable();
    assert_eq!(
        took,
        [1, 2, 2, 2],
        "the first fills the caches of the others"
    );

    let longest = p.m.inner.watchdogs.connect;
    let p = pool(limits(1, 4, 3));
    p.fault(FaultOp::Connect, 1, FaultAction::Delay(longest - secs(1)));
    let start = Instant::now();
    p.lease(H, E).await.expect("slow, but within its time");
    assert_eq!(start.elapsed(), longest - secs(1));

    let p = pool(limits(1, 4, 3));
    p.fault(FaultOp::Connect, 1, FaultAction::Hang);
    let (at, r) = p.spawn_lease(H).await.unwrap();
    assert!(
        matches!(r, Err(LeaseError::ConnectTimeout(d)) if d == longest),
        "{r:?}"
    );
    assert_eq!(at, longest);
    assert_eq!(p.stats.get(Counter::ErrorsConnection), 1);
    p.lease(H, E)
        .await
        .expect("the hung connect gave its slot back");

    let p = pool(limits(1, 4, 3));
    p.fault(FaultOp::Connect, 1, FaultAction::Delay(secs(5)));
    assert!(timeout(secs(1), p.lease(H, E)).await.is_err());
    p.lease(H, E).await.unwrap();
    assert_eq!(p.fake.stats().connects, 1, "the abandoned connect is used");

    let p = pool(limits(1, 4, 3));
    p.fault(FaultOp::Connect, 1, FaultAction::Delay(secs(1)));
    let mut left = Box::pin(p.lease(H, E));
    assert!(timeout(Duration::ZERO, &mut left).await.is_err());
    sleep(secs(5)).await;
    drop(left);
    settle().await;
    assert_eq!(
        (p.fake.stats().connects, p.m.snapshot().total as u64),
        (1, p.fake.stats().live),
        "a caller that left with its connection ready"
    );
}

#[tokio::test(start_paused = true)]
async fn a_host_that_stops_answering_cools_down_and_is_back_when_a_probe_gets_an_answer() {
    let error = |op, e| Some((op, 1, FaultAction::Error(e)));
    let refused = || NfsError::MountRefused("access denied".into());
    for (what, probe, back_after) in [
        ("answers", None, 10),
        (
            "denies this user",
            error(FaultOp::Connect, NfsError::PermissionDenied),
            10,
        ),
        ("refuses the mount", error(FaultOp::Connect, refused()), 10),
        ("still down", error(FaultOp::Connect, lost()), 10 + 20),
        ("mounts, then lost", error(FaultOp::Ping, lost()), 10 + 20),
        (
            "we have no descriptors",
            Some((FaultOp::Connect, 2, FaultAction::Emfile)),
            10 + 10 + 10,
        ),
        (
            "the probe panics",
            Some((FaultOp::Ping, 1, FaultAction::Panic)),
            10 + 10,
        ),
    ] {
        let p = pool(limits(2, 4, 3));
        let host = p.m.host(H);
        drop(p.lease(H, E).await.unwrap());
        p.fault(FaultOp::Connect, 3, FaultAction::Error(lost()));
        if let Some((op, times, action)) = probe {
            p.fault(op, times, action);
        }
        for _ in 0..3 {
            assert_eq!(host.state(), HostState::Closed, "{what}");
            let r = p.lease(H, E2).await;
            assert!(matches!(r, Err(LeaseError::Connect(_))), "{what}: {r:?}");
        }
        let start = Instant::now();
        let r = p.m.lease_or_defer(&host, key(E, V3, 1000)).await;
        assert!(matches!(r, Err(LeaseError::Deferred(_))), "{what}: {r:?}");
        assert_eq!(start.elapsed(), Duration::ZERO, "{what}");
        settle().await;
        assert_eq!(
            p.fake.stats().live,
            0,
            "{what}: idle connections are closed"
        );

        let mut lease = p.lease(H, E).await.unwrap();
        assert_eq!(start.elapsed().as_secs(), back_after, "{what}");
        assert_eq!(read(&mut lease).await, Ok(4), "{what}");
        assert_eq!(
            p.m.snapshot().total as u64,
            p.fake.stats().live,
            "{what}: slots in use"
        );
        assert_eq!(
            (host.state(), host.trips()),
            (HostState::Closed, 1),
            "{what}"
        );
        assert_eq!(p.stats.get(Counter::HostCooldowns), 1, "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn cooldowns_double_until_the_host_is_given_up_and_other_hosts_go_on() {
    let p = pool(limits(2, 4, 1));
    let down = Fault::on(FaultOp::Connect).host(H);
    p.fake.fault(down.action(FaultAction::Error(lost())));
    assert!(p.lease(H, E).await.is_err());
    let start = Instant::now();
    let waiting = p.spawn_lease(H);
    p.lease(H2, E).await.unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO, "the other host");
    let (waited, r) = waiting.await.unwrap();
    assert!(matches!(r, Err(LeaseError::HostUnavailable(_))), "{r:?}");
    assert_eq!(waited, secs(10 + 20 + 40 + 80));
    assert_eq!(p.fake.host_stats(H).ops[&FaultOp::Connect], 1 + 4);
    assert_eq!(p.stats.get(Counter::HostsUnavailable), 1);

    p.fake.clear_faults();
    sleep(secs(3600)).await;
    let r = p.lease(H, E).await;
    assert!(
        matches!(r, Err(LeaseError::HostUnavailable(_))),
        "for good: {r:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn our_own_limits_and_the_servers_refusals_are_no_outage_and_leak_no_slot() {
    let error = FaultAction::Error;
    let ports = || NfsError::LocalResource("no free reserved source port".into());
    for (what, action, ours) in [
        ("out of file descriptors", FaultAction::Emfile, true),
        ("out of reserved ports", error(ports()), true),
        (
            "may not use reserved ports",
            error(NfsError::PrivilegedPort("eacces".into())),
            true,
        ),
        (
            "mount refused",
            error(NfsError::MountRefused("no".into())),
            false,
        ),
        ("user denied", error(NfsError::PermissionDenied), false),
    ] {
        let p = pool(limits(1, 1, 1));
        p.fault(FaultOp::Connect, 5, action);
        for _ in 0..5 {
            let e = p.lease(H, E).await.unwrap_err();
            assert_eq!(
                matches!(e, LeaseError::LocalResources(_)),
                ours,
                "{what}: {e:?}"
            );
            assert_eq!(p.m.snapshot().total, 0, "{what}");
        }
        assert_eq!(p.m.host(H).trips(), 0, "{what}");
        assert_eq!(p.stats.get(Counter::ErrorsConnection), 0, "{what}");
        assert_eq!(
            read(&mut p.lease(H, E).await.unwrap()).await,
            Ok(4),
            "{what}"
        );
    }

    let p = pool(limits(1, 1, 1));
    let mut lease = p.lease(H, E).await.unwrap();
    for e in [
        ports(),
        NfsError::PermissionDenied,
        NfsError::Rejected(Rejection::IsDir),
    ] {
        p.fault(FaultOp::Read, 5, error(e.clone()));
        for _ in 0..5 {
            assert_eq!(read(&mut lease).await, Err(e.clone()));
        }
        assert!(lease.is_reusable(), "{e}");
    }
    assert_eq!(p.m.host(H).trips(), 0);
}

#[test]
fn only_errors_that_may_pass_are_retried_and_an_outage_costs_no_retry() {
    use Verdict::{Fatal, Retry, RetryAfterOutage as Outage};
    let lease = ConnError::Lease;
    let connect = |e| lease(LeaseError::Connect(e));
    let nfs = ConnError::Nfs;
    let host = || Arc::from("h");
    let ports = || NfsError::LocalResource("emfile".into());
    // Without and with a breaker trip since the attempt began.
    for (e, verdicts) in [
        (lease(LeaseError::Cancelled), (Fatal, Fatal)),
        (lease(LeaseError::Deferred(host())), (Fatal, Fatal)),
        (lease(LeaseError::HostUnavailable(host())), (Fatal, Fatal)),
        (lease(LeaseError::ConnectTimeout(secs(1))), (Retry, Outage)),
        (lease(LeaseError::LocalResources(ports())), (Retry, Retry)),
        (connect(lost()), (Retry, Outage)),
        (connect(NfsError::Transient("busy".into())), (Retry, Retry)),
        (connect(NfsError::MountRefused("no".into())), (Fatal, Fatal)),
        (connect(NfsError::PermissionDenied), (Fatal, Fatal)),
        (nfs(lost()), (Retry, Outage)),
        (nfs(NfsError::Internal("bug".into())), (Retry, Outage)),
        (nfs(NfsError::Transient("busy".into())), (Retry, Retry)),
        (nfs(NfsError::NotFound), (Fatal, Fatal)),
        (nfs(NfsError::StaleHandle), (Fatal, Fatal)),
        (nfs(NfsError::PermissionDenied), (Fatal, Fatal)),
    ] {
        assert_eq!((e.verdict(false), e.verdict(true)), verdicts, "{e:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_cancel_ends_every_wait_at_once_and_shutdown_leaves_nothing_open() {
    for hung in [false, true] {
        let p = pool(limits(1, 8, 1));
        drop(p.lease(H, E).await.unwrap());
        let mut held = p.lease(H, E).await.unwrap();
        let on = |h, action| Fault::on(FaultOp::Connect).host(h).action(action);
        p.fake.fault(on(H2, FaultAction::Error(lost())));
        assert!(p.lease(H2, E).await.is_err());
        p.fake.fault(on(H3, FaultAction::Delay(secs(1))));
        if hung {
            p.fault(FaultOp::Read, 1, FaultAction::Hang);
            assert!(timeout(secs(1), read(&mut held)).await.is_err());
        }
        let waits = [("queued", H), ("cooling", H2), ("connecting", H3)]
            .map(|(what, h)| (what, p.spawn_lease(h)));
        settle().await;
        let start = Instant::now();
        p.cancel.cancel();
        for (what, wait) in waits {
            let ended = timeout(secs(3600), wait).await;
            let (_, r) = ended
                .unwrap_or_else(|_| panic!("{what}: still waiting"))
                .unwrap();
            assert!(matches!(r, Err(LeaseError::Cancelled)), "{what}: {r:?}");
        }
        assert_eq!(start.elapsed(), Duration::ZERO);

        drop(held);
        p.m.shutdown().await;
        let live = p.fake.stats().live;
        if hung {
            assert_eq!(
                (start.elapsed(), live),
                (SHUTDOWN_GRACE, 1),
                "only the hung one"
            );
        } else {
            assert!(start.elapsed() <= secs(1), "waits for the running connect");
            assert_eq!(live, 0);
        }
        let r = p.lease(H, E).await;
        assert!(matches!(r, Err(LeaseError::Cancelled)), "{r:?}");
    }
}
