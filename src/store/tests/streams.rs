use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio_stream::StreamExt;

use super::*;

/// Rows sent but not read yet, at most.
const AHEAD: u64 = 256;
const GUARD: Duration = Duration::from_secs(60);

async fn many(store: &Store, n: usize) {
    let findings: Vec<_> = (0..n).map(|i| red(&format!("f{i:04}"))).collect();
    seed(store, &findings).await;
}

async fn stream(store: &Store) -> FindingStream {
    let q = FindingQuery::default();
    let stream = store.stream_findings(q, StreamOptions::default()).await;
    stream.unwrap()
}

fn sent(store: &Store) -> u64 {
    store.rows_streamed().load(Ordering::Relaxed)
}

/// Every reader can be had, and none of them is inside a transaction.
async fn all_readers_work(store: &Store) {
    let readers = async {
        let mut leases = Vec::new();
        for _ in 0..pool::READERS {
            let mut lease = store.readers().acquire().await.unwrap();
            let idle = lease.call(|c| Ok(c.is_autocommit())).await;
            assert!(idle.unwrap(), "a reader came back inside a transaction");
            leases.push(lease);
        }
    };
    store.readers().set_lease_timeout(GUARD);
    tokio::time::timeout(GUARD, readers)
        .await
        .expect("a reader never came back");
}

#[tokio::test]
async fn a_stream_is_one_snapshot_and_blocks_no_one() {
    let (_dir, store) = temp_store().await;
    many(&store, 300).await;
    let mut async_rows = stream(&store).await;
    let blocking_rows = stream(&store).await;
    for s in [&async_rows, &blocking_rows] {
        assert_eq!((s.header.total, s.header.counts.red), (300, 300));
    }
    async_rows.rows.next().await.unwrap().unwrap();

    seed(&store, &[red("late")]).await;
    assert_eq!(all(&store).await.len(), 301);

    let rest: Result<Vec<_>, _> = async_rows.rows.collect().await;
    assert_eq!(rest.unwrap().len(), 299);
    let rows = blocking_rows.rows.into_blocking_iter();
    let rows = tokio::task::spawn_blocking(|| rows.collect::<Result<Vec<_>, _>>());
    assert_eq!(rows.await.unwrap().unwrap().len(), 300);
}

#[tokio::test(start_paused = true)]
async fn a_consumer_that_stops_reading_holds_neither_memory_nor_a_reader() {
    let (_dir, store) = temp_store().await;
    many(&store, 600).await;
    let stall = Duration::from_secs(60);
    let opts = StreamOptions {
        stall_timeout: Some(stall),
    };
    let q = FindingQuery::default();
    let stream = store.stream_findings(q, opts).await.unwrap();
    assert_eq!(store.readers().idle_count(), 0);
    let deadline = Instant::now() + GUARD;
    while store.readers().idle_count() == 0 {
        assert!(Instant::now() < deadline, "the reader never came back");
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }
    assert_eq!(sent(&store), AHEAD);
    let mut items: Vec<_> = stream.rows.collect().await;
    let last = items.pop().unwrap().unwrap_err();
    assert!(
        matches!(last, StoreError::StreamStalled(d) if d == stall),
        "{last}"
    );
    assert_eq!(items.len() as u64, AHEAD);
    assert!(items.iter().all(Result::is_ok));
}

/// Regression: a reader that went back inside a transaction failed every later query on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_stream_gives_its_reader_back_outside_any_transaction() {
    let (_dir, store) = temp_store().await;
    many(&store, 600).await;
    let mut started = stream(&store).await;
    started.rows.next().await.unwrap().unwrap();
    drop(started);
    drop(stream(&store).await);
    all_readers_work(&store).await;

    let mut lease = store.readers().acquire().await.unwrap();
    lease
        .call(|c| Ok(c.execute_batch("BEGIN; SELECT count(*) FROM findings")?))
        .await
        .unwrap();
    drop(lease);
    all_readers_work(&store).await;

    // Dropped before or while its query runs, which takes minutes to find a row.
    testing::stall_rows(&store);
    for spins in [0, 1_000, 1_000_000] {
        let running = stream(&store).await;
        (0..spins).for_each(|_| std::hint::spin_loop());
        drop(running);
        all_readers_work(&store).await;
    }

    // Dropped as the stream ends by itself: the interrupt may land in its ROLLBACK, which only
    // many rounds bring about.
    raw(&store)
        .execute_batch(
            "DROP VIEW annotations;
             CREATE VIEW annotations AS
                 SELECT id AS finding_id, 'x' AS starred, 0 AS reviewed, NULL AS notes
                 FROM findings;",
        )
        .unwrap();
    for i in 0..1000 {
        let q = FindingQuery::default();
        let stream = store.stream_findings(q, StreamOptions::default()).await;
        let mut stream = stream.unwrap_or_else(|e| panic!("stream {i}: {e}"));
        assert!(stream.rows.next().await.unwrap().is_err());
    }
}

#[tokio::test]
async fn a_late_interrupt_does_not_reach_the_next_query() {
    let (_dir, store) = temp_store().await;
    many(&store, 600).await;
    let mut first = stream(&store).await;
    while let Some(row) = first.rows.next().await {
        row.unwrap();
    }
    let late = first.rows.interrupter();
    let deadline = Instant::now() + GUARD;
    while store.readers().idle_count() == 0 {
        assert!(Instant::now() < deadline, "the reader never came back");
        tokio::task::yield_now().await;
    }
    let mut next = stream(&store).await;
    assert_eq!(store.readers().idle_count(), 0, "on the same connection");
    next.rows.next().await.unwrap().unwrap();
    late.interrupt();
    drop(first);
    let rest: Result<Vec<_>, _> = next.rows.collect().await;
    assert_eq!(rest.unwrap().len(), 599);
}

#[tokio::test(start_paused = true)]
async fn readers_are_bounded_and_a_dead_one_is_replaced() {
    let (_dir, store) = temp_store().await;
    let mut leases = Vec::new();
    for _ in 0..pool::READERS {
        leases.push(store.readers().acquire().await.unwrap());
    }
    let asked = tokio::time::Instant::now();
    let err = store.scans(None).await.unwrap_err();
    assert!(matches!(err, StoreError::ReadersExhausted), "{err}");
    assert_eq!(asked.elapsed(), pool::LEASE_TIMEOUT);
    drop(leases);
    store.scans(None).await.unwrap();

    store.readers().close_idle_for_test().await;
    for _ in 0..pool::READERS {
        let err = store.scans(None).await.unwrap_err();
        assert!(matches!(err, StoreError::Closed), "{err}");
    }
    store.scans(None).await.unwrap();
}
