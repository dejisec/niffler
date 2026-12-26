//! Streaming reads for exports: the header and the rows come from one read snapshot, memory
//! stays bounded, and a consumer that stops reading or goes away cannot pin a reader.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use rusqlite::{InterruptHandle, params_from_iter};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};

use super::query::{PathRepairs, header_in, row_to_stored, stream_sql};
use super::types::{FindingQuery, StoredFinding, StreamHeader, StreamOptions};
use super::{Store, StoreError};

const CHANNEL_BOUND: usize = 256;

type Item = Result<StoredFinding, StoreError>;

pub struct FindingStream {
    pub header: StreamHeader,
    pub rows: FindingRows,
}

/// Stops the statement behind a [`FindingRows`]. The reader publishes its connection's handle
/// before it starts and withdraws it under the same lock before the connection goes back to the
/// pool, so a late call can never reach an unrelated query.
#[derive(Clone, Default)]
pub struct StreamInterrupt(Arc<InterruptSlot>);

#[derive(Default)]
struct InterruptSlot {
    cancelled: AtomicBool,
    handle: Mutex<Option<InterruptHandle>>,
}

impl StreamInterrupt {
    /// Ends the stream's query at once (`SQLITE_INTERRUPT`), even one producing no rows; a
    /// no-op once the reader has finished.
    pub fn interrupt(&self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle().as_ref() {
            h.interrupt();
        }
    }

    fn handle(&self) -> MutexGuard<'_, Option<InterruptHandle>> {
        self.0.handle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::SeqCst)
    }

    fn publish(&self, conn: &rusqlite::Connection) -> Published {
        *self.handle() = Some(conn.get_interrupt_handle());
        Published(self.clone())
    }
}

/// Withdraws the published handle when the reader's closure ends, however it ends.
struct Published(StreamInterrupt);

impl Drop for Published {
    fn drop(&mut self) {
        self.0.handle().take();
    }
}

pub struct FindingRows {
    rx: mpsc::Receiver<Item>,
    stalled: Arc<AtomicBool>,
    stall: Option<Duration>,
    reported: bool,
    interrupt: StreamInterrupt,
}

impl Drop for FindingRows {
    fn drop(&mut self) {
        self.interrupt.interrupt();
    }
}

impl FindingRows {
    /// A handle that stops the query from elsewhere, e.g. while a blocking consumer waits in
    /// [`blocking_next`](Self::blocking_next).
    #[must_use]
    pub fn interrupter(&self) -> StreamInterrupt {
        self.interrupt.clone()
    }

    fn end(&mut self) -> Option<Item> {
        if self.reported || !self.stalled.load(Ordering::Acquire) {
            return None;
        }
        self.reported = true;
        Some(Err(StoreError::StreamStalled(
            self.stall.unwrap_or_default(),
        )))
    }

    /// Blocking: call only from `spawn_blocking` or a thread outside the runtime (tokio panics
    /// on an async worker thread).
    pub fn blocking_next(&mut self) -> Option<Item> {
        match self.rx.blocking_recv() {
            Some(item) => Some(item),
            None => self.end(),
        }
    }

    pub fn into_blocking_iter(mut self) -> impl Iterator<Item = Item> {
        std::iter::from_fn(move || self.blocking_next())
    }
}

impl tokio_stream::Stream for FindingRows {
    type Item = Item;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Item>> {
        let this = self.get_mut();
        match this.rx.poll_recv(cx) {
            Poll::Ready(None) => Poll::Ready(this.end()),
            other => other,
        }
    }
}

impl Store {
    /// The header is computed in the same transaction as the rows, so it always matches them.
    /// With `stall_timeout`, a consumer that does not read for that long ends the stream with
    /// `StreamStalled` and the reader is released. Dropping the rows (or this future before it
    /// resolves) interrupts the running statement.
    pub async fn stream_findings(
        &self,
        q: FindingQuery,
        opts: StreamOptions,
    ) -> Result<FindingStream, StoreError> {
        let mut lease = self.readers().acquire().await?;
        let (tx, rx) = mpsc::channel(CHANNEL_BOUND);
        let (header_tx, header_rx) = oneshot::channel();
        let stalled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stalled);
        let handle = Handle::current();
        let stall = opts.stall_timeout;
        let streamed = Arc::clone(self.rows_streamed());
        let interrupt = StreamInterrupt::default();
        let reader = interrupt.clone();
        tokio::spawn(async move {
            let _ = lease
                .call(move |c| {
                    let published = reader.publish(c);
                    let mut header_tx = Some(header_tx);
                    let mut send = |item: Item| -> bool {
                        match stall {
                            Some(d) => match handle
                                .block_on(async { tokio::time::timeout(d, tx.send(item)).await })
                            {
                                Ok(sent) => sent.is_ok(),
                                Err(_) => {
                                    flag.store(true, Ordering::Release);
                                    false
                                }
                            },
                            None => tx.blocking_send(item).is_ok(),
                        }
                    };
                    let read = read_stream(c, published, &q, &mut header_tx, &streamed, &mut send);
                    if let Err(e) = read {
                        match header_tx.take() {
                            Some(h) => {
                                let _ = h.send(Err(e));
                            }
                            None => {
                                send(Err(e));
                            }
                        }
                    }
                    Ok(())
                })
                .await;
            drop(lease);
        });
        let rows = FindingRows {
            rx,
            stalled,
            stall,
            reported: false,
            interrupt,
        };
        let header = header_rx.await.map_err(|_| StoreError::Closed)??;
        Ok(FindingStream { header, rows })
    }
}

/// Runs [`send_rows`] in one read transaction. The interrupt handle is withdrawn before the
/// transaction ends: an interrupt landing in its ROLLBACK fails it and would put the connection
/// back in the pool still inside the transaction, where every later `BEGIN` fails.
fn read_stream(
    c: &mut rusqlite::Connection,
    published: Published,
    q: &FindingQuery,
    header_tx: &mut Option<oneshot::Sender<Result<StreamHeader, StoreError>>>,
    streamed: &AtomicU64,
    send: &mut impl FnMut(Item) -> bool,
) -> Result<(), StoreError> {
    let txn = c.transaction()?;
    let read = send_rows(&txn, q, &published.0, header_tx, streamed, send);
    drop(published);
    let ended = txn.rollback();
    read?;
    ended.map_err(Into::into)
}

/// Sends the header, then rows until the query ends, a row fails to decode or the consumer is
/// gone. An error before the header leaves `header_tx` in place for the caller to report.
fn send_rows(
    txn: &rusqlite::Transaction<'_>,
    q: &FindingQuery,
    interrupt: &StreamInterrupt,
    header_tx: &mut Option<oneshot::Sender<Result<StreamHeader, StoreError>>>,
    streamed: &AtomicU64,
    send: &mut impl FnMut(Item) -> bool,
) -> Result<(), StoreError> {
    // `sqlite3_interrupt` only reaches statements that start while another one is still
    // active, so this one stays active from before the cancellation check to the end: an
    // interrupt that lands after the check fails every later statement, even before its
    // first step.
    let mut keep = txn.prepare("SELECT 1")?;
    let mut active = keep.query([])?;
    active.next()?;
    if interrupt.cancelled() {
        return Ok(());
    }
    let header = header_in(txn, q)?;
    if header_tx.take().is_none_or(|h| h.send(Ok(header)).is_err()) {
        return Ok(());
    }
    let (sql, params) = stream_sql(q);
    let mut stmt = txn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(params.iter()))?;
    let mut repairs = PathRepairs::default();
    while let Some(r) = rows.next()? {
        let item = row_to_stored(r, &mut repairs);
        let failed = item.is_err();
        if !send(item) {
            break;
        }
        streamed.fetch_add(1, Ordering::Relaxed);
        if failed {
            break;
        }
    }
    Ok(())
}
