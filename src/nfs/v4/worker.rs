//! One OS thread per NFSv4 connection. libnfs is single-threaded and its calls block in the
//! shim's poll loop, so they run here and never on a tokio thread.
//!
//! Two deadlines bound every job: the C deadline handed to each shim call (dequeue time plus
//! `n × rpc_timeout + 2 s`) and, three seconds later, the Rust deadline after which the caller
//! gives up on the thread, marks the connection unusable and kills its relay.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::nfs::auth::AuthCreds;
use crate::nfs::error::{NfsError, NfsResult};
use crate::nfs::types::{CreateMode, FsStat, NfsAttrs, NodeKind, ReadResult, SetAttrs};

use super::sys::RawDirent;

pub(crate) const MAX_WORKERS: usize = 256;
const STACK_SIZE: usize = 512 * 1024;
/// Past this the C deadline has had its chance; the Rust side stops waiting.
pub(crate) const RUST_GRACE: Duration = Duration::from_secs(3);
const C_SLACK: Duration = Duration::from_secs(2);
/// libnfs renews a v4.0 lease only inside calls.
pub(crate) const IDLE_LIMIT: Duration = Duration::from_secs(15);
const QUEUE: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Op {
    Lstat(Vec<u8>),
    Access(Vec<u8>),
    Read {
        path: Vec<u8>,
        offset: u64,
        count: u32,
    },
    Readlink(Vec<u8>),
    Write {
        path: Vec<u8>,
        offset: u64,
        data: Vec<u8>,
    },
    Create {
        path: Vec<u8>,
        mode: u32,
        how: CreateMode,
    },
    Mkdir {
        path: Vec<u8>,
        mode: u32,
    },
    Symlink {
        target: Vec<u8>,
        path: Vec<u8>,
    },
    Mknod {
        path: Vec<u8>,
        kind: NodeKind,
        mode: u32,
        spec: Option<(u32, u32)>,
    },
    Remove(Vec<u8>),
    Rmdir(Vec<u8>),
    Rename {
        from: Vec<u8>,
        to: Vec<u8>,
    },
    Link {
        target: Vec<u8>,
        path: Vec<u8>,
    },
    Setattr {
        path: Vec<u8>,
        attrs: SetAttrs,
    },
    Statvfs(Vec<u8>),
    List {
        path: Vec<u8>,
        keep: usize,
    },
    #[cfg(test)]
    Test(u32),
}

impl Op {
    pub(crate) const fn name(&self) -> &'static str {
        match self {
            Self::Lstat(_) => "getattr",
            Self::Access(_) => "access",
            Self::Read { .. } => "read",
            Self::Readlink(_) => "readlink",
            Self::Write { .. } => "write",
            Self::Create { .. } => "create",
            Self::Mkdir { .. } => "mkdir",
            Self::Symlink { .. } => "symlink",
            Self::Mknod { .. } => "mknod",
            Self::Remove(_) => "remove",
            Self::Rmdir(_) => "rmdir",
            Self::Rename { .. } => "rename",
            Self::Link { .. } => "link",
            Self::Setattr { .. } => "setattr",
            Self::Statvfs(_) => "fsstat",
            Self::List { .. } => "directory listing",
            #[cfg(test)]
            Self::Test(_) => "test",
        }
    }

    /// The most RPCs the job sends. A read may open (close + open + fstat + read) and, after a
    /// stateid error, reopen once (close + open + fstat + read): libnfs frees a handle only
    /// through CLOSE. Mutations may first close the cached read handle.
    pub(crate) const fn rpcs(&self) -> u32 {
        match self {
            Self::Lstat(_) | Self::Access(_) | Self::Readlink(_) | Self::Statvfs(_) => 1,
            Self::Read { .. } => 8,
            Self::Write { .. } => 5,
            Self::Create {
                how: CreateMode::Exclusive,
                ..
            } => 8,
            Self::Setattr { .. } => 10,
            Self::Create {
                how: CreateMode::Truncate,
                ..
            } => 6,
            Self::Mkdir { .. }
            | Self::Symlink { .. }
            | Self::Mknod { .. }
            | Self::Remove(_)
            | Self::Rmdir(_)
            | Self::Rename { .. }
            | Self::Link { .. } => 3,
            Self::List { .. } => 1,
            #[cfg(test)]
            Self::Test(n) => *n,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Out {
    Unit,
    Attrs(NfsAttrs),
    Granted(u32),
    Read(ReadResult),
    Bytes(Vec<u8>),
    Written(u32),
    Fs(FsStat),
    Entries(Vec<RawDirent>),
}

/// What runs on the worker thread: the libnfs session, or a stub in tests.
pub(crate) trait Backend {
    fn run(&mut self, op: &Op, deadline_ms: u64) -> NfsResult<Out>;
    fn set_identity(&mut self, creds: &AuthCreds, deadline_ms: u64) -> NfsResult<()>;
    /// False once the context must not send another RPC.
    fn healthy(&self) -> bool;
    /// `graceful`: close the cached handle and unmount before destroying the context.
    fn teardown(self, graceful: bool, deadline_ms: u64);
}

/// The clock of every C deadline (`CLOCK_MONOTONIC` in milliseconds).
pub(crate) type Clock = fn() -> u64;

/// Unblocks a thread the caller gave up on (closes the relay under libnfs).
pub(crate) type Kill = Box<dyn Fn() + Send + Sync>;

/// Live worker threads, against a global limit.
pub(crate) struct Slots {
    live: AtomicUsize,
    limit: usize,
}

pub(crate) static GLOBAL_SLOTS: LazyLock<Arc<Slots>> =
    LazyLock::new(|| Arc::new(Slots::new(MAX_WORKERS)));

impl Slots {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            live: AtomicUsize::new(0),
            limit,
        }
    }

    /// A slot that frees itself when dropped; `local` counts the threads of one connector.
    pub(crate) fn reserve(self: &Arc<Self>, local: &Arc<AtomicUsize>) -> NfsResult<Slot> {
        if self.live.fetch_add(1, Ordering::AcqRel) >= self.limit {
            self.live.fetch_sub(1, Ordering::AcqRel);
            return Err(NfsError::LocalResource("NFSv4 worker limit reached".into()));
        }
        local.fetch_add(1, Ordering::AcqRel);
        Ok(Slot {
            slots: Arc::clone(self),
            local: Arc::clone(local),
        })
    }

    #[cfg(test)]
    pub(crate) fn live(&self) -> usize {
        self.live.load(Ordering::Acquire)
    }
}

pub(crate) struct Slot {
    slots: Arc<Slots>,
    local: Arc<AtomicUsize>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.local.fetch_sub(1, Ordering::AcqRel);
        self.slots.live.fetch_sub(1, Ordering::AcqRel);
    }
}

type Reply = oneshot::Sender<NfsResult<Out>>;

enum Job {
    Op {
        op: Op,
        budget: Duration,
        reply: Reply,
    },
    SetAuth(AuthCreds),
    Shutdown,
}

struct Shared {
    poisoned: AtomicBool,
    /// Why the connection became unusable: the first reason wins.
    why: Mutex<Option<String>>,
    /// The relay was killed, so teardown sends nothing over it.
    killed: AtomicBool,
    last_used: Mutex<Instant>,
    queued_rpcs: AtomicU32,
    kill: Kill,
}

impl Shared {
    fn poison(&self, why: &dyn std::fmt::Display) {
        self.why
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(|| why.to_string());
        self.poisoned.store(true, Ordering::Release);
    }

    fn abandon(&self, why: &dyn std::fmt::Display) {
        self.poison(why);
        self.killed.store(true, Ordering::Release);
        (self.kill)();
    }

    fn unusable(&self) -> NfsError {
        let why = self.why.lock().unwrap_or_else(PoisonError::into_inner);
        NfsError::ConnectionLost(match why.as_deref() {
            Some(why) => format!("the NFSv4 connection is no longer usable: {why}"),
            None => "the NFSv4 connection is no longer usable".into(),
        })
    }
}

/// The owning handle of one worker thread. Dropping it asks the thread to tear down and
/// never blocks.
pub(crate) struct Worker {
    tx: SyncSender<Job>,
    shared: Arc<Shared>,
    rpc_timeout: Duration,
    closer: Option<oneshot::Receiver<()>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.tx.try_send(Job::Shutdown);
    }
}

/// Abandons the thread unless the reply arrived: covers a dropped call future.
struct Armed<'a>(Option<&'a Shared>);

impl Armed<'_> {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        if let Some(shared) = self.0 {
            shared.abandon(&"a call was cancelled while in flight");
        }
    }
}

fn deadline(clock: Clock, budget: Duration) -> u64 {
    clock().saturating_add(u64::try_from(budget.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) fn c_budget(rpcs: u32, rpc_timeout: Duration) -> Duration {
    rpc_timeout.saturating_mul(rpcs) + C_SLACK
}

fn block_signals() {
    // SAFETY: a zeroed sigset_t is filled by sigfillset before use; both calls only touch this
    // thread's mask.
    unsafe {
        let mut all: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&raw mut all);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const all, std::ptr::null_mut());
    }
}

impl Worker {
    /// Starts the thread, which builds its backend with `connect` under the connect budget.
    /// Returns once the backend is up or the connect failed, at the latest at the Rust
    /// deadline; dropping the future leaves the thread to finish and tear down on its own.
    pub(crate) async fn spawn<B, I, F>(
        slot: Slot,
        clock: Clock,
        rpc_timeout: Duration,
        connect_budget: Duration,
        kill: Kill,
        connect: F,
    ) -> NfsResult<(Self, I)>
    where
        B: Backend + 'static,
        I: Send + 'static,
        F: FnOnce(u64) -> NfsResult<(B, I)> + Send + 'static,
    {
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let (up_tx, up_rx) = oneshot::channel();
        let (closer_tx, closer_rx) = oneshot::channel();
        let shared = Arc::new(Shared {
            poisoned: AtomicBool::new(false),
            why: Mutex::new(None),
            killed: AtomicBool::new(false),
            last_used: Mutex::new(Instant::now()),
            queued_rpcs: AtomicU32::new(0),
            kill,
        });
        let thread_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("nfs4-worker".into())
            .stack_size(STACK_SIZE)
            .spawn(move || {
                block_signals();
                let started = catch_unwind(AssertUnwindSafe(|| {
                    connect(deadline(clock, connect_budget))
                }))
                .unwrap_or_else(|_| Err(panicked()));
                match started {
                    Ok((backend, info)) => {
                        if up_tx.send(Ok(info)).is_ok() {
                            serve(backend, &rx, &thread_shared, clock, rpc_timeout);
                        } else {
                            backend.teardown(true, deadline(clock, c_budget(2, rpc_timeout)));
                        }
                    }
                    Err(e) => {
                        let _ = up_tx.send(Err(e));
                    }
                }
                drop(slot);
                let _ = closer_tx.send(());
            })
            .map_err(|e| NfsError::LocalResource(format!("cannot start an NFSv4 worker: {e}")))?;

        let mut armed = Armed(Some(&shared));
        let wait = connect_budget + RUST_GRACE;
        let up = tokio::time::timeout(wait, up_rx).await;
        armed.disarm();
        let worker = Self {
            tx,
            shared: Arc::clone(&shared),
            rpc_timeout,
            closer: Some(closer_rx),
        };
        match up {
            Ok(Ok(Ok(info))) => Ok((worker, info)),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(panicked()),
            Err(_) => {
                let e = NfsError::Timeout {
                    op: "NFSv4 connect",
                    after: wait,
                };
                worker.shared.abandon(&e);
                Err(e)
            }
        }
    }

    pub(crate) fn is_usable(&self) -> bool {
        !self.shared.poisoned.load(Ordering::Acquire)
            && self
                .shared
                .last_used
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .elapsed()
                <= IDLE_LIMIT
    }

    /// Runs `op` within `n × rpc_timeout + 2 s` of being dequeued.
    pub(crate) async fn call(&self, op: Op) -> NfsResult<Out> {
        let budget = c_budget(op.rpcs(), self.rpc_timeout);
        self.submit(op, budget).await
    }

    /// Runs `op` with an explicit C budget (a listing's `dir_timeout`).
    pub(crate) async fn submit(&self, op: Op, budget: Duration) -> NfsResult<Out> {
        if self.shared.poisoned.load(Ordering::Acquire) {
            return Err(self.shared.unusable());
        }
        let name = op.name();
        let queued = self.shared.queued_rpcs.load(Ordering::Acquire);
        let wait = budget + RUST_GRACE + self.rpc_timeout.saturating_mul(queued);
        let (reply, rx) = oneshot::channel();
        self.enqueue(Job::Op { op, budget, reply })?;
        let mut armed = Armed(Some(&self.shared));
        let got = tokio::time::timeout(wait, rx).await;
        armed.disarm();
        *self
            .shared
            .last_used
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Instant::now();
        match got {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => {
                let e = panicked();
                self.shared.poison(&e);
                Err(e)
            }
            Err(_) => {
                let e = NfsError::Timeout {
                    op: name,
                    after: wait,
                };
                self.shared.abandon(&e);
                Err(e)
            }
        }
    }

    /// Queues a credential change for the next job; never blocks.
    pub(crate) fn set_auth(&self, creds: &AuthCreds) -> NfsResult<()> {
        if self.shared.poisoned.load(Ordering::Acquire) {
            return Err(self.shared.unusable());
        }
        self.shared.queued_rpcs.fetch_add(1, Ordering::AcqRel);
        self.enqueue(Job::SetAuth(creds.clone())).inspect_err(|_| {
            self.shared.queued_rpcs.fetch_sub(1, Ordering::AcqRel);
        })
    }

    fn enqueue(&self, job: Job) -> NfsResult<()> {
        self.tx.try_send(job).map_err(|e| {
            let e = match e {
                TrySendError::Full(_) => NfsError::Internal("NFSv4 worker queue full".into()),
                TrySendError::Disconnected(_) => {
                    NfsError::ConnectionLost("the NFSv4 worker has exited".into())
                }
            };
            self.shared.poison(&e);
            e
        })
    }

    /// Resolves once the thread has torn down its context and exited its slot.
    pub(crate) fn into_closer(mut self) -> impl Future<Output = ()> + Send + 'static {
        let closer = self.closer.take();
        drop(self);
        async move {
            if let Some(rx) = closer {
                let _ = rx.await;
            }
        }
    }
}

fn panicked() -> NfsError {
    NfsError::Internal("the NFSv4 worker panicked".into())
}

fn serve<B: Backend>(
    mut backend: B,
    rx: &Receiver<Job>,
    shared: &Shared,
    clock: Clock,
    rpc_timeout: Duration,
) {
    let mut graceful = true;
    while let Ok(job) = rx.recv() {
        match job {
            Job::Shutdown => break,
            Job::SetAuth(creds) => {
                let dl = deadline(clock, c_budget(1, rpc_timeout));
                let res = catch_unwind(AssertUnwindSafe(|| backend.set_identity(&creds, dl)));
                shared.queued_rpcs.fetch_sub(1, Ordering::AcqRel);
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::debug!(error = %e, "NFSv4 identity change failed");
                        shared.poison(&format_args!("identity change failed: {e}"));
                    }
                    Err(_) => {
                        shared.poison(&panicked());
                        graceful = false;
                    }
                }
            }
            Job::Op { op, budget, reply } => {
                if reply.is_closed() {
                    continue;
                }
                let dl = deadline(clock, budget);
                let res = catch_unwind(AssertUnwindSafe(|| backend.run(&op, dl)));
                let res = res.unwrap_or_else(|_| {
                    shared.poison(&panicked());
                    graceful = false;
                    Err(panicked())
                });
                match &res {
                    Err(e) if e.poisons_connection() || !backend.healthy() => shared.poison(e),
                    _ if !backend.healthy() => shared.poison(&"the NFSv4 session failed"),
                    _ => {}
                }
                let _ = reply.send(res);
            }
        }
        if !graceful || !backend.healthy() || shared.poisoned.load(Ordering::Acquire) {
            break;
        }
    }
    let graceful = graceful && backend.healthy() && !shared.killed.load(Ordering::Acquire);
    shared.poison(&"the NFSv4 worker has shut down");
    let dl = deadline(clock, c_budget(2, rpc_timeout));
    if catch_unwind(AssertUnwindSafe(|| backend.teardown(graceful, dl))).is_err() {
        tracing::debug!("NFSv4 teardown panicked");
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const RPC: Duration = Duration::from_secs(60);
    const LONG: Duration = Duration::from_secs(60);

    thread_local!(static NOW: Cell<u64> = const { Cell::new(0) });

    /// A clock per worker thread that only the stub moves.
    fn clock() -> u64 {
        NOW.get()
    }

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<String>>>);

    impl Log {
        fn push(&self, s: impl Into<String>) {
            self.0.lock().unwrap().push(s.into());
        }

        fn get(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    /// Other values of `Op::Test(n)` succeed.
    const WAIT: u32 = 1;
    const FAIL: u32 = 2;
    const PANIC: u32 = 3;

    /// A stuck job: its C deadline is counted from when it started, and nothing is sent
    /// after the kill.
    const ENDED: [&str; 3] = ["run 1 for 62000", "kill", "destroy"];

    struct Stub {
        log: Log,
        healthy: bool,
        /// What `FAIL` returns, and whether the session survives it.
        failure: (NfsResult<Out>, bool),
        killed: Receiver<()>,
        identity_change: Arc<Mutex<Receiver<()>>>,
    }

    impl Backend for Stub {
        fn run(&mut self, op: &Op, deadline_ms: u64) -> NfsResult<Out> {
            let Op::Test(n) = op else { unreachable!() };
            self.log
                .push(format!("run {n} for {}", deadline_ms - clock()));
            match *n {
                WAIT => {
                    self.killed.recv().unwrap();
                    self.healthy = false;
                    Err(NfsError::ConnectionLost("killed".into()))
                }
                FAIL => {
                    self.healthy = self.failure.1;
                    self.failure.0.clone()
                }
                PANIC => panic!("a job panicked"),
                _ => Ok(Out::Unit),
            }
        }

        fn set_identity(&mut self, creds: &AuthCreds, _: u64) -> NfsResult<()> {
            NOW.set(NOW.get() + 100_000);
            self.log.push(format!("auth {}", creds.uid));
            match creds.uid {
                WAIT => {
                    self.identity_change.lock().unwrap().recv().unwrap();
                    Ok(())
                }
                FAIL => Err(NfsError::NotFound),
                PANIC => panic!("an identity change panicked"),
                _ => Ok(()),
            }
        }

        fn healthy(&self) -> bool {
            self.healthy
        }

        fn teardown(self, graceful: bool, _: u64) {
            self.log.push(if graceful { "umount" } else { "destroy" });
        }
    }

    struct Rig {
        log: Log,
        slots: Arc<Slots>,
        failure: (NfsResult<Out>, bool),
        /// Lets go an identity change to `WAIT`.
        identity_change: (mpsc::Sender<()>, Arc<Mutex<Receiver<()>>>),
    }

    impl Default for Rig {
        fn default() -> Self {
            let (go, wait) = mpsc::channel();
            Self {
                log: Log::default(),
                slots: Arc::new(Slots::new(1)),
                failure: (Ok(Out::Unit), true),
                identity_change: (go, Arc::new(Mutex::new(wait))),
            }
        }
    }

    impl Rig {
        async fn spawn(
            &self,
            connect: impl FnOnce(Stub) -> NfsResult<Stub> + Send + 'static,
        ) -> NfsResult<Worker> {
            let slot = self.slots.reserve(&Arc::default())?;
            let (kill, killed) = mpsc::channel();
            let log = self.log.clone();
            let kill: Kill = Box::new(move || {
                log.push("kill");
                let _ = kill.send(());
            });
            let stub = Stub {
                log: self.log.clone(),
                healthy: true,
                failure: self.failure.clone(),
                killed,
                identity_change: Arc::clone(&self.identity_change.1),
            };
            let up = move |_| connect(stub).map(|s| (s, ()));
            Worker::spawn(slot, clock, RPC, LONG, kill, up)
                .await
                .map(|(w, ())| w)
        }

        async fn worker(&self) -> Worker {
            self.spawn(Ok).await.unwrap()
        }

        /// The slot is free before the closer resolves.
        async fn close(&self, w: Worker) -> Vec<String> {
            tokio::time::timeout(LONG, w.into_closer()).await.unwrap();
            assert_eq!(self.slots.live(), 0);
            self.log.get()
        }

        /// Resolves once the thread is inside the job that waits for the kill.
        async fn stuck(&self) {
            until(|| self.log.get().iter().any(|l| l == ENDED[0])).await;
        }

        async fn thread_gone(&self) {
            until(|| self.slots.live() == 0).await;
        }
    }

    async fn until(done: impl Fn() -> bool) {
        tokio::time::timeout(LONG, async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("it never happened");
    }

    async fn assert_dead(w: &Worker, why: &str) {
        assert!(!w.is_usable(), "{why}");
        let refused = Err(NfsError::ConnectionLost(format!(
            "the NFSv4 connection is no longer usable: {why}"
        )));
        assert_eq!(w.call(Op::Test(9)).await, refused);
        assert_eq!(w.set_auth(&AuthCreds::root()), refused.map(drop));
    }

    /// The caller's time counts from the submit, so it includes the change queued ahead.
    #[tokio::test]
    async fn a_call_the_thread_never_answers_is_given_up_and_the_connection_never_reused() {
        for queued in [0, 1] {
            let rig = Rig::default();
            let w = rig.worker().await;
            if queued == 1 {
                w.set_auth(&AuthCreds::new(WAIT, 0)).unwrap();
            }
            let mut call = Box::pin(w.call(Op::Test(WAIT)));
            tokio::select! {
                biased;
                r = &mut call => panic!("{r:?}"),
                () = std::future::ready(()) => {}
            }
            rig.identity_change.0.send(()).unwrap();
            tokio::select! {
                r = &mut call => panic!("{r:?}"),
                () = rig.stuck() => {}
            }
            tokio::time::pause();
            let e = call.await.unwrap_err();
            tokio::time::resume();
            let after = RPC * (WAIT + queued) + Duration::from_secs(2 + 3);
            assert_eq!(e, NfsError::Timeout { op: "test", after });
            assert_dead(&w, &e.to_string()).await;
            let log = rig.close(w).await;
            assert!(log.ends_with(&ENDED.map(Into::into)), "{log:?}");
        }
    }

    #[tokio::test]
    async fn a_call_dropped_by_its_caller_ends_the_connection() {
        let rig = Rig::default();
        let w = rig.worker().await;
        tokio::select! {
            r = w.call(Op::Test(WAIT)) => panic!("{r:?}"),
            () = rig.stuck() => {}
        }
        assert_dead(&w, "a call was cancelled while in flight").await;
        assert_eq!(rig.close(w).await, ENDED);
    }

    #[tokio::test]
    async fn a_failure_ends_the_connection_only_when_its_state_is_in_doubt() {
        let lost = NfsError::ConnectionLost("gone".into());
        for (what, result, healthy, why) in [
            ("server said no", Err(NfsError::NotFound), true, None),
            (
                "said no, session gone",
                Err(NfsError::NotFound),
                false,
                Some("not found"),
            ),
            (
                "answered, session gone",
                Ok(Out::Unit),
                false,
                Some("the NFSv4 session failed"),
            ),
            ("lost", Err(lost), true, Some("connection lost: gone")),
        ] {
            let rig = Rig {
                failure: (result.clone(), healthy),
                ..Rig::default()
            };
            let w = rig.worker().await;
            assert_eq!(w.call(Op::Test(FAIL)).await, result, "{what}");
            match why {
                None => assert_eq!(w.call(Op::Test(9)).await, Ok(Out::Unit), "{what}"),
                Some(why) => assert_dead(&w, why).await,
            }
            let last = if healthy { "umount" } else { "destroy" };
            assert_eq!(rig.close(w).await.last().unwrap(), last, "{what}");
        }
    }

    /// Running on as the old identity would credit its access to the new one.
    #[tokio::test]
    async fn a_failed_identity_change_or_a_panic_ends_the_connection() {
        const PANICKED: &str = "internal error: the NFSv4 worker panicked";
        for (uid, op, why, last) in [
            (FAIL, 9, "identity change failed: not found", "umount"),
            (PANIC, 9, PANICKED, "destroy"),
            (0, PANIC, PANICKED, "destroy"),
        ] {
            let rig = Rig::default();
            let w = rig.worker().await;
            w.set_auth(&AuthCreds::new(uid, uid)).unwrap();
            assert!(w.call(Op::Test(op)).await.is_err(), "{why}");
            assert_dead(&w, why).await;
            let log = rig.close(w).await;
            assert_eq!(log.last().unwrap(), last, "{why}");
            assert!(!log.iter().any(|l| l.starts_with("run 9")), "{log:?}");
        }
    }

    #[tokio::test]
    async fn closing_finishes_queued_work_then_frees_the_only_thread() {
        let rig = Rig::default();
        let w = rig.worker().await;
        let full = NfsError::LocalResource("NFSv4 worker limit reached".into());
        assert_eq!(rig.spawn(Ok).await.err(), Some(full));
        w.set_auth(&AuthCreds::new(5, 5)).unwrap();
        w.set_auth(&AuthCreds::new(6, 6)).unwrap();
        assert_eq!(rig.close(w).await, ["auth 5", "auth 6", "umount"]);
        let next = rig.worker().await;
        rig.close(next).await;
    }

    #[tokio::test]
    async fn a_connect_that_fails_or_is_abandoned_leaves_no_thread() {
        let rig = Rig::default();
        let refused = rig.spawn(|_| Err(NfsError::PermissionDenied)).await;
        assert_eq!(refused.err(), Some(NfsError::PermissionDenied));
        rig.thread_gone().await;
        let e = rig.spawn(|_| panic!("connect panicked")).await.err();
        assert_eq!(e, Some(panicked()));
        rig.thread_gone().await;
        assert!(rig.log.get().is_empty());

        // As the relay does for libnfs, the kill is what lets a stuck connect go.
        let stuck = |s: Stub| {
            s.killed.recv().unwrap();
            Ok(s)
        };
        tokio::time::pause();
        let e = rig.spawn(stuck).await.err();
        let after = LONG + RUST_GRACE;
        let op = "NFSv4 connect";
        assert_eq!(e, Some(NfsError::Timeout { op, after }));
        tokio::time::resume();
        rig.thread_gone().await;

        let dropped = tokio::time::timeout(Duration::ZERO, rig.spawn(stuck)).await;
        assert!(dropped.is_err());
        rig.thread_gone().await;
        assert_eq!(rig.log.get(), ["kill", "umount"].repeat(2));
    }

    /// A lease the server may have dropped; libnfs renews it only inside calls.
    #[tokio::test]
    async fn a_connection_idle_for_over_15_s_is_not_reused() {
        let rig = Rig::default();
        let w = rig.worker().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(14)).await;
        assert!(w.is_usable());
        tokio::time::resume();
        w.call(Op::Test(9)).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(14)).await;
        assert!(w.is_usable(), "a call restarts the clock");
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!w.is_usable());
    }
}
