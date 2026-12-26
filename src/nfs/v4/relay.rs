//! A loopback hop between libnfs and the NFS server. libnfs dials `127.0.0.1:port`; the relay
//! dials the server through [`Net`], so every NFSv4 connection honours the proxy, the source-port
//! policy, linger 0 and keepalive, and every reply is counted against the running job's budget.
//!
//! A kill sends libnfs a FIN, never an RST: libnfs then fails every pending PDU through its
//! callback instead of reconnecting or touching freed call state.

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::nfs::error::{NfsError, NfsResult, Rejection};
use crate::nfs::net::{Host, Net, PortPolicy};

const BUF: usize = 64 * 1024;
const DRAIN_TIME: Duration = Duration::from_secs(10);
const DRAIN_BYTES: usize = 4 * 1024 * 1024;
const CLOSE_WAIT: Duration = Duration::from_secs(2);
const LISTING_MIN: u64 = 1024 * 1024;
const LISTING_MAX: u64 = 32 * 1024 * 1024;

/// The reply bytes a whole-directory listing may take.
pub(crate) fn listing_budget(max_dir_entries: usize) -> u64 {
    u64::try_from(max_dir_entries)
        .unwrap_or(u64::MAX)
        .saturating_mul(256)
        .clamp(LISTING_MIN, LISTING_MAX)
}

pub(crate) struct Relay {
    pub port: u16,
    pub ctl: RelayCtl,
    /// Resolves once the relay has closed both sockets.
    pub closed: oneshot::Receiver<()>,
}

struct Shared {
    remaining: AtomicI64,
    idle: i64,
    killed: AtomicBool,
    by_budget: AtomicBool,
    kill: Notify,
    privileged: Option<bool>,
}

impl Shared {
    async fn killed(&self) {
        while !self.killed.load(Ordering::Acquire) {
            self.kill.notified().await;
        }
    }

    /// False once the running job has received more than its budget.
    fn spend(&self, n: usize) -> bool {
        let n = i64::try_from(n).unwrap_or(i64::MAX);
        self.remaining.fetch_sub(n, Ordering::AcqRel) >= n
    }
}

/// The worker's and the ops handle's view of one relay.
#[derive(Clone)]
pub(crate) struct RelayCtl(Arc<Shared>);

impl RelayCtl {
    /// Budgets the server-to-client bytes of the job about to run.
    pub(crate) fn begin_op(&self, budget: u64) {
        let budget = i64::try_from(budget).unwrap_or(i64::MAX);
        self.0.remaining.store(budget, Ordering::Release);
    }

    /// Between jobs one reply's worth may still arrive.
    pub(crate) fn end_op(&self) {
        self.0.remaining.store(self.0.idle, Ordering::Release);
    }

    pub(crate) fn kill(&self) {
        if !self.0.killed.swap(true, Ordering::AcqRel) {
            self.0.kill.notify_one();
        }
    }

    pub(crate) fn killed(&self) -> bool {
        self.0.killed.load(Ordering::Acquire)
    }

    pub(crate) fn was_killed_by_budget(&self) -> bool {
        self.0.by_budget.load(Ordering::Acquire)
    }

    /// Whether the upstream connection has a reserved source port; `None` through a proxy.
    pub(crate) fn source_privileged(&self) -> Option<bool> {
        self.0.privileged
    }

    /// The error of a job the relay cut off; `listing` is the budget of a listing job.
    pub(crate) fn killed_error(&self, listing: Option<u64>) -> NfsError {
        match listing {
            Some(budget) if self.was_killed_by_budget() => {
                NfsError::Rejected(Rejection::ListingTooLarge(budget))
            }
            _ if self.was_killed_by_budget() => {
                NfsError::ConnectionLost("NFSv4 reply exceeded the relay budget".into())
            }
            _ => NfsError::ConnectionLost("the NFSv4 connection was closed".into()),
        }
    }
}

/// Dials the server, then listens on loopback. Each port received on `peers` admits the one
/// libnfs connection from that local port (a minor-version retry opens a new one); `done`
/// ends the relay once libnfs has destroyed its context. A port of 0 closes everything.
pub(crate) async fn start(
    net: Arc<Net>,
    host: Host,
    nfs_port: u16,
    peers: mpsc::UnboundedReceiver<u16>,
    done: oneshot::Receiver<()>,
) -> NfsResult<Relay> {
    let opts = net.options();
    let upstream = net.connect(&host, nfs_port, PortPolicy::Configured).await?;
    let local = |e: io::Error| NfsError::LocalResource(format!("NFSv4 relay listener: {e}"));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(local)?;
    let port = listener.local_addr().map_err(local)?.port();
    let idle = i64::from(opts.max_reply_bytes);
    let shared = Arc::new(Shared {
        remaining: AtomicI64::new(idle),
        idle,
        killed: AtomicBool::new(false),
        by_budget: AtomicBool::new(false),
        kill: Notify::new(),
        privileged: upstream.privileged,
    });
    let (closed_tx, closed) = oneshot::channel();
    let task = Task {
        listener,
        accept_wait: opts.connect_timeout,
        peers,
        done,
        shared: Arc::clone(&shared),
    };
    let stream = upstream.stream;
    tokio::spawn(async move {
        task.run(stream).await;
        drop(closed_tx);
    });
    Ok(Relay {
        port,
        ctl: RelayCtl(shared),
        closed,
    })
}

struct Task {
    listener: TcpListener,
    accept_wait: Duration,
    peers: mpsc::UnboundedReceiver<u16>,
    done: oneshot::Receiver<()>,
    shared: Arc<Shared>,
}

enum Stop {
    ClientGone,
    Done,
    Kill,
    UpstreamGone,
}

impl Task {
    async fn run(mut self, upstream: TcpStream) {
        let (mut up_r, mut up_w) = upstream.into_split();
        loop {
            let peer = tokio::select! {
                biased;
                () = self.shared.killed() => return,
                _ = &mut self.done => break,
                p = self.peers.recv() => p,
            };
            let Some(port) = peer else { break };
            if port == 0 {
                tracing::debug!("NFSv4 relay peer unknown; closing");
                return;
            }
            let accepted = tokio::select! {
                biased;
                () = self.shared.killed() => return,
                _ = &mut self.done => break,
                r = tokio::time::timeout(self.accept_wait, accept_peer(&self.listener, port)) => r,
            };
            let Ok(Ok(lo)) = accepted else {
                tracing::debug!(port, "libnfs never reached the NFSv4 relay");
                return;
            };
            let (mut lo_r, mut lo_w) = lo.into_split();
            let stop = {
                let c2s = client_to_server(&mut lo_r, &mut up_w);
                let s2c = server_to_client(&mut up_r, &mut lo_w, &self.shared);
                tokio::select! {
                    biased;
                    () = self.shared.killed() => Stop::Kill,
                    _ = &mut self.done => Stop::Done,
                    s = s2c => s,
                    s = c2s => s,
                }
            };
            match stop {
                Stop::ClientGone => {}
                Stop::Done => break,
                Stop::Kill | Stop::UpstreamGone => {
                    let _ = lo_w.shutdown().await;
                    drop(lo_w);
                    drop((up_r, up_w));
                    drain(lo_r).await;
                    return;
                }
            }
        }
        let _ = up_w.shutdown().await;
        let mut buf = [0u8; 4096];
        let _ = tokio::time::timeout(CLOSE_WAIT, async {
            while matches!(up_r.read(&mut buf).await, Ok(n) if n > 0) {}
        })
        .await;
    }
}

async fn accept_peer(listener: &TcpListener, port: u16) -> io::Result<TcpStream> {
    loop {
        let (stream, peer) = listener.accept().await?;
        if peer.ip().is_loopback() && peer.port() == port {
            return Ok(stream);
        }
        tracing::debug!(%peer, expected = port, "NFSv4 relay refused a connection");
    }
}

async fn client_to_server(lo: &mut OwnedReadHalf, up: &mut OwnedWriteHalf) -> Stop {
    let mut buf = vec![0u8; BUF];
    loop {
        let n = match lo.read(&mut buf).await {
            Ok(0) | Err(_) => return Stop::ClientGone,
            Ok(n) => n,
        };
        if up.write_all(&buf[..n]).await.is_err() {
            return Stop::UpstreamGone;
        }
    }
}

async fn server_to_client(up: &mut OwnedReadHalf, lo: &mut OwnedWriteHalf, s: &Shared) -> Stop {
    let mut buf = vec![0u8; BUF];
    loop {
        let n = match up.read(&mut buf).await {
            Ok(0) | Err(_) => return Stop::UpstreamGone,
            Ok(n) => n,
        };
        if !s.spend(n) {
            s.by_budget.store(true, Ordering::Release);
            s.killed.store(true, Ordering::Release);
            return Stop::Kill;
        }
        if lo.write_all(&buf[..n]).await.is_err() {
            return Stop::ClientGone;
        }
    }
}

/// Reads what libnfs still sends after the FIN, so closing never resets it.
async fn drain(mut lo: OwnedReadHalf) {
    let mut buf = vec![0u8; BUF];
    let mut total = 0;
    let _ = tokio::time::timeout(DRAIN_TIME, async {
        while total < DRAIN_BYTES {
            match lo.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::net::TcpSocket;

    use super::*;
    use crate::nfs::options::{ConnectOptions, PrivilegedPort};

    const LONG: Duration = Duration::from_secs(60);

    async fn within<T>(f: impl Future<Output = T>) -> T {
        tokio::time::timeout(LONG, f).await.expect("it never ended")
    }

    struct Rig {
        relay: Relay,
        peers: mpsc::UnboundedSender<u16>,
        done: Option<oneshot::Sender<()>>,
        server: TcpStream,
    }

    async fn rig() -> Rig {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let net = Net::new(Arc::new(ConnectOptions {
            privileged_port: PrivilegedPort::Never,
            connect_timeout: LONG,
            ..ConnectOptions::default()
        }));
        let (peers, peers_rx) = mpsc::unbounded_channel();
        let (done, done_rx) = oneshot::channel();
        let host = Host::Ip(addr.ip());
        let relay = start(Arc::new(net), host, addr.port(), peers_rx, done_rx);
        let relay = within(relay).await.unwrap();
        Rig {
            relay,
            peers,
            done: Some(done),
            server: listener.accept().await.unwrap().0,
        }
    }

    fn socket() -> (TcpSocket, u16) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = socket.local_addr().unwrap().port();
        (socket, port)
    }

    impl Rig {
        async fn dial(&self, socket: TcpSocket) -> TcpStream {
            let to = SocketAddr::from((Ipv4Addr::LOCALHOST, self.relay.port));
            socket.connect(to).await.unwrap()
        }

        async fn client(&self) -> TcpStream {
            let (socket, port) = socket();
            self.peers.send(port).unwrap();
            self.dial(socket).await
        }

        async fn round_trip(&mut self, c: &mut TcpStream) {
            let mut got = [0u8; 4];
            c.write_all(b"ping").await.unwrap();
            within(self.server.read_exact(&mut got)).await.unwrap();
            assert_eq!(&got, b"ping");
            self.server.write_all(b"pong").await.unwrap();
            within(c.read_exact(&mut got)).await.unwrap();
            assert_eq!(&got, b"pong");
        }

        async fn closed(&mut self) {
            assert!(within(&mut self.relay.closed).await.is_err());
        }
    }

    /// Requests sent after the relay's FIN: once one is answered by a reset, the next fails.
    async fn still_open(c: &mut TcpStream) {
        for n in 0..50 {
            let sent = c.write_all(b"late request").await;
            assert!(sent.is_ok(), "reset before late request {n}: {sent:?}");
            tokio::task::yield_now().await;
        }
        assert_eq!(within(c.read(&mut [0; 8])).await.unwrap(), 0, "a reset");
    }

    /// Any local process can reach the listener.
    #[tokio::test]
    async fn only_the_announced_connection_is_let_through() {
        let mut r = rig().await;
        assert_eq!(r.relay.ctl.source_privileged(), Some(false));
        let (wanted, port) = socket();
        r.peers.send(port).unwrap();
        let mut stranger = r.dial(socket().0).await;
        assert!(within(stranger.read_u8()).await.is_err());
        let mut c = r.dial(wanted).await;
        r.round_trip(&mut c).await;

        let mut r = rig().await;
        r.peers.send(0).unwrap();
        r.closed().await;
        assert!(within(r.server.read_u8()).await.is_err(), "still connected");
        let again = TcpStream::connect((Ipv4Addr::LOCALHOST, r.relay.port)).await;
        assert!(again.is_err(), "still listening");
    }

    /// After a reset libnfs would reconnect and touch freed calls.
    #[tokio::test]
    async fn a_reply_over_its_budget_ends_the_connection_without_a_reset() {
        let listing = listing_budget(10);
        assert_eq!(listing, 1024 * 1024);
        assert_eq!(listing_budget(100_000), 25_600_000);
        assert_eq!(listing_budget(usize::MAX), 32 * 1024 * 1024);
        let budget = usize::try_from(listing).unwrap();
        for extra in [0, 1] {
            let mut r = rig().await;
            let mut c = r.client().await;
            r.round_trip(&mut c).await;
            r.relay.ctl.begin_op(listing);
            c.write_all(b"list").await.unwrap();
            let (relay, mut server) = (r.relay, r.server);
            let answered = tokio::spawn(async move {
                server.read_exact(&mut [0; 4]).await.unwrap();
                let _ = server.write_all(&vec![7; budget + extra]).await;
                let _ = server.shutdown().await;
                server
            });
            let mut got = Vec::new();
            within(c.read_to_end(&mut got)).await.expect("a reset");
            let _server = within(answered).await.unwrap();
            assert_eq!(relay.ctl.killed(), extra == 1);
            if extra == 0 {
                assert_eq!(got.len(), budget);
                continue;
            }
            assert!(got.len() <= budget, "{} bytes", got.len());
            still_open(&mut c).await;
            drop(c);
            assert!(within(relay.closed).await.is_err());
            let too_large = NfsError::Rejected(Rejection::ListingTooLarge(listing));
            assert_eq!(relay.ctl.killed_error(Some(listing)), too_large);
            let over = "NFSv4 reply exceeded the relay budget".into();
            let other = NfsError::ConnectionLost(over);
            assert_eq!(relay.ctl.killed_error(None), other);
        }

        let mut r = rig().await;
        let mut c = r.client().await;
        r.round_trip(&mut c).await;
        r.relay.ctl.kill();
        assert_eq!(within(c.read(&mut [0; 8])).await.unwrap(), 0, "a reset");
        still_open(&mut c).await;
        drop(c);
        r.closed().await;
        let closed = NfsError::ConnectionLost("the NFSv4 connection was closed".into());
        assert_eq!(r.relay.ctl.killed_error(Some(listing)), closed);
    }

    #[tokio::test]
    async fn either_side_may_finish_first() {
        let mut r = rig().await;
        let mut c = r.client().await;
        r.round_trip(&mut c).await;
        r.server.write_all(b"last words").await.unwrap();
        r.server.shutdown().await.unwrap();
        let mut got = Vec::new();
        within(c.read_to_end(&mut got)).await.unwrap();
        assert_eq!(got, b"last words");
        drop(c);
        r.closed().await;
        assert!(!r.relay.ctl.killed());

        // A client may leave and come back, as when it tries the next minor version.
        let mut r = rig().await;
        for _ in 0..2 {
            let mut c = r.client().await;
            r.round_trip(&mut c).await;
        }
        r.done.take();
        assert_eq!(within(r.server.read(&mut got)).await.unwrap(), 0, "no FIN");
        drop(r.server);
        assert!(within(r.relay.closed).await.is_err());
    }
}
