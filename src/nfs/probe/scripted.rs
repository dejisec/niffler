//! Test peers for the wire code: a scripted RPC server over a duplex pipe or loopback TCP, a
//! minimal SOCKS5 proxy, an injectable `Dialer` and a log capture.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::JoinHandle;

use crate::config::defaults::MAX_REPLY_BYTES;
use crate::nfs::net::Dialer;
use crate::nfs::rpc::{Credential, RpcClient};
use crate::nfs::xdr::{Reader, Writer};

const LAST: u32 = 0x8000_0000;

#[derive(Debug, Clone)]
pub(crate) struct Call {
    pub xid: u32,
    pub prog: u32,
    pub vers: u32,
    pub proc_: u32,
    pub cred_flavor: u32,
    pub cred_body: Vec<u8>,
    pub args: Vec<u8>,
}

/// One step of a peer script. Reply bytes start after the xid; the peer prefixes the xid of
/// the last call it read.
pub(crate) enum Exchange {
    Expect,
    Reply(Vec<u8>),
    ReplyWrongXid(Vec<u8>),
    /// A reply split into fragments of at most this many payload bytes.
    Fragments(Vec<u8>, usize),
    Raw(Vec<u8>),
    Close,
    Pause(Duration),
}

pub(crate) struct ScriptedPeer;

impl ScriptedPeer {
    /// An anonymous client of an in-process peer. The handle yields the calls once the script
    /// has run or the client is gone.
    pub(crate) fn rpc(script: Vec<Exchange>) -> (RpcClient<DuplexStream>, JoinHandle<Vec<Call>>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let client = RpcClient::new(
            client,
            Duration::from_secs(30),
            MAX_REPLY_BYTES,
            Credential::None,
        );
        (client, tokio::spawn(run(server, script)))
    }

    /// Serves one script per accepted connection, in order. The handle yields each
    /// connection's calls once every script has run.
    pub(crate) async fn listen(
        scripts: Vec<Vec<Exchange>>,
    ) -> (SocketAddr, JoinHandle<Vec<Vec<Call>>>) {
        Self::listen_on("127.0.0.1:0", scripts).await
    }

    pub(crate) async fn listen_on(
        bind: &str,
        scripts: Vec<Vec<Exchange>>,
    ) -> (SocketAddr, JoinHandle<Vec<Vec<Call>>>) {
        let listener = TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut out = Vec::new();
            for script in scripts {
                let (stream, _) = listener.accept().await.unwrap();
                out.push(run(stream, script).await);
            }
            out
        });
        (addr, handle)
    }
}

pub(crate) async fn read_call<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<Call> {
    let mut record = Vec::new();
    loop {
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).await?;
        let hdr = u32::from_be_bytes(hdr);
        let start = record.len();
        record.resize(start + (hdr & !LAST) as usize, 0);
        s.read_exact(&mut record[start..]).await?;
        if hdr & LAST != 0 {
            break;
        }
    }
    let bad = |_| io::Error::from(io::ErrorKind::InvalidData);
    let mut r = Reader::new(&record);
    let xid = r.u32().map_err(bad)?;
    let _call = r.u32().map_err(bad)?;
    let _rpcvers = r.u32().map_err(bad)?;
    let (prog, vers, proc_) = (
        r.u32().map_err(bad)?,
        r.u32().map_err(bad)?,
        r.u32().map_err(bad)?,
    );
    let cred_flavor = r.u32().map_err(bad)?;
    let cred_body = r.opaque(400).map_err(bad)?.to_vec();
    r.u32().map_err(bad)?;
    r.opaque(400).map_err(bad)?;
    let args = record[r.position()..].to_vec();
    Ok(Call {
        xid,
        prog,
        vers,
        proc_,
        cred_flavor,
        cred_body,
        args,
    })
}

pub(crate) fn record(xid: u32, body: &[u8]) -> Vec<u8> {
    let mut out = (LAST | (body.len() as u32 + 4)).to_be_bytes().to_vec();
    out.extend_from_slice(&xid.to_be_bytes());
    out.extend_from_slice(body);
    out
}

async fn run<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, script: Vec<Exchange>) -> Vec<Call> {
    let mut calls = Vec::new();
    let mut xid = 0;
    for step in script {
        let wrote = match step {
            Exchange::Expect => match read_call(&mut s).await {
                Ok(call) => {
                    xid = call.xid;
                    calls.push(call);
                    Ok(())
                }
                Err(_) => break,
            },
            Exchange::Reply(body) => s.write_all(&record(xid, &body)).await,
            Exchange::ReplyWrongXid(body) => {
                s.write_all(&record(xid.wrapping_add(1000), &body)).await
            }
            Exchange::Fragments(body, chunk) => {
                let mut payload = xid.to_be_bytes().to_vec();
                payload.extend_from_slice(&body);
                let mut out = Vec::new();
                let pieces: Vec<&[u8]> = payload.chunks(chunk).collect();
                for (i, piece) in pieces.iter().enumerate() {
                    let last = if i + 1 == pieces.len() { LAST } else { 0 };
                    out.extend_from_slice(&(last | piece.len() as u32).to_be_bytes());
                    out.extend_from_slice(piece);
                }
                s.write_all(&out).await
            }
            Exchange::Raw(bytes) => s.write_all(&bytes).await,
            Exchange::Close => break,
            Exchange::Pause(time) => {
                tokio::time::sleep(time).await;
                Ok(())
            }
        };
        if wrote.is_err() {
            break;
        }
    }
    calls
}

/// Reply bodies (everything after the xid).
pub(crate) mod reply {
    use super::Writer;

    pub(crate) fn accept(stat: u32, extra: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(1).u32(0).u32(0).opaque(&[]).u32(stat);
        let mut out = w.into_bytes();
        out.extend_from_slice(extra);
        out
    }

    pub(crate) fn success(body: &[u8]) -> Vec<u8> {
        accept(0, body)
    }

    pub(crate) fn auth_error(stat: u32) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(1).u32(1).u32(1).u32(stat);
        w.into_bytes()
    }

    /// An EXPORT result body: `(dir, groups)` per export.
    pub(crate) fn exports(list: &[(&[u8], &[&[u8]])]) -> Vec<u8> {
        let mut w = Writer::new();
        for (dir, groups) in list {
            w.u32(1).opaque(dir);
            for g in *groups {
                w.u32(1).opaque(g);
            }
            w.u32(0);
        }
        w.u32(0);
        w.into_bytes()
    }

    pub(crate) fn rpc_mismatch() -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(1).u32(1).u32(0).u32(2).u32(2);
        w.into_bytes()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProxyMode {
    Reply(u8),
    /// Accepts every CONNECT and relays it to this address, whatever it names.
    #[cfg_attr(
        not(feature = "nfs4"),
        expect(dead_code, reason = "only the NFSv4 relay tests relay")
    )]
    Relay(SocketAddr),
}

/// A SOCKS5 proxy on loopback. Each CONNECT request (from ATYP on) is recorded.
pub(crate) async fn socks_proxy(mode: ProxyMode) -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut hello = [0u8; 3];
                s.read_exact(&mut hello).await?;
                s.write_all(&[5, 0]).await?;
                let mut head = [0u8; 4];
                s.read_exact(&mut head).await?;
                let len = match head[3] {
                    1 => 4,
                    4 => 16,
                    _ => usize::from(s.read_u8().await?),
                };
                let mut addr = vec![0u8; len + 2];
                s.read_exact(&mut addr).await?;
                let mut req = vec![head[3]];
                if head[3] == 3 {
                    req.push(len as u8);
                }
                req.extend(addr);
                log.lock().unwrap().push(req);
                let rep = match mode {
                    ProxyMode::Reply(rep) => rep,
                    ProxyMode::Relay(to) => {
                        let mut up = TcpStream::connect(to).await?;
                        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                        tokio::io::copy_bidirectional(&mut s, &mut up).await?;
                        return Ok(());
                    }
                };
                s.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                let mut sink = Vec::new();
                s.read_to_end(&mut sink).await?;
                io::Result::Ok(())
            });
        }
    });
    (addr, seen)
}

type BindHook = Box<dyn Fn(u16) -> Option<io::Error> + Send + Sync>;
type ConnectHook = Box<dyn Fn(SocketAddr) -> Option<io::Error> + Send + Sync>;

#[derive(Default)]
pub(crate) struct Recorded {
    pub lookups: Vec<String>,
    pub binds: Vec<SocketAddr>,
    pub connects: Vec<SocketAddr>,
}

/// A `Dialer` with scripted DNS and injected errors. Binds are recorded but never made, so a
/// "reserved" connection really uses an ephemeral port; connects without an injected error
/// are real.
#[derive(Default)]
pub(crate) struct TestDialer {
    pub dns: HashMap<String, Vec<IpAddr>>,
    pub stall_dns: bool,
    pub socket_error: Option<i32>,
    pub bind_error: Option<BindHook>,
    pub connect_error: Option<ConnectHook>,
    pub stall_connect: bool,
    /// Loopback listeners standing in for these ports. Such a connect blocks the thread for
    /// its moment, so a paused clock cannot run past it.
    pub redirect: HashMap<u16, SocketAddr>,
    pub seen: Mutex<Recorded>,
}

impl TestDialer {
    pub(crate) fn recorded(&self) -> std::sync::MutexGuard<'_, Recorded> {
        self.seen.lock().unwrap()
    }
}

#[async_trait::async_trait]
impl Dialer for TestDialer {
    async fn lookup(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        self.seen.lock().unwrap().lookups.push(name.to_owned());
        if self.stall_dns {
            std::future::pending::<()>().await;
        }
        self.dns
            .get(name)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such host"))
    }

    fn socket(&self, v6: bool) -> io::Result<TcpSocket> {
        if let Some(errno) = self.socket_error {
            return Err(io::Error::from_raw_os_error(errno));
        }
        if v6 {
            TcpSocket::new_v6()
        } else {
            TcpSocket::new_v4()
        }
    }

    fn bind(&self, _socket: &TcpSocket, local: SocketAddr) -> io::Result<()> {
        self.seen.lock().unwrap().binds.push(local);
        match &self.bind_error {
            Some(hook) => hook(local.port()).map_or(Ok(()), Err),
            None => Ok(()),
        }
    }

    async fn connect(&self, socket: TcpSocket, peer: SocketAddr) -> io::Result<TcpStream> {
        self.seen.lock().unwrap().connects.push(peer);
        if let Some(e) = self.connect_error.as_ref().and_then(|hook| hook(peer)) {
            return Err(e);
        }
        if self.stall_connect {
            std::future::pending::<()>().await;
        }
        if let Some(to) = self.redirect.get(&peer.port()) {
            let stream = std::net::TcpStream::connect(to)?;
            stream.set_nonblocking(true)?;
            return TcpStream::from_std(stream);
        }
        socket.connect(peer).await
    }
}

#[derive(Clone, Default)]
pub(crate) struct Logs(Arc<Mutex<Vec<u8>>>);

impl io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Logs {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// While only one dispatcher is live, tracing-core computes a new callsite's interest from the
/// registering thread's default alone, so a callsite another test thread reaches first is cached
/// as never and a capturing test misses its events. A no-op dispatcher that lives for the whole
/// process makes every registration ask all live dispatchers.
pub(crate) fn share_callsite_interest() {
    static SECOND: OnceLock<tracing::Dispatch> = OnceLock::new();
    SECOND.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
}

/// Captures every event on this thread (DEBUG and up) until the guard drops. Use with a
/// current-thread runtime.
pub(crate) fn capture_logs() -> (tracing::subscriber::DefaultGuard, Logs) {
    share_callsite_interest();
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .fmt_fields(crate::logging::SafeFields)
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .without_time()
        .finish();
    (tracing::subscriber::set_default(subscriber), logs)
}
