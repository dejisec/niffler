//! Every NFS-related TCP connection: DNS, direct or SOCKS5 connect, reserved source ports and
//! socket options.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant;

use super::error::{self, NfsError, NfsResult};
use super::options::{ConnectOptions, PrivilegedPort, ProxyConfig, ProxyHost};
use super::socks5;

const DNS_TTL: Duration = Duration::from_secs(300);
const MAX_ADDRS: usize = 8;
const RESERVED_LOW: u16 = 300;
const RESERVED_SPAN: u16 = 1024 - RESERVED_LOW;
const MAX_ADDR_BUSY: u32 = 16;
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_PROBES: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Ip(IpAddr),
    Name(String),
}

fn is_hostname(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    (1..=253).contains(&s.len())
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

impl FromStr for Host {
    type Err = NfsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(v6) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            return v6
                .parse::<Ipv6Addr>()
                .map(|ip| Self::Ip(ip.into()))
                .map_err(|_| NfsError::invalid_argument(format!("host {s:?}")));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        if is_hostname(s) {
            return Ok(Self::Name(s.to_owned()));
        }
        Err(NfsError::invalid_argument(format!("host {s:?}")))
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Name(name) => f.write_str(name),
        }
    }
}

impl Host {
    fn with_port(&self, port: u16) -> String {
        match self {
            Self::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
            other => format!("{other}:{port}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PortPolicy {
    /// Reserved source ports when the options call for them and the sticky fallback has not
    /// fired.
    Configured,
    Unprivileged,
}

pub(crate) struct Connected {
    pub stream: TcpStream,
    /// `None` through a proxy.
    pub privileged: Option<bool>,
}

/// The system calls `Net` makes, so tests can inject DNS answers and bind/connect errors.
#[async_trait::async_trait]
pub(crate) trait Dialer: Send + Sync {
    async fn lookup(&self, name: &str) -> io::Result<Vec<IpAddr>>;
    fn socket(&self, v6: bool) -> io::Result<TcpSocket>;
    fn bind(&self, socket: &TcpSocket, local: SocketAddr) -> io::Result<()>;
    async fn connect(&self, socket: TcpSocket, peer: SocketAddr) -> io::Result<TcpStream>;
}

pub(crate) struct SystemDialer;

#[async_trait::async_trait]
impl Dialer for SystemDialer {
    async fn lookup(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host((name, 0))
            .await?
            .map(|a| a.ip())
            .collect())
    }

    fn socket(&self, v6: bool) -> io::Result<TcpSocket> {
        if v6 {
            TcpSocket::new_v6()
        } else {
            TcpSocket::new_v4()
        }
    }

    fn bind(&self, socket: &TcpSocket, local: SocketAddr) -> io::Result<()> {
        socket.bind(local)
    }

    async fn connect(&self, socket: TcpSocket, peer: SocketAddr) -> io::Result<TcpStream> {
        socket.connect(peer).await
    }
}

/// How a connect failed: at the target (refused, unreachable, timed out, or a SOCKS reply
/// about it), or before reaching it (DNS, local resources, the proxy itself).
pub(crate) enum Failure {
    Target(NfsError),
    Setup(NfsError),
}

impl Failure {
    pub(crate) fn into_error(self) -> NfsError {
        match self {
            Self::Target(e) | Self::Setup(e) => e,
        }
    }
}

/// What a connect was doing, so a `connect_timeout` expiry is blamed on the right party.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Phase {
    Target,
    Resolve,
    ProxyResolve,
    Proxy,
}

struct Progress(AtomicU8);

impl Progress {
    fn set(&self, phase: Phase) {
        self.0.store(phase as u8, Ordering::Relaxed);
    }

    fn get(&self) -> Phase {
        match self.0.load(Ordering::Relaxed) {
            1 => Phase::Resolve,
            2 => Phase::ProxyResolve,
            3 => Phase::Proxy,
            _ => Phase::Target,
        }
    }
}

enum Reserved {
    Refused(io::Error),
    Failed(NfsError),
}

fn is_fd_exhaustion(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

fn io_error(addr: &str, e: &io::Error) -> NfsError {
    if is_fd_exhaustion(e) || e.kind() == io::ErrorKind::AddrNotAvailable {
        NfsError::LocalResource(error::text(&e.to_string()))
    } else {
        NfsError::Connect {
            addr: error::text(addr),
            kind: e.kind(),
            detail: error::text(&e.to_string()),
        }
    }
}

const fn is_local(e: &NfsError) -> bool {
    matches!(e, NfsError::LocalResource(_) | NfsError::PrivilegedPort(_))
}

fn keepalive() -> TcpKeepalive {
    let k = TcpKeepalive::new().with_time(KEEPALIVE_IDLE);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let k = k
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_PROBES);
    k
}

/// A failure only costs robustness, so it is logged.
fn prepare(socket: &TcpSocket) {
    let s = SockRef::from(socket);
    let results = [
        ("SO_REUSEADDR", s.set_reuse_address(true)),
        ("SO_LINGER", s.set_linger(Some(Duration::ZERO))),
        ("TCP_NODELAY", s.set_tcp_nodelay(true)),
        ("keepalive", s.set_tcp_keepalive(&keepalive())),
    ];
    for (option, r) in results {
        if let Err(e) = r {
            tracing::debug!(option, error = %e, "cannot set socket option");
        }
    }
}

pub(crate) struct Net {
    opts: Arc<ConnectOptions>,
    reserved: bool,
    dns: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
    priv_fallback: AtomicBool,
    dialer: Arc<dyn Dialer>,
}

impl Net {
    #[cfg(test)]
    pub(crate) fn new(opts: Arc<ConnectOptions>) -> Self {
        let reserved = opts
            .privileged_port
            .resolve(opts.proxy.is_some(), crate::sys::port_caps)
            .unwrap_or(false);
        Self::with_dialer(opts, Arc::new(SystemDialer), reserved)
    }

    /// `reserved` is the resolved `opts.privileged_port` policy.
    pub(crate) fn with_dialer(
        opts: Arc<ConnectOptions>,
        dialer: Arc<dyn Dialer>,
        reserved: bool,
    ) -> Self {
        Self {
            opts,
            reserved,
            dns: Mutex::default(),
            priv_fallback: AtomicBool::new(false),
            dialer,
        }
    }

    pub(crate) fn options(&self) -> &ConnectOptions {
        &self.opts
    }

    /// The same dialer and port policy with `connect_timeout` lowered to at most `limit`.
    pub(crate) fn with_connect_limit(&self, limit: Duration) -> Self {
        let mut opts = (*self.opts).clone();
        opts.connect_timeout = opts.connect_timeout.min(limit);
        Self::with_dialer(Arc::new(opts), Arc::clone(&self.dialer), self.reserved)
    }

    /// Successful lookups are cached for five minutes; failures are not.
    pub(crate) async fn lookup(&self, name: &str) -> NfsResult<Vec<IpAddr>> {
        let key = name.to_ascii_lowercase();
        {
            let cache = self.dns.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((addrs, at)) = cache.get(&key)
                && at.elapsed() < DNS_TTL
            {
                return Ok(addrs.clone());
            }
        }
        let failed = |detail: String| NfsError::Resolve {
            host: error::text(name),
            detail,
        };
        let addrs = self
            .dialer
            .lookup(name)
            .await
            .map_err(|e| failed(error::text(&e.to_string())))?;
        if addrs.is_empty() {
            return Err(failed("no addresses".into()));
        }
        self.dns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, (addrs.clone(), Instant::now()));
        Ok(addrs)
    }

    pub(crate) async fn connect(
        &self,
        host: &Host,
        port: u16,
        policy: PortPolicy,
    ) -> NfsResult<Connected> {
        self.connect_classified(host, port, policy)
            .await
            .map_err(Failure::into_error)
    }

    /// `Ok(false)` when the target refuses, is unreachable or does not answer in time (also as
    /// reported by the proxy); `Err` when DNS, local resources or the proxy fail.
    pub(crate) async fn port_open(&self, host: &Host, port: u16) -> NfsResult<bool> {
        use io::ErrorKind as K;
        match self
            .connect_classified(host, port, PortPolicy::Unprivileged)
            .await
        {
            Ok(_) => Ok(true),
            Err(Failure::Target(NfsError::Connect {
                kind:
                    K::ConnectionRefused
                    | K::HostUnreachable
                    | K::NetworkUnreachable
                    | K::TimedOut
                    | K::ConnectionReset,
                ..
            })) => Ok(false),
            Err(f) => Err(f.into_error()),
        }
    }

    pub(crate) async fn connect_classified(
        &self,
        host: &Host,
        port: u16,
        policy: PortPolicy,
    ) -> Result<Connected, Failure> {
        let limit = self.opts.connect_timeout;
        let progress = Progress(AtomicU8::new(Phase::Target as u8));
        let attempt = async {
            match &self.opts.proxy {
                Some(proxy) => self.via_proxy(proxy, host, port, &progress).await,
                None => self.direct(host, port, policy, &progress).await,
            }
        };
        let Ok(done) = tokio::time::timeout(limit, attempt).await else {
            let detail = format!("no answer within {limit:?}");
            return Err(match (progress.get(), &self.opts.proxy) {
                (Phase::Resolve, _) => Failure::Setup(NfsError::Resolve {
                    host: error::text(&host.to_string()),
                    detail,
                }),
                (
                    Phase::ProxyResolve,
                    Some(ProxyConfig {
                        host: ProxyHost::Name(name),
                        ..
                    }),
                ) => Failure::Setup(NfsError::Resolve {
                    host: error::text(name),
                    detail,
                }),
                (Phase::Proxy | Phase::ProxyResolve, Some(proxy)) => {
                    Failure::Setup(NfsError::Connect {
                        addr: format!("SOCKS proxy {proxy}"),
                        kind: io::ErrorKind::TimedOut,
                        detail,
                    })
                }
                _ => Failure::Target(NfsError::Connect {
                    addr: error::text(&host.with_port(port)),
                    kind: io::ErrorKind::TimedOut,
                    detail,
                }),
            });
        };
        done
    }

    /// A target name lookup; the target is next, on both paths.
    async fn resolve(&self, name: &str, progress: &Progress) -> Result<Vec<IpAddr>, Failure> {
        progress.set(Phase::Resolve);
        let addrs = self.lookup(name).await.map_err(Failure::Setup)?;
        progress.set(Phase::Target);
        Ok(addrs)
    }

    async fn direct(
        &self,
        host: &Host,
        port: u16,
        policy: PortPolicy,
        progress: &Progress,
    ) -> Result<Connected, Failure> {
        let ips = match host {
            Host::Ip(ip) => vec![*ip],
            Host::Name(name) => self.resolve(name, progress).await?,
        };
        let mut last = None;
        for ip in ips.into_iter().take(MAX_ADDRS) {
            let addr = SocketAddr::new(ip, port);
            match self.dial(addr, policy).await {
                Ok((stream, privileged)) => {
                    return Ok(Connected {
                        stream,
                        privileged: Some(privileged),
                    });
                }
                Err(e) if is_local(&e) => return Err(Failure::Setup(e)),
                Err(e) => last = Some(e),
            }
        }
        Err(Failure::Target(last.unwrap_or_else(|| {
            NfsError::Internal("no address was tried".into())
        })))
    }

    async fn via_proxy(
        &self,
        proxy: &ProxyConfig,
        host: &Host,
        port: u16,
        progress: &Progress,
    ) -> Result<Connected, Failure> {
        let proxy_addrs = match &proxy.host {
            ProxyHost::Ip(ip) => vec![*ip],
            ProxyHost::Name(name) => {
                progress.set(Phase::ProxyResolve);
                self.lookup(name).await.map_err(Failure::Setup)?
            }
        };
        progress.set(Phase::Proxy);
        let mut hop = None;
        let mut last = None;
        for ip in proxy_addrs.into_iter().take(MAX_ADDRS) {
            let addr = SocketAddr::new(ip, proxy.port);
            match self.dial(addr, PortPolicy::Unprivileged).await {
                Ok((stream, _)) => {
                    hop = Some((stream, addr));
                    break;
                }
                Err(e) if is_local(&e) => return Err(Failure::Setup(e)),
                Err(e) => last = Some(e),
            }
        }
        let Some((mut stream, proxy_addr)) = hop else {
            let e = match last {
                Some(NfsError::Connect { kind, detail, .. }) => NfsError::Connect {
                    addr: format!("SOCKS proxy {proxy}"),
                    kind,
                    detail,
                },
                other => other.unwrap_or_else(|| NfsError::Internal("no proxy address".into())),
            };
            return Err(Failure::Setup(e));
        };
        let label = proxy_addr.to_string();
        let classify = |f| match f {
            socks5::Failure::Proxy(e) => Failure::Setup(e),
            socks5::Failure::Target(e) => Failure::Target(e),
        };
        socks5::greet(&mut stream, &label).await.map_err(classify)?;
        let target = match host {
            Host::Ip(ip) => socks5::Target::Ip(*ip),
            Host::Name(name) if proxy.remote_dns => socks5::Target::Domain(name),
            Host::Name(name) => socks5::Target::Ip(self.resolve(name, progress).await?[0]),
        };
        progress.set(Phase::Target);
        socks5::request(&mut stream, &label, target, port)
            .await
            .map_err(classify)?;
        Ok(Connected {
            stream,
            privileged: None,
        })
    }

    fn socket(&self, addr: SocketAddr) -> NfsResult<TcpSocket> {
        let socket = self
            .dialer
            .socket(addr.is_ipv6())
            .map_err(|e| io_error(&addr.to_string(), &e))?;
        prepare(&socket);
        Ok(socket)
    }

    /// The stream and whether its source port is reserved.
    async fn dial(&self, addr: SocketAddr, policy: PortPolicy) -> NfsResult<(TcpStream, bool)> {
        let reserved = policy == PortPolicy::Configured
            && self.reserved
            && !self.priv_fallback.load(Ordering::Relaxed);
        if reserved {
            match self.dial_reserved(addr).await {
                Ok(stream) => return Ok((stream, true)),
                Err(Reserved::Failed(e)) => return Err(e),
                Err(Reserved::Refused(e)) => {
                    if self.opts.privileged_port == PrivilegedPort::Always {
                        return Err(NfsError::PrivilegedPort(error::text(&e.to_string())));
                    }
                    if !self.priv_fallback.swap(true, Ordering::Relaxed) {
                        tracing::info!(
                            error = %e,
                            "reserved source ports refused; continuing with ephemeral ports"
                        );
                    }
                }
            }
        }
        let socket = self.socket(addr)?;
        let stream = self
            .dialer
            .connect(socket, addr)
            .await
            .map_err(|e| io_error(&addr.to_string(), &e))?;
        Ok((stream, false))
    }

    /// Binds the unspecified address (macOS refuses a loopback-address bind below 1024 for
    /// non-root), starting at a random reserved port and walking the range once.
    async fn dial_reserved(&self, addr: SocketAddr) -> Result<TcpStream, Reserved> {
        let unspecified: IpAddr = if addr.is_ipv6() {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        let start = fastrand::u16(..RESERVED_SPAN);
        let mut busy = 0;
        for i in 0..RESERVED_SPAN {
            let port = RESERVED_LOW + (start + i) % RESERVED_SPAN;
            let socket = self.socket(addr).map_err(Reserved::Failed)?;
            match self
                .dialer
                .bind(&socket, SocketAddr::new(unspecified, port))
            {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    return Err(Reserved::Refused(e));
                }
                Err(e) => return Err(Reserved::Failed(io_error(&addr.to_string(), &e))),
            }
            match self.dialer.connect(socket, addr).await {
                Ok(stream) => return Ok(stream),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::AddrNotAvailable | io::ErrorKind::AddrInUse
                    ) && busy < MAX_ADDR_BUSY =>
                {
                    busy += 1;
                }
                Err(e) => return Err(Reserved::Failed(io_error(&addr.to_string(), &e))),
            }
        }
        Err(Reserved::Failed(NfsError::LocalResource(
            "no free reserved source port".into(),
        )))
    }
}

#[cfg(test)]
mod tests;
