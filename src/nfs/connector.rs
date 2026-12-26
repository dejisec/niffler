use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::nfs::auth::AuthCreds;
use crate::nfs::error::{NfsError, NfsResult};
use crate::nfs::net::{Host, Net, SystemDialer};
use crate::nfs::ops::NfsOps;
use crate::nfs::options::{ConnectOptions, NfsSetupError, PortCaps, PrivilegedPort, ProxyHost};
use crate::nfs::portmap::RpcRegistry;
use crate::nfs::probe::NetProbe;
use crate::nfs::types::{NfsExport, NfsVersion, RawExport, RpcServices};
use crate::nfs::v3::Nfs3Connector;
#[cfg(feature = "nfs4")]
use crate::nfs::v4::Nfs4Connector;

#[cfg(not(feature = "nfs4"))]
pub(crate) const V4_NOT_BUILT: &str = "built without the nfs4 feature";

/// The NFS backends this binary carries, for `--version`.
#[must_use]
pub fn backend_info() -> String {
    #[cfg(feature = "nfs4")]
    return crate::nfs::v4::describe();
    #[cfg(not(feature = "nfs4"))]
    return "nfs3: native; nfs4: disabled".to_owned();
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    Addrs(Vec<IpAddr>),
    /// The proxy resolves names (`socks5h`), so nothing is looked up locally.
    ByProxy,
}

type Rebuild = dyn Fn(ConnectOptions, Option<NfsVersion>) -> Result<ConnectorFactory, NfsSetupError>
    + Send
    + Sync;

/// Selects a connector per export, so one scan can use v3 and v4 concurrently. `forced`
/// (`--nfs-version`) pins every connection to one protocol.
#[derive(Clone)]
pub struct ConnectorFactory {
    v3: Arc<dyn NfsConnector>,
    v4: Arc<dyn NfsConnector>,
    probe: Arc<dyn ServiceProbe>,
    /// `probe` when it is the network one, so `probe_within` can lower its connect limit.
    net_probe: Option<Arc<NetProbe>>,
    forced: Option<NfsVersion>,
    opts: Arc<ConnectOptions>,
    net: Arc<Net>,
    ports: SourcePorts,
    v4_available: bool,
    rebuild: Option<Arc<Rebuild>>,
}

/// The source ports connections use and, when they are not reserved ones, why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourcePorts {
    Reserved,
    /// The proxy makes the connection to the server.
    Proxied,
    /// `--privileged-port never`.
    Declined,
    /// Root, but no reserved port can be bound (a restricted container, for example).
    Unbindable,
    NotRoot,
}

impl SourcePorts {
    fn new(opts: &ConnectOptions, reserved: bool, caps: Option<PortCaps>) -> Self {
        if reserved {
            Self::Reserved
        } else if opts.proxy.is_some() {
            Self::Proxied
        } else if opts.privileged_port == PrivilegedPort::Never {
            Self::Declined
        } else if caps.is_some_and(|c| c.root) {
            Self::Unbindable
        } else {
            Self::NotRoot
        }
    }

    /// What to do about exports that accept only reserved ports; `None` when those are used.
    #[must_use]
    pub const fn advice(self) -> Option<&'static str> {
        match self {
            Self::Reserved => None,
            Self::Proxied => {
                Some("run as root without --proxy, from a host that reaches the server")
            }
            Self::Declined => Some("run as root with --privileged-port auto"),
            Self::Unbindable => Some(
                "reserved ports cannot be bound here, so use a host or container that allows it",
            ),
            Self::NotRoot => Some("run as root"),
        }
    }
}

impl ConnectorFactory {
    /// Checks `opts` and resolves the source-port policy once; nothing is dialled or looked
    /// up until [`preflight`](Self::preflight) or the first connection.
    pub fn new(opts: ConnectOptions, forced: Option<NfsVersion>) -> Result<Self, NfsSetupError> {
        opts.check_values()?;
        let mut caps = None;
        let privileged = opts.privileged_port.resolve(opts.proxy.is_some(), || {
            let c = crate::sys::port_caps();
            caps = Some(c);
            c
        })?;
        let ports = SourcePorts::new(&opts, privileged, caps);
        match (ports, ports.advice()) {
            (SourcePorts::Unbindable | SourcePorts::NotRoot, Some(advice)) => tracing::info!(
                "using unprivileged source ports; exports with the `secure` option (the Linux \
                 default) refuse them: {advice}"
            ),
            _ => tracing::debug!(?ports, "source ports"),
        }
        let opts = Arc::new(opts);
        let net = Arc::new(Net::with_dialer(
            Arc::clone(&opts),
            Arc::new(SystemDialer),
            privileged,
        ));
        let mut f = Self::on_net(net, forced, ports);
        f.rebuild = Some(Arc::new(Self::new));
        Ok(f)
    }

    pub(crate) fn on_net(net: Arc<Net>, forced: Option<NfsVersion>, ports: SourcePorts) -> Self {
        let opts = Arc::new(net.options().clone());
        #[cfg(feature = "nfs4")]
        let (v4, v4_available): (Arc<dyn NfsConnector>, _) =
            (Arc::new(Nfs4Connector::new(Arc::clone(&net))), true);
        #[cfg(not(feature = "nfs4"))]
        let (v4, v4_available): (Arc<dyn NfsConnector>, _) = (
            Arc::new(UnavailableConnector {
                version: NfsVersion::V4,
                reason: V4_NOT_BUILT,
            }),
            false,
        );
        let net_probe = Arc::new(NetProbe::new(Arc::clone(&net)));
        Self {
            v3: Arc::new(Nfs3Connector::new(Arc::clone(&net))),
            v4,
            probe: Arc::clone(&net_probe) as Arc<dyn ServiceProbe>,
            net_probe: Some(net_probe),
            forced,
            opts,
            net,
            ports,
            v4_available,
            rebuild: None,
        }
    }

    #[must_use]
    pub fn from_parts(
        v3: Arc<dyn NfsConnector>,
        v4: Arc<dyn NfsConnector>,
        probe: Arc<dyn ServiceProbe>,
        forced: Option<NfsVersion>,
    ) -> Self {
        let opts = Arc::new(ConnectOptions::default());
        let net = Arc::new(Net::with_dialer(
            Arc::clone(&opts),
            Arc::new(SystemDialer),
            false,
        ));
        Self {
            v3,
            v4,
            probe,
            net_probe: None,
            forced,
            opts,
            net,
            ports: SourcePorts::NotRoot,
            v4_available: true,
            rebuild: None,
        }
    }

    /// Returns the same connector for every version and has no probe. For tests and
    /// single-protocol callers.
    #[must_use]
    pub fn uniform(connector: Arc<dyn NfsConnector>) -> Self {
        let probe = Arc::new(UnavailableProbe {
            reason: "this connector factory has no service probe",
        });
        Self::from_parts(Arc::clone(&connector), connector, probe, None)
    }

    /// Replaces the options this factory reports and the constructor `derive` uses.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_rebuild(mut self, opts: ConnectOptions, rebuild: Arc<Rebuild>) -> Self {
        self.opts = Arc::new(opts);
        self.rebuild = Some(rebuild);
        self
    }

    /// Resolves the proxy host once, so a typo fails at startup rather than per connection.
    pub async fn preflight(&self) -> Result<(), NfsSetupError> {
        let Some(proxy) = &self.opts.proxy else {
            return Ok(());
        };
        let ProxyHost::Name(name) = &proxy.host else {
            return Ok(());
        };
        let failed = |detail: String| NfsSetupError::ProxyResolve {
            spec: proxy.to_string(),
            source: std::io::Error::other(detail),
        };
        match tokio::time::timeout(self.opts.connect_timeout, self.net.lookup(name)).await {
            Err(_) => Err(failed(format!(
                "no answer within {:?}",
                self.opts.connect_timeout
            ))),
            Ok(Err(e)) => Err(failed(e.to_string())),
            Ok(Ok(_)) => Ok(()),
        }
    }

    /// The connector for `detected`, unless `--nfs-version` forces another.
    #[must_use]
    pub fn get(&self, detected: NfsVersion) -> Arc<dyn NfsConnector> {
        self.get_unforced(self.forced.unwrap_or(detected))
    }

    /// The connector for `version`, whatever `--nfs-version` forces.
    #[must_use]
    pub fn get_unforced(&self, version: NfsVersion) -> Arc<dyn NfsConnector> {
        match version {
            NfsVersion::V3 => Arc::clone(&self.v3),
            NfsVersion::V4 => Arc::clone(&self.v4),
        }
    }

    pub async fn connect(
        &self,
        detected: NfsVersion,
        host: &str,
        export: &str,
        creds: &AuthCreds,
    ) -> NfsResult<Box<dyn NfsOps>> {
        self.get(detected).connect(host, export, creds).await
    }

    /// Host-level questions, over the same connection options as the connectors.
    #[must_use]
    pub fn probe(&self) -> Arc<dyn ServiceProbe> {
        Arc::clone(&self.probe)
    }

    /// [`probe`](Self::probe) with every TCP connect given up after at most `limit`, so a
    /// host that drops SYNs costs a sweep `limit` rather than `nfs.connect_timeout_secs`.
    #[must_use]
    pub fn probe_within(&self, limit: Duration) -> Arc<dyn ServiceProbe> {
        match &self.net_probe {
            Some(p) => Arc::new(p.with_connect_limit(limit)),
            None => self.probe(),
        }
    }

    #[must_use]
    pub fn options(&self) -> &ConnectOptions {
        &self.opts
    }

    /// As resolved when the factory was built.
    #[must_use]
    pub const fn uses_privileged_port(&self) -> bool {
        matches!(self.ports, SourcePorts::Reserved)
    }

    #[must_use]
    pub const fn source_ports(&self) -> SourcePorts {
        self.ports
    }

    #[must_use]
    pub const fn v4_available(&self) -> bool {
        self.v4_available
    }

    pub async fn resolve(&self, host: &Host) -> NfsResult<Resolved> {
        match host {
            Host::Ip(ip) => Ok(Resolved::Addrs(vec![*ip])),
            Host::Name(_) if self.opts.proxy.as_ref().is_some_and(|p| p.remote_dns) => {
                Ok(Resolved::ByProxy)
            }
            Host::Name(name) => self.net.lookup(name).await.map(Resolved::Addrs),
        }
    }

    /// A factory with changed options and its own network state and caches. Factories from
    /// [`from_parts`](Self::from_parts) or [`uniform`](Self::uniform) hold connectors built
    /// elsewhere, so they fail with `NotRebuildable`.
    pub fn derive(&self, f: impl FnOnce(&mut ConnectOptions)) -> Result<Self, NfsSetupError> {
        let rebuild = self.rebuild.as_ref().ok_or(NfsSetupError::NotRebuildable)?;
        let mut opts = (*self.opts).clone();
        f(&mut opts);
        rebuild(opts, self.forced)
    }
}

/// Opens independent connections; UID cycling is a `connect` with other credentials.
#[async_trait::async_trait]
pub trait NfsConnector: Send + Sync {
    fn version(&self) -> NfsVersion;

    /// Mounts `export` (the `escape_bytes` form of the server path) on `host`.
    async fn connect(
        &self,
        host: &str,
        export: &str,
        creds: &AuthCreds,
    ) -> NfsResult<Box<dyn NfsOps>>;
}

/// Host-level RPC questions asked before anything is mounted.
#[async_trait::async_trait]
pub trait ServiceProbe: Send + Sync {
    async fn port_open(&self, host: &str, port: u16) -> NfsResult<bool>;
    /// Portmap GETPORT answers for NFS v3/v4 and MOUNT v3.
    async fn rpc_services(&self, host: &str) -> NfsResult<RpcServices>;
    /// The MOUNT export list with paths and groups in `escape_bytes` form.
    async fn list_exports(&self, host: &str) -> NfsResult<Vec<NfsExport>>;
    /// The MOUNT export list from a known MOUNT port, exactly as the server sent it.
    async fn export_list(&self, host: &str, mount_port: u16) -> NfsResult<Vec<RawExport>>;
    /// Every portmap registration, from one connection: DUMP, with GETPORT where DUMP falls
    /// short ([`RpcRegistry::source`]).
    async fn rpc_registry(&self, host: &str) -> NfsResult<RpcRegistry>;
}

pub(crate) struct UnavailableConnector {
    pub(crate) version: NfsVersion,
    pub(crate) reason: &'static str,
}

pub(crate) struct UnavailableProbe {
    pub(crate) reason: &'static str,
}

impl UnavailableProbe {
    fn refuse<T>(&self) -> NfsResult<T> {
        Err(NfsError::Unsupported(self.reason.to_owned()))
    }
}

#[async_trait::async_trait]
impl ServiceProbe for UnavailableProbe {
    async fn port_open(&self, _: &str, _: u16) -> NfsResult<bool> {
        self.refuse()
    }

    async fn rpc_services(&self, _: &str) -> NfsResult<RpcServices> {
        self.refuse()
    }

    async fn list_exports(&self, _: &str) -> NfsResult<Vec<NfsExport>> {
        self.refuse()
    }

    async fn export_list(&self, _: &str, _: u16) -> NfsResult<Vec<RawExport>> {
        self.refuse()
    }

    async fn rpc_registry(&self, _: &str) -> NfsResult<RpcRegistry> {
        self.refuse()
    }
}

#[async_trait::async_trait]
impl NfsConnector for UnavailableConnector {
    fn version(&self) -> NfsVersion {
        self.version
    }

    async fn connect(&self, _: &str, _: &str, _: &AuthCreds) -> NfsResult<Box<dyn NfsOps>> {
        Err(NfsError::Unsupported(self.reason.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfs::fake::FakeServer;
    use crate::nfs::net::Dialer;
    use crate::nfs::probe::scripted::{ProxyMode, TestDialer, socks_proxy};

    fn opts(proxy: Option<&str>) -> ConnectOptions {
        ConnectOptions {
            privileged_port: PrivilegedPort::Never,
            proxy: proxy.map(|p| p.parse().unwrap()),
            ..ConnectOptions::default()
        }
    }

    fn on_dialer(proxy: Option<&str>, dialer: TestDialer) -> (ConnectorFactory, Arc<TestDialer>) {
        let dialer = Arc::new(dialer);
        let dial = Arc::clone(&dialer) as Arc<dyn Dialer>;
        let net = Net::with_dialer(Arc::new(opts(proxy)), dial, false);
        (
            ConnectorFactory::on_net(Arc::new(net), None, SourcePorts::Declined),
            dialer,
        )
    }

    fn dns(name: &str, ip: [u8; 4]) -> TestDialer {
        TestDialer {
            dns: [(name.to_owned(), vec![ip.into()])].into(),
            ..TestDialer::default()
        }
    }

    #[test]
    fn the_advice_on_source_ports_fits_the_reason_they_are_ordinary() {
        use PrivilegedPort::{Auto, Never};
        const PROXY: Option<&str> = Some("10.9.9.9:1080");
        let caps = |root| {
            Some(PortCaps {
                root,
                linux: true,
                reserved_bindable: false,
            })
        };
        for (policy, proxy, reserved, caps, want) in [
            (Auto, None, true, caps(true), SourcePorts::Reserved),
            (Auto, PROXY, false, None, SourcePorts::Proxied),
            (Never, PROXY, false, None, SourcePorts::Proxied),
            (Never, None, false, None, SourcePorts::Declined),
            (Auto, None, false, caps(true), SourcePorts::Unbindable),
            (Auto, None, false, caps(false), SourcePorts::NotRoot),
        ] {
            let o = ConnectOptions {
                privileged_port: policy,
                ..opts(proxy)
            };
            let got = SourcePorts::new(&o, reserved, caps);
            assert_eq!(got, want, "{policy:?} {proxy:?} {caps:?}");
            assert_eq!(got.advice().is_none(), reserved, "{got:?}");
        }
    }

    #[tokio::test]
    async fn behind_a_proxy_nothing_is_resolved_or_dialled_directly() {
        const HOST: &str = "nfs.lab";
        let name = [&[3, 7][..], HOST.as_bytes()].concat();
        let addr = vec![1, 192, 0, 2, 7];
        for (scheme, looked_up, target) in [("socks5h", false, name), ("socks5", true, addr)] {
            let (proxy, requests) = socks_proxy(ProxyMode::Reply(5)).await;
            let spec = format!("{scheme}://{proxy}");
            let (f, dialer) = on_dialer(Some(&spec), dns(HOST, [192, 0, 2, 7]));
            let probe = f.probe();
            let root = AuthCreds::root();
            assert_eq!(probe.port_open(HOST, 2049).await, Ok(false));
            let limited = f.probe_within(Duration::from_secs(5));
            assert_eq!(limited.port_open(HOST, 2049).await, Ok(false));
            assert!(probe.rpc_services(HOST).await.is_err());
            assert!(probe.rpc_registry(HOST).await.is_err());
            assert!(probe.list_exports(HOST).await.is_err());
            assert!(probe.export_list(HOST, 635).await.is_err());
            assert!(f.connect(NfsVersion::V3, HOST, "/e", &root).await.is_err());
            assert!(f.connect(NfsVersion::V4, HOST, "/e", &root).await.is_err());

            let resolved = f.resolve(&HOST.parse().unwrap()).await.unwrap();
            let want = if looked_up {
                Resolved::Addrs(vec![[192, 0, 2, 7].into()])
            } else {
                Resolved::ByProxy
            };
            assert_eq!(resolved, want, "{scheme}");
            let addr = Host::Ip([10, 0, 0, 1].into());
            let itself = Resolved::Addrs(vec![[10, 0, 0, 1].into()]);
            assert_eq!(f.resolve(&addr).await, Ok(itself), "{scheme}");

            let seen = dialer.recorded();
            // NFSv3 asks a refusing portmapper twice, then tries port 2049.
            let dials = if f.v4_available() { 10 } else { 9 };
            assert_eq!(seen.connects, vec![proxy; dials], "{scheme}");
            assert_eq!(!seen.lookups.is_empty(), looked_up, "{scheme}");
            assert!(seen.lookups.iter().all(|n| n == HOST), "{:?}", seen.lookups);
            let requests = requests.lock().unwrap();
            assert_eq!(requests.len(), dials, "{scheme}");
            assert!(
                requests.iter().all(|r| r.starts_with(&target)),
                "{requests:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn preflight_finds_a_proxy_name_that_does_not_resolve() {
        const NAMED: Option<&str> = Some("socks5h://proxy.lab:1080");
        let silent = TestDialer {
            stall_dns: true,
            ..TestDialer::default()
        };
        for (what, proxy, dialer, ok, lookups) in [
            ("known", NAMED, dns("proxy.lab", [10, 9, 9, 9]), true, 1),
            ("unknown", NAMED, TestDialer::default(), false, 1),
            ("silent DNS", NAMED, silent, false, 1),
            (
                "address",
                Some("10.9.9.9:1080"),
                TestDialer::default(),
                true,
                0,
            ),
            ("no proxy", None, TestDialer::default(), true, 0),
        ] {
            let (f, dialer) = on_dialer(proxy, dialer);
            match f.preflight().await {
                Ok(()) => assert!(ok, "{what}"),
                Err(NfsSetupError::ProxyResolve { spec, .. }) => {
                    assert_eq!((ok, Some(spec.as_str())), (false, NAMED), "{what}");
                }
                Err(e) => panic!("{what}: {e}"),
            }
            assert_eq!(dialer.recorded().lookups.len(), lookups, "{what}");
        }
    }

    #[test]
    fn a_forced_version_wins_over_the_detected_one() {
        use NfsVersion::{V3, V4};
        let fake = FakeServer::new();
        for (forced, detected, want) in [
            (None, V3, V3),
            (None, V4, V4),
            (Some(V4), V3, V4),
            (Some(V3), V4, V3),
        ] {
            let f = ConnectorFactory::from_parts(
                fake.connector(V3),
                fake.connector(V4),
                fake.probe(),
                forced,
            );
            assert_eq!(f.get(detected).version(), want, "{forced:?} {detected:?}");
            assert_eq!(f.get_unforced(detected).version(), detected, "{forced:?}");
        }
    }

    #[test]
    fn a_derived_factory_has_changed_options_and_its_own_connections() {
        let forced = Some(NfsVersion::V3);
        let base = ConnectorFactory::new(opts(None), forced).unwrap();
        let derived = base.derive(|o| o.client_name = "other".into()).unwrap();
        assert_eq!(base.options(), &opts(None));
        assert_eq!(derived.options().client_name, "other");
        assert_eq!(derived.get(NfsVersion::V4).version(), NfsVersion::V3);
        assert!(!Arc::ptr_eq(&base.v3, &derived.v3), "shared caches");
        assert!(matches!(
            base.derive(|o| o.max_reply_bytes = 0),
            Err(NfsSetupError::OutOfRange { .. })
        ));
        let fixed = ConnectorFactory::uniform(FakeServer::new().connector(NfsVersion::V3));
        assert!(matches!(
            fixed.derive(|_| ()),
            Err(NfsSetupError::NotRebuildable)
        ));
    }
}
