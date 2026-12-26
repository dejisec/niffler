use std::sync::Arc;

use tokio::net::TcpStream;

use super::connector::ServiceProbe;
use super::error::{NfsError, NfsResult};
use super::mount;
use super::net::{Host, Net, PortPolicy};
use super::portmap::{self, PORTMAP_PORT, PROG_MOUNT, Proto, RpcRegistry};
use super::rpc::{Credential, RpcClient};
use super::types::{NfsExport, RawExport, RpcServices, escape_bytes};

#[cfg(test)]
pub(crate) mod scripted;

/// Every probe connection is unprivileged and closed when the question is answered.
pub(crate) struct NetProbe {
    net: Arc<Net>,
    portmap_port: u16,
}

impl NetProbe {
    pub(crate) const fn new(net: Arc<Net>) -> Self {
        Self {
            net,
            portmap_port: PORTMAP_PORT,
        }
    }

    pub(crate) fn with_connect_limit(&self, limit: std::time::Duration) -> Self {
        Self {
            net: Arc::new(self.net.with_connect_limit(limit)),
            portmap_port: self.portmap_port,
        }
    }

    async fn connect(&self, host: &Host, port: u16) -> NfsResult<TcpStream> {
        let c = self
            .net
            .connect(host, port, PortPolicy::Unprivileged)
            .await?;
        Ok(c.stream)
    }

    fn client(&self, stream: TcpStream) -> RpcClient<TcpStream> {
        RpcClient::new(
            stream,
            self.net.options().rpc_timeout,
            self.net.options().max_reply_bytes,
            Credential::None,
        )
    }

    async fn rpc(&self, host: &Host, port: u16) -> NfsResult<RpcClient<TcpStream>> {
        Ok(self.client(self.connect(host, port).await?))
    }

    async fn exports_at(&self, host: &Host, mount_port: u16) -> NfsResult<Vec<RawExport>> {
        mount::export_list(&mut self.rpc(host, mount_port).await?).await
    }
}

#[async_trait::async_trait]
impl ServiceProbe for NetProbe {
    async fn port_open(&self, host: &str, port: u16) -> NfsResult<bool> {
        self.net.port_open(&host.parse()?, port).await
    }

    async fn rpc_services(&self, host: &str) -> NfsResult<RpcServices> {
        let host = host.parse()?;
        portmap::services(&mut self.rpc(&host, self.portmap_port).await?).await
    }

    async fn list_exports(&self, host: &str) -> NfsResult<Vec<NfsExport>> {
        let host = host.parse()?;
        let mount_port = {
            let mut pm = self.rpc(&host, self.portmap_port).await?;
            portmap::getport(&mut pm, PROG_MOUNT, 3, Proto::Tcp)
                .await?
                .ok_or(NfsError::ProgramUnavailable {
                    prog: PROG_MOUNT,
                    vers: 3,
                })?
        };
        Ok(self
            .exports_at(&host, mount_port)
            .await?
            .into_iter()
            .map(|e| NfsExport {
                path: escape_bytes(&e.dir).into_owned(),
                allowed_hosts: e
                    .groups
                    .iter()
                    .map(|g| escape_bytes(g).into_owned())
                    .collect(),
            })
            .collect())
    }

    async fn export_list(&self, host: &str, mount_port: u16) -> NfsResult<Vec<RawExport>> {
        self.exports_at(&host.parse()?, mount_port).await
    }

    async fn rpc_registry(&self, host: &str) -> NfsResult<RpcRegistry> {
        let host = host.parse()?;
        let stream = self.connect(&host, self.portmap_port).await?;
        let ipv6 = match &host {
            Host::Ip(ip) => ip.is_ipv6(),
            // Through a proxy the peer is the proxy, and the target's family is unknown.
            Host::Name(_) => {
                self.net.options().proxy.is_none() && stream.peer_addr().is_ok_and(|a| a.is_ipv6())
            }
        };
        portmap::registry(&mut self.client(stream), ipv6).await
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use super::scripted::{Exchange, ProxyMode, ScriptedPeer, TestDialer, reply, socks_proxy};
    use super::*;
    use crate::nfs::net::Dialer;
    use crate::nfs::options::ConnectOptions;
    use crate::nfs::portmap::{PROG_NFS, RegistrySource};
    use crate::nfs::xdr::Writer;

    /// A probe that would use reserved ports if it asked for them.
    fn probe(proxy: Option<String>, dialer: &Arc<TestDialer>, portmap_port: u16) -> NetProbe {
        let opts = ConnectOptions {
            proxy: proxy.map(|p| p.parse().unwrap()),
            ..ConnectOptions::default()
        };
        let dialer = Arc::clone(dialer) as Arc<dyn Dialer>;
        NetProbe {
            net: Arc::new(Net::with_dialer(Arc::new(opts), dialer, true)),
            portmap_port,
        }
    }

    fn port(port: u16) -> [Exchange; 2] {
        let body = u32::from(port).to_be_bytes();
        [Exchange::Expect, Exchange::Reply(reply::success(&body))]
    }

    fn dump() -> [Exchange; 2] {
        let mut w = Writer::new();
        for (prog, port) in [(PROG_MOUNT, 20_048), (PROG_NFS, 2049)] {
            w.u32(1).u32(prog).u32(3).u32(6).u32(port);
        }
        w.u32(0);
        let body = reply::success(&w.into_bytes());
        [Exchange::Expect, Exchange::Reply(body)]
    }

    async fn unused_port() -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn a_port_is_closed_only_when_the_target_says_so() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        let closed = unused_port().await;
        let dialer = Arc::new(TestDialer::default());
        let direct = probe(None, &dialer, 0);
        assert_eq!(direct.port_open("127.0.0.1", open).await, Ok(true));
        assert_eq!(direct.port_open("127.0.0.1", closed).await, Ok(false));
        let bad = direct.port_open("bad host", 1).await;
        assert!(matches!(bad, Err(NfsError::Rejected(_))), "{bad:?}");

        for (rep, want) in [(0, true), (5, false), (4, false)] {
            let (proxy, _) = socks_proxy(ProxyMode::Reply(rep)).await;
            let via = probe(Some(proxy.to_string()), &dialer, 0);
            assert_eq!(via.port_open("10.0.0.1", 2049).await, Ok(want), "rep {rep}");
        }
        let gone = format!("127.0.0.1:{closed}");
        let e = probe(Some(gone), &dialer, 0)
            .port_open("10.0.0.1", 2049)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, NfsError::Connect { addr, kind: io::ErrorKind::ConnectionRefused, .. } if addr.starts_with("SOCKS proxy")),
            "{e}"
        );
        assert!(
            dialer.recorded().binds.is_empty(),
            "a reserved port was used"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_sweep_waits_for_a_silent_host_only_as_long_as_asked() {
        let dialer = Arc::new(TestDialer {
            stall_connect: true,
            ..TestDialer::default()
        });
        let limit = Duration::from_millis(100);
        let p = probe(None, &dialer, 111).with_connect_limit(limit);
        let start = tokio::time::Instant::now();
        assert_eq!(p.port_open("192.0.2.1", 2049).await, Ok(false));
        assert_eq!(start.elapsed(), limit);
        let e = p.rpc_registry("192.0.2.1").await.unwrap_err();
        assert!(e.is_connectivity(), "{e}");
        assert_eq!(start.elapsed(), 2 * limit);
    }

    #[tokio::test]
    async fn each_question_takes_one_unprivileged_anonymous_connection() {
        let services = [port(2049), port(2049), port(20_048)];
        let scripts = vec![
            services.into_iter().flatten().collect(),
            dump().into_iter().collect(),
        ];
        let (addr, peer) = ScriptedPeer::listen(scripts).await;
        let dialer = Arc::new(TestDialer::default());
        let p = probe(None, &dialer, addr.port());
        let services = p.rpc_services("127.0.0.1").await.unwrap();
        assert_eq!(services.nfs_versions, [3, 4]);
        let registry = p.rpc_registry("127.0.0.1").await.unwrap();
        assert_eq!(registry.source, RegistrySource::Dump);
        let calls = peer.await.unwrap();
        assert_eq!(calls.iter().map(Vec::len).collect::<Vec<_>>(), [3, 1]);
        assert!(calls.iter().flatten().all(|c| c.cred_flavor == 0));
        let seen = dialer.recorded();
        assert_eq!(seen.connects, [addr, addr]);
        assert!(seen.binds.is_empty(), "a reserved port was used");
    }

    #[tokio::test]
    async fn an_ipv6_target_is_asked_by_getport_too() {
        let script = || {
            [dump(), port(20_048), port(2049), port(2049)]
                .into_iter()
                .flatten()
                .collect()
        };
        let (addr, _peer) = ScriptedPeer::listen_on("[::1]:0", vec![script(), script()]).await;
        let dialer = Arc::new(TestDialer {
            dns: [("pm.test".to_owned(), vec![addr.ip()])].into(),
            ..TestDialer::default()
        });
        let p = probe(None, &dialer, addr.port());
        for host in ["::1", "pm.test"] {
            let reg = p.rpc_registry(host).await.unwrap();
            assert_eq!(reg.source, RegistrySource::DumpPlusGetPort, "{host}");
            assert!(reg.nfs_v4(), "{host}");
        }
    }

    #[tokio::test]
    async fn exports_are_found_through_the_portmapper_and_shown_escaped() {
        let body = reply::exports(&[(b"/srv/\xff", &[b"10.0.0.0/24", b"g\x1b[31m"])]);
        let answer = || vec![Exchange::Expect, Exchange::Reply(reply::success(&body))];
        let (mountd, _peer) = ScriptedPeer::listen(vec![answer(), answer()]).await;
        let (portmap, _pm) = ScriptedPeer::listen(vec![
            port(mountd.port()).into_iter().collect(),
            port(0).into_iter().collect(),
        ])
        .await;
        let p = probe(None, &Arc::new(TestDialer::default()), portmap.port());
        assert_eq!(
            p.list_exports("127.0.0.1").await.unwrap(),
            [NfsExport {
                path: "/srv/\\xff".into(),
                allowed_hosts: vec!["10.0.0.0/24".into(), "g\\x1b[31m".into()],
            }]
        );
        let raw = p.export_list("127.0.0.1", mountd.port()).await.unwrap();
        assert_eq!(raw[0].dir, b"/srv/\xff");
        assert_eq!(
            p.list_exports("127.0.0.1").await,
            Err(NfsError::ProgramUnavailable {
                prog: PROG_MOUNT,
                vers: 3
            })
        );
    }
}
