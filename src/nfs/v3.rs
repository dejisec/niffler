mod codec;
mod ops;

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::Instant;

use self::ops::{Nfs3Ops, sys_credential};
use super::auth::AuthCreds;
use super::connector::NfsConnector;
use super::error::{NfsError, NfsResult};
use super::mount;
use super::net::{Failure, Host, Net, PortPolicy};
use super::ops::NfsOps;
use super::portmap::{self, PORTMAP_PORT, PROG_MOUNT, PROG_NFS};
use super::rpc::{Credential, RpcClient};
use super::types::{NfsFh, NfsVersion, unescape};

const CACHE_TTL: Duration = Duration::from_secs(600);
/// How long a missing portmapper or MOUNT registration is believed, so a restarted service
/// is found again soon without dialling port 111 on every connect.
const MISSING_TTL: Duration = Duration::from_secs(30);
const NFS_PORT: u16 = 2049;
/// A refusing portmapper is asked once more after this, in case it was only restarting.
const PORTMAP_RETRY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy)]
struct Ports {
    nfs: u16,
    mount: Option<u16>,
}

const fn is_refused(e: &NfsError) -> bool {
    matches!(
        e,
        NfsError::Connect {
            kind: io::ErrorKind::ConnectionRefused,
            ..
        }
    )
}

type Cache<K, V> = Mutex<HashMap<K, (V, Instant)>>;

fn cached<K: Eq + Hash, V: Clone>(cache: &Cache<K, V>, key: &K) -> Option<V> {
    let cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
    cache
        .get(key)
        .filter(|(_, expires)| Instant::now() < *expires)
        .map(|(v, _)| v.clone())
}

fn remember<K: Eq + Hash, V>(cache: &Cache<K, V>, key: K, value: V, ttl: Duration) {
    cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, (value, Instant::now() + ttl));
}

/// Port and root-handle caches belong to the connector, so a `derive`d factory starts cold.
pub(crate) struct Nfs3Connector {
    net: Arc<Net>,
    portmap_port: u16,
    ports: Cache<Host, Ports>,
    mounts: Cache<(Host, Vec<u8>), NfsFh>,
    limits_noted: Mutex<HashSet<Host>>,
}

impl Nfs3Connector {
    pub(crate) fn new(net: Arc<Net>) -> Self {
        Self {
            net,
            portmap_port: PORTMAP_PORT,
            ports: Mutex::default(),
            mounts: Mutex::default(),
            limits_noted: Mutex::default(),
        }
    }

    fn rpc<S: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        stream: S,
        cred: Credential,
    ) -> RpcClient<S> {
        let opts = self.net.options();
        RpcClient::new(stream, opts.rpc_timeout, opts.max_reply_bytes, cred)
    }

    /// One conversation with the portmapper; an odd GETPORT answer that leaves the connection
    /// usable means that program is not registered.
    async fn ask_ports(&self, host: &Host) -> Result<Ports, Failure> {
        let c = self
            .net
            .connect_classified(host, self.portmap_port, PortPolicy::Unprivileged)
            .await?;
        let mut rpc = self.rpc(c.stream, Credential::None);
        let nfs = portmap::registered(&mut rpc, PROG_NFS, 3)
            .await
            .map_err(Failure::Target)?;
        let mount = portmap::registered(&mut rpc, PROG_MOUNT, 3)
            .await
            .map_err(Failure::Target)?;
        Ok(Ports {
            nfs: nfs.unwrap_or(NFS_PORT),
            mount,
        })
    }

    /// The host's ports and whether they came from the cache. A portmapper that keeps refusing
    /// while NFS answers on 2049 means no MOUNT service; when both refuse, the host is down or
    /// restarting, and the error is one worth retrying.
    async fn ports(&self, host: &Host) -> NfsResult<(Ports, bool)> {
        if let Some(p) = cached(&self.ports, host) {
            return Ok((p, true));
        }
        let mut asked = self.ask_ports(host).await;
        if matches!(&asked, Err(Failure::Target(e)) if is_refused(e)) {
            tokio::time::sleep(PORTMAP_RETRY).await;
            asked = self.ask_ports(host).await;
        }
        let ports = match asked {
            Err(Failure::Target(e)) if is_refused(&e) => {
                self.net
                    .connect(host, NFS_PORT, PortPolicy::Unprivileged)
                    .await?;
                Ports {
                    nfs: NFS_PORT,
                    mount: None,
                }
            }
            asked => asked.map_err(Failure::into_error)?,
        };
        let ttl = if ports.mount.is_some() {
            CACHE_TTL
        } else {
            MISSING_TTL
        };
        remember(&self.ports, host.clone(), ports, ttl);
        Ok((ports, false))
    }

    /// Asks the portmapper about a cached MOUNT port that refuses. Only a different port
    /// replaces the entry: while a server restarts its portmapper refuses too, and that must
    /// not turn into "no MOUNT service".
    async fn mount_moved(&self, host: &Host, old: Ports) -> bool {
        match self.ask_ports(host).await {
            Ok(new) if new.mount.is_some() && new.mount != old.mount => {
                tracing::debug!(host = %host, "the MOUNT service moved to another port");
                remember(&self.ports, host.clone(), new, CACHE_TTL);
                true
            }
            _ => false,
        }
    }

    /// MNT then UMNT on one connection, which is then closed: the server keeps no idle MOUNT
    /// socket, and no mount record unless the call is cancelled between the two. A mount
    /// refused for its auth flavors was still recorded by the server, so it is unmounted too.
    async fn mount(
        &self,
        host: &Host,
        port: u16,
        path: &[u8],
        cred: &Credential,
    ) -> NfsResult<NfsFh> {
        let c = self.net.connect(host, port, PortPolicy::Configured).await?;
        let mut rpc = self.rpc(c.stream, cred.clone());
        let reply = mount::mnt(&mut rpc, path).await;
        if matches!(reply, Ok(_) | Err(NfsError::AuthRequired(_)))
            && let Err(e) = mount::umnt(&mut rpc, path).await
        {
            tracing::debug!(host = %host, error = %e, "UMNT failed");
        }
        let reply = reply?;
        remember(
            &self.mounts,
            (host.clone(), path.to_vec()),
            reply.fh.clone(),
            CACHE_TTL,
        );
        Ok(reply.fh)
    }

    async fn root(
        &self,
        host: &Host,
        ports: Ports,
        path: &[u8],
        cred: &Credential,
    ) -> NfsResult<NfsFh> {
        if let Some(fh) = cached(&self.mounts, &(host.clone(), path.to_vec())) {
            return Ok(fh);
        }
        let port = ports.mount.ok_or(NfsError::ProgramUnavailable {
            prog: PROG_MOUNT,
            vers: 3,
        })?;
        self.mount(host, port, path, cred).await
    }

    fn evict(&self, host: &Host, path: &[u8]) {
        self.mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(host.clone(), path.to_vec()));
    }

    fn note_limits<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        host: &Host,
        ops: &Nfs3Ops<S>,
    ) {
        let first = self
            .limits_noted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(host.clone());
        if first {
            let l = ops.io_limits();
            tracing::info!(
                host = %host,
                read = l.read_max,
                write = l.write_max,
                listing = l.dir_max,
                "server transfer sizes missing or out of range; using adjusted sizes"
            );
        }
    }

    async fn open(
        &self,
        host: &Host,
        path: &[u8],
        cred: &Credential,
    ) -> NfsResult<Nfs3Ops<TcpStream>> {
        let opts = self.net.options();
        let mut retried = false;
        let mut moved = false;
        loop {
            let (ports, from_cache) = self.ports(host).await?;
            let root = match self.root(host, ports, path, cred).await {
                Err(e) if from_cache && !moved && is_refused(&e) => {
                    if !self.mount_moved(host, ports).await {
                        return Err(e);
                    }
                    moved = true;
                    continue;
                }
                root => root?,
            };
            let c = self
                .net
                .connect(host, ports.nfs, PortPolicy::Configured)
                .await?;
            let mut ops = Nfs3Ops::new(
                self.rpc(c.stream, cred.clone()),
                root,
                opts.dir_limits(),
                c.privileged,
                opts.client_name.clone(),
                opts.max_reply_bytes,
            );
            match ops.init().await {
                Ok(adjusted) => {
                    if adjusted {
                        self.note_limits(host, &ops);
                    }
                    return Ok(ops);
                }
                Err(NfsError::StaleHandle) if !retried => {
                    tracing::debug!(host = %host, "cached root handle is stale; mounting again");
                    self.evict(host, path);
                    retried = true;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[async_trait::async_trait]
impl NfsConnector for Nfs3Connector {
    fn version(&self) -> NfsVersion {
        NfsVersion::V3
    }

    async fn connect(
        &self,
        host: &str,
        export: &str,
        creds: &AuthCreds,
    ) -> NfsResult<Box<dyn NfsOps>> {
        let host: Host = host.parse()?;
        let path = unescape(export)
            .map_err(|e| NfsError::invalid_argument(format!("export {export:?}: {e}")))?;
        let cred = sys_credential(&self.net.options().client_name, creds);
        Ok(Box::new(self.open(&host, &path, &cred).await?))
    }
}

#[cfg(test)]
mod tests;
