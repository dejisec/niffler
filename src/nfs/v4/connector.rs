//! Opens NFSv4 sessions: dial the server through a relay, start a worker, mount with the
//! minor-version ladder.

use std::ffi::CString;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use super::ops::Nfs4Ops;
use super::relay::{self, listing_budget};
use super::session::{self, CONNECT_RPCS, Params, Relayed};
use super::sys;
use super::worker::{GLOBAL_SLOTS, Kill, Worker, c_budget};
use crate::nfs::auth::AuthCreds;
use crate::nfs::connector::NfsConnector;
use crate::nfs::error::{NfsError, NfsResult};
use crate::nfs::net::{Host, Net};
use crate::nfs::ops::NfsOps;
use crate::nfs::types::{NfsVersion, unescape};

const GLOBAL_LISTINGS: usize = 16;
const HOST_LISTINGS: usize = crate::nfs::V4_LISTING_PERMITS_PER_HOST;
const NFS_PORT: u16 = 2049;

/// Whole-directory listings hold libnfs's entire reply in memory, so few run at once.
pub(crate) struct ListingPermits {
    global: Arc<Semaphore>,
    per_host: DashMap<Host, Arc<Semaphore>>,
}

impl ListingPermits {
    fn new() -> Self {
        Self {
            global: Arc::new(Semaphore::new(GLOBAL_LISTINGS)),
            per_host: DashMap::new(),
        }
    }

    pub(crate) async fn acquire(
        &self,
        host: &Host,
        wait: Duration,
    ) -> NfsResult<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let per_host = Arc::clone(
            self.per_host
                .entry(host.clone())
                .or_insert_with(|| Arc::new(Semaphore::new(HOST_LISTINGS)))
                .value(),
        );
        let both = async {
            let h = per_host.acquire_owned().await;
            let g = Arc::clone(&self.global).acquire_owned().await;
            h.and_then(|h| g.map(|g| (h, g)))
        };
        match tokio::time::timeout(wait, both).await {
            Ok(Ok(permits)) => Ok(permits),
            Ok(Err(_)) => Err(NfsError::Internal("listing permits closed".into())),
            Err(_) => Err(NfsError::LocalResource("listing permits exhausted".into())),
        }
    }
}

/// Minor versions that worked are remembered per host, so the ladder runs once.
pub(crate) struct Nfs4Connector {
    net: Arc<Net>,
    minors: DashMap<Host, u8>,
    permits: Arc<ListingPermits>,
    live: Arc<AtomicUsize>,
}

impl Nfs4Connector {
    pub(crate) fn new(net: Arc<Net>) -> Self {
        Self {
            net,
            minors: DashMap::new(),
            permits: Arc::new(ListingPermits::new()),
            live: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[cfg(test)]
    pub(crate) fn live_workers(&self) -> usize {
        self.live.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[async_trait::async_trait]
impl NfsConnector for Nfs4Connector {
    fn version(&self) -> NfsVersion {
        NfsVersion::V4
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
        let export = session::c_path(&path)?;
        let opts = self.net.options();
        let invalid = |what| NfsError::invalid_argument(format!("{what} contains NUL"));
        let client_id = CString::new(format!("{}-{:016x}", opts.client_name, fastrand::u64(..)))
            .map_err(|_| invalid("client name"))?;
        let machine =
            CString::new(opts.client_name.as_str()).map_err(|_| invalid("client name"))?;
        let slot = GLOBAL_SLOTS.reserve(&self.live)?;
        let (peers, peers_rx) = mpsc::unbounded_channel();
        let (done, done_rx) = oneshot::channel();
        let relay = relay::start(
            Arc::clone(&self.net),
            host.clone(),
            NFS_PORT,
            peers_rx,
            done_rx,
        )
        .await?;
        let ctl = relay.ctl.clone();
        let params = Params {
            relay: Relayed {
                port: relay.port,
                ctl: relay.ctl.clone(),
                peers,
                done,
            },
            addr: host.to_string(),
            export,
            first_minor: self.minors.get(&host).map_or(0, |m| *m),
            rpc_timeout: opts.rpc_timeout,
            connect_timeout: opts.connect_timeout,
            client_id,
            verifier: fastrand::u64(..).to_ne_bytes(),
            machine,
            creds: creds.clone(),
            max_reply: opts.max_reply_bytes,
            listing_budget: listing_budget(opts.max_dir_entries),
        };
        let budget = opts.connect_timeout + c_budget(CONNECT_RPCS, opts.rpc_timeout);
        let kill: Kill = Box::new(move || ctl.kill());
        let (worker, info) = Worker::spawn(
            slot,
            sys::now_ms,
            opts.rpc_timeout,
            budget,
            kill,
            move |dl| session::connect(params, dl),
        )
        .await?;
        self.minors.insert(host.clone(), info.minor);
        tracing::debug!(host = %host, minor = info.minor, read = info.read_max, "NFSv4 session up");
        Ok(Box::new(Nfs4Ops::new(
            worker,
            &info,
            opts.dir_limits(),
            host,
            Arc::clone(&self.permits),
            relay.ctl,
            relay.closed,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn listings_are_limited_per_host_and_overall() {
        let permits = ListingPermits::new();
        let host = |i: usize| Host::Ip([192, 0, 2, i as u8].into());
        let wait = Duration::from_secs(5);
        let mut held = Vec::new();
        for i in 0..GLOBAL_LISTINGS {
            let permit = permits.acquire(&host(i / HOST_LISTINGS), wait).await;
            held.push(permit.unwrap());
            if held.len() == HOST_LISTINGS {
                let full = NfsError::LocalResource("listing permits exhausted".into());
                assert_eq!(permits.acquire(&host(0), wait).await.err(), Some(full));
            }
        }
        assert!(permits.acquire(&host(99), wait).await.is_err());
        held.pop();
        assert!(permits.acquire(&host(99), wait).await.is_ok());
    }
}
