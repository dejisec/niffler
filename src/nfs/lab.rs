use std::sync::Arc;

use super::net::{Host, Net, PortPolicy};
use super::options::{ConnectOptions, PrivilegedPort};
use super::portmap::PROG_NFS;
use super::rpc::{Credential, RpcClient};
use crate::testkit::lab::Lab;

/// Reserved source ports held by connections in `TIME_WAIT`.
fn ports_waiting() -> usize {
    let table = std::fs::read_to_string("/proc/net/tcp").expect("the runner is Linux");
    table
        .lines()
        .skip(1)
        .filter(|line| {
            let mut fields = line.split_whitespace().skip(1);
            let (local, state) = (fields.next().unwrap(), fields.nth(1).unwrap());
            let port = local.split_once(':').unwrap().1;
            state == "06" && u16::from_str_radix(port, 16).unwrap() < 1024
        })
        .count()
}

/// There are 724 usable reserved ports.
#[tokio::test]
#[ignore = "lab"]
async fn a_closed_connection_gives_its_reserved_port_back_at_once() {
    let host = Host::Ip(Lab::from_env().host);
    let opts = Arc::new(ConnectOptions {
        privileged_port: PrivilegedPort::Always,
        ..ConnectOptions::default()
    });
    let net = Net::new(Arc::clone(&opts));
    let before = ports_waiting();
    for i in 0..900 {
        let c = net
            .connect(&host, 2049, PortPolicy::Configured)
            .await
            .unwrap_or_else(|e| panic!("connect {i}: {e}"));
        assert_eq!(c.privileged, Some(true), "connect {i}");
        let mut rpc = RpcClient::new(
            c.stream,
            opts.rpc_timeout,
            opts.max_reply_bytes,
            Credential::None,
        );
        rpc.call(PROG_NFS, 3, 0, &[], "NULL")
            .await
            .unwrap_or_else(|e| panic!("NULL {i}: {e}"));
    }
    let after = ports_waiting();
    assert!(after <= before, "{after} ports held, {before} before");
}

/// `lab/run.sh --valgrind` selects this module by name.
#[cfg(feature = "nfs4")]
mod v4 {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use crate::nfs::auth::AuthCreds;
    use crate::nfs::connector::NfsConnector;
    use crate::nfs::error::{NfsError, Rejection};
    use crate::nfs::net::Net;
    use crate::nfs::ops::NfsOps;
    use crate::nfs::options::{ConnectOptions, PrivilegedPort};
    use crate::nfs::v4::Nfs4Connector;
    use crate::testkit::lab::{self, Lab, Netem};

    const HANG_GUARD: Duration = Duration::from_secs(60);

    fn connector(change: impl FnOnce(&mut ConnectOptions)) -> Nfs4Connector {
        let mut opts = ConnectOptions {
            privileged_port: PrivilegedPort::Never,
            ..ConnectOptions::default()
        };
        change(&mut opts);
        Nfs4Connector::new(Arc::new(Net::new(Arc::new(opts))))
    }

    async fn mount(c: &Nfs4Connector, export: &str) -> Box<dyn NfsOps> {
        let host = Lab::from_env().host.to_string();
        c.connect(&host, export, &AuthCreds::root())
            .await
            .expect("mount")
    }

    async fn workers_gone(c: &Nfs4Connector) {
        let deadline = Instant::now() + HANG_GUARD;
        while c.live_workers() > 0 {
            assert!(Instant::now() < deadline, "{} left", c.live_workers());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Lists `HUGE/d`, about 6 MB of replies, which must fail and leave nothing behind.
    async fn listing_ends(c: &Nfs4Connector) -> NfsError {
        let mut ops = mount(c, lab::HUGE).await;
        let root = ops.root_handle().clone();
        let (d, _) = ops.lookup(&root, b"d").await.unwrap();
        let e = ops.read_dir(&d).await.unwrap_err();
        assert!(!ops.is_usable(), "{e:?}");
        tokio::time::timeout(HANG_GUARD, ops.into_closer())
            .await
            .expect("the closer resolves");
        workers_gone(c).await;
        e
    }

    #[tokio::test]
    #[ignore = "lab"]
    async fn a_session_closed_or_dropped_with_an_open_file_leaves_no_worker() {
        let c = connector(|_| {});
        for i in 0..20 {
            let mut ops = mount(&c, lab::FIXTURES).await;
            let root = ops.root_handle().clone();
            let (fh, _) = ops.lookup(&root, lab::BIG_BIN.as_bytes()).await.unwrap();
            let chunk = ops.read(&fh, 0, 65_536).await.unwrap();
            assert_eq!(chunk.data, lab::big_bin_bytes()[..65_536]);
            if i % 2 == 0 {
                tokio::time::timeout(HANG_GUARD, ops.into_closer())
                    .await
                    .expect("the closer resolves");
            } else {
                drop(ops);
            }
        }
        workers_gone(&c).await;
    }

    #[tokio::test]
    #[ignore = "lab"]
    async fn a_listing_over_its_budget_is_cut_mid_reply_and_the_next_session_works() {
        let c = connector(|o| o.max_dir_entries = 1000);
        let budget = 1024 * 1024;
        assert_eq!(
            listing_ends(&c).await,
            NfsError::Rejected(Rejection::ListingTooLarge(budget))
        );
        let mut ops = mount(&c, lab::HUGE).await;
        let root = ops.root_handle().clone();
        let listing = ops.read_dir(&root).await.expect("a small listing");
        assert!(listing.entries.iter().any(|e| e.name.as_bytes() == b"d"));
    }

    #[tokio::test]
    #[ignore = "lab"]
    async fn a_listing_that_runs_out_of_time_halfway_frees_its_session() {
        let _delay = Netem::delay(&Lab::from_env(), Duration::from_millis(100));
        let c = connector(|o| o.dir_timeout = Duration::from_secs(2));
        let e = listing_ends(&c).await;
        assert!(matches!(e, NfsError::Timeout { .. }), "{e:?}");
    }
}
