//! Peers no loopback test can stand in for: hosts that swallow packets, a network reachable
//! only through a proxy, and a server that checks source ports.

use std::io::ErrorKind;
use std::time::Duration;

use niffler::nfs::{
    AuthCreds, ConnectOptions, ConnectorFactory, NfsError, PrivilegedPort, ProxyConfig,
};
use niffler::testkit::lab::{self, Lab};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;

use crate::support::{HANG_GUARD, VERSIONS, factory, read_all};

#[tokio::test]
#[ignore = "lab"]
async fn a_host_that_never_answers_is_told_apart_from_one_that_is_not_there() {
    let lab = Lab::from_env();
    let connect = |e: &NfsError, want: ErrorKind| matches!(e, NfsError::Connect { kind, .. } if *kind == want);
    for &version in VERSIONS {
        let f = factory(version, PrivilegedPort::Never)
            .derive(|o| {
                // The kernel takes 3 s to find out that nobody has the unreachable address.
                o.connect_timeout = Duration::from_secs(8);
                o.rpc_timeout = Duration::from_secs(2);
            })
            .unwrap();
        for (what, host) in [
            ("blackhole", lab.blackhole),
            ("unreachable", lab.unreachable),
            ("tarpit", lab.tarpit),
        ] {
            let host = host.to_string();
            let creds = AuthCreds::root();
            let mounted = timeout(HANG_GUARD, f.connect(version, &host, lab::FIXTURES, &creds))
                .await
                .unwrap_or_else(|_| panic!("{what} over {version:?}: hung"));
            let e = mounted.err().expect("a mount from a dead peer");
            let expected = match what {
                "blackhole" => connect(&e, ErrorKind::TimedOut),
                "unreachable" => connect(&e, ErrorKind::HostUnreachable),
                _ => matches!(e, NfsError::Timeout { .. }),
            };
            assert!(expected, "{what} over {version:?}: {e:?}");
        }
    }
}

#[tokio::test]
#[ignore = "lab"]
async fn a_secure_export_opens_only_from_a_reserved_port() {
    let host = Lab::from_env().host.to_string();
    for &version in VERSIONS {
        for (port, opens) in [
            (PrivilegedPort::Never, false),
            (PrivilegedPort::Always, true),
        ] {
            let mounted = factory(version, port)
                .connect(version, &host, lab::SECURE, &AuthCreds::root())
                .await;
            match mounted {
                Ok(mut ops) => {
                    assert!(opens, "{version:?} from an ordinary port");
                    assert_eq!(ops.source_privileged(), Some(true));
                    let readme = read_all(ops.as_mut(), &[lab::FILE.as_bytes()]).await;
                    assert_eq!(readme, lab::LAB_FILE_CONTENT);
                }
                Err(e) => {
                    assert!(!opens, "{version:?} from a reserved port: {e:?}");
                    assert!(!e.is_connectivity(), "{version:?}: {e:?}");
                }
            }
        }
    }
}

#[tokio::test]
#[ignore = "lab"]
async fn a_host_behind_the_proxy_is_reached_by_address_and_by_name() {
    let lab = Lab::from_env();
    let (address, name) = (
        lab.proxy_only_host.to_string(),
        lab.proxy_only_hostname.as_str(),
    );
    let direct = timeout(
        Duration::from_secs(2),
        TcpStream::connect((lab.proxy_only_host, 2049)),
    );
    assert!(!matches!(direct.await, Ok(Ok(_))), "no proxy needed");
    assert!(lookup_host((name, 2049)).await.is_err(), "{name} resolves");

    for &version in VERSIONS {
        for (host, remote_dns) in [(address.as_str(), false), (name, true)] {
            let mut proxy: ProxyConfig = lab.proxy.parse().expect("lab proxy URL");
            proxy.remote_dns = remote_dns;
            let opts = ConnectOptions {
                privileged_port: PrivilegedPort::Auto,
                proxy: Some(proxy),
                ..ConnectOptions::default()
            };
            let f = ConnectorFactory::new(opts, Some(version)).expect("factory");
            let exports = f.probe().list_exports(host).await.unwrap();
            assert_eq!(exports.len(), lab.exports().len(), "{host}: {exports:?}");
            let mut ops = f
                .connect(version, host, lab::FIXTURES, &AuthCreds::root())
                .await
                .unwrap_or_else(|e| panic!("{host} over {version:?}: {e}"));
            assert_eq!(ops.source_privileged(), None);
            let readme = read_all(ops.as_mut(), &[lab::FILE.as_bytes()]).await;
            assert_eq!(readme, lab::LAB_FILE_CONTENT, "{host} over {version:?}");
        }
    }
}
