use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::*;
use crate::nfs::probe::scripted::{ProxyMode, TestDialer, socks_proxy};

const LOOPBACK: Host = Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
const REMOTE: Host = Host::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));

fn net(policy: PrivilegedPort, proxy: Option<&str>, dialer: &Arc<TestDialer>) -> Net {
    let opts = ConnectOptions {
        privileged_port: policy,
        proxy: proxy.map(|p| p.parse().unwrap()),
        ..ConnectOptions::default()
    };
    let reserved = policy != PrivilegedPort::Never;
    Net::with_dialer(
        Arc::new(opts),
        Arc::clone(dialer) as Arc<dyn Dialer>,
        reserved,
    )
}

async fn listener() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    (l, port)
}

async fn failure(n: &Net, host: &Host, port: u16, policy: PortPolicy) -> NfsError {
    match n.connect(host, port, policy).await {
        Ok(_) => panic!("connected to {host}"),
        Err(e) => e,
    }
}

fn os_error(errno: i32) -> Option<io::Error> {
    Some(io::Error::from_raw_os_error(errno))
}

#[test]
fn a_host_is_an_address_or_a_valid_name() {
    let ip = |s: &str| Host::Ip(s.parse().unwrap());
    let name = |s: &str| Host::Name(s.to_owned());
    let longest = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(61));
    for (text, want, dialled) in [
        ("10.0.0.1", ip("10.0.0.1"), "10.0.0.1:111"),
        ("::1", ip("::1"), "[::1]:111"),
        ("[fe80::1]", ip("fe80::1"), "[fe80::1]:111"),
        (
            "nfs-01.corp_lan",
            name("nfs-01.corp_lan"),
            "nfs-01.corp_lan:111",
        ),
        ("nfs.lab.", name("nfs.lab."), "nfs.lab.:111"),
        (&longest, name(&longest), &format!("{longest}:111")),
    ] {
        let host: Host = text.parse().unwrap();
        assert_eq!(host, want);
        assert_eq!(host.with_port(111), dialled);
    }
    for bad in [
        "",
        ".",
        "a b",
        "-x.lab",
        "x-.lab",
        "x..y",
        "[10.0.0.1]",
        "h:2049",
        "h\x1b",
        "caf\u{e9}",
        &"a".repeat(64),
        &format!("{longest}b"),
    ] {
        let e = bad.parse::<Host>().unwrap_err();
        assert!(matches!(e, NfsError::Rejected(_)), "{bad:?}: {e}");
    }
}

#[tokio::test]
async fn a_proxy_is_tried_at_each_address_and_never_from_a_reserved_port() {
    let (proxy, requests) = socks_proxy(ProxyMode::Reply(0)).await;
    let dead: IpAddr = [192, 0, 2, 9].into();
    let dialer = Arc::new(TestDialer {
        dns: [("proxy.lab".to_owned(), vec![dead, proxy.ip()])].into(),
        connect_error: Some(Box::new(move |peer| {
            (peer.ip() == dead).then(|| io::ErrorKind::ConnectionRefused.into())
        })),
        ..TestDialer::default()
    });
    let spec = format!("socks5h://proxy.lab:{}", proxy.port());
    let n = net(PrivilegedPort::Auto, Some(&spec), &dialer);
    let c = n
        .connect(&REMOTE, 2049, PortPolicy::Configured)
        .await
        .unwrap();
    assert_eq!(c.privileged, None);
    let seen = dialer.recorded();
    assert_eq!(seen.lookups, ["proxy.lab"]);
    assert_eq!(seen.connects, [SocketAddr::new(dead, proxy.port()), proxy]);
    assert!(seen.binds.is_empty());
    assert_eq!(*requests.lock().unwrap(), [[1, 192, 0, 2, 1, 8, 1]]);
}

fn timed_out(e: &NfsError) -> String {
    match e {
        NfsError::Resolve { host, .. } => format!("resolve {host}"),
        NfsError::Connect {
            addr,
            kind: io::ErrorKind::TimedOut,
            ..
        } => addr.clone(),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn the_connect_timeout_blames_whatever_stalled() {
    let name = Host::Name("slow.lab".into());
    // (stalls in DNS, else in connect; proxy; target; blamed; port_open is Ok(false))
    for (dns, proxy, host, blamed, closed) in [
        (true, None, &name, "resolve slow.lab", false),
        (false, None, &REMOTE, "192.0.2.1:111", true),
        (
            true,
            Some("proxy.lab:1"),
            &REMOTE,
            "resolve proxy.lab",
            false,
        ),
        (
            false,
            Some("10.0.0.2:1"),
            &REMOTE,
            "SOCKS proxy socks5h://10.0.0.2:1",
            false,
        ),
    ] {
        let dialer = Arc::new(TestDialer {
            stall_dns: dns,
            stall_connect: !dns,
            ..TestDialer::default()
        });
        let n = net(PrivilegedPort::Never, proxy, &dialer);
        let start = Instant::now();
        let e = failure(&n, host, 111, PortPolicy::Unprivileged).await;
        assert_eq!(timed_out(&e), blamed);
        assert_eq!(start.elapsed(), n.options().connect_timeout, "{blamed}");
        assert_eq!(
            n.port_open(host, 111).await.is_ok_and(|open| !open),
            closed,
            "{blamed}"
        );
    }
}

/// A proxy that never answers the greeting, or greets and never answers the request. The
/// channel reports each connection that reached that point.
async fn silent_proxy(greets: bool) -> (SocketAddr, mpsc::UnboundedReceiver<()>) {
    let (l, _) = listener().await;
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            s.read_exact(&mut [0; 3]).await.unwrap();
            if greets {
                s.write_all(&[5, 0]).await.unwrap();
                s.read_exact(&mut [0; 10]).await.unwrap();
            }
            held.push(s);
            tx.send(()).unwrap();
        }
    });
    (addr, rx)
}

/// Runs on the real clock until the proxy has gone silent, then lets a paused clock skip to
/// the timeout: a clock paused from the start could skip it during the handshake.
#[tokio::test]
async fn a_proxy_silent_before_the_greeting_is_at_fault_and_after_it_the_target() {
    for (greets, closed) in [(false, false), (true, true)] {
        let (proxy, mut silent) = silent_proxy(greets).await;
        let dialer = Arc::new(TestDialer::default());
        let n = Arc::new(net(
            PrivilegedPort::Never,
            Some(&proxy.to_string()),
            &dialer,
        ));
        let connect = tokio::spawn({
            let n = Arc::clone(&n);
            async move { failure(&n, &REMOTE, 111, PortPolicy::Unprivileged).await }
        });
        let port_open = tokio::spawn(async move { n.port_open(&REMOTE, 111).await });
        for _ in 0..2 {
            let wait = tokio::time::timeout(Duration::from_secs(30), silent.recv());
            wait.await.expect("the proxy was dialled").unwrap();
        }
        tokio::time::pause();
        let want = if greets {
            "192.0.2.1:111".to_owned()
        } else {
            format!("SOCKS proxy socks5h://{proxy}")
        };
        assert_eq!(timed_out(&connect.await.unwrap()), want);
        let port_open = port_open.await.unwrap();
        assert_eq!(port_open.is_ok_and(|open| !open), closed, "greets {greets}");
        tokio::time::resume();
    }
}

#[tokio::test(start_paused = true)]
async fn a_name_is_looked_up_once_in_five_minutes_and_at_most_8_addresses_are_tried() {
    let addrs: Vec<IpAddr> = (1..=10).map(|i| [192, 0, 2, i].into()).collect();
    let dialer = Arc::new(TestDialer {
        dns: [
            ("many.lab".to_owned(), addrs.clone()),
            ("none.lab".to_owned(), vec![]),
        ]
        .into(),
        connect_error: Some(Box::new(|_| Some(io::ErrorKind::ConnectionRefused.into()))),
        ..TestDialer::default()
    });
    let n = net(PrivilegedPort::Never, None, &dialer);
    let many = Host::Name("many.lab".into());
    let e = failure(&n, &many, 2049, PortPolicy::Unprivileged).await;
    assert!(
        matches!(&e, NfsError::Connect { addr, kind: io::ErrorKind::ConnectionRefused, .. } if addr == "192.0.2.8:2049"),
        "{e}"
    );
    let tried: Vec<IpAddr> = dialer
        .recorded()
        .connects
        .iter()
        .map(SocketAddr::ip)
        .collect();
    assert_eq!(tried, addrs[..8]);

    tokio::time::advance(DNS_TTL - Duration::from_secs(1)).await;
    assert_eq!(n.lookup("MANY.lab").await.unwrap(), addrs);
    assert_eq!(dialer.recorded().lookups, ["many.lab"], "still cached");
    tokio::time::advance(Duration::from_secs(1)).await;
    n.lookup("many.lab").await.unwrap();
    assert_eq!(dialer.recorded().lookups.len(), 2, "expired");

    for name in ["none.lab", "gone.lab"] {
        dialer.seen.lock().unwrap().lookups.clear();
        for _ in 0..2 {
            let e = n
                .port_open(&Host::Name(name.into()), 111)
                .await
                .unwrap_err();
            assert!(
                matches!(&e, NfsError::Resolve { host, .. } if host == name),
                "{e}"
            );
        }
        assert_eq!(dialer.recorded().lookups.len(), 2, "{name}: failure cached");
    }
}

#[tokio::test]
async fn running_out_of_descriptors_is_not_blamed_on_the_host() {
    for errno in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
        let dialer = Arc::new(TestDialer {
            socket_error: Some(errno),
            ..TestDialer::default()
        });
        for proxy in [None, Some("10.0.0.2:1080")] {
            let n = net(PrivilegedPort::Auto, proxy, &dialer);
            let e = failure(&n, &LOOPBACK, 2049, PortPolicy::Configured).await;
            assert!(
                e.is_local_resource() && !e.is_connectivity(),
                "{errno}: {e}"
            );
            let open = n.port_open(&LOOPBACK, 2049).await;
            assert!(
                matches!(open, Err(NfsError::LocalResource(_))),
                "{errno}: {open:?}"
            );
        }
    }
}

/// Without a zero linger, closed connections hold reserved ports in TIME_WAIT.
#[tokio::test]
async fn sockets_close_without_lingering_and_notice_a_dead_peer() {
    let (_l, port) = listener().await;
    let n = net(PrivilegedPort::Never, None, &Arc::default());
    let c = n
        .connect(&LOOPBACK, port, PortPolicy::Configured)
        .await
        .unwrap();
    let s = SockRef::from(&c.stream);
    assert_eq!(s.linger().unwrap(), Some(Duration::ZERO));
    assert!(s.keepalive().unwrap() && s.tcp_nodelay().unwrap());
    assert_eq!(s.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE);
}

/// macOS lets a non-root process bind a reserved port only on the wildcard address.
#[tokio::test]
async fn a_reserved_port_is_bound_on_the_wildcard_address_only_when_configured() {
    let (_l, port) = listener().await;
    let dialer = Arc::new(TestDialer::default());
    let n = net(PrivilegedPort::Auto, None, &dialer);
    for (policy, privileged) in [
        (PortPolicy::Unprivileged, false),
        (PortPolicy::Configured, true),
    ] {
        let c = n.connect(&LOOPBACK, port, policy).await.unwrap();
        assert_eq!(c.privileged, Some(privileged));
        assert_eq!(dialer.recorded().binds.len(), usize::from(privileged));
    }
    let local = dialer.recorded().binds[0];
    assert!(
        local.ip().is_unspecified() && (300..1024).contains(&local.port()),
        "{local}"
    );
}

#[tokio::test]
async fn refused_reserved_ports_are_given_up_for_good_unless_required() {
    let (_l, port) = listener().await;
    for errno in [libc::EACCES, libc::EPERM] {
        let dialer = Arc::new(TestDialer {
            bind_error: Some(Box::new(move |_| os_error(errno))),
            ..TestDialer::default()
        });
        let auto = net(PrivilegedPort::Auto, None, &dialer);
        for _ in 0..3 {
            let c = auto
                .connect(&LOOPBACK, port, PortPolicy::Configured)
                .await
                .unwrap();
            assert_eq!(c.privileged, Some(false));
        }
        assert_eq!(dialer.recorded().binds.len(), 1, "asked again");

        *dialer.seen.lock().unwrap() = Default::default();
        let always = net(PrivilegedPort::Always, None, &dialer);
        for _ in 0..2 {
            let e = failure(&always, &LOOPBACK, port, PortPolicy::Configured).await;
            assert!(matches!(e, NfsError::PrivilegedPort(_)), "{errno}: {e}");
        }
        assert!(dialer.recorded().connects.is_empty(), "connected anyway");
    }
}

#[tokio::test]
async fn busy_reserved_ports_are_skipped_within_bounds() {
    let ports = |dialer: &TestDialer| {
        let mut ports: Vec<u16> = dialer
            .recorded()
            .binds
            .iter()
            .map(SocketAddr::port)
            .collect();
        ports.sort_unstable();
        ports
    };
    let (_l, port) = listener().await;
    for policy in [PrivilegedPort::Auto, PrivilegedPort::Always] {
        let one_free = Arc::new(TestDialer {
            bind_error: Some(Box::new(|p| {
                (p != 700).then(|| os_error(libc::EADDRINUSE))?
            })),
            ..TestDialer::default()
        });
        let c = net(policy, None, &one_free)
            .connect(&LOOPBACK, port, PortPolicy::Configured)
            .await
            .unwrap();
        assert_eq!(c.privileged, Some(true), "{policy:?}");
        assert_eq!(one_free.recorded().binds.last().unwrap().port(), 700);

        let none_free = Arc::new(TestDialer {
            bind_error: Some(Box::new(|_| os_error(libc::EADDRINUSE))),
            ..TestDialer::default()
        });
        let n = net(policy, None, &none_free);
        let e = failure(&n, &LOOPBACK, port, PortPolicy::Configured).await;
        let want = NfsError::LocalResource("no free reserved source port".into());
        assert_eq!(e, want, "{policy:?}");
        assert_eq!(ports(&none_free), (300..=1023).collect::<Vec<_>>());
    }

    // A port still in use towards the same server shows up only at connect.
    let in_use = Arc::new(TestDialer {
        connect_error: Some(Box::new(|_| os_error(libc::EADDRNOTAVAIL))),
        ..TestDialer::default()
    });
    let n = net(PrivilegedPort::Auto, None, &in_use);
    let e = failure(&n, &LOOPBACK, port, PortPolicy::Configured).await;
    assert!(matches!(e, NfsError::LocalResource(_)), "{e}");
    let mut tried = ports(&in_use);
    tried.dedup();
    assert_eq!((tried.len(), in_use.recorded().connects.len()), (17, 17));
}
