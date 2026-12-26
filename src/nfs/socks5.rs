//! SOCKS5 CONNECT (RFC 1928), no authentication, with bounded reply parsing.

use std::io;
use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::error::{self, NfsError};

pub(crate) enum Target<'a> {
    Ip(IpAddr),
    Domain(&'a str),
}

#[derive(Debug)]
pub(crate) enum Failure {
    Proxy(NfsError),
    Target(NfsError),
}

fn proxy_error(proxy: &str, kind: io::ErrorKind, detail: impl Into<String>) -> Failure {
    Failure::Proxy(NfsError::Connect {
        addr: format!("SOCKS proxy {proxy}"),
        kind,
        detail: detail.into(),
    })
}

fn io_failure(proxy: &str, e: &io::Error) -> Failure {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        proxy_error(proxy, e.kind(), "proxy closed the connection")
    } else {
        proxy_error(proxy, e.kind(), error::text(&e.to_string()))
    }
}

fn reply_kind(rep: u8) -> (io::ErrorKind, &'static str) {
    use io::ErrorKind as K;
    match rep {
        1 => (K::Other, "general failure"),
        2 => (K::PermissionDenied, "connection not allowed by ruleset"),
        3 => (K::NetworkUnreachable, "network unreachable"),
        4 => (K::HostUnreachable, "host unreachable"),
        5 => (K::ConnectionRefused, "connection refused"),
        6 => (K::TimedOut, "TTL expired"),
        7 => (K::Other, "command not supported"),
        8 => (K::Other, "address type not supported"),
        _ => (K::Other, "unassigned reply code"),
    }
}

/// The method negotiation; every failure here is the proxy's.
pub(crate) async fn greet<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &str,
) -> Result<(), Failure> {
    let io = |e: io::Error| io_failure(proxy, &e);
    stream.write_all(&[5, 1, 0]).await.map_err(io)?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.map_err(io)?;
    match greeting {
        [5, 0] => {}
        [5, 0xff] => {
            return Err(proxy_error(
                proxy,
                io::ErrorKind::PermissionDenied,
                "proxy requires authentication, which is not supported",
            ));
        }
        _ => {
            return Err(proxy_error(
                proxy,
                io::ErrorKind::InvalidData,
                "not a SOCKS5 proxy (unexpected greeting reply)",
            ));
        }
    }
    Ok(())
}

/// CONNECT after `greet`. The proxy answers once it has reached (or failed to reach) the target.
pub(crate) async fn request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &str,
    target: Target<'_>,
    port: u16,
) -> Result<(), Failure> {
    let label = match &target {
        Target::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
        Target::Ip(ip) => format!("{ip}:{port}"),
        Target::Domain(name) => format!("{}:{port}", error::text(name)),
    };
    let io = |e: io::Error| io_failure(proxy, &e);

    let mut request = vec![5, 1, 0];
    match target {
        Target::Ip(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Target::Ip(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Target::Domain(name) => {
            let Ok(len) = u8::try_from(name.len()) else {
                return Err(Failure::Target(NfsError::invalid_argument(format!(
                    "host name of {} bytes is too long for SOCKS5",
                    name.len()
                ))));
            };
            request.push(3);
            request.push(len);
            request.extend_from_slice(name.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.map_err(io)?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(io)?;
    let [ver, rep, _, atyp] = head;
    if ver != 5 {
        return Err(proxy_error(
            proxy,
            io::ErrorKind::InvalidData,
            format!("SOCKS reply version {ver}"),
        ));
    }
    if rep != 0 {
        let (kind, why) = reply_kind(rep);
        return Err(Failure::Target(NfsError::Connect {
            addr: label,
            kind,
            detail: format!("SOCKS reply {rep} ({why})"),
        }));
    }
    let addr_len = match atyp {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(io)?;
            usize::from(len[0])
        }
        n => {
            return Err(proxy_error(
                proxy,
                io::ErrorKind::InvalidData,
                format!("SOCKS reply address type {n}"),
            ));
        }
    };
    let mut bound = [0u8; 255 + 2];
    stream
        .read_exact(&mut bound[..addr_len + 2])
        .await
        .map_err(io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    const V4: Target<'static> = Target::Ip(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));
    const HELLO: [u8; 3] = [5, 1, 0];

    struct Outcome {
        result: Result<(), Failure>,
        sent: Vec<u8>,
        unread: Vec<u8>,
    }

    /// Runs the handshake for port 2049 against a proxy that answers `answers`, then hangs up.
    async fn handshake(target: Target<'_>, answers: &[u8]) -> Outcome {
        let (mut client, mut proxy) = duplex(4096);
        proxy.write_all(answers).await.unwrap();
        proxy.shutdown().await.unwrap();
        let result = async {
            greet(&mut client, "p:1080").await?;
            request(&mut client, "p:1080", target, 2049).await
        }
        .await;
        let mut unread = Vec::new();
        client.read_to_end(&mut unread).await.unwrap();
        drop(client);
        let mut sent = Vec::new();
        proxy.read_to_end(&mut sent).await.unwrap();
        Outcome {
            result,
            sent,
            unread,
        }
    }

    /// Greeting and success reply for each bound-address form.
    fn accepted() -> [Vec<u8>; 3] {
        let answer = |addr: &[u8]| [&[5, 0, 5, 0, 0][..], addr, &[8, 1]].concat();
        [
            answer(&[1, 10, 0, 0, 1]),
            answer(&[&[4][..], &[0; 16]].concat()),
            answer(&[&[3, 255][..], &[b'a'; 255]].concat()),
        ]
    }

    #[tokio::test]
    async fn the_request_names_the_target_and_only_the_reply_is_consumed() {
        let v6 = Target::Ip("::1".parse().unwrap());
        let mut v6_addr = vec![4];
        v6_addr.extend([0; 15]);
        v6_addr.push(1);
        let targets = [
            (V4, vec![1, 10, 0, 0, 1]),
            (v6, v6_addr),
            (
                Target::Domain("nfs.lab"),
                [&[3, 7][..], b"nfs.lab"].concat(),
            ),
        ];
        for ((target, addr), mut answers) in targets.into_iter().zip(accepted()) {
            answers.extend(b"from the target");
            let got = handshake(target, &answers).await;
            got.result.unwrap();
            assert_eq!(
                got.sent,
                [&HELLO[..], &[5, 1, 0], &addr, &[8, 1]].concat(),
                "{addr:?}"
            );
            assert_eq!(got.unread, b"from the target", "{addr:?}");
        }
    }

    #[tokio::test]
    async fn a_refusal_is_blamed_on_the_target() {
        use io::ErrorKind as K;
        for (rep, want) in [
            (1, K::Other),
            (2, K::PermissionDenied),
            (3, K::NetworkUnreachable),
            (4, K::HostUnreachable),
            (5, K::ConnectionRefused),
            (6, K::TimedOut),
            (7, K::Other),
            (8, K::Other),
            (200, K::Other),
        ] {
            let got = handshake(V4, &[5, 0, 5, rep, 0, 1]).await;
            let Err(Failure::Target(NfsError::Connect { addr, kind, .. })) = got.result else {
                panic!("rep {rep}: {:?}", got.result);
            };
            assert_eq!((addr.as_str(), kind), ("10.0.0.1:2049", want), "rep {rep}");
        }
    }

    #[tokio::test]
    async fn a_malformed_or_truncated_answer_is_the_proxys_fault() {
        use io::ErrorKind as K;
        let mut rows = vec![
            (vec![5, 0xff], K::PermissionDenied),
            (vec![5, 2], K::InvalidData),
            (vec![4, 0], K::InvalidData),
            (b"HTTP/1.1 400".to_vec(), K::InvalidData),
            (vec![5, 0, 4, 0, 0, 1], K::InvalidData),
            (vec![5, 0, 5, 0, 0, 7], K::InvalidData),
        ];
        for full in accepted() {
            rows.extend((0..full.len()).map(|cut| (full[..cut].to_vec(), K::UnexpectedEof)));
        }
        for (answers, want) in rows {
            let got = handshake(V4, &answers).await;
            let Err(Failure::Proxy(NfsError::Connect { addr, kind, .. })) = got.result else {
                panic!("{answers:?}: {:?}", got.result);
            };
            assert_eq!(
                (addr.as_str(), kind),
                ("SOCKS proxy p:1080", want),
                "{answers:?}"
            );
        }
    }
}
