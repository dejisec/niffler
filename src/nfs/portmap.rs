//! Portmapper v2 (RFC 1833) GETPORT and DUMP with bounded decoding.

use tokio::io::{AsyncRead, AsyncWrite};

use super::error::{NfsError, NfsResult};
use super::rpc::RpcClient;
use super::types::RpcServices;
use super::xdr::{Reader, Writer};

pub const PROG_PORTMAP: u32 = 100_000;
pub const PROG_NFS: u32 = 100_003;
pub const PROG_MOUNT: u32 = 100_005;
pub const MAX_DUMP_ENTRIES: usize = 1024;
pub const PORTMAP_PORT: u16 = 111;
const PMAPPROC_GETPORT: u32 = 3;
const PMAPPROC_DUMP: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    Other(u32),
}

impl Proto {
    const fn number(self) -> u32 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Other(n) => n,
        }
    }

    const fn from_number(n: u32) -> Self {
        match n {
            6 => Self::Tcp,
            17 => Self::Udp,
            n => Self::Other(n),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcMapping {
    pub prog: u32,
    pub vers: u32,
    pub proto: Proto,
    pub port: u16,
}

/// `None` when the program is not registered (port 0).
pub(crate) async fn getport<S: AsyncRead + AsyncWrite + Unpin + Send>(
    rpc: &mut RpcClient<S>,
    prog: u32,
    vers: u32,
    proto: Proto,
) -> NfsResult<Option<u16>> {
    let mut args = Writer::new();
    args.u32(prog).u32(vers).u32(proto.number()).u32(0);
    let body = rpc
        .call(
            PROG_PORTMAP,
            2,
            PMAPPROC_GETPORT,
            &args.into_bytes(),
            "GETPORT",
        )
        .await?;
    let port = Reader::new(&body).u32()?;
    match port {
        0 => Ok(None),
        p => u16::try_from(p)
            .map(Some)
            .map_err(|_| NfsError::Protocol(format!("portmapper returned port {p}"))),
    }
}

/// Every registration, or `Protocol` past [`MAX_DUMP_ENTRIES`]. Ports over 65535 are dropped.
fn decode_dump(body: &[u8]) -> NfsResult<Vec<RpcMapping>> {
    let mut r = Reader::new(body);
    let mut out = Vec::new();
    let mut seen = 0usize;
    while r.bool()? {
        seen += 1;
        if seen > MAX_DUMP_ENTRIES {
            return Err(NfsError::Protocol(format!(
                "portmapper listed more than {MAX_DUMP_ENTRIES} registrations"
            )));
        }
        let (prog, vers, proto, port) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        if let Ok(port) = u16::try_from(port) {
            out.push(RpcMapping {
                prog,
                vers,
                proto: Proto::from_number(proto),
                port,
            });
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrySource {
    Dump,
    /// DUMP listed no NFS or MOUNT program, or the host is IPv6 (portmap v2 DUMP omits
    /// tcp6-only registrations), so GETPORT answers were merged in.
    DumpPlusGetPort,
    /// DUMP was refused. GETPORT answers for any registered version of a program, so the
    /// versions here are not exact.
    GetPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcRegistry {
    pub mappings: Vec<RpcMapping>,
    pub source: RegistrySource,
}

impl RpcRegistry {
    /// The versions and protocols are exactly what the portmapper has registered.
    #[must_use]
    pub fn precise(&self) -> bool {
        self.source == RegistrySource::Dump
    }

    #[must_use]
    pub fn port(&self, prog: u32, vers: u32, proto: Proto) -> Option<u16> {
        self.mappings
            .iter()
            .find(|m| m.prog == prog && m.vers == vers && m.proto == proto)
            .map(|m| m.port)
    }

    #[must_use]
    pub fn mount_v3_tcp(&self) -> Option<u16> {
        self.port(PROG_MOUNT, 3, Proto::Tcp)
    }

    /// MOUNT is registered, but on no TCP port.
    #[must_use]
    pub fn mount_udp_only(&self) -> bool {
        let mount = || self.mappings.iter().filter(|m| m.prog == PROG_MOUNT);
        mount().next().is_some() && mount().all(|m| m.proto != Proto::Tcp)
    }

    #[must_use]
    pub fn nfs_v3_tcp(&self) -> bool {
        self.port(PROG_NFS, 3, Proto::Tcp).is_some()
    }

    #[must_use]
    pub fn nfs_v4(&self) -> bool {
        self.mappings
            .iter()
            .any(|m| m.prog == PROG_NFS && m.vers == 4)
    }

    /// Any NFS or MOUNT registration.
    #[must_use]
    pub fn has_nfs(&self) -> bool {
        self.mappings
            .iter()
            .any(|m| m.prog == PROG_NFS || m.prog == PROG_MOUNT)
    }

    /// For example `nfs 3,4/tcp; mount 1,2,3/tcp,udp`.
    #[must_use]
    pub fn summary(&self) -> String {
        let parts: Vec<String> = [("nfs", PROG_NFS), ("mount", PROG_MOUNT)]
            .into_iter()
            .filter_map(|(name, prog)| {
                let of: Vec<&RpcMapping> =
                    self.mappings.iter().filter(|m| m.prog == prog).collect();
                if of.is_empty() {
                    return None;
                }
                let mut vers: Vec<u32> = of.iter().map(|m| m.vers).collect();
                vers.sort_unstable();
                vers.dedup();
                let mut protos: Vec<u32> = of.iter().map(|m| m.proto.number()).collect();
                protos.sort_unstable();
                protos.dedup();
                let vers: Vec<String> = vers.iter().map(u32::to_string).collect();
                let protos: Vec<String> = protos
                    .into_iter()
                    .map(|n| Proto::from_number(n).to_string())
                    .collect();
                Some(format!("{name} {}/{}", vers.join(","), protos.join(",")))
            })
            .collect();
        if parts.is_empty() {
            "no NFS or MOUNT registrations".into()
        } else {
            parts.join("; ")
        }
    }
}

impl std::fmt::Display for Proto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
            Self::Other(n) => write!(f, "proto {n}"),
        }
    }
}

/// The host's registrations on one connection: DUMP, with GETPORT answers when the server
/// refuses DUMP, lists no NFS program, or `ipv6` is set. Connection failures propagate.
pub(crate) async fn registry<S: AsyncRead + AsyncWrite + Unpin + Send>(
    rpc: &mut RpcClient<S>,
    ipv6: bool,
) -> NfsResult<RpcRegistry> {
    let mappings = match rpc.call(PROG_PORTMAP, 2, PMAPPROC_DUMP, &[], "DUMP").await {
        Ok(body) => decode_dump(&body)?,
        // Anything that leaves the connection usable is a status reply from the server.
        Err(e) if !rpc.is_poisoned() => {
            tracing::debug!(error = %e, "portmap DUMP refused; falling back to GETPORT");
            return Ok(RpcRegistry {
                mappings: getports(rpc).await?,
                source: RegistrySource::GetPort,
            });
        }
        Err(e) => return Err(e),
    };
    let mut reg = RpcRegistry {
        mappings,
        source: RegistrySource::Dump,
    };
    if reg.has_nfs() && !ipv6 {
        return Ok(reg);
    }
    for m in getports(rpc).await? {
        if !reg.mappings.contains(&m) {
            reg.mappings.push(m);
        }
    }
    reg.source = RegistrySource::DumpPlusGetPort;
    Ok(reg)
}

async fn getports<S: AsyncRead + AsyncWrite + Unpin + Send>(
    rpc: &mut RpcClient<S>,
) -> NfsResult<Vec<RpcMapping>> {
    let mut out = Vec::new();
    for (prog, vers) in [(PROG_MOUNT, 3), (PROG_NFS, 3), (PROG_NFS, 4)] {
        if let Some(port) = registered(rpc, prog, vers).await? {
            out.push(RpcMapping {
                prog,
                vers,
                proto: Proto::Tcp,
                port,
            });
        }
    }
    Ok(out)
}

/// A failed GETPORT that left the connection usable counts as not registered, so one odd
/// answer does not hide the other programs.
pub(crate) async fn registered<S: AsyncRead + AsyncWrite + Unpin + Send>(
    rpc: &mut RpcClient<S>,
    prog: u32,
    vers: u32,
) -> NfsResult<Option<u16>> {
    match getport(rpc, prog, vers, Proto::Tcp).await {
        Err(e) if !rpc.is_poisoned() => {
            tracing::debug!(prog, vers, error = %e, "GETPORT failed; treating as unregistered");
            Ok(None)
        }
        r => r,
    }
}

pub(crate) async fn services<S: AsyncRead + AsyncWrite + Unpin + Send>(
    rpc: &mut RpcClient<S>,
) -> NfsResult<RpcServices> {
    let nfs3 = registered(rpc, PROG_NFS, 3).await?;
    let nfs4 = registered(rpc, PROG_NFS, 4).await?;
    let mount_port = registered(rpc, PROG_MOUNT, 3).await?;
    let nfs_versions = [(3, nfs3), (4, nfs4)]
        .into_iter()
        .filter_map(|(v, p)| p.map(|_| v))
        .collect();
    Ok(RpcServices {
        portmap: true,
        nfs_versions,
        nfs_port: nfs3.or(nfs4),
        mount_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfs::probe::scripted::{Call, Exchange, ScriptedPeer, reply};

    const TCP: u32 = 6;
    const UDP: u32 = 17;

    fn dump(entries: &[(u32, u32, u32, u32)]) -> Vec<u8> {
        let mut w = Writer::new();
        for &(prog, vers, proto, port) in entries {
            w.u32(1).u32(prog).u32(vers).u32(proto).u32(port);
        }
        w.u32(0);
        w.into_bytes()
    }

    fn port(p: u32) -> Vec<u8> {
        reply::success(&p.to_be_bytes())
    }

    fn script(answers: impl IntoIterator<Item = Vec<u8>>) -> Vec<Exchange> {
        answers
            .into_iter()
            .flat_map(|a| [Exchange::Expect, Exchange::Reply(a)])
            .collect()
    }

    async fn registry_of(script: Vec<Exchange>, ipv6: bool) -> (NfsResult<RpcRegistry>, Vec<Call>) {
        let (mut rpc, peer) = ScriptedPeer::rpc(script);
        let got = registry(&mut rpc, ipv6).await;
        drop(rpc);
        (got, peer.await.unwrap())
    }

    fn tcp(prog: u32, vers: u32, port: u16) -> RpcMapping {
        RpcMapping {
            prog,
            vers,
            proto: Proto::Tcp,
            port,
        }
    }

    /// `(program, version, protocol)` of every GETPORT.
    fn asked(calls: &[Call]) -> Vec<(u32, u32, u32)> {
        calls
            .iter()
            .filter(|c| c.proc_ == PMAPPROC_GETPORT)
            .map(|c| {
                let mut r = Reader::new(&c.args);
                (r.u32().unwrap(), r.u32().unwrap(), r.u32().unwrap())
            })
            .collect()
    }

    #[tokio::test]
    async fn one_dump_answers_every_question_about_a_normal_server() {
        let body = dump(&[
            (PROG_PORTMAP, 2, UDP, 111),
            (PROG_MOUNT, 1, UDP, 20_048),
            (PROG_MOUNT, 3, TCP, 20_048),
            (PROG_NFS, 3, TCP, 2049),
            (PROG_NFS, 4, TCP, 2049),
            // An impossible port is left out.
            (100_227, 3, TCP, 70_000),
        ]);
        let (got, calls) = registry_of(script([reply::success(&body)]), false).await;
        let reg = got.unwrap();
        assert!(reg.precise());
        assert_eq!(reg.mappings.len(), 5);
        assert_eq!(reg.mount_v3_tcp(), Some(20_048));
        assert_eq!(reg.port(PROG_MOUNT, 1, Proto::Udp), Some(20_048));
        assert_eq!(reg.port(PROG_MOUNT, 1, Proto::Tcp), None);
        assert!(reg.nfs_v3_tcp() && reg.nfs_v4() && !reg.mount_udp_only());
        assert_eq!(reg.summary(), "nfs 3,4/tcp; mount 1,3/tcp,udp");
        assert_eq!(calls.len(), 1);
        assert_eq!(
            (calls[0].prog, calls[0].vers, calls[0].proc_),
            (PROG_PORTMAP, 2, PMAPPROC_DUMP)
        );
    }

    #[tokio::test]
    async fn a_refused_dump_falls_back_to_getport() {
        for (what, refusal) in [
            ("PROG_UNAVAIL", reply::accept(1, &[])),
            ("PROC_UNAVAIL", reply::accept(3, &[])),
            ("GARBAGE_ARGS", reply::accept(4, &[])),
            ("SYSTEM_ERR", reply::accept(5, &[])),
            ("AUTH_BADCRED", reply::auth_error(1)),
            ("AUTH_TOOWEAK", reply::auth_error(5)),
            ("RPC_MISMATCH", reply::rpc_mismatch()),
        ] {
            let answers = [refusal, port(20_048), port(2049), port(0)];
            let (got, calls) = registry_of(script(answers), false).await;
            assert_eq!(
                got,
                Ok(RpcRegistry {
                    mappings: vec![tcp(PROG_MOUNT, 3, 20_048), tcp(PROG_NFS, 3, 2049)],
                    source: RegistrySource::GetPort,
                }),
                "{what}"
            );
            assert_eq!(
                asked(&calls),
                [(PROG_MOUNT, 3, TCP), (PROG_NFS, 3, TCP), (PROG_NFS, 4, TCP)],
                "{what}"
            );
        }
    }

    /// Portmap v2 DUMP leaves out tcp6-only registrations.
    #[tokio::test]
    async fn a_dump_without_nfs_or_over_ipv6_is_completed_by_getport() {
        let knfsd = [(PROG_MOUNT, 3, TCP, 20_048), (PROG_NFS, 3, TCP, 2049)];
        for (ipv6, listed, ports, want) in [
            (
                false,
                &[(PROG_PORTMAP, 2, TCP, 111)][..],
                [0, 0, 2049],
                vec![tcp(PROG_PORTMAP, 2, 111), tcp(PROG_NFS, 4, 2049)],
            ),
            (
                true,
                &knfsd[..],
                [20_048, 2049, 2049],
                vec![
                    tcp(PROG_MOUNT, 3, 20_048),
                    tcp(PROG_NFS, 3, 2049),
                    tcp(PROG_NFS, 4, 2049),
                ],
            ),
        ] {
            let answers = std::iter::once(reply::success(&dump(listed))).chain(ports.map(port));
            let (got, _) = registry_of(script(answers), ipv6).await;
            let want = RpcRegistry {
                mappings: want,
                source: RegistrySource::DumpPlusGetPort,
            };
            assert!(!want.precise());
            assert_eq!(got, Ok(want), "ipv6 {ipv6}");
        }
    }

    #[tokio::test]
    async fn a_hostile_dump_is_an_error_and_not_a_refusal() {
        let entries = |n| dump(&vec![(PROG_NFS, 3, TCP, 2049); n]);
        assert_eq!(decode_dump(&entries(1024)).unwrap().len(), 1024);
        let cut = entries(2);
        for (what, answer, want) in [
            (
                "too many",
                Exchange::Reply(reply::success(&entries(1025))),
                "protocol error: portmapper listed more than 1024 registrations",
            ),
            (
                "cut entry",
                Exchange::Reply(reply::success(&cut[..cut.len() - 8])),
                "protocol error: XDR: truncated u32",
            ),
            (
                "no end mark",
                Exchange::Reply(reply::success(&cut[..cut.len() - 4])),
                "protocol error: XDR: truncated u32",
            ),
            (
                "lost connection",
                Exchange::Raw(vec![0, 0, 0, 0]),
                "connection lost: protocol desync: zero-length non-final fragment",
            ),
        ] {
            let steps = vec![Exchange::Expect, answer, Exchange::Expect];
            let (got, calls) = registry_of(steps, false).await;
            assert_eq!(got.unwrap_err().to_string(), want, "{what}");
            assert_eq!(calls.len(), 1, "{what}: asked again");
        }
    }

    #[test]
    fn mount_on_udp_only_is_recognized() {
        let reg = |mappings: &[(u32, u32, u32, u32)]| RpcRegistry {
            mappings: decode_dump(&dump(mappings)).unwrap(),
            source: RegistrySource::Dump,
        };
        let udp = reg(&[(PROG_MOUNT, 3, UDP, 635), (PROG_NFS, 3, 33, 2049)]);
        assert!(udp.mount_udp_only() && udp.has_nfs());
        assert!(udp.mount_v3_tcp().is_none() && !udp.nfs_v3_tcp());
        let none = reg(&[(PROG_PORTMAP, 2, TCP, 111)]);
        assert!(!none.mount_udp_only() && !none.has_nfs());
    }

    #[tokio::test]
    async fn versions_come_from_getport_and_one_odd_answer_hides_only_itself() {
        let found = |versions: &[u8], nfs, mount| {
            Ok(RpcServices {
                portmap: true,
                nfs_versions: versions.to_vec(),
                nfs_port: nfs,
                mount_port: mount,
            })
        };
        for (what, answers, want) in [
            (
                "both",
                [port(2049), port(2049), port(20_048)],
                found(&[3, 4], Some(2049), Some(20_048)),
            ),
            (
                "v4 only",
                [port(0), port(2050), port(0)],
                found(&[4], Some(2050), None),
            ),
            (
                "odd answers",
                [port(2049), reply::accept(3, &[]), port(70_000)],
                found(&[3], Some(2049), None),
            ),
            (
                "nothing",
                [port(0), port(0), port(0)],
                found(&[], None, None),
            ),
        ] {
            let (mut rpc, peer) = ScriptedPeer::rpc(script(answers));
            assert_eq!(services(&mut rpc).await, want, "{what}");
            drop(rpc);
            assert_eq!(
                asked(&peer.await.unwrap()),
                [(PROG_NFS, 3, TCP), (PROG_NFS, 4, TCP), (PROG_MOUNT, 3, TCP)],
                "{what}"
            );
        }

        let mut lost = script([port(2049)]);
        lost.extend([Exchange::Expect, Exchange::Close]);
        let (mut rpc, _peer) = ScriptedPeer::rpc(lost);
        assert_eq!(
            services(&mut rpc).await,
            Err(NfsError::ConnectionLost(
                "server closed the connection".into()
            ))
        );
    }
}
