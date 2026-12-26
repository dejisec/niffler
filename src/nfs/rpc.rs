//! ONC RPC v2 (RFC 5531) over TCP record marking, one call in flight per connection.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::auth::MAX_AUX_GIDS;
use super::error::{self, NfsError, NfsResult};
use super::xdr::{Reader, Writer};

const LAST_FRAGMENT: u32 = 0x8000_0000;
const MAX_AUTH_BYTES: usize = 400;
const MAX_MACHINE_NAME: usize = 255;
const AUTH_NONE: u32 = 0;
const AUTH_SYS: u32 = 1;
const AUTH_TOOWEAK: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Credential {
    None,
    Sys {
        machine: String,
        uid: u32,
        gid: u32,
        gids: Vec<u32>,
    },
}

pub(crate) struct RpcClient<S> {
    stream: S,
    xid: u32,
    stamp: u32,
    max_reply: u32,
    rpc_timeout: Duration,
    cred: Credential,
    poison: Option<NfsError>,
}

fn desync(why: impl std::fmt::Display) -> NfsError {
    NfsError::ConnectionLost(format!("protocol desync: {why}"))
}

fn io_lost(e: &std::io::Error) -> NfsError {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        NfsError::ConnectionLost("server closed the connection".into())
    } else {
        NfsError::ConnectionLost(error::text(&e.to_string()))
    }
}

fn auth_stat_name(stat: u32) -> String {
    match stat {
        1 => "AUTH_BADCRED".into(),
        2 => "AUTH_REJECTEDCRED".into(),
        3 => "AUTH_BADVERF".into(),
        4 => "AUTH_REJECTEDVERF".into(),
        5 => "AUTH_TOOWEAK".into(),
        6 => "AUTH_INVALIDRESP".into(),
        7 => "AUTH_FAILED".into(),
        n => format!("auth_stat {n}"),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> RpcClient<S> {
    pub(crate) fn new(stream: S, rpc_timeout: Duration, max_reply: u32, cred: Credential) -> Self {
        Self {
            stream,
            xid: fastrand::u32(..),
            stamp: fastrand::u32(..),
            max_reply,
            rpc_timeout,
            cred,
            poison: None,
        }
    }

    pub(crate) fn set_credential(&mut self, cred: Credential) {
        self.cred = cred;
    }

    pub(crate) const fn is_poisoned(&self) -> bool {
        self.poison.is_some()
    }

    /// The reply body after a successful accept, or the mapped RPC-level failure.
    pub(crate) async fn call(
        &mut self,
        prog: u32,
        vers: u32,
        proc_: u32,
        args: &[u8],
        op: &'static str,
    ) -> NfsResult<Vec<u8>> {
        if let Some(first) = &self.poison {
            return Err(NfsError::ConnectionLost(format!(
                "connection unusable after: {first}"
            )));
        }
        self.xid = self.xid.wrapping_add(1);
        let xid = self.xid;
        let request = self.encode_call(xid, prog, vers, proc_, args);
        // Stays set if this future is dropped mid-call, so the half-used stream is never reused.
        self.poison = Some(NfsError::ConnectionLost(format!("{op} was cancelled")));
        let timeout = self.rpc_timeout;
        let exchanged = tokio::time::timeout(timeout, self.exchange(&request)).await;
        let result = match exchanged {
            Err(_) => Err(NfsError::Timeout { op, after: timeout }),
            Ok(Err(e)) => Err(e),
            Ok(Ok(record)) => decode_reply(record, xid, prog, vers),
        };
        self.poison = match &result {
            Err(e) if e.poisons_connection() => Some(e.clone()),
            _ => None,
        };
        result
    }

    fn encode_call(&self, xid: u32, prog: u32, vers: u32, proc_: u32, args: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(0)
            .u32(xid)
            .u32(0)
            .u32(2)
            .u32(prog)
            .u32(vers)
            .u32(proc_);
        match &self.cred {
            Credential::None => {
                w.u32(AUTH_NONE).opaque(&[]);
            }
            Credential::Sys {
                machine,
                uid,
                gid,
                gids,
            } => {
                let name = &machine.as_bytes()[..machine.len().min(MAX_MACHINE_NAME)];
                let gids = &gids[..gids.len().min(MAX_AUX_GIDS)];
                let mut body = Writer::new();
                body.u32(self.stamp).opaque(name).u32(*uid).u32(*gid);
                body.u32(u32::try_from(gids.len()).unwrap_or(0));
                for g in gids {
                    body.u32(*g);
                }
                w.u32(AUTH_SYS).opaque(&body.into_bytes());
            }
        }
        w.u32(AUTH_NONE).opaque(&[]);
        let mut buf = w.into_bytes();
        buf.extend_from_slice(args);
        let len = u32::try_from(buf.len() - 4).unwrap_or(u32::MAX >> 1);
        buf[..4].copy_from_slice(&(LAST_FRAGMENT | len).to_be_bytes());
        buf
    }

    async fn exchange(&mut self, request: &[u8]) -> NfsResult<Vec<u8>> {
        self.stream
            .write_all(request)
            .await
            .map_err(|e| io_lost(&e))?;
        self.stream.flush().await.map_err(|e| io_lost(&e))?;
        self.read_record().await
    }

    /// Reassembles fragments until the last one. Header bytes count toward `max_reply`, so a
    /// stream of tiny fragments cannot run unbounded.
    async fn read_record(&mut self) -> NfsResult<Vec<u8>> {
        let max = self.max_reply as usize;
        let mut record = Vec::new();
        let mut consumed = 0usize;
        loop {
            let mut hdr = [0u8; 4];
            self.stream
                .read_exact(&mut hdr)
                .await
                .map_err(|e| io_lost(&e))?;
            let hdr = u32::from_be_bytes(hdr);
            let last = hdr & LAST_FRAGMENT != 0;
            let len = (hdr & !LAST_FRAGMENT) as usize;
            consumed += 4 + len;
            if consumed > max {
                return Err(desync(format!("reply record exceeds {max} bytes")));
            }
            if len == 0 && !last {
                return Err(desync("zero-length non-final fragment"));
            }
            let start = record.len();
            record.resize(start + len, 0);
            self.stream
                .read_exact(&mut record[start..])
                .await
                .map_err(|e| io_lost(&e))?;
            if last {
                return Ok(record);
            }
        }
    }
}

/// Header problems mean the stream is out of step and poison; status replies do not.
fn decode_reply(mut record: Vec<u8>, xid: u32, prog: u32, vers: u32) -> NfsResult<Vec<u8>> {
    let mut r = Reader::new(&record);
    let hdr = |e: NfsError| desync(format!("bad reply header ({e})"));
    let got = r.u32().map_err(hdr)?;
    if got != xid {
        return Err(desync(format!("reply xid {got:#x}, expected {xid:#x}")));
    }
    let msg_type = r.u32().map_err(hdr)?;
    if msg_type != 1 {
        return Err(desync(format!("message type {msg_type} is not a reply")));
    }
    match r.u32().map_err(hdr)? {
        0 => {
            r.u32().map_err(hdr)?;
            r.opaque(MAX_AUTH_BYTES)
                .map_err(|_| desync("reply verifier over 400 bytes or truncated"))?;
            match r.u32().map_err(hdr)? {
                0 => {
                    let body = r.position();
                    record.drain(..body);
                    Ok(record)
                }
                1 | 2 => Err(NfsError::ProgramUnavailable { prog, vers }),
                3 => Err(NfsError::Unsupported(format!(
                    "procedure unavailable in program {prog} v{vers}"
                ))),
                4 => Err(NfsError::Protocol("server rejected the arguments".into())),
                5 => Err(NfsError::Transient("server system error".into())),
                n => Err(desync(format!("accept status {n}"))),
            }
        }
        1 => match r.u32().map_err(hdr)? {
            0 => Err(NfsError::ProgramUnavailable { prog, vers }),
            1 => match r.u32().map_err(hdr)? {
                AUTH_TOOWEAK => Err(NfsError::AuthRequired(Vec::new())),
                stat => Err(NfsError::MountRefused(format!(
                    "RPC authentication rejected: {}",
                    auth_stat_name(stat)
                ))),
            },
            n => Err(desync(format!("reject status {n}"))),
        },
        n => Err(desync(format!("reply status {n}"))),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::DuplexStream;

    use super::*;
    use crate::nfs::probe::scripted::{Exchange, ScriptedPeer, reply};

    const PROG: u32 = 100_005;
    const VERS: u32 = 3;
    const SEC: Duration = Duration::from_secs(1);

    async fn export(c: &mut RpcClient<DuplexStream>) -> NfsResult<Vec<u8>> {
        c.call(PROG, VERS, 5, &[], "EXPORT").await
    }

    /// The first answer comes too late; reading it as the second call's would corrupt a scan.
    #[tokio::test(start_paused = true)]
    async fn a_timed_out_connection_is_never_reused() {
        let (mut c, peer) = ScriptedPeer::rpc(vec![
            Exchange::Expect,
            Exchange::Pause(2 * SEC),
            Exchange::Reply(reply::success(b"late")),
            Exchange::Expect,
        ]);
        c.rpc_timeout = SEC;
        let start = tokio::time::Instant::now();
        let timed_out = NfsError::Timeout {
            op: "EXPORT",
            after: SEC,
        };
        assert_eq!(export(&mut c).await, Err(timed_out));
        assert_eq!(start.elapsed(), SEC);
        assert!(c.is_poisoned());

        tokio::time::sleep(5 * SEC).await;
        for _ in 0..2 {
            assert_eq!(
                export(&mut c).await,
                Err(NfsError::ConnectionLost(
                    "connection unusable after: EXPORT timed out after 1s".into()
                ))
            );
        }
        drop(c);
        assert_eq!(peer.await.unwrap().len(), 1, "a second call was sent");
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_whose_call_was_abandoned_is_never_reused() {
        let (mut c, peer) = ScriptedPeer::rpc(vec![
            Exchange::Expect,
            Exchange::Pause(2 * SEC),
            Exchange::Reply(reply::success(b"late")),
            Exchange::Expect,
        ]);
        let abandoned = tokio::time::timeout(SEC, export(&mut c)).await;
        assert!(abandoned.is_err());
        assert!(c.is_poisoned());

        tokio::time::sleep(3 * SEC).await;
        assert_eq!(
            export(&mut c).await,
            Err(NfsError::ConnectionLost(
                "connection unusable after: connection lost: EXPORT was cancelled".into()
            ))
        );
        drop(c);
        assert_eq!(peer.await.unwrap().len(), 1, "a second call was sent");
    }

    #[tokio::test]
    async fn a_reply_out_of_step_ends_the_connection() {
        fn words(words: &[u32]) -> Exchange {
            Exchange::Reply(words.iter().flat_map(|w| w.to_be_bytes()).collect())
        }
        fn raw(header: u32, data: &[u8]) -> Exchange {
            Exchange::Raw([&header.to_be_bytes()[..], data].concat())
        }
        const CUT: &str = "protocol desync: bad reply header (protocol error: XDR: truncated u32)";
        const VERIFIER: &str = "protocol desync: reply verifier over 400 bytes or truncated";
        const EOF: &str = "server closed the connection";
        let mut long_verifier = vec![1, 0, 1, 404];
        long_verifier.extend([0; 102]);
        let rows = [
            (
                "wrong xid",
                Exchange::ReplyWrongXid(reply::success(b"")),
                "protocol desync: reply xid ",
            ),
            (
                "a call",
                words(&[0, 2]),
                "protocol desync: message type 0 is not a reply",
            ),
            (
                "reply status",
                words(&[1, 2]),
                "protocol desync: reply status 2",
            ),
            (
                "accept status",
                words(&[1, 0, 0, 0, 6]),
                "protocol desync: accept status 6",
            ),
            (
                "reject status",
                words(&[1, 1, 2]),
                "protocol desync: reject status 2",
            ),
            ("long verifier", words(&long_verifier), VERIFIER),
            ("huge verifier", words(&[1, 0, 0, u32::MAX - 15]), VERIFIER),
            ("no message type", words(&[]), CUT),
            ("no reply status", words(&[1]), CUT),
            ("no verifier", words(&[1, 0]), CUT),
            ("no accept status", words(&[1, 0, 0, 0]), CUT),
            ("no reject status", words(&[1, 1]), CUT),
            ("no auth status", words(&[1, 1, 1]), CUT),
            ("empty record", raw(LAST_FRAGMENT, &[]), CUT),
            (
                "empty fragment",
                raw(0, &[]),
                "protocol desync: zero-length non-final fragment",
            ),
            (
                "huge record",
                raw(u32::MAX, &[]),
                "protocol desync: reply record exceeds ",
            ),
            ("cut record", raw(LAST_FRAGMENT | 100, &[0; 10]), EOF),
            ("cut header", Exchange::Raw(vec![0x80, 0]), EOF),
            ("no reply", Exchange::Raw(vec![]), EOF),
        ];
        for (what, answer, why) in rows {
            let mut script = vec![Exchange::Expect, answer];
            script.push(if why == EOF {
                Exchange::Close
            } else {
                Exchange::Expect
            });
            let (mut c, peer) = ScriptedPeer::rpc(script);
            let r = export(&mut c).await;
            assert!(
                matches!(&r, Err(NfsError::ConnectionLost(m)) if m.starts_with(why)),
                "{what}: {r:?}"
            );
            let again = export(&mut c).await;
            assert!(
                matches!(&again, Err(NfsError::ConnectionLost(m)) if m.starts_with("connection unusable after: ")),
                "{what}: {again:?}"
            );
            drop(c);
            assert_eq!(
                peer.await.unwrap().len(),
                1,
                "{what}: a second call was sent"
            );
        }
    }

    #[tokio::test]
    async fn fragments_are_reassembled_and_their_headers_count_toward_the_limit() {
        for (size, fragment) in [(300, 1), (300, 100), (300, 4096), (1024 * 1024, 4000)] {
            let body: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let reply = reply::success(&body);
            let record = reply.len() + 4;
            let on_wire = u32::try_from(record + 4 * record.div_ceil(fragment)).unwrap();
            for (limit, fits) in [(on_wire, true), (on_wire - 1, false)] {
                let (mut c, _peer) = ScriptedPeer::rpc(vec![
                    Exchange::Expect,
                    Exchange::Fragments(reply.clone(), fragment),
                ]);
                c.max_reply = limit;
                let want = if fits {
                    Ok(body.clone())
                } else {
                    Err(desync(format!("reply record exceeds {limit} bytes")))
                };
                assert!(export(&mut c).await == want, "{size}/{fragment} {fits}");
                assert_eq!(c.is_poisoned(), !fits, "{size}/{fragment}");
            }
        }
    }

    #[tokio::test]
    async fn a_refused_call_is_explained_and_leaves_the_connection_usable() {
        let unavailable = NfsError::ProgramUnavailable {
            prog: PROG,
            vers: VERS,
        };
        let refused =
            |why: &str| NfsError::MountRefused(format!("RPC authentication rejected: {why}"));
        for (what, answer, want) in [
            ("PROG_UNAVAIL", reply::accept(1, &[]), unavailable.clone()),
            (
                "PROG_MISMATCH",
                reply::accept(2, &[0, 0, 0, 1, 0, 0, 0, 1]),
                unavailable.clone(),
            ),
            (
                "PROC_UNAVAIL",
                reply::accept(3, &[]),
                NfsError::Unsupported("procedure unavailable in program 100005 v3".into()),
            ),
            (
                "GARBAGE_ARGS",
                reply::accept(4, &[]),
                NfsError::Protocol("server rejected the arguments".into()),
            ),
            (
                "SYSTEM_ERR",
                reply::accept(5, &[]),
                NfsError::Transient("server system error".into()),
            ),
            ("RPC_MISMATCH", reply::rpc_mismatch(), unavailable),
            (
                "AUTH_BADCRED",
                reply::auth_error(1),
                refused("AUTH_BADCRED"),
            ),
            (
                "AUTH_TOOWEAK",
                reply::auth_error(5),
                NfsError::AuthRequired(vec![]),
            ),
            (
                "unknown auth_stat",
                reply::auth_error(99),
                refused("auth_stat 99"),
            ),
        ] {
            let (mut c, _peer) = ScriptedPeer::rpc(vec![
                Exchange::Expect,
                Exchange::Reply(answer),
                Exchange::Expect,
                Exchange::Reply(reply::success(b"next")),
            ]);
            assert_eq!(export(&mut c).await, Err(want), "{what}");
            assert_eq!(export(&mut c).await, Ok(b"next".to_vec()), "{what}");
        }
    }

    #[tokio::test]
    async fn a_call_carries_the_current_credential_within_protocol_limits() {
        let answer = || Exchange::Reply(reply::success(b""));
        let (mut c, peer) =
            ScriptedPeer::rpc(vec![Exchange::Expect, answer(), Exchange::Expect, answer()]);
        c.call(100_000, 2, 0, &[], "NULL").await.unwrap();
        c.set_credential(Credential::Sys {
            machine: "m".repeat(300),
            uid: 1000,
            gid: 100,
            gids: (0..20).collect(),
        });
        c.call(100_003, 3, 6, &[1, 2, 3, 4], "READ").await.unwrap();
        drop(c);
        let calls = peer.await.unwrap();

        let none = &calls[0];
        assert_eq!((none.prog, none.vers, none.proc_), (100_000, 2, 0));
        assert_eq!((none.cred_flavor, none.cred_body.len()), (AUTH_NONE, 0));
        let sys = &calls[1];
        assert_ne!(sys.xid, none.xid);
        assert_eq!((sys.prog, sys.vers, sys.proc_), (100_003, 3, 6));
        assert_eq!(sys.args, [1, 2, 3, 4]);
        assert_eq!(sys.cred_flavor, AUTH_SYS);
        let mut want = Writer::new();
        want.opaque(&[b'm'; 255]).u32(1000).u32(100).u32(16);
        for gid in 0..16 {
            want.u32(gid);
        }
        assert_eq!(sys.cred_body[4..], want.into_bytes());
    }
}
