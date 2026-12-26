//! MOUNT v3 (RFC 1813 appendix I): MNT, UMNT and EXPORT with bounded decoders.

use tokio::io::{AsyncRead, AsyncWrite};

use super::error::{self, NfsError, NfsResult};
use super::portmap::PROG_MOUNT;
use super::rpc::RpcClient;
use super::types::{NfsFh, RawExport};
use super::xdr::{Reader, Writer};

const MNTPATHLEN: usize = 1024;
const MNTNAMLEN: usize = 255;
const FHSIZE3: usize = 64;
const MAX_FLAVORS: usize = 16;
const MAX_EXPORTS: usize = 4096;
const MAX_GROUPS: usize = 256;
const MOUNTPROC3_MNT: u32 = 1;
const MOUNTPROC3_UMNT: u32 = 3;
const MOUNTPROC3_EXPORT: u32 = 5;
const AUTH_NONE: u32 = 0;
const AUTH_SYS: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountReply {
    pub fh: NfsFh,
    pub flavors: Vec<u32>,
}

fn path_arg(path: &[u8]) -> NfsResult<Vec<u8>> {
    if path.len() > MNTPATHLEN {
        return Err(NfsError::invalid_argument(format!(
            "export path of {} bytes exceeds {MNTPATHLEN}",
            path.len()
        )));
    }
    let mut w = Writer::new();
    w.opaque(path);
    Ok(w.into_bytes())
}

/// The root handle. An export offering only flavors Niffler cannot speak is `AuthRequired`.
pub(crate) async fn mnt<S: AsyncRead + AsyncWrite + Unpin + Send>(
    rpc: &mut RpcClient<S>,
    path: &[u8],
) -> NfsResult<MountReply> {
    let body = rpc
        .call(PROG_MOUNT, 3, MOUNTPROC3_MNT, &path_arg(path)?, "MNT")
        .await?;
    let mut r = Reader::new(&body);
    match r.u32()? {
        0 => {}
        status => return Err(error::from_mntstat3(status)),
    }
    let fh = NfsFh::new(r.opaque(FHSIZE3)?.to_vec());
    let count = r.u32()? as usize;
    if count > MAX_FLAVORS {
        return Err(NfsError::Protocol(format!(
            "MNT reply lists {count} auth flavors"
        )));
    }
    let flavors = (0..count).map(|_| r.u32()).collect::<NfsResult<Vec<_>>>()?;
    if !flavors.is_empty() && !flavors.iter().any(|f| matches!(*f, AUTH_NONE | AUTH_SYS)) {
        return Err(NfsError::AuthRequired(flavors));
    }
    Ok(MountReply { fh, flavors })
}

pub(crate) async fn umnt<S: AsyncRead + AsyncWrite + Unpin + Send>(
    rpc: &mut RpcClient<S>,
    path: &[u8],
) -> NfsResult<()> {
    rpc.call(PROG_MOUNT, 3, MOUNTPROC3_UMNT, &path_arg(path)?, "UMNT")
        .await
        .map(drop)
}

/// At most [`MAX_EXPORTS`] exports of at most [`MAX_GROUPS`] groups; past either cap the rest
/// of the list is dropped with one warning.
pub(crate) async fn export_list<S: AsyncRead + AsyncWrite + Unpin + Send>(
    rpc: &mut RpcClient<S>,
) -> NfsResult<Vec<RawExport>> {
    let body = rpc
        .call(PROG_MOUNT, 3, MOUNTPROC3_EXPORT, &[], "EXPORT")
        .await?;
    let mut r = Reader::new(&body);
    let mut out = Vec::new();
    while r.bool()? {
        if out.len() == MAX_EXPORTS {
            tracing::warn!(
                kept = MAX_EXPORTS,
                "export list truncated: too many exports"
            );
            return Ok(out);
        }
        let dir = r.opaque(MNTPATHLEN)?.to_vec();
        let mut groups = Vec::new();
        while r.bool()? {
            if groups.len() == MAX_GROUPS {
                tracing::warn!(
                    export = %error::text(&String::from_utf8_lossy(&dir)),
                    kept = MAX_GROUPS,
                    "export list truncated: too many groups on one export"
                );
                out.push(RawExport { dir, groups });
                return Ok(out);
            }
            groups.push(r.opaque(MNTNAMLEN)?.to_vec());
        }
        out.push(RawExport { dir, groups });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfs::probe::scripted::{Exchange, ScriptedPeer, capture_logs, reply};

    fn answering(body: &[u8]) -> Vec<Exchange> {
        vec![Exchange::Expect, Exchange::Reply(reply::success(body))]
    }

    async fn list(body: &[u8]) -> NfsResult<Vec<RawExport>> {
        let (mut rpc, _peer) = ScriptedPeer::rpc(answering(body));
        export_list(&mut rpc).await
    }

    #[tokio::test]
    async fn an_export_list_keeps_raw_bytes_and_is_cut_at_its_limits() {
        let got = list(&reply::exports(&[
            (b"/srv/\xff\xfe", &[b"10.0.0.0/24", b"grp\x1b"]),
            (&[b'a'; 1024], &[&[b'g'; 255]]),
        ]))
        .await
        .unwrap();
        assert_eq!(got[0].dir, b"/srv/\xff\xfe");
        assert_eq!(got[0].groups, [&b"10.0.0.0/24"[..], b"grp\x1b"]);
        assert_eq!((got[1].dir.len(), got[1].groups[0].len()), (1024, 255));

        let (guard, logs) = capture_logs();
        let many: Vec<(&[u8], &[&[u8]])> = vec![(b"/e", &[]); 4097];
        let many = list(&reply::exports(&many)).await;
        let wide: Vec<&[u8]> = vec![b"g"; 257];
        let wide = list(&reply::exports(&[(b"/wide", &wide), (b"/after", &[])])).await;
        drop(guard);
        assert_eq!(many.unwrap().len(), 4096);
        let wide = wide.unwrap();
        assert_eq!((wide.len(), wide[0].groups.len()), (1, 256));
        let text = logs.text();
        assert_eq!(text.matches("export list truncated").count(), 2, "{text}");
    }

    #[tokio::test]
    async fn a_malformed_export_list_is_an_error() {
        let whole = reply::exports(&[(b"/srv", &[b"grp"])]);
        let mut rows: Vec<(String, Vec<u8>)> = (0..whole.len())
            .map(|cut| (format!("cut at {cut}"), whole[..cut].to_vec()))
            .collect();
        rows.push(("path".into(), reply::exports(&[(&[b'a'; 1025], &[])])));
        rows.push(("group".into(), reply::exports(&[(b"/e", &[&[b'g'; 256]])])));
        for (what, body) in rows {
            let got = list(&body).await;
            assert!(matches!(got, Err(NfsError::Protocol(_))), "{what}: {got:?}");
        }
    }

    #[tokio::test]
    async fn a_mount_reply_gives_a_handle_or_the_reason_there_is_none() {
        fn body(fh: &[u8], flavors: &[u32]) -> Vec<u8> {
            let mut w = Writer::new();
            w.u32(0).opaque(fh).u32(flavors.len() as u32);
            for f in flavors {
                w.u32(*f);
            }
            w.into_bytes()
        }
        let protocol = |why: &str| Err(NfsError::Protocol(why.into()));
        let whole = body(&[9; 64], &[390_003, 1]);
        for (what, reply, want) in [
            ("handle", whole.clone(), Ok(vec![390_003, 1])),
            ("no flavors", body(&[9; 64], &[]), Ok(vec![])),
            ("AUTH_NONE", body(&[9; 64], &[0]), Ok(vec![0])),
            (
                "kerberos only",
                body(&[9; 64], &[390_003, 390_004]),
                Err(NfsError::AuthRequired(vec![390_003, 390_004])),
            ),
            (
                "refused",
                13u32.to_be_bytes().to_vec(),
                Err(NfsError::MountRefused("access denied by server".into())),
            ),
            (
                "long handle",
                body(&[9; 65], &[1]),
                protocol("XDR: opaque of 65 bytes exceeds 64"),
            ),
            (
                "many flavors",
                body(&[9; 64], &[1; 17]),
                protocol("MNT reply lists 17 auth flavors"),
            ),
            (
                "cut flavors",
                whole[..whole.len() - 4].to_vec(),
                protocol("XDR: truncated u32"),
            ),
        ] {
            let (mut rpc, _peer) = ScriptedPeer::rpc(answering(&reply));
            let got = mnt(&mut rpc, b"/e").await;
            let want = want.map(|flavors| MountReply {
                fh: NfsFh::new(vec![9; 64]),
                flavors,
            });
            assert_eq!(got, want, "{what}");
        }

        let (mut rpc, peer) = ScriptedPeer::rpc(vec![Exchange::Expect]);
        let e = mnt(&mut rpc, &[b'a'; 1025]).await.unwrap_err();
        assert!(matches!(e, NfsError::Rejected(_)), "{e}");
        drop(rpc);
        assert!(peer.await.unwrap().is_empty(), "an overlong path was sent");
    }
}
