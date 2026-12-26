//! NFSv3 (RFC 1813) argument encoders and result decoders. Every result is decoded by hand
//! through the bounded `Reader`: statuses and enums are plain `u32`s, so an unknown value is
//! an error or `Other`, never a panic.

use crate::nfs::error::{self, NfsError, NfsResult};
use crate::nfs::types::{NfsAttrs, NfsFh, NfsFileType, NfsVersion, NodeKind, SetAttrs};
use crate::nfs::xdr::{Reader, Writer};

pub(super) const NFS3_OK: u32 = 0;
pub(super) const NFS3ERR_NOTSUPP: u32 = 10_004;
pub(super) const NFS3ERR_TOOSMALL: u32 = 10_005;

pub(super) const FILE_SYNC: u32 = 2;
const MAX_PATH: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Proc {
    Null = 0,
    Getattr = 1,
    Setattr = 2,
    Lookup = 3,
    Access = 4,
    Readlink = 5,
    Read = 6,
    Write = 7,
    Create = 8,
    Mkdir = 9,
    Symlink = 10,
    Mknod = 11,
    Remove = 12,
    Rmdir = 13,
    Rename = 14,
    Link = 15,
    Readdir = 16,
    Readdirplus = 17,
    Fsstat = 18,
    Fsinfo = 19,
    Commit = 21,
}

impl Proc {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Null => "NULL",
            Self::Getattr => "GETATTR",
            Self::Setattr => "SETATTR",
            Self::Lookup => "LOOKUP",
            Self::Access => "ACCESS",
            Self::Readlink => "READLINK",
            Self::Read => "READ",
            Self::Write => "WRITE",
            Self::Create => "CREATE",
            Self::Mkdir => "MKDIR",
            Self::Symlink => "SYMLINK",
            Self::Mknod => "MKNOD",
            Self::Remove => "REMOVE",
            Self::Rmdir => "RMDIR",
            Self::Rename => "RENAME",
            Self::Link => "LINK",
            Self::Readdir => "READDIR",
            Self::Readdirplus => "READDIRPLUS",
            Self::Fsstat => "FSSTAT",
            Self::Fsinfo => "FSINFO",
            Self::Commit => "COMMIT",
        }
    }
}

/// The attributes `sattr3` sets; mtime is already clamped to the wire's `u32` seconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Sattr {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub mtime: Option<u32>,
}

impl Sattr {
    pub(super) const fn mode(mode: u32) -> Self {
        Self {
            mode: Some(mode),
            uid: None,
            gid: None,
            size: None,
            mtime: None,
        }
    }

    /// The `u32` mtime, and whether `attrs.mtime` had to be clamped to fit it.
    pub(super) fn from_set(attrs: &SetAttrs) -> (Self, bool) {
        let mtime = attrs.mtime.map(|s| u32::try_from(s).unwrap_or(u32::MAX));
        let clamped = attrs.mtime.is_some_and(|s| s > u64::from(u32::MAX));
        (
            Self {
                mode: attrs.mode,
                uid: attrs.uid,
                gid: attrs.gid,
                size: attrs.size,
                mtime,
            },
            clamped,
        )
    }
}

pub(super) struct Args(Writer);

impl Args {
    pub(super) fn new() -> Self {
        Self(Writer::new())
    }

    pub(super) fn fh(mut self, fh: &NfsFh) -> Self {
        self.0.opaque(fh.as_bytes());
        self
    }

    pub(super) fn name(mut self, name: &[u8]) -> Self {
        self.0.opaque(name);
        self
    }

    pub(super) fn dirop(self, dir: &NfsFh, name: &[u8]) -> Self {
        self.fh(dir).name(name)
    }

    pub(super) fn u32(mut self, v: u32) -> Self {
        self.0.u32(v);
        self
    }

    pub(super) fn u64(mut self, v: u64) -> Self {
        self.0.u64(v);
        self
    }

    pub(super) fn fixed(mut self, data: &[u8]) -> Self {
        self.0.fixed(data);
        self
    }

    pub(super) fn opaque(mut self, data: &[u8]) -> Self {
        self.0.opaque(data);
        self
    }

    /// `sattr3`: atime is always DONT_CHANGE; mtime is SET_TO_CLIENT_TIME when set.
    pub(super) fn sattr(mut self, s: &Sattr) -> Self {
        let w = &mut self.0;
        for v in [s.mode, s.uid, s.gid] {
            w.bool(v.is_some());
            if let Some(v) = v {
                w.u32(v);
            }
        }
        w.bool(s.size.is_some());
        if let Some(size) = s.size {
            w.u64(size);
        }
        w.u32(0);
        match s.mtime {
            Some(secs) => {
                w.u32(2).u32(secs).u32(0);
            }
            None => {
                w.u32(0);
            }
        }
        self
    }

    /// `mknoddata3` for `kind`.
    pub(super) fn mknod(self, kind: NodeKind, mode: u32, spec: Option<(u32, u32)>) -> Self {
        let attrs = Sattr::mode(mode);
        match kind {
            NodeKind::Char | NodeKind::Block => {
                let (major, minor) = spec.unwrap_or((0, 0));
                let ftype = if kind == NodeKind::Char { 4 } else { 3 };
                self.u32(ftype).sattr(&attrs).u32(major).u32(minor)
            }
            NodeKind::Socket => self.u32(6).sattr(&attrs),
            NodeKind::Fifo => self.u32(7).sattr(&attrs),
        }
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        self.0.into_bytes()
    }
}

/// The status word; any non-zero status is mapped through the nfsstat3 table.
pub(super) fn ok(r: &mut Reader<'_>) -> NfsResult<()> {
    match r.u32()? {
        NFS3_OK => Ok(()),
        status => Err(error::from_nfsstat3(status)),
    }
}

const fn file_type(ftype: u32) -> NfsFileType {
    match ftype {
        1 => NfsFileType::Regular,
        2 => NfsFileType::Directory,
        3 => NfsFileType::Block,
        4 => NfsFileType::Char,
        5 => NfsFileType::Symlink,
        6 => NfsFileType::Socket,
        7 => NfsFileType::Fifo,
        _ => NfsFileType::Other,
    }
}

pub(super) fn fattr3(r: &mut Reader<'_>) -> NfsResult<NfsAttrs> {
    let ftype = r.u32()?;
    let mode = r.u32()?;
    let _nlink = r.u32()?;
    let uid = r.u32()?;
    let gid = r.u32()?;
    let size = r.u64()?;
    let _used = r.u64()?;
    let _rdev = r.u64()?;
    let fsid = r.u64()?;
    let fileid = r.u64()?;
    let _atime = r.u64()?;
    let mtime = r.u32()?;
    let _mtime_ns = r.u32()?;
    let _ctime = r.u64()?;
    Ok(NfsAttrs {
        file_type: file_type(ftype),
        size,
        mode: mode & 0o7777,
        uid,
        gid,
        mtime: u64::from(mtime),
        fileid,
        fsid: Some(fsid),
    })
}

pub(super) fn post_op_attr(r: &mut Reader<'_>) -> NfsResult<Option<NfsAttrs>> {
    if r.bool()? {
        fattr3(r).map(Some)
    } else {
        Ok(None)
    }
}

/// `wcc_data`, which no caller needs.
pub(super) fn skip_wcc(r: &mut Reader<'_>) -> NfsResult<()> {
    if r.bool()? {
        r.fixed(24)?;
    }
    post_op_attr(r).map(drop)
}

/// A handle within the v3 limit, or an error for a reply field that must hold one.
pub(super) fn fh(r: &mut Reader<'_>) -> NfsResult<NfsFh> {
    r.opaque(NfsVersion::V3.max_fh_len())
        .map(|b| NfsFh::new(b.to_vec()))
}

/// `post_op_fh3`. A handle over the v3 limit is treated as absent, so the caller recovers it.
pub(super) fn post_op_fh(r: &mut Reader<'_>) -> NfsResult<Option<NfsFh>> {
    if !r.bool()? {
        return Ok(None);
    }
    let bytes = r.opaque(r.remaining())?;
    Ok((bytes.len() <= NfsVersion::V3.max_fh_len()).then(|| NfsFh::new(bytes.to_vec())))
}

/// The body of CREATE, MKDIR, SYMLINK and MKNOD results.
pub(super) fn created(r: &mut Reader<'_>) -> NfsResult<(Option<NfsFh>, Option<NfsAttrs>)> {
    let fh = post_op_fh(r)?;
    let attrs = post_op_attr(r)?;
    Ok((fh, attrs))
}

pub(super) fn lookup(r: &mut Reader<'_>) -> NfsResult<(NfsFh, Option<NfsAttrs>)> {
    let fh = fh(r)?;
    let attrs = post_op_attr(r)?;
    Ok((fh, attrs))
}

pub(super) fn access(r: &mut Reader<'_>) -> NfsResult<u32> {
    post_op_attr(r)?;
    r.u32()
}

pub(super) fn readlink(r: &mut Reader<'_>) -> NfsResult<Vec<u8>> {
    post_op_attr(r)?;
    Ok(r.opaque(MAX_PATH)?.to_vec())
}

/// The data of a READ for `requested` bytes, which must agree with the reply's count.
pub(super) fn read(r: &mut Reader<'_>, requested: u32) -> NfsResult<(Vec<u8>, bool)> {
    post_op_attr(r)?;
    let count = r.u32()?;
    let eof = r.bool()?;
    if count > requested {
        return Err(NfsError::Protocol(format!(
            "READ returned {count} bytes for {requested} requested"
        )));
    }
    let data = r.opaque(requested as usize)?;
    if data.len() != count as usize {
        return Err(NfsError::Protocol(format!(
            "READ count {count} disagrees with {} data bytes",
            data.len()
        )));
    }
    if data.is_empty() && !eof {
        return Err(NfsError::Protocol("empty READ reply without EOF".into()));
    }
    Ok((data.to_vec(), eof))
}

pub(super) struct WriteReply {
    pub count: u32,
    pub committed: u32,
    pub verifier: [u8; 8],
}

fn verifier(r: &mut Reader<'_>) -> NfsResult<[u8; 8]> {
    let mut v = [0; 8];
    v.copy_from_slice(r.fixed(8)?);
    Ok(v)
}

pub(super) fn write(r: &mut Reader<'_>) -> NfsResult<WriteReply> {
    skip_wcc(r)?;
    Ok(WriteReply {
        count: r.u32()?,
        committed: r.u32()?,
        verifier: verifier(r)?,
    })
}

pub(super) fn commit(r: &mut Reader<'_>) -> NfsResult<[u8; 8]> {
    skip_wcc(r)?;
    verifier(r)
}

pub(super) struct FsInfo {
    pub rtmax: u32,
    pub rtpref: u32,
    pub rtmult: u32,
    pub wtmax: u32,
    pub wtpref: u32,
    pub wtmult: u32,
    pub dtpref: u32,
}

pub(super) fn fsinfo(r: &mut Reader<'_>) -> NfsResult<FsInfo> {
    post_op_attr(r)?;
    Ok(FsInfo {
        rtmax: r.u32()?,
        rtpref: r.u32()?,
        rtmult: r.u32()?,
        wtmax: r.u32()?,
        wtpref: r.u32()?,
        wtmult: r.u32()?,
        dtpref: r.u32()?,
    })
}

/// Total, free and available bytes.
pub(super) fn fsstat(r: &mut Reader<'_>) -> NfsResult<(u64, u64, u64)> {
    post_op_attr(r)?;
    Ok((r.u64()?, r.u64()?, r.u64()?))
}

/// One listing entry before validation; READDIR entries have no handle or attributes.
pub(super) struct RawEntry {
    pub name: Vec<u8>,
    pub cookie: u64,
    pub fh: Option<NfsFh>,
    pub attrs: Option<NfsAttrs>,
}

pub(super) struct RawPage {
    pub entries: Vec<RawEntry>,
    pub verifier: [u8; 8],
    pub eof: bool,
}

/// READDIR (`plus == false`) or READDIRPLUS results. The list is bounded by the record, which
/// `max_reply` already capped.
pub(super) fn listing(r: &mut Reader<'_>, plus: bool) -> NfsResult<RawPage> {
    post_op_attr(r)?;
    let verifier = verifier(r)?;
    let mut entries = Vec::new();
    while r.bool()? {
        let _fileid = r.u64()?;
        let name = r.opaque(r.remaining())?.to_vec();
        let cookie = r.u64()?;
        let (attrs, fh) = if plus {
            (post_op_attr(r)?, post_op_fh(r)?)
        } else {
            (None, None)
        };
        entries.push(RawEntry {
            name,
            cookie,
            fh,
            attrs,
        });
    }
    Ok(RawPage {
        entries,
        verifier,
        eof: r.bool()?,
    })
}

#[cfg(test)]
pub(crate) mod reply {
    use super::*;

    #[derive(Debug, Clone)]
    pub(crate) struct Attr {
        pub ftype: u32,
        pub mode: u32,
        pub uid: u32,
        pub size: u64,
        pub fsid: u64,
        pub fileid: u64,
        pub mtime: u32,
    }

    impl Attr {
        pub(crate) const fn dir(fileid: u64) -> Self {
            Self {
                ftype: 2,
                mode: 0o755,
                uid: 0,
                size: 4096,
                fsid: 7,
                fileid,
                mtime: 1_700_000_000,
            }
        }

        pub(crate) const fn file(fileid: u64, size: u64) -> Self {
            Self {
                ftype: 1,
                mode: 0o644,
                size,
                ..Self::dir(fileid)
            }
        }
    }

    pub(crate) fn fattr(w: &mut Writer, a: &Attr) {
        w.u32(a.ftype).u32(a.mode).u32(1).u32(a.uid).u32(a.uid);
        w.u64(a.size).u64(a.size).u64(0).u64(a.fsid).u64(a.fileid);
        w.u64(0).u32(a.mtime).u32(0).u64(0);
    }

    pub(crate) fn post_attr(w: &mut Writer, a: Option<&Attr>) {
        w.bool(a.is_some());
        if let Some(a) = a {
            fattr(w, a);
        }
    }

    pub(crate) fn status(stat: u32) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(stat).u32(0);
        w.into_bytes()
    }

    pub(crate) fn getattr(a: &Attr) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(0);
        fattr(&mut w, a);
        w.into_bytes()
    }

    pub(crate) fn lookup(fh: &[u8], a: Option<&Attr>) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(0).opaque(fh);
        post_attr(&mut w, a);
        w.u32(0);
        w.into_bytes()
    }

    pub(crate) fn fsinfo(v: [u32; 7]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(0).u32(0);
        for x in v {
            w.u32(x);
        }
        w.u64(u64::MAX).u32(0).u32(1).u32(0x1b);
        w.into_bytes()
    }

    pub(crate) fn read(count: u32, eof: bool, data: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(0).u32(0).u32(count).bool(eof).opaque(data);
        w.into_bytes()
    }

    pub(crate) fn write(count: u32, committed: u32, verf: [u8; 8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(0)
            .u32(0)
            .u32(0)
            .u32(count)
            .u32(committed)
            .fixed(&verf);
        w.into_bytes()
    }

    pub(crate) fn commit(verf: [u8; 8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(0).u32(0).u32(0).fixed(&verf);
        w.into_bytes()
    }

    pub(crate) fn created(fh: Option<&[u8]>, a: Option<&Attr>) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(0).bool(fh.is_some());
        if let Some(fh) = fh {
            w.opaque(fh);
        }
        post_attr(&mut w, a);
        w.u32(0).u32(0);
        w.into_bytes()
    }

    pub(crate) struct Entry<'a> {
        pub name: &'a [u8],
        pub cookie: u64,
        pub fh: Option<&'a [u8]>,
        pub attrs: Option<Attr>,
    }

    pub(crate) fn listing(plus: bool, entries: &[Entry<'_>], verf: [u8; 8], eof: bool) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(0).u32(0).fixed(&verf);
        for e in entries {
            w.u32(1).u64(e.cookie).opaque(e.name).u64(e.cookie);
            if plus {
                post_attr(&mut w, e.attrs.as_ref());
                w.bool(e.fh.is_some());
                if let Some(fh) = e.fh {
                    w.opaque(fh);
                }
            }
        }
        w.u32(0).bool(eof);
        w.into_bytes()
    }
}
