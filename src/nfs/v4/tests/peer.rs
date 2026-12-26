//! A small NFSv4.0 server on loopback for the real libnfs client. A handle is the node's path;
//! rules replace single answers with failing or hostile ones.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::nfs::error::NfsResult;
use crate::nfs::probe::scripted::{Call, read_call, record, reply};
use crate::nfs::xdr::{Reader, Writer};

pub(super) const ACCESS: u32 = 3;
pub(super) const CLOSE: u32 = 4;
pub(super) const GETATTR: u32 = 9;
const GETFH: u32 = 10;
pub(super) const LOOKUP: u32 = 15;
pub(super) const OPEN: u32 = 18;
const PUTFH: u32 = 22;
const PUTROOTFH: u32 = 24;
pub(super) const READ: u32 = 25;
pub(super) const READDIR: u32 = 26;
pub(super) const READLINK: u32 = 27;
pub(super) const REMOVE: u32 = 28;
pub(super) const SETCLIENTID: u32 = 35;
const SETCLIENTID_CONFIRM: u32 = 36;
pub(super) const WRITE: u32 = 38;

const NOENT: u32 = 2;
pub(super) const BAD_STATEID: u32 = 10_025;
const MINOR_VERS_MISMATCH: u32 = 10_021;

pub(super) const FILE: u32 = 1;
pub(super) const DIR: u32 = 2;
pub(super) const LINK: u32 = 5;

#[derive(Clone)]
pub(super) enum Answer {
    /// The operation fails with this status, which ends the compound.
    Status(u32),
    /// NFS4_OK with this result body.
    Body(Vec<u8>),
    /// A well-framed reply record with only the first `n` bytes of the results.
    Cut(usize),
    Silence,
    HangUp,
}

enum Reply {
    Record(Vec<u8>),
    Silence,
    HangUp,
}

pub(super) struct Node {
    kind: u32,
    data: Vec<u8>,
    names: Vec<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct State {
    pub nodes: BTreeMap<Vec<u8>, Node>,
    pub rules: Vec<(u32, Answer)>,
    /// Every operation on a file, a listing or a link, with its path.
    pub log: Vec<(u32, String)>,
    pub open: BTreeSet<u32>,
    pub minors: Vec<u32>,
    pub refuse_minors: bool,
    pub creds: Vec<Vec<u8>>,
    pub connections: usize,
    opened: u32,
}

#[derive(Clone)]
pub(super) struct Peer {
    pub addr: SocketAddr,
    state: Arc<Mutex<State>>,
    calls: watch::Sender<()>,
}

impl Peer {
    pub(super) async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Self {
            addr: listener.local_addr().unwrap(),
            state: Arc::default(),
            calls: watch::Sender::new(()),
        };
        peer.dir("/", &[]);
        let server = peer.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                server.lock().connections += 1;
                let server = server.clone();
                tokio::spawn(async move {
                    server.serve(stream).await;
                    server.lock().connections -= 1;
                    server.calls.send_replace(());
                });
            }
        });
        peer
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    fn node(&self, path: &str, kind: u32, data: &[u8], names: &[&[u8]]) {
        let node = Node {
            kind,
            data: data.to_vec(),
            names: names.iter().map(|n| n.to_vec()).collect(),
        };
        self.lock().nodes.insert(path.into(), node);
    }

    pub(super) fn file(&self, path: &str, data: &[u8]) {
        self.node(path, FILE, data, &[]);
    }

    pub(super) fn link(&self, path: &str, target: &[u8]) {
        self.node(path, LINK, target, &[]);
    }

    pub(super) fn dir(&self, path: &str, names: &[&[u8]]) {
        self.node(path, DIR, b"", names);
    }

    /// Answers every `op` with `answer` from now on.
    pub(super) fn answer(&self, op: u32, answer: Answer) {
        self.lock().rules.push((op, answer));
    }

    pub(super) fn take_log(&self) -> Vec<(u32, String)> {
        std::mem::take(&mut self.lock().log)
    }

    /// Resolves once `done` holds, looked at after every call and every closed connection.
    pub(super) async fn until(&self, done: impl Fn(&State) -> bool) {
        let mut calls = self.calls.subscribe();
        while !done(&self.lock()) {
            calls.changed().await.unwrap();
        }
    }

    async fn serve(&self, mut stream: TcpStream) {
        while let Ok(call) = read_call(&mut stream).await {
            let answer = self.lock().handle(&call);
            self.calls.send_replace(());
            match answer {
                Reply::Record(body) => {
                    if stream.write_all(&record(call.xid, &body)).await.is_err() {
                        return;
                    }
                }
                Reply::Silence => {}
                Reply::HangUp => return,
            }
        }
    }
}

fn child(dir: &[u8], name: &[u8]) -> Vec<u8> {
    [dir.strip_suffix(b"/").unwrap_or(dir), b"/", name].concat()
}

/// RFC 7530 attributes in bitmap order: what a file system that knows them all answers.
pub(super) fn attributes(kind: u32, size: u64, wanted: &[u32]) -> Vec<u8> {
    let mut known = 0u64;
    let mut values = Writer::new();
    for bit in 0..64 {
        if wanted
            .get(bit / 32)
            .is_none_or(|w| w & (1 << (bit % 32)) == 0)
        {
            continue;
        }
        match bit {
            1 => values.u32(kind),
            4 => values.u64(size),
            8 => values.u64(0).u64(5),
            10 => values.u32(90),
            20 => values.u64(77),
            30 | 31 => values.u64(65_536),
            33 => values.u32(0o4640),
            35 => values.u32(1),
            36 => values.opaque(b"1000"),
            37 => values.opaque(b"1001"),
            41 => values.u64(0),
            45 => values.u64(size),
            47 | 52 | 53 => values.u64(1_700_000_000).u32(0),
            _ => continue,
        };
        known |= 1 << bit;
    }
    let mut w = Writer::new();
    w.u32(2).u32(known as u32).u32((known >> 32) as u32);
    w.opaque(&values.into_bytes());
    w.into_bytes()
}

fn bitmap(r: &mut Reader<'_>) -> NfsResult<Vec<u32>> {
    (0..r.u32()?).map(|_| r.u32()).collect()
}

fn stateid(w: &mut Writer, id: u32) {
    w.u32(1).u32(id).u32(0).u32(0);
}

fn read_stateid(r: &mut Reader<'_>) -> NfsResult<u32> {
    r.u32()?;
    let id = r.u32()?;
    r.u64()?;
    Ok(id)
}

fn change_info(w: &mut Writer) {
    w.u32(1).u64(1).u64(2);
}

impl State {
    fn handle(&mut self, call: &Call) -> Reply {
        if call.proc_ == 0 {
            return Reply::Record(reply::success(b""));
        }
        self.creds.push(call.cred_body.clone());
        self.compound(&call.args).expect("a well-formed compound")
    }

    fn compound(&mut self, args: &[u8]) -> NfsResult<Reply> {
        let mut r = Reader::new(args);
        r.opaque(1024)?;
        let minor = r.u32()?;
        let ops = r.u32()?;
        if self.minors.last() != Some(&minor) {
            self.minors.push(minor);
        }
        let mut results = Writer::new();
        let (mut status, mut count, mut cut) = (0, 0, usize::MAX);
        if minor != 0 || self.refuse_minors {
            status = MINOR_VERS_MISMATCH;
        }
        let mut fh = Vec::new();
        while status == 0 && count < ops {
            count += 1;
            let op = r.u32()?;
            let mut body = Writer::new();
            status = self.op(op, &mut fh, &mut r, &mut body)?;
            let mut body = body.into_bytes();
            match self.rules.iter().find(|(o, _)| *o == op).map(|(_, a)| a) {
                None => {}
                Some(Answer::Status(s)) => status = *s,
                Some(Answer::Body(b)) => (status, body) = (0, b.clone()),
                Some(Answer::Cut(n)) => cut = *n,
                Some(Answer::Silence) => return Ok(Reply::Silence),
                Some(Answer::HangUp) => return Ok(Reply::HangUp),
            }
            results.u32(op).u32(status);
            if status == 0 {
                results.fixed(&body);
            }
        }
        let mut w = Writer::new();
        w.u32(status).opaque(b"").u32(count);
        w.fixed(&results.into_bytes());
        let mut body = w.into_bytes();
        body.truncate(cut);
        Ok(Reply::Record(reply::success(&body)))
    }

    /// Runs one operation on the current handle and returns its status.
    fn op(
        &mut self,
        op: u32,
        fh: &mut Vec<u8>,
        r: &mut Reader<'_>,
        w: &mut Writer,
    ) -> NfsResult<u32> {
        let logged = matches!(
            op,
            CLOSE | OPEN | READ | READDIR | READLINK | REMOVE | WRITE
        );
        let mut on = fh.clone();
        let mut status = 0;
        match op {
            PUTROOTFH => *fh = b"/".to_vec(),
            PUTFH => *fh = r.opaque(128)?.to_vec(),
            GETFH => {
                w.opaque(fh);
            }
            LOOKUP => {
                *fh = child(fh, r.opaque(4096)?);
                if !self.nodes.contains_key(fh) {
                    status = NOENT;
                }
            }
            GETATTR => {
                let wanted = bitmap(r)?;
                let node = &self.nodes[fh];
                w.fixed(&attributes(node.kind, node.data.len() as u64, &wanted));
            }
            ACCESS => {
                let mask = r.u32()?;
                w.u32(mask).u32(mask);
            }
            OPEN => {
                r.fixed(20)?;
                r.opaque(1024)?;
                assert_eq!((r.u32()?, r.u32()?), (0, 0), "a plain open by name");
                *fh = child(fh, r.opaque(4096)?);
                on.clone_from(fh);
                self.opened += 1;
                self.open.insert(self.opened);
                stateid(w, self.opened);
                change_info(w);
                w.u32(0).u32(0).u32(0);
            }
            CLOSE => {
                r.u32()?;
                let id = read_stateid(r)?;
                if !self.open.remove(&id) {
                    status = BAD_STATEID;
                }
                stateid(w, id);
            }
            READ => {
                let id = read_stateid(r)?;
                let (offset, count) = (r.u64()? as usize, r.u32()? as usize);
                if !self.open.contains(&id) {
                    status = BAD_STATEID;
                }
                let data = &self.nodes[fh].data;
                let start = offset.min(data.len());
                let end = (start + count).min(data.len());
                w.bool(end == data.len()).opaque(&data[start..end]);
            }
            WRITE => {
                read_stateid(r)?;
                r.fixed(12)?;
                let data = r.opaque(usize::MAX)?;
                w.u32(data.len() as u32).u32(2).u64(0);
            }
            READDIR => {
                r.fixed(24)?;
                let wanted = bitmap(r)?;
                w.u64(0);
                for (i, name) in self.nodes[fh].names.iter().enumerate() {
                    w.u32(1).u64(i as u64 + 1).opaque(name);
                    w.fixed(&attributes(FILE, 3, &wanted));
                }
                w.u32(0).bool(true);
            }
            READLINK => {
                w.opaque(&self.nodes[fh].data);
            }
            REMOVE => {
                on = child(fh, r.opaque(4096)?);
                change_info(w);
            }
            SETCLIENTID => {
                r.u64()?;
                r.opaque(1024)?;
                r.u32()?;
                r.opaque(1024)?;
                r.opaque(1024)?;
                r.u32()?;
                w.u64(1).u64(1);
            }
            SETCLIENTID_CONFIRM => {
                r.fixed(16)?;
            }
            _ => panic!("the scripted server has no operation {op}"),
        }
        if logged {
            self.log
                .push((op, String::from_utf8_lossy(&on).into_owned()));
        }
        Ok(status)
    }
}
