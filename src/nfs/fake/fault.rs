use std::time::Duration;

use super::model::export_key;
use crate::nfs::error::NfsError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FaultOp {
    Connect,
    Mount,
    ReadDir,
    Getattr,
    Lookup,
    Access,
    Read,
    Readlink,
    Write,
    Create,
    Mkdir,
    Remove,
    Rmdir,
    Setattr,
    Fsstat,
    Rename,
    Link,
    Symlink,
    Mknod,
    Ping,
    PortOpen,
    Portmap,
    ExportList,
}

impl FaultOp {
    const fn opens_socket(self) -> bool {
        matches!(
            self,
            Self::Connect | Self::PortOpen | Self::Portmap | Self::ExportList
        )
    }
}

/// What a matching rule does. The shaping actions (reads, writes) only match the
/// operation they shape; `EmptyRead`, `EofNever` and `OverReportWrite` deliberately break the
/// `NfsOps` contract to test callers.
#[derive(Debug, Clone)]
pub enum FaultAction {
    Error(NfsError),
    /// Sleeps (tokio time, lock released), then runs the operation.
    Delay(Duration),
    /// Never completes; a caller that gives up poisons the connection.
    Hang,
    /// Fails this operation with `ConnectionLost` and poisons the connection.
    DropConnection,
    /// 0 bytes with `eof = false`.
    EmptyRead,
    /// Zero-filled data past the size; `eof` never set.
    EofNever,
    /// 0 bytes with `eof = true` although the file is not empty.
    ZeroEofWithSize,
    /// Writes everything and reports one byte more.
    OverReportWrite,
    /// Writes nothing and reports 0.
    ZeroWrite,
    /// Writes the first half and says so.
    ShortWrite,
    Panic,
    /// `LocalResource` from anything that opens a socket.
    Emfile,
}

impl FaultAction {
    fn applies(&self, op: FaultOp) -> bool {
        match self {
            Self::EmptyRead | Self::EofNever | Self::ZeroEofWithSize => op == FaultOp::Read,
            Self::OverReportWrite | Self::ZeroWrite | Self::ShortWrite => op == FaultOp::Write,
            Self::Emfile => op.opens_socket(),
            Self::Error(_) | Self::Delay(_) | Self::Hang | Self::DropConnection | Self::Panic => {
                true
            }
        }
    }
}

/// `Fault::on(op).host(h).export(e).path(p).uid(u).skip(n).times(n).action(a)`. Unset
/// filters match everything; the default action is `Error(Transient)`.
#[derive(Debug, Clone)]
pub struct Fault {
    op: FaultOp,
    host: Option<String>,
    export: Option<Vec<u8>>,
    path: Option<Vec<u8>>,
    uid: Option<u32>,
    skip: u64,
    times: Option<u64>,
    action: FaultAction,
}

impl Fault {
    #[must_use]
    pub fn on(op: FaultOp) -> Self {
        Self {
            op,
            host: None,
            export: None,
            path: None,
            uid: None,
            skip: 0,
            times: None,
            action: FaultAction::Error(NfsError::Transient("injected fault".into())),
        }
    }

    #[must_use]
    pub fn host(mut self, host: &str) -> Self {
        self.host = Some(host.to_owned());
        self
    }

    /// The export as given to `connect` (its `escape_bytes` form).
    #[must_use]
    pub fn export(mut self, export: &str) -> Self {
        self.export = Some(export_key(export));
        self
    }

    /// The export-relative target path, exactly (`/` is the root).
    #[must_use]
    pub fn path(mut self, path: impl AsRef<[u8]>) -> Self {
        self.path = Some(path.as_ref().to_vec());
        self
    }

    /// The caller's AUTH_SYS uid (after `set_auth`, before squash).
    #[must_use]
    pub const fn uid(mut self, uid: u32) -> Self {
        self.uid = Some(uid);
        self
    }

    /// Lets the first `n` matching calls through.
    #[must_use]
    pub const fn skip(mut self, n: u64) -> Self {
        self.skip = n;
        self
    }

    /// Fires `n` times after the skipped calls (default: forever).
    #[must_use]
    pub const fn times(mut self, n: u64) -> Self {
        self.times = Some(n);
        self
    }

    #[must_use]
    pub fn action(mut self, a: FaultAction) -> Self {
        self.action = a;
        self
    }
}

pub(super) struct Call<'a> {
    pub op: FaultOp,
    pub host: &'a str,
    pub export: Option<&'a [u8]>,
    pub path: &'a [u8],
    pub uid: Option<u32>,
}

pub(super) struct Rule {
    fault: Fault,
    seen: u64,
    fired: u64,
}

impl Rule {
    pub(super) const fn new(fault: Fault) -> Self {
        Self {
            fault,
            seen: 0,
            fired: 0,
        }
    }

    fn matches(&self, c: &Call<'_>) -> bool {
        let f = &self.fault;
        f.op == c.op
            && f.host.as_deref().is_none_or(|h| h == c.host)
            && f.export.as_deref().is_none_or(|e| Some(e) == c.export)
            && f.path.as_deref().is_none_or(|p| p == c.path)
            && f.uid.is_none_or(|u| Some(u) == c.uid)
            && f.action.applies(c.op)
    }
}

/// The action of the first rule that fires for `call`, advancing every rule it passes.
pub(super) fn take(rules: &mut [Rule], call: &Call<'_>) -> Option<FaultAction> {
    for rule in rules.iter_mut() {
        if !rule.matches(call) {
            continue;
        }
        let n = rule.seen;
        rule.seen += 1;
        if n < rule.fault.skip || rule.fault.times.is_some_and(|t| rule.fired >= t) {
            continue;
        }
        rule.fired += 1;
        return Some(rule.fault.action.clone());
    }
    None
}
