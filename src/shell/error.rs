use std::fmt;
use std::path::PathBuf;

use crate::classifier::RuleError;
use crate::config::ConfigError;
use crate::core::NfsVersion;
use crate::discovery::TargetError;
use crate::nfs::NfsError;
use crate::nfs::options::NfsSetupError;
use crate::pipeline::LeaseError;
use crate::shell::lex::LexError;
use crate::store::StoreError;

/// A statement that does not parse; the message carries the command's usage line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ParseError(pub String);

impl From<LexError> for ParseError {
    fn from(e: LexError) -> Self {
        Self(e.to_string())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ShellError {
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error("{0}")]
    Usage(String),
    #[error(transparent)]
    Config(ConfigError),
    #[error(transparent)]
    Setup(#[from] NfsSetupError),
    #[error(transparent)]
    Rules(#[from] RuleError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("no host set (use `open <host>`)")]
    NoHost,
    #[error("nothing mounted (use `mount <export>`)")]
    NotMounted,
    #[error("{source}")]
    Resolve {
        host: String,
        #[source]
        source: TargetError,
    },
    #[error("cannot connect to {host}: {source}")]
    Connect {
        host: String,
        #[source]
        source: LeaseError,
    },
    #[error("mount {export} failed: {}", Attempts(attempts))]
    MountFailed {
        export: String,
        attempts: Vec<(NfsVersion, ShellError)>,
    },
    /// `path` is a display path (already escaped).
    #[error("{op} {path}: {}{}", reason(source), applied_note(*maybe_applied))]
    Nfs {
        op: &'static str,
        path: String,
        #[source]
        source: NfsError,
        maybe_applied: bool,
    },
    #[error("{op} {path}: permission denied ({})", Tried { tried, cycling: *cycling })]
    Denied {
        op: &'static str,
        path: String,
        tried: Vec<u32>,
        cycling: bool,
    },
    /// The walk could not start below `path` (a display path).
    #[error("cannot walk {path}: {reason}")]
    Walk { path: String, reason: String },
    #[error("{op} timed out after {secs} s")]
    Timeout { op: &'static str, secs: u64 },
    #[error("{0}: not a directory")]
    NotDir(String),
    #[error("{0}: not a regular file")]
    NotFile(String),
    #[error("{0}: not a symbolic link")]
    NotSymlink(String),
    #[error("{0}: is a directory")]
    IsDir(String),
    /// `path` is the link's display path, `target` its escaped text.
    #[error("{path}: symbolic link points outside the export ({target})")]
    OutsideExport { path: String, target: String },
    #[error("{0}: too many levels of symbolic links")]
    Loop(String),
    #[error("{0}: symbolic link target is too long")]
    NameTooLong(String),
    #[error("invalid name {0:?}: {1}")]
    InvalidName(String, &'static str),
    #[error("{0}")]
    Exists(String),
    /// The server ended a download before the size it still reports.
    #[error("{}: cut off after {got} of {size} bytes; {}", dest.display(), kept_note(*kept))]
    CutOff {
        dest: PathBuf,
        got: u64,
        size: u64,
        kept: bool,
    },
    /// `path` is a display path.
    #[error("{path}: sent {sent} bytes but the remote file has {size}; it is kept")]
    PutSize { path: String, sent: u64, size: u64 },
    #[error("{}: {source}", path.display())]
    Local {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("interrupted")]
    Cancelled,
    #[error("{0}")]
    Terminal(String),
}

fn reason(e: &NfsError) -> String {
    match e {
        NfsError::Rejected(r) => r.to_string(),
        e => e.to_string(),
    }
}

const fn applied_note(maybe: bool) -> &'static str {
    if maybe {
        " (connection lost: the operation may or may not have been applied)"
    } else {
        ""
    }
}

const fn kept_note(kept: bool) -> &'static str {
    if kept {
        "the part is kept"
    } else {
        "nothing was replaced (get without -f keeps the part)"
    }
}

struct Attempts<'a>(&'a [(NfsVersion, ShellError)]);

impl fmt::Display for Attempts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (v, e)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{}: {e}", v.as_str())?;
        }
        Ok(())
    }
}

struct Tried<'a> {
    tried: &'a [u32],
    cycling: bool,
}

impl fmt::Display for Tried<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.tried {
            [uid] if !self.cycling => write!(
                f,
                "uid {uid}; \"uid auto on\" cycles through owner and harvested uids"
            ),
            [uid] => write!(f, "uid {uid}; no other uid to try (harvest finds owners)"),
            uids => {
                f.write_str("tried uids ")?;
                for (i, u) in uids.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{u}")?;
                }
                Ok(())
            }
        }
    }
}

impl ShellError {
    /// Exit status 2: the invocation, script or configuration is wrong, not the server.
    #[must_use]
    pub fn is_usage(&self) -> bool {
        match self {
            Self::Parse(_) | Self::Usage(_) | Self::Config(_) | Self::Rules(_) => true,
            Self::Setup(e) => !matches!(e, NfsSetupError::ProxyResolve { .. }),
            Self::Store(e) => e.is_usage(),
            _ => false,
        }
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }

    pub(crate) const fn nfs(&self) -> Option<&NfsError> {
        match self {
            Self::Nfs { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flow {
    Continue,
    Quit,
}
