//! Discovery inventory and walk outcome records. Discovery and the walker fill them; the store
//! persists them.

use std::net::IpAddr;
use std::sync::Arc;

use super::{ServerPath, Triage};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum NfsVersion {
    V3,
    V4,
}

impl NfsVersion {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V3 => "v3",
            Self::V4 => "v4",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportSource {
    MountList,
    V4PseudoRoot,
    Explicit,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkipReason {
    Discarded { rule: String },
    NotWalkable { note: String },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MountStatus {
    NotAttempted,
    /// The root's attributes are `None` when neither the mount reply nor a GETATTR gave them.
    Mounted {
        root_uid: Option<u32>,
        root_gid: Option<u32>,
        root_mode: Option<u32>,
    },
    Denied {
        detail: String,
    },
    Failed {
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShareFlag {
    pub rule: String,
    pub triage: Triage,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ExportRecord {
    pub host: Arc<str>,
    pub addr: Option<IpAddr>,
    pub export: ServerPath,
    pub version: Option<NfsVersion>,
    pub source: ExportSource,
    pub groups: Option<Vec<String>>,
    pub share_flags: Vec<ShareFlag>,
    pub skip: Option<SkipReason>,
    pub mount: MountStatus,
    pub harvested: Vec<(u32, u32)>,
    pub queued: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum HostOutcome {
    Exports { count: u32 },
    NoExports,
    ListingFailed { detail: String },
    Unsupported { detail: String },
    ResolveFailed { detail: String },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HostRecord {
    pub host: Arc<str>,
    pub addr: Option<IpAddr>,
    pub portmap: String,
    pub nfs_port: String,
    pub outcome: HostOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MisconfigKind {
    NoRootSquash,
    InsecurePort,
    SubtreeEscape,
    WorldExport,
}

impl MisconfigKind {
    /// The serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoRootSquash => "no_root_squash",
            Self::InsecurePort => "insecure_port",
            Self::SubtreeEscape => "subtree_escape",
            Self::WorldExport => "world_export",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Confirmed,
    Indicated,
    NotDetected,
    Inconclusive,
    NotApplicable,
}

impl CheckStatus {
    /// The serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Indicated => "indicated",
            Self::NotDetected => "not_detected",
            Self::Inconclusive => "inconclusive",
            Self::NotApplicable => "not_applicable",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MisconfigRecord {
    pub host: Arc<str>,
    pub export: ServerPath,
    pub kind: MisconfigKind,
    pub status: CheckStatus,
    /// Raw, never display-sanitized.
    pub evidence: String,
}

impl MisconfigRecord {
    /// `None` for results that are not reported.
    #[must_use]
    pub const fn triage(&self) -> Option<Triage> {
        use CheckStatus::{Confirmed, Indicated};
        use MisconfigKind::{InsecurePort, NoRootSquash, SubtreeEscape, WorldExport};
        match (self.kind, self.status) {
            (NoRootSquash | SubtreeEscape, Confirmed) => Some(Triage::Red),
            (NoRootSquash | WorldExport, Indicated) | (InsecurePort, Confirmed) => {
                Some(Triage::Yellow)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    Host(HostRecord),
    Export(ExportRecord),
    Misconfig(MisconfigRecord),
}

#[derive(Debug, Clone)]
pub struct ExportWalkReport {
    pub host: Arc<str>,
    pub export: ServerPath,
    pub status: WalkStatus,
    pub counts: WalkCounts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkStatus {
    Complete,
    Partial,
    Covered { by: ServerPath },
    Failed(WalkFailure),
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkFailure {
    Denied,
    Unreachable,
    HostUnavailable,
    ExportFatal(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WalkCounts {
    pub dirs: u64,
    pub files: u64,
    pub dirs_denied: u64,
    pub dirs_failed: u64,
    pub dirs_vanished: u64,
    /// Listings that hit `max_dir_entries`.
    pub dirs_truncated: u64,
    pub depth_truncated: u64,
    pub skipped_cycle: u64,
    pub skipped_nested: u64,
    pub budget_exhausted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_proven_or_indicated_misconfiguration_has_a_severity() {
        use CheckStatus::{Confirmed, Inconclusive, Indicated, NotApplicable, NotDetected};
        use MisconfigKind::{InsecurePort, NoRootSquash, SubtreeEscape, WorldExport};
        let (red, yellow) = (Some(Triage::Red), Some(Triage::Yellow));
        for (kind, confirmed, indicated) in [
            (NoRootSquash, red, yellow),
            (SubtreeEscape, red, None),
            (InsecurePort, yellow, None),
            (WorldExport, None, yellow),
        ] {
            for (status, want) in [
                (Confirmed, confirmed),
                (Indicated, indicated),
                (NotDetected, None),
                (Inconclusive, None),
                (NotApplicable, None),
            ] {
                let record = MisconfigRecord {
                    host: "h".into(),
                    export: ServerPath::from_raw_str("/srv"),
                    kind,
                    status,
                    evidence: String::new(),
                };
                assert_eq!(record.triage(), want, "{kind:?} {status:?}");
            }
        }
    }
}
