//! Rule files as written: strict TOML structs with no evaluation logic.

use serde::Deserialize;

use crate::core::Triage;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
pub enum EnumerationScope {
    ShareEnumeration,
    DirectoryEnumeration,
    FileEnumeration,
    ContentsEnumeration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
pub enum MatchLocation {
    ExportPath,
    FilePath,
    FileName,
    FileExtension,
    FileLength,
    FileOwnerUid,
    FileOwnerGid,
    FileMode,
    FileContentAsString,
    FileContentAsBytes,
}

impl MatchLocation {
    #[must_use]
    pub const fn is_numeric(self) -> bool {
        matches!(
            self,
            Self::FileLength | Self::FileOwnerUid | Self::FileOwnerGid | Self::FileMode
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
pub enum MatchType {
    Exact,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
    Glob,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
pub enum MatchAction {
    /// Report a finding with the rule's triage.
    Snaffle,
    /// Skip the export, directory or file.
    Discard,
    /// Run the `relay_targets` content rules.
    Relay,
}

/// When a FileEnumeration Snaffle hit is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Deserialize)]
pub enum Report {
    #[default]
    Always,
    /// Only while the content was not fully scanned, or no content hit is at least as severe.
    IfUnscanned,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    #[serde(default)]
    pub rules: Vec<RawRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRule {
    pub name: String,
    pub scope: EnumerationScope,
    pub match_location: MatchLocation,
    pub match_type: MatchType,
    pub patterns: Vec<String>,
    pub action: MatchAction,
    #[serde(default)]
    pub triage: Option<Triage>,
    #[serde(default)]
    pub relay_targets: Vec<String>,
    #[serde(default)]
    pub relay_only: bool,
    #[serde(default)]
    pub case_sensitive: Option<bool>,
    #[serde(default)]
    pub report: Report,
    #[serde(default)]
    pub override_discard: bool,
    #[serde(default)]
    pub skip_comments: bool,
    #[serde(default)]
    pub exclude_values: Vec<String>,
    #[serde(default)]
    pub exclude_lines: Vec<String>,
    #[serde(default)]
    pub exclude_file_paths: Vec<String>,
    #[serde(default)]
    pub exclude_patterns: Option<Vec<String>>,
    #[serde(default)]
    pub max_size: Option<u64>,
    #[serde(default)]
    pub context_bytes: Option<usize>,
    #[serde(default)]
    pub description: Option<String>,
}
