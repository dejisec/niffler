use std::convert::Infallible;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::defaults;
use crate::core::Triage;
use crate::nfs::AuthCreds;
use crate::nfs::options::{ConnectOptions, NfsVersionPref, PrivilegedPort, ProxyConfig};

/// `Default` is the single source of defaults.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NifflerConfig {
    pub mode: OperatingMode,
    pub scope: ScopeConfig,
    pub nfs: NfsConfig,
    pub auth: AuthConfig,
    pub discovery: DiscoveryConfig,
    pub walker: WalkerConfig,
    pub scanner: ScannerConfig,
    pub health: HealthConfig,
    pub rules: RulesConfig,
    pub output: OutputConfig,
    pub shell: ShellSettings,
}

/// Controls which pipeline phases execute.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum OperatingMode {
    /// List exports and check them for misconfigurations
    Recon,
    /// Also walk exports; match names and metadata
    #[value(alias = "enum")]
    #[serde(alias = "enum")]
    Enumerate,
    /// Also read files and match their contents
    #[default]
    Scan,
}

impl fmt::Display for OperatingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Recon => "recon",
            Self::Enumerate => "enumerate",
            Self::Scan => "scan",
        })
    }
}

impl OperatingMode {
    #[must_use]
    pub const fn runs_walker(&self) -> bool {
        matches!(self, Self::Enumerate | Self::Scan)
    }

    #[must_use]
    pub const fn runs_content_scan(&self) -> bool {
        matches!(self, Self::Scan)
    }
}

/// How the scan presents itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum DisplayMode {
    /// Dashboard in a foreground terminal from 80x20, else lines
    #[default]
    Auto,
    /// Dashboard even with stdout redirected; needs a terminal
    Tui,
    /// One line per finding
    Plain,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScopeConfig {
    pub targets: Vec<String>,
    pub target_file: Option<ListSource>,
    #[serde(alias = "excludes")]
    pub exclude: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    pub exclude_file: Vec<ListSource>,
    #[serde(alias = "local_path")]
    pub local_paths: Vec<PathBuf>,
}

/// A line-per-entry list read from a file or, for `-`, from stdin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListSource {
    Stdin,
    File(PathBuf),
}

impl FromStr for ListSource {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(if s == "-" {
            Self::Stdin
        } else {
            Self::File(PathBuf::from(s))
        })
    }
}

impl fmt::Display for ListSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stdin => f.write_str("-"),
            Self::File(p) => write!(f, "{}", p.display()),
        }
    }
}

impl Serialize for ListSource {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Stdin => s.serialize_str("-"),
            Self::File(p) => p.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for ListSource {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let p = PathBuf::deserialize(d)?;
        Ok(if p.as_os_str() == "-" {
            Self::Stdin
        } else {
            Self::File(p)
        })
    }
}

fn one_or_many<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        One(T),
        Many(Vec<T>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(t) => vec![t],
        OneOrMany::Many(v) => v,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    Remote,
    Local,
}

impl ScopeConfig {
    #[must_use]
    pub fn kind(&self) -> Option<ScopeKind> {
        if !self.local_paths.is_empty() {
            Some(ScopeKind::Local)
        } else if !self.targets.is_empty() || self.target_file.is_some() {
            Some(ScopeKind::Remote)
        } else {
            None
        }
    }

    /// Targets, then the target list (`file:<path>` or `stdin`), then local paths.
    #[must_use]
    pub fn describe(&self) -> Vec<String> {
        let mut out = self.targets.clone();
        match &self.target_file {
            Some(ListSource::Stdin) => out.push("stdin".to_owned()),
            Some(ListSource::File(p)) => out.push(format!("file:{}", p.display())),
            None => {}
        }
        out.extend(self.local_paths.iter().map(|p| p.display().to_string()));
        out
    }

    #[must_use]
    pub fn label(&self) -> String {
        const SHOWN: usize = 3;
        let all = self.describe();
        let mut label = all
            .iter()
            .take(SHOWN)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if all.len() > SHOWN {
            label.push_str(&format!(" (+{} more)", all.len() - SHOWN));
        }
        label
    }

    pub(crate) fn stdin_uses(&self) -> usize {
        self.target_file
            .iter()
            .chain(&self.exclude_file)
            .filter(|s| **s == ListSource::Stdin)
            .count()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NfsConfig {
    pub version: NfsVersionPref,
    pub privileged_port: PrivilegedPort,
    pub proxy: Option<ProxyConfig>,
    pub connect_timeout_secs: u64,
    pub rpc_timeout_secs: u64,
    pub dir_timeout_secs: u64,
    pub max_dir_entries: usize,
    pub max_reply_bytes: u32,
    pub client_name: String,
    pub max_connections_per_host: usize,
}

impl Default for NfsConfig {
    fn default() -> Self {
        Self {
            version: NfsVersionPref::default(),
            privileged_port: PrivilegedPort::default(),
            proxy: None,
            connect_timeout_secs: defaults::CONNECT_TIMEOUT_SECS,
            rpc_timeout_secs: defaults::RPC_TIMEOUT_SECS,
            dir_timeout_secs: defaults::DIR_TIMEOUT_SECS,
            max_dir_entries: defaults::MAX_DIR_ENTRIES,
            max_reply_bytes: defaults::MAX_REPLY_BYTES,
            client_name: defaults::CLIENT_NAME.to_owned(),
            max_connections_per_host: defaults::MAX_CONNECTIONS_PER_HOST,
        }
    }
}

impl NfsConfig {
    #[must_use]
    pub fn connect_options(&self) -> ConnectOptions {
        ConnectOptions {
            privileged_port: self.privileged_port,
            proxy: self.proxy.clone(),
            connect_timeout: self.connect_timeout(),
            rpc_timeout: self.rpc_timeout(),
            dir_timeout: Duration::from_secs(self.dir_timeout_secs),
            max_dir_entries: self.max_dir_entries,
            max_reply_bytes: self.max_reply_bytes,
            client_name: self.client_name.clone(),
        }
    }

    #[must_use]
    pub const fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_secs)
    }

    #[must_use]
    pub const fn rpc_timeout(&self) -> Duration {
        Duration::from_secs(self.rpc_timeout_secs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    pub uid: u32,
    pub gid: u32,
    pub uid_cycle: bool,
    pub max_uid_attempts: usize,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            uid: defaults::UID,
            gid: defaults::GID,
            uid_cycle: defaults::UID_CYCLE,
            max_uid_attempts: defaults::MAX_UID_ATTEMPTS,
        }
    }
}

impl AuthConfig {
    #[must_use]
    pub fn creds(&self) -> AuthCreds {
        AuthCreds::new(self.uid, self.gid)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiscoveryConfig {
    pub tasks: usize,
    pub timeout_secs: u64,
    #[serde(alias = "check_subtree_bypass")]
    pub check_subtree_escape: bool,
    pub root_squash_probe: bool,
    pub max_targets: u64,
    pub unchecked_proxy_names: bool,
    pub probe_concurrency: usize,
    pub probe_timeout_ms: u64,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            tasks: defaults::DISCOVERY_TASKS,
            timeout_secs: defaults::DISCOVERY_TIMEOUT_SECS,
            check_subtree_escape: defaults::CHECK_SUBTREE_ESCAPE,
            root_squash_probe: defaults::ROOT_SQUASH_PROBE,
            max_targets: defaults::MAX_TARGETS,
            unchecked_proxy_names: defaults::UNCHECKED_PROXY_NAMES,
            probe_concurrency: defaults::PROBE_CONCURRENCY,
            probe_timeout_ms: defaults::PROBE_TIMEOUT_MS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WalkerConfig {
    pub tasks: usize,
    pub max_depth: usize,
    pub parallel_dirs: usize,
    pub retries: usize,
    pub retry_delay_ms: u64,
    pub max_dirs_per_export: u64,
    pub max_files_per_export: u64,
    pub max_queued_dirs: usize,
    pub max_export_secs: u64,
}

impl Default for WalkerConfig {
    fn default() -> Self {
        Self {
            tasks: defaults::WALKER_TASKS,
            max_depth: defaults::MAX_DEPTH,
            parallel_dirs: defaults::PARALLEL_DIRS,
            retries: defaults::WALK_RETRIES,
            retry_delay_ms: defaults::WALK_RETRY_DELAY_MS,
            max_dirs_per_export: defaults::MAX_DIRS_PER_EXPORT,
            max_files_per_export: defaults::MAX_FILES_PER_EXPORT,
            max_queued_dirs: defaults::MAX_QUEUED_DIRS,
            max_export_secs: defaults::MAX_EXPORT_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScannerConfig {
    pub tasks: usize,
    pub max_scan_size: u64,
    pub read_chunk_size: u32,
    pub task_timeout_secs: u64,
    pub retries: usize,
    pub retry_delay_ms: u64,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            tasks: defaults::SCANNER_TASKS,
            max_scan_size: defaults::MAX_SCAN_SIZE,
            read_chunk_size: defaults::READ_CHUNK_SIZE,
            task_timeout_secs: defaults::TASK_TIMEOUT_SECS,
            retries: defaults::SCAN_RETRIES,
            retry_delay_ms: defaults::SCAN_RETRY_DELAY_MS,
        }
    }
}

/// Host circuit breaker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthConfig {
    pub min_samples: u32,
    pub cooldown_secs: u64,
    pub max_down_secs: u64,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            min_samples: defaults::HEALTH_MIN_SAMPLES,
            cooldown_secs: defaults::COOLDOWN_SECS,
            max_down_secs: defaults::MAX_DOWN_SECS,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulesConfig {
    /// Replaces the embedded rules.
    pub dir: Option<PathBuf>,
    /// Merged with the embedded (or `dir`) rules.
    pub extra: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OutputConfig {
    pub db_path: PathBuf,
    pub min_severity: Triage,
    pub display: DisplayMode,
    /// Keep the dashboard open after a completed scan until the user closes it.
    pub linger: bool,
    /// `None`: findings never change the exit status.
    pub fail_on: Option<Triage>,
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            db_path: PathBuf::from(defaults::DB_FILE),
            min_severity: Triage::Green,
            display: DisplayMode::default(),
            linger: defaults::LINGER,
            fail_on: None,
        }
    }
}

/// `niffler shell` only. Connection, identity and walk settings come from the other sections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShellSettings {
    pub history: bool,
    /// `None`: `$HOME/.niffler_history`, or no history when `HOME` is unset.
    pub history_file: Option<PathBuf>,
    /// Outer limit for one shell NFS operation; at least `2 * nfs.rpc_timeout_secs + 1`.
    pub op_timeout_secs: u64,
    /// 0 = unlimited.
    pub cat_max_bytes: u64,
    /// Initial `uid auto` state; `auth.uid_cycle` is for scans.
    pub auto_cycle: bool,
    pub complete_remote: bool,
    pub completion_timeout_ms: u64,
}

impl Default for ShellSettings {
    fn default() -> Self {
        Self {
            history: defaults::SHELL_HISTORY,
            history_file: None,
            op_timeout_secs: defaults::OP_TIMEOUT_SECS,
            cat_max_bytes: defaults::CAT_MAX_BYTES,
            auto_cycle: defaults::SHELL_AUTO_CYCLE,
            complete_remote: defaults::COMPLETE_REMOTE,
            completion_timeout_ms: defaults::COMPLETION_TIMEOUT_MS,
        }
    }
}

impl ShellSettings {
    #[must_use]
    pub fn history_path(&self) -> Option<PathBuf> {
        if !self.history {
            return None;
        }
        self.history_file.clone().or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(defaults::HISTORY_FILE))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scan_label_lists_three_sources_and_counts_the_rest() {
        let scope = |targets: &[&str], file: Option<&str>, local: &[&str]| ScopeConfig {
            targets: targets.iter().map(|s| (*s).to_owned()).collect(),
            target_file: file.map(|f| f.parse().unwrap()),
            local_paths: local.iter().map(PathBuf::from).collect(),
            ..ScopeConfig::default()
        };
        for (scope, want) in [
            (scope(&["a", "b"], Some("/h.txt"), &[]), "a, b, file:/h.txt"),
            (
                scope(&["a", "b", "c", "d"], Some("-"), &[]),
                "a, b, c (+2 more)",
            ),
            (scope(&[], Some("-"), &[]), "stdin"),
            (scope(&[], None, &["/a", "/b"]), "/a, /b"),
        ] {
            assert_eq!(scope.label(), want);
        }
    }

    #[test]
    fn shell_history_defaults_to_the_home_directory_and_can_be_off() {
        let home = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".niffler_history"));
        for (history, file, want) in [
            (true, None, home),
            (true, Some("/h/x"), Some("/h/x".into())),
            (false, Some("/h/x"), None),
        ] {
            let s = ShellSettings {
                history,
                history_file: file.map(PathBuf::from),
                ..ShellSettings::default()
            };
            assert_eq!(s.history_path(), want, "history={history} file={file:?}");
        }
    }
}
