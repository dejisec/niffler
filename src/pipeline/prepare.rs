//! Everything a scan checks and opens before any display starts or any phase runs.

use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::classifier::{RuleError, RuleSet, RuleSources};
use crate::config::{
    ConfigError, ListSource, NifflerConfig, OperatingMode, RulesConfig, ScopeConfig, ScopeKind,
};
use crate::discovery::{SystemResolver, TargetError, TargetInputs, TargetSet};
use crate::nfs::connector::UnavailableConnector;
use crate::nfs::options::NfsSetupError;
use crate::nfs::{ConnectorFactory, NfsVersion, SourcePorts};
use crate::output::{OutputError, Sink};
use crate::store::{ScanId, ScanKind, ScanOutcome, ScanStart, ScanTotals, Store, StoreError};
use crate::sys::{self, NofileLimit};
use crate::walker::{LocalRoot, SkipSet};

use super::channels::ExportMsg;
use super::conn::ConnLimits;
use super::report::exit_code;
use super::stats::PipelineStats;

const LOCAL_PATH_TIMEOUT: Duration = Duration::from_secs(10);

/// stdio, SQLite (db, wal, shm, journal), logs, the runtime.
pub(crate) const RESERVED_FDS: u64 = 64;
/// Blocking local reads and the local walker.
pub(crate) const LOCAL_FDS: u64 = 32;
/// v4: the relay's listener side, its upstream and the libnfs socket; v3 uses one.
pub(crate) const FDS_PER_CONN: u64 = 3;
pub(crate) const MIN_CONNS: u64 = 4;
const MAX_CONNS: u64 = 4096;
/// Each connection can hold two reserved ports at once (v4: the relay upstream and libnfs's
/// loopback hop; v3: the NFS socket and a cache-miss MNT), so this stays well inside the
/// 724-port range with room for TIME_WAIT and other processes.
pub(crate) const PRIVILEGED_CONN_CAP: u64 = 340;
const ASSUMED_SOFT_LIMIT: u64 = 1024;

/// The sweep's two sockets per in-flight probe plus one listing socket per host task.
fn probe_sockets(config: &NifflerConfig) -> u64 {
    2 * config.discovery.probe_concurrency as u64 + config.discovery.tasks as u64
}

/// The global connection cap the soft fd limit allows, or `(soft, needed)` below the minimum.
pub(crate) fn conn_budget(
    soft: u64,
    probe_sockets: u64,
    privileged: bool,
) -> Result<NonZeroUsize, (u64, u64)> {
    let fixed = RESERVED_FDS + LOCAL_FDS + probe_sockets;
    let needed = fixed + MIN_CONNS * FDS_PER_CONN;
    if soft < needed {
        return Err((soft, needed));
    }
    let mut conns = ((soft - fixed) / FDS_PER_CONN).clamp(MIN_CONNS, MAX_CONNS);
    if privileged {
        conns = conns.min(PRIVILEGED_CONN_CAP);
    }
    let conns = usize::try_from(conns).unwrap_or(usize::MAX);
    NonZeroUsize::new(conns).ok_or((soft, needed))
}

/// A scan that passed every startup check: rules compiled, targets resolved, the database
/// open and the scan row `running`.
pub struct Prepared {
    pub(crate) config: Arc<NifflerConfig>,
    pub(crate) rules: Arc<RuleSet>,
    pub(crate) scope: ResolvedScope,
    pub(crate) connectors: Option<ConnectorFactory>,
    pub(crate) store: Store,
    pub(crate) sink: Sink,
    pub(crate) stats: Arc<PipelineStats>,
    pub(crate) skip: Arc<SkipSet>,
    pub(crate) discovered: Option<Vec<ExportMsg>>,
    /// Remote scope: the manager's caps, with the fd budget applied.
    pub(crate) limits: Option<ConnLimits>,
    pub(crate) header: ScanHeader,
}

/// For the display.
#[derive(Debug, Clone)]
pub struct ScanHeader {
    pub mode: OperatingMode,
    /// The scan record's targets, exclusions included as `!` entries.
    pub targets: Vec<String>,
    /// Canonical local roots (local scope only).
    pub local_roots: Vec<PathBuf>,
    pub scan_id: ScanId,
    pub rules: usize,
}

impl Prepared {
    #[must_use]
    pub fn config(&self) -> &NifflerConfig {
        &self.config
    }

    #[must_use]
    pub fn stats(&self) -> Arc<PipelineStats> {
        Arc::clone(&self.stats)
    }

    #[must_use]
    pub fn header(&self) -> &ScanHeader {
        &self.header
    }

    /// `None` for a local scan.
    #[must_use]
    pub fn source_ports(&self) -> Option<SourcePorts> {
        self.connectors.as_ref().map(ConnectorFactory::source_ports)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_connectors(mut self, f: ConnectorFactory) -> Self {
        self.connectors = Some(f);
        self
    }

    /// Hands these exports to the walker instead of running discovery.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_discovered(mut self, exports: Vec<ExportMsg>) -> Self {
        self.discovered = Some(exports);
        self
    }
}

pub(crate) enum ResolvedScope {
    Remote(Arc<TargetSet>),
    Local(Vec<LocalRoot>),
}

#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("cannot load rules")]
    Rules(#[from] RuleError),
    #[error(transparent)]
    Targets(#[from] TargetError),
    #[error("local path {}", path.display())]
    LocalPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("local path {} did not respond within {secs}s (hung mount?)", path.display())]
    LocalPathTimeout { path: PathBuf, secs: u64 },
    #[error(transparent)]
    Connect(#[from] NfsSetupError),
    #[error("cannot use the output database{}", unnamed(path, source))]
    Store {
        path: PathBuf,
        #[source]
        source: StoreError,
    },
    #[error("cannot start recording the scan")]
    Output(#[source] OutputError),
    #[error(
        "the open-file limit ({soft}) is below the {needed} this scan needs; raise the \
         hard limit (ulimit -Hn) as root, or lower --probe-concurrency or --discovery-tasks"
    )]
    FdLimit { soft: u64, needed: u64 },
}

/// The database path, unless the message of `source` has it already.
fn unnamed(path: &Path, source: &StoreError) -> String {
    let path = path.display().to_string();
    if source.to_string().contains(&path) {
        String::new()
    } else {
        format!(" {path}")
    }
}

impl PrepareError {
    /// 2 when changing the command or configuration fixes it, 1 for the environment.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        let usage = match self {
            Self::Config(_)
            | Self::Rules(_)
            | Self::Targets(_)
            | Self::LocalPath { .. }
            | Self::FdLimit { .. } => true,
            Self::Connect(e) => !matches!(e, NfsSetupError::ProxyResolve { .. }),
            Self::LocalPathTimeout { .. } => false,
            Self::Store { source, .. } | Self::Output(OutputError::Store(source)) => {
                source.is_usage()
            }
            Self::Output(_) => false,
        };
        if usage {
            exit_code::USAGE
        } else {
            exit_code::FAILURE
        }
    }
}

/// Cheapest and most likely wrong first: the store opens before targets are resolved, so a
/// bad database fails without network access, and after the rules and the source-port
/// policy, so neither leaves an empty database behind. A proxy that does not resolve is still
/// recorded as a failed scan.
///
/// `None` when `stop` came before the scan was recorded, which is after every network wait
/// (target and proxy names). Later it changes nothing here: [`run`](super::run) then ends the
/// scan and records it as interrupted, where dropping this would leave it `running`.
pub async fn prepare_until(
    config: NifflerConfig,
    stop: &CancellationToken,
) -> Result<Option<Prepared>, PrepareError> {
    let checked = tokio::select! {
        biased;
        () = stop.cancelled() => return Ok(None),
        r = check(config) => r?,
    };
    record(checked, sys::nofile_limit).await.map(Some)
}

#[cfg(any(test, feature = "test-support"))]
pub async fn prepare(config: NifflerConfig) -> Result<Prepared, PrepareError> {
    record(check(config).await?, sys::nofile_limit).await
}

/// A scan that is not recorded yet.
struct Checked {
    config: NifflerConfig,
    rules: Arc<RuleSet>,
    scope: ResolvedScope,
    connectors: Option<ConnectorFactory>,
    store: Store,
    /// Why the proxy cannot be used.
    preflight: Option<NfsSetupError>,
}

async fn check(config: NifflerConfig) -> Result<Checked, PrepareError> {
    config.validate()?;
    let kind = config.require_scope()?;
    let connectors = match kind {
        ScopeKind::Remote => Some(ConnectorFactory::new(
            config.nfs.connect_options(),
            config.nfs.version.forced(),
        )?),
        ScopeKind::Local => None,
    };
    let rules = Arc::new(RuleSet::load(&RuleSources::from(&config.rules))?);
    let path = &config.output.db_path;
    let store = Store::open_rw(path)
        .await
        .map_err(|source| PrepareError::Store {
            path: path.clone(),
            source,
        })?;
    let scope = match kind {
        ScopeKind::Local => ResolvedScope::Local(local_roots(&config.scope.local_paths).await?),
        ScopeKind::Remote => {
            let resolver = SystemResolver {
                timeout: Duration::from_secs(config.discovery.timeout_secs),
            };
            let targets = TargetSet::build(TargetInputs::from(&config), &resolver).await?;
            ResolvedScope::Remote(Arc::new(targets))
        }
    };
    let preflight = match &connectors {
        Some(f) => f.preflight().await.err(),
        None => None,
    };
    Ok(Checked {
        config,
        rules,
        scope,
        connectors,
        store,
        preflight,
    })
}

async fn record(
    checked: Checked,
    nofile: impl FnOnce() -> io::Result<NofileLimit>,
) -> Result<Prepared, PrepareError> {
    let Checked {
        config,
        rules,
        scope,
        connectors,
        store,
        preflight,
    } = checked;
    let skip = Arc::new(match &scope {
        ResolvedScope::Local(_) => SkipSet::for_database(&config.output.db_path),
        ResolvedScope::Remote(_) => SkipSet::default(),
    });
    let stats = Arc::new(PipelineStats::default());
    let start = scan_start(&config);
    let targets = start.targets.clone();
    let sink = Sink::begin(&store, start, config.output.min_severity)
        .await
        .map_err(PrepareError::Output)?
        .with_counters(Arc::clone(&stats.sink));
    let late = match (preflight, &connectors) {
        (Some(e), _) => Err(e.into()),
        (None, Some(f)) => conn_limits(&config, f.uses_privileged_port(), nofile).map(Some),
        (None, None) => Ok(None),
    };
    let limits = match late {
        Ok(limits) => limits,
        Err(e) => {
            if let Err(finish) = sink
                .finish(
                    ScanOutcome::Failed(e.to_string()),
                    ScanTotals::default(),
                    serde_json::Value::Null,
                )
                .await
            {
                tracing::warn!("cannot record the failed scan: {finish}");
            }
            return Err(e);
        }
    };
    let header = ScanHeader {
        mode: config.mode,
        targets,
        local_roots: match &scope {
            ResolvedScope::Local(roots) => roots.iter().map(|r| r.path.clone()).collect(),
            ResolvedScope::Remote(_) => Vec::new(),
        },
        scan_id: sink.scan_id(),
        rules: rules.len(),
    };
    Ok(Prepared {
        config: Arc::new(config),
        rules,
        scope,
        connectors,
        store,
        sink,
        stats,
        skip,
        discovered: None,
        limits,
        header,
    })
}

fn conn_limits(
    config: &NifflerConfig,
    privileged: bool,
    nofile: impl FnOnce() -> io::Result<NofileLimit>,
) -> Result<ConnLimits, PrepareError> {
    let soft = nofile().map_or_else(
        |e| {
            tracing::warn!("cannot read the open-file limit ({e}); assuming {ASSUMED_SOFT_LIMIT}");
            ASSUMED_SOFT_LIMIT
        },
        |l| l.soft,
    );
    let probe_sockets = probe_sockets(config);
    let max_total = conn_budget(soft, probe_sockets, privileged)
        .map_err(|(soft, needed)| PrepareError::FdLimit { soft, needed })?;
    tracing::debug!(
        soft,
        probe_sockets,
        privileged,
        max_total,
        "connection budget"
    );
    if max_total.get() < config.nfs.max_connections_per_host {
        tracing::warn!(
            "the open-file limit allows only {max_total} NFS connections in total, below \
             --max-connections-per-host {}; raise the hard limit (ulimit -Hn) or lower that option",
            config.nfs.max_connections_per_host
        );
    }
    Ok(ConnLimits::from_config(config, max_total))
}

async fn local_roots(paths: &[PathBuf]) -> Result<Vec<LocalRoot>, PrepareError> {
    let mut roots: Vec<LocalRoot> = Vec::with_capacity(paths.len());
    for p in paths {
        let root = resolve_local_path(p).await?;
        match roots.iter().find(|r| r.dev_ino == root.dev_ino) {
            Some(first) => tracing::warn!(
                "local path {} is {} again; walking it once",
                p.display(),
                first.path.display()
            ),
            None => roots.push(root),
        }
    }
    Ok(roots)
}

/// Off the runtime and bounded, because a hung mount blocks `stat` forever.
async fn resolve_local_path(path: &Path) -> Result<LocalRoot, PrepareError> {
    let owned = path.to_owned();
    let probe = tokio::task::spawn_blocking(move || LocalRoot::resolve(&owned));
    let failed = |source| PrepareError::LocalPath {
        path: path.to_owned(),
        source,
    };
    match tokio::time::timeout(LOCAL_PATH_TIMEOUT, probe).await {
        Err(_) => Err(PrepareError::LocalPathTimeout {
            path: path.to_owned(),
            secs: LOCAL_PATH_TIMEOUT.as_secs(),
        }),
        Ok(Err(join)) => Err(failed(std::io::Error::other(join))),
        Ok(Ok(Err(e))) => Err(failed(e)),
        Ok(Ok(Ok(root))) => Ok(root),
    }
}

impl From<&RulesConfig> for RuleSources {
    fn from(c: &RulesConfig) -> Self {
        Self {
            dir: c.dir.clone(),
            extra: c.extra.clone(),
        }
    }
}

const fn scan_kind(mode: OperatingMode) -> ScanKind {
    match mode {
        OperatingMode::Recon => ScanKind::Recon,
        OperatingMode::Enumerate => ScanKind::Enumerate,
        OperatingMode::Scan => ScanKind::Scan,
    }
}

fn scan_start(config: &NifflerConfig) -> ScanStart {
    ScanStart {
        kind: scan_kind(config.mode),
        targets: recorded_targets(&config.scope),
        settings: serde_json::json!({
            "mode": config.mode.to_string(),
            "min_severity": config.output.min_severity,
            "nfs_version": config.nfs.version,
            "excludes": config.scope.exclude,
            "uid": config.auth.uid,
            "gid": config.auth.gid,
            "max_scan_size": config.scanner.max_scan_size,
            "max_depth": config.walker.max_depth,
            "proxy": config.nfs.proxy.is_some(),
        }),
    }
}

/// Exclusions are added with a `!`, so the record says what was left out.
fn recorded_targets(scope: &ScopeConfig) -> Vec<String> {
    let mut out = scope.describe();
    out.extend(scope.exclude.iter().map(|e| format!("!{e}")));
    out.extend(scope.exclude_file.iter().map(|s| match s {
        ListSource::Stdin => "!stdin".to_owned(),
        ListSource::File(p) => format!("!file:{}", p.display()),
    }));
    out
}

pub(crate) fn local_connectors() -> ConnectorFactory {
    ConnectorFactory::uniform(Arc::new(UnavailableConnector {
        version: NfsVersion::V3,
        reason: "a local-path scan makes no NFS connections",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OutputConfig;
    use crate::nfs::options::PrivilegedPort;
    use crate::store::ScanRecord;

    fn config(work: &Path, targets: &[&str]) -> NifflerConfig {
        NifflerConfig {
            scope: ScopeConfig {
                targets: targets.iter().map(|t| (*t).to_owned()).collect(),
                ..ScopeConfig::default()
            },
            output: OutputConfig {
                db_path: work.join("niffler.db"),
                ..OutputConfig::default()
            },
            ..NifflerConfig::default()
        }
    }

    fn open_files(soft: u64) -> impl FnOnce() -> io::Result<NofileLimit> {
        move || {
            Ok(NofileLimit {
                soft,
                hard: soft,
                previous_soft: soft,
            })
        }
    }

    async fn scans(db: &Path) -> Vec<ScanRecord> {
        let store = Store::open_ro(db).await.unwrap();
        store.scans(None).await.unwrap()
    }

    /// The error with its causes, as a user sees it.
    fn reason(e: &dyn std::error::Error) -> String {
        std::iter::successors(e.source(), |e| e.source())
            .fold(e.to_string(), |text, cause| format!("{text}: {cause}"))
    }

    fn rules(dir: &Path, toml: &str) -> Option<PathBuf> {
        std::fs::write(dir.join("rules.toml"), toml).unwrap();
        Some(dir.to_owned())
    }

    const RULE: &str = r#"
[[rules]]
name = "Mine"
scope = "FileEnumeration"
match_location = "FileName"
match_type = "Regex"
patterns = ["mine"]
action = "Snaffle"
triage = "Red"
"#;

    #[tokio::test]
    async fn an_unusable_setup_is_refused_with_its_reason_and_records_no_scan() {
        type Break = fn(&Path, &mut NifflerConfig);
        /// What; how; exit code; the reason; whether the database was opened by then.
        type Case = (&'static str, Break, u8, &'static str, bool);
        let cases: [Case; 14] = [
            (
                "no scope",
                |_, c| c.scope.targets.clear(),
                2,
                "no targets",
                false,
            ),
            (
                "option out of range",
                |_, c| c.nfs.max_reply_bytes = 1,
                2,
                "nfs.max_reply_bytes",
                false,
            ),
            (
                "reserved ports through a proxy",
                |_, c| {
                    c.nfs.privileged_port = PrivilegedPort::Always;
                    c.nfs.proxy = Some("socks5h://127.0.0.1:1".parse().unwrap());
                },
                2,
                "a SOCKS proxy picks the source port",
                false,
            ),
            (
                "no such rules directory",
                |w, c| c.rules.dir = Some(w.join("no-rules")),
                2,
                "no-rules",
                false,
            ),
            (
                "no rules in the extra directory",
                |w, c| c.rules.extra = Some(w.to_owned()),
                2,
                "cannot load rules: ",
                false,
            ),
            (
                "unknown rule scope",
                |w, c| c.rules.extra = rules(w, &RULE.replace("FileEnumeration", "Nowhere")),
                2,
                "unknown variant `Nowhere`",
                false,
            ),
            (
                "bad pattern",
                |w, c| c.rules.extra = rules(w, &RULE.replace("\"mine\"", "\"(mine\"")),
                2,
                "rule 'Mine': pattern '(mine' is not a valid regex",
                false,
            ),
            (
                "no directory for the database",
                |w, c| c.output.db_path = w.join("missing/x.db"),
                1,
                "missing/x.db",
                false,
            ),
            (
                "not a database",
                |w, c| {
                    c.output.db_path = w.join("notes.txt");
                    std::fs::write(&c.output.db_path, "nothing like a database\n").unwrap();
                },
                2,
                "notes.txt",
                false,
            ),
            (
                "every target excluded",
                |_, c| c.scope.exclude = vec!["192.0.2.0/24".into()],
                2,
                "excluded",
                true,
            ),
            (
                "empty target file",
                |w, c| {
                    std::fs::write(w.join("hosts.txt"), "# filled in later\n").unwrap();
                    c.scope.targets.clear();
                    c.scope.target_file = Some(ListSource::File(w.join("hosts.txt")));
                },
                2,
                "hosts.txt",
                true,
            ),
            (
                "too many targets",
                |_, c| c.scope.targets = vec!["10.0.0.0/8".into()],
                2,
                "above --max-targets",
                true,
            ),
            (
                "malformed target",
                |_, c| c.scope.targets = vec!["10.0.0.0/33".into()],
                2,
                "invalid target '10.0.0.0/33': invalid prefix length",
                true,
            ),
            (
                "no such local path",
                |w, c| {
                    c.scope.targets.clear();
                    c.scope.local_paths = vec![w.join("absent")];
                },
                2,
                "absent",
                true,
            ),
        ];
        for (what, unusable, code, why, opened) in cases {
            let work = tempfile::tempdir().unwrap();
            let mut cfg = config(work.path(), &["192.0.2.1"]);
            unusable(work.path(), &mut cfg);
            let db = work.path().join("niffler.db");
            let Err(e) = prepare(cfg).await else {
                panic!("{what}: accepted");
            };
            let text = reason(&e);
            assert!(text.contains(why), "{what}: {text}");
            assert_eq!(e.exit_code(), code, "{what}");
            assert_eq!(db.exists(), opened, "{what}: a database was left behind");
            if opened {
                assert!(scans(&db).await.is_empty(), "{what}");
            }
        }

        // Neither can be provoked here, and no change of the command helps.
        let hung_mount = PrepareError::LocalPathTimeout {
            path: "/mnt".into(),
            secs: 10,
        };
        let stuck = PrepareError::Output(OutputError::FinishTimeout(LOCAL_PATH_TIMEOUT));
        assert_eq!([hung_mount.exit_code(), stuck.exit_code()], [1, 1]);
    }

    #[tokio::test]
    async fn a_scan_that_fails_once_it_is_recorded_is_recorded_as_failed() {
        // Too long for a DNS label, so it fails without a query.
        let proxy = format!("socks5h://{}.example:1080", "x".repeat(64));
        for (what, proxy, soft, code, why) in [
            (
                "open files",
                None,
                100,
                2,
                "the open-file limit (100) is below",
            ),
            (
                "proxy",
                Some(proxy),
                9999,
                1,
                "cannot resolve proxy socks5h://xxx",
            ),
        ] {
            let work = tempfile::tempdir().unwrap();
            let mut cfg = config(work.path(), &["192.0.2.1"]);
            cfg.nfs.proxy = proxy.map(|p| p.parse().unwrap());
            let db = cfg.output.db_path.clone();
            let Err(e) = record(check(cfg).await.unwrap(), open_files(soft)).await else {
                panic!("{what}: accepted");
            };
            assert_eq!(e.exit_code(), code, "{what}");
            let scans = scans(&db).await;
            assert_eq!(scans.len(), 1, "{what}");
            assert_eq!(scans[0].status, crate::store::ScanStatus::Failed, "{what}");
            let recorded = scans[0].error.as_deref().unwrap();
            assert!(recorded.contains(why), "{what}: {recorded}");
        }
    }

    #[test]
    fn connections_fit_the_open_file_limit_and_the_reserved_ports() {
        let mut cfg = config(Path::new("/tmp"), &["192.0.2.1"]);
        for (what, probes, tasks, soft, privileged, want) in [
            ("typical", 128, 10, 1024, false, Ok((1024 - 96 - 266) / 3)),
            ("typical, reserved ports", 128, 10, 1024, true, Ok(220)),
            (
                "fewer probes",
                16,
                10,
                1024,
                false,
                Ok((1024 - 96 - 42) / 3),
            ),
            (
                "high limit",
                128,
                10,
                8192,
                false,
                Ok((8192 - 96 - 266) / 3),
            ),
            ("high limit, reserved ports", 128, 10, 8192, true, Ok(340)),
            ("unlimited", 128, 10, u64::MAX, false, Ok(4096)),
            ("just enough", 128, 10, 374, false, Ok(4)),
            ("one short", 128, 10, 373, false, Err((373, 374))),
        ] {
            cfg.discovery.probe_concurrency = probes;
            cfg.discovery.tasks = tasks;
            let got = conn_limits(&cfg, privileged, open_files(soft));
            let got = got.map(|l| l.max_total.get()).map_err(|e| match e {
                PrepareError::FdLimit { soft, needed } => (soft, needed),
                e => panic!("{what}: {e:?}"),
            });
            assert_eq!(got, want, "{what}");
        }
        let unknown = conn_limits(&cfg, false, || Err(io::ErrorKind::Unsupported.into()));
        assert_eq!(unknown.unwrap().max_total.get(), 220, "assumes 1024");
    }

    #[tokio::test]
    async fn the_scan_record_says_what_is_scanned_and_what_is_left_out() {
        let work = tempfile::tempdir().unwrap();
        let (list, skip) = (work.path().join("hosts.txt"), work.path().join("skip.txt"));
        std::fs::write(&list, "192.0.2.2\n").unwrap();
        std::fs::write(&skip, "192.0.2.3\n").unwrap();
        let mut cfg = config(work.path(), &["192.0.2.1"]);
        cfg.rules.dir = rules(work.path(), RULE);
        cfg.scope.target_file = Some(ListSource::File(list.clone()));
        cfg.scope.exclude = vec!["192.0.2.9".into()];
        cfg.scope.exclude_file = vec![ListSource::File(skip.clone())];
        let db = cfg.output.db_path.clone();
        let p = prepare(cfg).await.unwrap();
        let want = [
            "192.0.2.1".to_owned(),
            format!("file:{}", list.display()),
            "!192.0.2.9".to_owned(),
            format!("!file:{}", skip.display()),
        ];
        assert_eq!(p.header().targets, want);
        assert_eq!(p.header().rules, 1, "only the configured rule");
        let recorded = &scans(&db).await[0];
        assert_eq!(recorded.id, p.header().scan_id);
        assert_eq!(recorded.targets, want);

        let root = std::fs::canonicalize(work.path()).unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        let mut cfg = config(work.path(), &[]);
        cfg.scope.local_paths = ["sub/..", "", "sub"].map(|p| root.join(p)).into();
        cfg.nfs.proxy = Some("socks5h://never.resolved.invalid:1080".parse().unwrap());
        let p = prepare(cfg).await.expect("a local scan needs no proxy");
        assert_eq!(p.header().local_roots, [root.clone(), root.join("sub")]);
        assert_eq!(p.source_ports(), None);
    }
}
