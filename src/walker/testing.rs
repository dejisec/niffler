//! Walks the fake NFS server, optionally with the real scanner behind the walker, and collects
//! everything that comes out.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{VisitedRegistry, WalkEnv, WalkError, WalkLimits, WalkSummary, WalkTap};
use crate::classifier::RuleSet;
use crate::config::{NifflerConfig, OperatingMode};
use crate::core::{ExportWalkReport, Finding, ServerPath, WalkStatus};
use crate::nfs::NfsVersion;
use crate::nfs::fake::{FakeServer, FaultOp};
use crate::output::{SinkEvent, SinkTx};
use crate::pipeline::{
    ConnLimits, ConnectionManager, CredConfig, CreditLimits, ExportMsg, FileCredits, FileJob,
    PipelineStats, StatsSnapshot,
};
use crate::scanner::{self, CoreLimits, ScanCore, ScanEnv, ScanLimits, ScanMode, ScannerError};

pub(crate) const H: &str = "192.0.2.30";
pub(crate) const H2: &str = "192.0.2.31";

/// Far more than any walk needs; only a hang gets there, and the clock is paused.
const FOREVER: Duration = Duration::from_secs(365 * 24 * 3600);

pub(crate) fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

pub(crate) fn msg(export: &str) -> ExportMsg {
    msg_on(H, export, NfsVersion::V3)
}

pub(crate) fn msg_on(host: &str, export: &str, version: NfsVersion) -> ExportMsg {
    ExportMsg::new(host, ServerPath::from_raw_str(export), version)
}

pub(crate) fn embedded() -> Arc<RuleSet> {
    Arc::new(RuleSet::embedded().unwrap())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gone {
    Scanner,
    Sink,
}

pub(crate) struct Setup {
    pub fake: FakeServer,
    /// Retries do not back off, so paused time counts only what a test puts in.
    pub cfg: NifflerConfig,
    pub rules: Arc<RuleSet>,
    pub credits: CreditLimits,
    pub max_conns: NonZeroUsize,
    /// Runs the real scanner on the files instead of collecting them.
    pub scan: bool,
    pub cancel: CancellationToken,
    pub gone: Option<Gone>,
    pub stats: Arc<PipelineStats>,
}

impl Setup {
    pub(crate) fn new(fake: &FakeServer) -> Self {
        let mut cfg = NifflerConfig::default();
        cfg.walker.retry_delay_ms = 0;
        cfg.scanner.retry_delay_ms = 0;
        cfg.mode = OperatingMode::Scan;
        Self {
            fake: fake.clone(),
            cfg,
            rules: Arc::new(RuleSet::empty()),
            credits: CreditLimits::default(),
            max_conns: NonZeroUsize::new(64).unwrap(),
            scan: false,
            cancel: CancellationToken::new(),
            gone: None,
            stats: Arc::default(),
        }
    }

    pub(crate) fn scanning(fake: &FakeServer, rules: Arc<RuleSet>) -> Self {
        Self {
            rules,
            scan: true,
            ..Self::new(fake)
        }
    }

    pub(crate) fn env(
        &self,
        files: mpsc::Sender<FileJob>,
        sink: SinkTx,
        tap: Option<WalkTap>,
    ) -> Arc<WalkEnv> {
        Arc::new(WalkEnv {
            conns: ConnectionManager::with_stats(
                self.fake.factory_with(self.cfg.nfs.connect_options(), None),
                ConnLimits::from_config(&self.cfg, self.max_conns),
                self.cancel.clone(),
                Arc::clone(&self.stats),
            ),
            rules: Arc::clone(&self.rules),
            stats: Arc::clone(&self.stats),
            limits: WalkLimits::from_config(&self.cfg),
            creds: CredConfig::from_config(&self.cfg.auth),
            cancel: self.cancel.clone(),
            files,
            sink,
            visited: VisitedRegistry::default(),
            credits: Arc::new(FileCredits::new(self.credits)),
            tap,
        })
    }

    pub(crate) async fn walk(self, exports: impl IntoIterator<Item = ExportMsg>) -> Walked {
        self.walk_at(exports.into_iter().map(|m| (0, m)).collect())
            .await
    }

    /// Each export arrives that many seconds after the one before it.
    pub(crate) async fn walk_at(self, exports: Vec<(u64, ExportMsg)>) -> Walked {
        let sent = exports.len();
        let start = Instant::now();
        let (sink, mut events) = crate::output::channel(1 << 16, Arc::default());
        let (files_tx, mut files) = mpsc::channel(1024);
        let env = self.env(files_tx, sink.clone(), None);
        let (export_tx, export_rx) = mpsc::channel(sent.max(1));
        tokio::spawn(async move {
            for (after, m) in exports {
                tokio::time::sleep(secs(after)).await;
                if export_tx.send(m).await.is_err() {
                    return;
                }
            }
        });
        if self.gone == Some(Gone::Sink) {
            events.close();
        }
        let collector = tokio::spawn(async move {
            let mut out = (Vec::new(), Vec::new());
            while let Some(ev) = events.recv().await {
                match ev {
                    SinkEvent::Walk(r) => out.0.push((start.elapsed(), r)),
                    SinkEvent::Finding(f) => out.1.push((start.elapsed(), f)),
                    SinkEvent::Discovery(d) => panic!("walker sent {d:?}"),
                }
            }
            out
        });
        let consumer = if self.gone == Some(Gone::Scanner) {
            drop((files, sink));
            tokio::spawn(async { (Vec::new(), Ok(())) })
        } else if self.scan {
            let scan = Arc::new(ScanEnv {
                core: ScanCore::new(
                    Arc::clone(&self.rules),
                    CoreLimits::from_config(&self.cfg.scanner),
                ),
                conns: Some(env.conns.clone()),
                stats: Arc::clone(&self.stats),
                sink,
                mode: ScanMode::from(self.cfg.mode),
                limits: ScanLimits::from_config(&self.cfg),
                cancel: self.cancel.clone(),
            });
            tokio::spawn(async move { (Vec::new(), scanner::run(scan, files).await) })
        } else {
            drop(sink);
            tokio::spawn(async move {
                let mut jobs = Vec::new();
                while let Some(job) = files.recv().await {
                    jobs.push(job);
                }
                (jobs, Ok(()))
            })
        };
        let whole = async {
            let result = super::run(Arc::clone(&env), export_rx).await;
            let took = start.elapsed();
            assert!(env.visited.is_empty(), "claims outlived the run");
            let conns = env.conns.clone();
            drop(env);
            let (jobs, scanned) = consumer.await.unwrap();
            let (reports, findings) = collector.await.unwrap();
            self.fake.release_hangs();
            conns.shutdown().await;
            Walked {
                jobs,
                reports,
                findings,
                stats: self.stats.snapshot(),
                result,
                scanned,
                took,
                fake: self.fake,
            }
        };
        let w = tokio::time::timeout(FOREVER, whole)
            .await
            .expect("the walk hung");
        if let Ok(summary) = &w.result {
            assert!(w.scanned.is_ok(), "{:?}", w.scanned);
            assert_eq!(w.reports.len(), sent, "one report per export");
            assert_eq!(summary.exports_received, sent as u64);
            assert_eq!(summary.exports_walked, w.stats.exports_walked);
            if !self.scan {
                assert_eq!(w.stats.files_discovered, w.jobs.len() as u64);
            }
            let counted: u64 = w.reports.iter().map(|(_, r)| r.counts.files).sum();
            assert_eq!(w.stats.files_discovered, counted, "files in the reports");
        }
        w
    }
}

pub(crate) struct Walked {
    pub fake: FakeServer,
    pub jobs: Vec<FileJob>,
    /// In the order they were sent, with the paused time.
    pub reports: Vec<(Duration, ExportWalkReport)>,
    pub findings: Vec<(Duration, Finding)>,
    pub stats: StatsSnapshot,
    pub result: Result<WalkSummary, WalkError>,
    pub scanned: Result<(), ScannerError>,
    pub took: Duration,
}

impl Walked {
    /// Every file handed to the scanner, sorted; a file handed over twice is there twice.
    pub(crate) fn paths(&self) -> Vec<&str> {
        let mut paths: Vec<&str> = self.jobs.iter().map(|j| j.path.as_str()).collect();
        paths.sort_unstable();
        paths
    }

    pub(crate) fn report(&self, export: &str) -> &ExportWalkReport {
        let mut found = self
            .reports
            .iter()
            .filter(|(_, r)| r.export.as_str() == export);
        match (found.next(), found.next()) {
            (Some((_, r)), None) => r,
            _ => panic!("not exactly one report for {export}: {:?}", self.reports),
        }
    }

    pub(crate) fn status(&self, export: &str) -> &WalkStatus {
        &self.report(export).status
    }

    /// `path rule` of every finding, sorted.
    pub(crate) fn found(&self) -> Vec<String> {
        let mut out: Vec<_> = self
            .findings
            .iter()
            .map(|(_, f)| format!("{} {}", f.file.path, f.rule))
            .collect();
        out.sort_unstable();
        out
    }

    /// The uid of each attempt to list `path` (export-relative), in order.
    pub(crate) fn listings(&self, path: &str) -> Vec<u32> {
        self.fake
            .journal()
            .iter()
            .filter(|r| r.op == FaultOp::ReadDir && r.path == path.as_bytes())
            .map(|r| r.uid)
            .collect()
    }

    pub(crate) fn ops(&self, op: FaultOp) -> u64 {
        self.fake.stats().ops.get(&op).copied().unwrap_or(0)
    }
}

pub(crate) fn covered(by: &str) -> WalkStatus {
    WalkStatus::Covered {
        by: ServerPath::from_raw_str(by),
    }
}
