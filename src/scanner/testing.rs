//! One NFS export of the fake server and a scanner for its files.

use std::num::NonZeroUsize;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{CoreLimits, ScanCore, ScanEnv, ScanLimits, ScanMode};
use crate::classifier::RuleSet;
use crate::config::NifflerConfig;
use crate::core::{Finding, ServerPath};
use crate::nfs::fake::{FakeServer, FaultOp, Meta};
use crate::nfs::{AuthCreds, NfsFh, NfsVersion};
use crate::output::{SinkEvent, SinkRx, SinkTx};
use crate::pipeline::{
    ConnLimits, ConnectionManager, CredConfig, ExportCtx, ExportId, ExportMsg, FileHandle, FileJob,
    PipelineStats,
};

pub(crate) const H: &str = "192.0.2.20";
pub(crate) const E: &str = "/srv";

/// Retries once, without backing off, so paused time counts only what a test puts in.
pub(crate) fn config() -> NifflerConfig {
    let mut cfg = NifflerConfig::default();
    cfg.scanner.retries = 1;
    cfg.scanner.retry_delay_ms = 0;
    cfg
}

pub(crate) struct Lab {
    pub fake: FakeServer,
    pub conns: ConnectionManager,
    pub ctx: Arc<ExportCtx>,
    pub cfg: NifflerConfig,
    pub stats: Arc<PipelineStats>,
}

impl Lab {
    pub(crate) fn new(cfg: NifflerConfig) -> Self {
        Self::with(cfg, NfsVersion::V3, &[])
    }

    pub(crate) fn with(cfg: NifflerConfig, version: NfsVersion, harvested: &[AuthCreds]) -> Self {
        let fake = FakeServer::new();
        fake.host(H).export(E);
        let stats = Arc::new(PipelineStats::default());
        let conns = ConnectionManager::with_stats(
            fake.factory(),
            ConnLimits::from_config(&cfg, NonZeroUsize::new(64).unwrap()),
            CancellationToken::new(),
            Arc::clone(&stats),
        );
        let mut msg = ExportMsg::new(H, ServerPath::from_raw_str(E), version);
        msg.harvested = harvested.to_vec();
        let creds = CredConfig::from_config(&cfg.auth);
        let ctx = Arc::new(ExportCtx::nfs(ExportId(0), &msg, conns.host(H), &creds));
        Self {
            fake,
            conns,
            ctx,
            cfg,
            stats,
        }
    }

    pub(crate) fn put(&self, name: &str, body: &[u8], m: Meta) {
        self.fake.host(H).export(E).file(name, body, m);
    }

    /// A job for `name` (`/` and the name) as the walker lists it now.
    pub(crate) fn job(&self, name: &str) -> FileJob {
        let handle = format!("fh:{name}");
        self.fake
            .register_handle(H, E, handle.as_bytes(), name.as_bytes());
        FileJob {
            export: Arc::clone(&self.ctx),
            path: ServerPath::from_raw_str(&format!("{E}{name}")),
            handle: FileHandle::Nfs(NfsFh::new(handle.into_bytes())),
            attrs: self.fake.attrs(H, E, name.as_bytes()).unwrap(),
            listed_as: self.ctx.creds().map(|c| Arc::clone(c.primary())),
            credit: None,
        }
    }

    pub(crate) fn env(
        &self,
        rules: Arc<RuleSet>,
        sink: SinkTx,
        cancel: CancellationToken,
    ) -> Arc<ScanEnv> {
        Arc::new(ScanEnv {
            core: ScanCore::new(rules, CoreLimits::from_config(&self.cfg.scanner)),
            conns: Some(self.conns.clone()),
            stats: Arc::clone(&self.stats),
            sink,
            mode: ScanMode::from(self.cfg.mode),
            limits: ScanLimits::from_config(&self.cfg),
            cancel,
        })
    }

    /// The findings of `jobs` as `path rule`, sorted.
    pub(crate) async fn scan(&self, rules: &Arc<RuleSet>, jobs: Vec<FileJob>) -> Vec<String> {
        let (sink, rx) = crate::output::channel(4096, Arc::default());
        let env = self.env(Arc::clone(rules), sink, CancellationToken::new());
        super::run(env, queued(jobs)).await.unwrap();
        found(&findings(rx).await)
    }

    /// The uid of every READ sent, in order.
    pub(crate) fn reads(&self) -> Vec<u32> {
        let journal = self.fake.journal();
        let reads = journal.iter().filter(|r| r.op == FaultOp::Read);
        reads.map(|r| r.uid).collect()
    }
}

pub(crate) fn queued(jobs: Vec<FileJob>) -> mpsc::Receiver<FileJob> {
    let (tx, rx) = mpsc::channel(jobs.len().max(1));
    for job in jobs {
        tx.try_send(job).unwrap();
    }
    rx
}

pub(crate) async fn findings(mut rx: SinkRx) -> Vec<Finding> {
    let mut out = Vec::new();
    while let Some(ev) = rx.recv().await {
        match ev {
            SinkEvent::Finding(f) => out.push(f),
            ev => panic!("the scanner sent {ev:?}"),
        }
    }
    out
}

pub(crate) fn found(findings: &[Finding]) -> Vec<String> {
    let mut out: Vec<_> = findings
        .iter()
        .map(|f| format!("{} {}", f.file.path, f.rule))
        .collect();
    out.sort_unstable();
    out
}

pub(crate) fn rules(toml: &str) -> Arc<RuleSet> {
    Arc::new(RuleSet::from_toml("test.toml", toml).unwrap())
}
