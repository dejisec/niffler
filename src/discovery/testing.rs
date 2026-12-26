//! Runs discovery against the fake NFS server and collects everything it reports.

use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::ctx::{DiscoveryCtx, DiscoverySinks};
use super::error::DiscoveryError;
use super::targets::{FakeResolver, TargetInputs, TargetSet};
use crate::classifier::RuleSet;
use crate::config::NifflerConfig;
use crate::core::inventory::{
    CheckStatus, DiscoveryEvent, ExportRecord, HostOutcome, HostRecord, MisconfigKind,
    MisconfigRecord, MountStatus,
};
use crate::nfs::fake::FakeServer;
use crate::output::{self, SinkEvent, SinkRx};
use crate::pipeline::{ConnLimits, ConnectionManager, ExportMsg, StatsSnapshot};

pub(crate) const A: &str = "192.0.2.1";
pub(crate) const B: &str = "192.0.2.2";

/// Far more than any run needs; only a hang gets there, and the clock is paused.
const FOREVER: Duration = Duration::from_secs(24 * 3600);

fn rules() -> Arc<RuleSet> {
    static RULES: LazyLock<Arc<RuleSet>> = LazyLock::new(|| Arc::new(RuleSet::embedded().unwrap()));
    Arc::clone(&RULES)
}

pub(crate) struct Setup {
    pub fake: FakeServer,
    pub cfg: NifflerConfig,
    pub dns: FakeResolver,
    pub queue: usize,
}

impl Setup {
    pub(crate) fn new(fake: &FakeServer) -> Self {
        Self {
            fake: fake.clone(),
            cfg: NifflerConfig::default(),
            dns: FakeResolver::new(),
            queue: 64,
        }
    }

    pub(crate) async fn rig(mut self, targets: &[&str]) -> Rig {
        self.cfg.scope.targets = targets.iter().map(|s| (*s).to_owned()).collect();
        let token = CancellationToken::new();
        let factory = self.fake.factory_with(
            self.cfg.nfs.connect_options(),
            self.cfg.nfs.version.forced(),
        );
        let limits = ConnLimits::from_config(&self.cfg, NonZeroUsize::new(64).unwrap());
        let conns = ConnectionManager::new(factory.clone(), limits, token.clone());
        let targets = TargetSet::build(TargetInputs::from(&self.cfg), &self.dns)
            .await
            .unwrap();
        let mut ctx =
            DiscoveryCtx::from_config(&self.cfg, conns, factory, rules(), Arc::default(), token)
                .unwrap();
        let dns = Arc::new(self.dns);
        ctx.resolver = dns.clone();
        let (sink, events) = output::channel(10_000, Arc::default());
        let (tx, exports) = mpsc::channel(self.queue);
        Rig {
            ctx: Arc::new(ctx),
            sinks: DiscoverySinks {
                sink,
                exports: Some(tx),
            },
            events,
            exports,
            targets: Arc::new(targets),
            dns,
        }
    }

    pub(crate) async fn run(self, targets: &[&str]) -> Outcome {
        let out = self.rig(targets).await.run().await;
        assert!(out.result.is_ok(), "{:?}", out.result);
        out
    }
}

pub(crate) struct Rig {
    pub ctx: Arc<DiscoveryCtx>,
    pub sinks: DiscoverySinks,
    pub events: SinkRx,
    pub exports: mpsc::Receiver<ExportMsg>,
    pub targets: Arc<TargetSet>,
    pub dns: Arc<FakeResolver>,
}

impl Rig {
    pub(crate) async fn run(self) -> Outcome {
        let mut exports = self.exports;
        let start = Instant::now();
        let collect = async {
            let mut msgs = Vec::new();
            while let Some(m) = exports.recv().await {
                msgs.push((start.elapsed(), m));
            }
            msgs
        };
        let run = super::run(Arc::clone(&self.ctx), self.targets, self.sinks);
        let both = async { tokio::join!(run, collect) };
        let (result, msgs) = tokio::time::timeout(FOREVER, both)
            .await
            .expect("discovery hung");
        let took = start.elapsed();
        let mut out = Outcome {
            result,
            took,
            hosts: Vec::new(),
            exports: Vec::new(),
            checks: Vec::new(),
            msgs,
            stats: self.ctx.stats.snapshot(),
            lookups: self.dns.calls(),
            ctx: self.ctx,
        };
        let mut events = self.events;
        loop {
            match events.try_recv() {
                Ok(SinkEvent::Discovery(DiscoveryEvent::Host(h))) => out.hosts.push(h),
                Ok(SinkEvent::Discovery(DiscoveryEvent::Export(e))) => out.exports.push(e),
                Ok(SinkEvent::Discovery(DiscoveryEvent::Misconfig(m))) => out.checks.push(m),
                Ok(e) => panic!("discovery reports no {e:?}"),
                Err(mpsc::error::TryRecvError::Disconnected) => break,
                Err(mpsc::error::TryRecvError::Empty) => panic!("a task outlived run()"),
            }
        }
        out.hosts.sort_by(|a, b| a.host.cmp(&b.host));
        out.exports
            .sort_by(|a, b| (a.addr, &a.export).cmp(&(b.addr, &b.export)));
        out
    }
}

pub(crate) struct Outcome {
    pub ctx: Arc<DiscoveryCtx>,
    pub result: Result<(), DiscoveryError>,
    /// Paused time from start to end.
    pub took: Duration,
    pub hosts: Vec<HostRecord>,
    pub exports: Vec<ExportRecord>,
    pub checks: Vec<MisconfigRecord>,
    /// What the walker got, and when.
    pub msgs: Vec<(Duration, ExportMsg)>,
    pub stats: StatsSnapshot,
    pub lookups: usize,
}

impl Outcome {
    /// `address export version` of everything queued for the walker, sorted.
    pub(crate) fn queued(&self) -> Vec<String> {
        let mut out: Vec<_> = self
            .msgs
            .iter()
            .map(|(_, m)| format!("{} {} {}", m.addr, m.export, m.version.as_str()))
            .collect();
        out.sort();
        out
    }

    pub(crate) fn export(&self, path: &str) -> &ExportRecord {
        let mut found = self.exports.iter().filter(|e| e.export.as_str() == path);
        match (found.next(), found.next()) {
            (Some(e), None) => e,
            _ => panic!("not exactly one {path}: {:?}", self.exports),
        }
    }

    pub(crate) fn check(&self, path: &str, kind: MisconfigKind) -> (CheckStatus, &str) {
        let is = |m: &&MisconfigRecord| m.export.as_str() == path && m.kind == kind;
        let mut found = self.checks.iter().filter(is);
        match (found.next(), found.next()) {
            (Some(m), None) => (m.status, &m.evidence),
            _ => panic!("not exactly one {kind:?} of {path}: {:?}", self.checks),
        }
    }
}

pub(crate) fn host_text(h: &HostRecord) -> String {
    let outcome = match &h.outcome {
        HostOutcome::Exports { count } => format!("{count} exports"),
        HostOutcome::NoExports => "no exports".into(),
        HostOutcome::ListingFailed { detail } => format!("listing failed: {detail}"),
        HostOutcome::Unsupported { detail } => format!("unsupported: {detail}"),
        HostOutcome::ResolveFailed { detail } => format!("unresolved: {detail}"),
    };
    format!("portmap {}, 2049 {}, {outcome}", h.portmap, h.nfs_port)
}

pub(crate) fn mount_text(m: &MountStatus) -> String {
    match m {
        MountStatus::NotAttempted => "not attempted".into(),
        MountStatus::Mounted {
            root_uid: Some(uid),
            root_gid: Some(gid),
            root_mode: Some(mode),
        } => format!("mounted {uid}:{gid} {mode:o}"),
        MountStatus::Mounted { .. } => "mounted, attributes unknown".into(),
        MountStatus::Denied { detail } => format!("denied: {detail}"),
        MountStatus::Failed { detail } => format!("failed: {detail}"),
    }
}
