use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::Arc;

use niffler::classifier::RuleSet;
use niffler::config::NifflerConfig;
use niffler::core::inventory::MisconfigKind::{
    InsecurePort, NoRootSquash, SubtreeEscape, WorldExport,
};
use niffler::core::inventory::{
    CheckStatus, DiscoveryEvent, ExportRecord, ExportSource, HostRecord, MisconfigRecord,
    MountStatus,
};
use niffler::discovery::targets::{Exclusions, SpecOrigin};
use niffler::discovery::{DiscoveryCtx, DiscoverySinks, TargetSet, parse_spec, run};
use niffler::nfs::portmap::RegistrySource;
use niffler::nfs::{ConnectorFactory, NfsVersion, NfsVersionPref, PrivilegedPort};
use niffler::output::{self, SINK_CHANNEL_BOUND, SinkEvent};
use niffler::pipeline::{ConnLimits, ConnectionManager, ExportMsg, ExportNamespace};
use niffler::testkit::lab::{self, Lab, LabServer};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::support::{HANG_GUARD, factory};

#[derive(Default)]
struct Discovered {
    hosts: Vec<HostRecord>,
    exports: Vec<ExportRecord>,
    misconfigs: Vec<MisconfigRecord>,
    queued: Vec<ExportMsg>,
}

impl Discovered {
    fn paths(&self) -> BTreeSet<&str> {
        self.exports.iter().map(|e| e.export.as_str()).collect()
    }

    #[track_caller]
    fn export(&self, path: &str) -> &ExportRecord {
        let found = self.exports.iter().find(|e| e.export.as_str() == path);
        found.unwrap_or_else(|| panic!("{path} is not in {:?}", self.paths()))
    }
}

async fn discover(config: &NifflerConfig, host: &str) -> Discovered {
    let factory = ConnectorFactory::new(config.nfs.connect_options(), config.nfs.version.forced())
        .expect("factory");
    let token = CancellationToken::new();
    let limits = ConnLimits::from_config(config, NonZeroUsize::new(256).expect("non-zero"));
    let conns = ConnectionManager::new(factory.clone(), limits, token.clone());
    let ctx = Arc::new(
        DiscoveryCtx::from_config(
            config,
            conns,
            factory,
            Arc::new(RuleSet::embedded().expect("rules")),
            Arc::default(),
            token.child_token(),
        )
        .expect("discovery context"),
    );
    let specs = vec![(parse_spec(host).expect("target"), SpecOrigin::Cli)];
    let targets =
        Arc::new(TargetSet::from_specs(specs, Exclusions::default(), u64::MAX).expect("targets"));
    let (sink, mut events) = output::channel(SINK_CHANNEL_BOUND, Arc::default());
    let (tx, mut rx) = mpsc::channel(1024);
    let sinks = DiscoverySinks {
        sink,
        exports: Some(tx),
    };
    tokio::time::timeout(HANG_GUARD, run(Arc::clone(&ctx), targets, sinks))
        .await
        .expect("discovery hung")
        .expect("discovery");
    ctx.conns.shutdown().await;
    let mut out = Discovered::default();
    while let Some(m) = rx.recv().await {
        out.queued.push(m);
    }
    while let Some(event) = events.recv().await {
        match event {
            SinkEvent::Discovery(DiscoveryEvent::Host(h)) => out.hosts.push(h),
            SinkEvent::Discovery(DiscoveryEvent::Export(e)) => out.exports.push(e),
            SinkEvent::Discovery(DiscoveryEvent::Misconfig(m)) => out.misconfigs.push(m),
            other => panic!("discovery sent {other:?}"),
        }
    }
    out
}

fn config(version: NfsVersionPref) -> NifflerConfig {
    let mut config = NifflerConfig::default();
    config.nfs.version = version;
    config.discovery.check_subtree_escape = true;
    config
}

#[tokio::test]
#[ignore = "lab"]
async fn the_portmapper_and_mountd_name_every_service_and_export() {
    let lab = Lab::from_env();
    let host = lab.host.to_string();
    let probe = factory(NfsVersion::V3, PrivilegedPort::Never).probe();
    assert!(probe.port_open(&host, 2049).await.unwrap());
    let registry = probe.rpc_registry(&host).await.unwrap();
    assert_eq!(registry.source, RegistrySource::Dump, "{registry:?}");
    assert!(
        registry.nfs_v3_tcp() && registry.nfs_v4(),
        "{}",
        registry.summary()
    );
    assert_eq!(registry.mount_v3_tcp(), Some(20048));
    let services = probe.rpc_services(&host).await.unwrap();
    assert_eq!(services.mount_port, Some(20048), "{services:?}");
    assert!([3, 4].iter().all(|v| services.nfs_versions.contains(v)));

    let listed = probe.list_exports(&host).await.unwrap();
    let paths: BTreeSet<&str> = listed.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, lab.exports().iter().copied().collect());
    assert_eq!(listed.len(), paths.len());
}

#[tokio::test]
#[ignore = "lab"]
async fn every_export_is_inventoried_and_mounted_over_the_version_asked_for() {
    let lab = Lab::from_env();
    let mut cases = vec![(NfsVersionPref::Auto, NfsVersion::V3)];
    if cfg!(feature = "nfs4") {
        cases.push((NfsVersionPref::V4, NfsVersion::V4));
    }
    for (asked, version) in cases {
        let d = discover(&config(asked), &lab.hostname).await;
        assert_eq!(d.hosts.len(), 1, "{:?}", d.hosts);
        assert_eq!(
            (&*d.hosts[0].host, d.hosts[0].addr),
            (&*lab.hostname, Some(lab.host))
        );
        assert_eq!(d.paths(), lab.exports().iter().copied().collect());
        for e in d.exports.iter().filter(|e| e.export.as_str() != lab::KRB) {
            assert_eq!(e.source, ExportSource::MountList, "{e:?}");
            assert_eq!(e.version, Some(version), "{e:?}");
            assert!(matches!(e.mount, MountStatus::Mounted { .. }), "{e:?}");
            assert!(e.queued, "{e:?}");
        }
        for m in &d.queued {
            assert_eq!(
                (m.version, m.namespace),
                (version, ExportNamespace::Export),
                "{m:?}"
            );
        }
        let home = d.export(lab::HOME);
        assert_eq!(home.harvested.first(), Some(&(1000, 1000)), "{home:?}");
    }
}

/// The runner is root, so only the check itself uses an unprivileged port.
#[tokio::test]
#[ignore = "lab"]
async fn the_checks_tell_open_exports_from_safe_ones() {
    use CheckStatus::{Confirmed, Inconclusive, Indicated, NotDetected};

    let lab = Lab::from_env();
    // Handles can be forged only for knfsd.
    let (escapes, contained) = match lab.server {
        LabServer::Kernel => (Confirmed, NotDetected),
        LabServer::Ganesha => (Inconclusive, Inconclusive),
    };
    let d = discover(&config(NfsVersionPref::Auto), &lab.host.to_string()).await;
    for (export, kind, status) in [
        (lab::RW, NoRootSquash, Confirmed),
        (lab::FIXTURES, NoRootSquash, Confirmed),
        (lab::TMP, NoRootSquash, Confirmed),
        (lab::ROOT_SQUASH, NoRootSquash, NotDetected),
        (lab::ALL_SQUASH, NoRootSquash, NotDetected),
        (lab::FIXTURES, InsecurePort, Confirmed),
        (lab::SECURE, InsecurePort, NotDetected),
        (lab::FIXTURES, WorldExport, Indicated),
        (lab::FIXTURES, SubtreeEscape, escapes),
        (lab::SUBTREE_CHECK, SubtreeEscape, contained),
    ] {
        let record = d
            .misconfigs
            .iter()
            .find(|m| m.export.as_str() == export && m.kind == kind)
            .unwrap_or_else(|| panic!("no {kind:?} record for {export}"));
        assert_eq!(record.status, status, "{kind:?} on {export}: {record:?}");
    }
}

/// `child` is a filesystem of its own below the root.
#[cfg(feature = "nfs4")]
#[tokio::test]
#[ignore = "lab"]
async fn a_server_without_mountd_is_scanned_from_its_nfsv4_root() {
    use niffler::core::inventory::SkipReason;

    use crate::support::{findings, niffler, run, work_dir};

    let lab = Lab::from_env();
    let host = lab.v4only_host.to_string();
    let d = discover(&config(NfsVersionPref::Auto), &host).await;
    assert!(!d.hosts[0].portmap.contains("mount"), "{:?}", d.hosts);
    assert_eq!(
        d.paths(),
        BTreeSet::from([lab::V4ONLY_ROOT, lab::V4ONLY_CHILD])
    );
    let child = d.export(lab::V4ONLY_CHILD);
    assert!(
        matches!(child.skip, Some(SkipReason::NotWalkable { .. })),
        "{child:?}"
    );
    assert_eq!(d.queued.len(), 1, "{:?}", d.queued);
    let root = &d.queued[0];
    assert_eq!(
        (root.export.as_str(), root.version, root.namespace),
        (
            lab::V4ONLY_ROOT,
            NfsVersion::V4,
            ExportNamespace::V4PseudoRoot
        )
    );

    // `findings` refuses one that is filed twice.
    let named = format!("{host}:{}", lab::V4ONLY_CHILD);
    for targets in [vec![&host], vec![&host, &named]] {
        let work = work_dir();
        let db = work.path().join("niffler.db");
        let mut scan = niffler();
        scan.args(["scan", "--plain"]).args(&targets);
        scan.arg("-d").arg(&db);
        run(&mut scan, 0);
        let found = findings(&db).await;
        for path in [lab::V4ONLY_ENV, lab::V4ONLY_CHILD_ENV] {
            assert!(found.contains_key(path), "{targets:?}, {path}: {found:?}");
        }
    }
}
