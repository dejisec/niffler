//! The pipeline on exports whose handles, permissions and outages come from a real server.

use std::sync::Arc;
use std::time::{Duration, Instant};

use niffler::config::{NifflerConfig, OperatingMode, OutputConfig, PrivilegedPort};
use niffler::core::ServerPath;
use niffler::nfs::NfsVersion;
use niffler::output::NullObserver;
use niffler::pipeline::{ExportMsg, RunReport, RunStatus, StatsSnapshot, prepare, run};
use niffler::testkit::lab::{self, Lab, LabServer, Netem};
use tempfile::TempDir;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::support::{Findings, HANG_GUARD, findings, work_dir};

/// 300 homes (600 files); `nested/` (5: its two files, the baseline's `secret` and `owned/`
/// pair); the root's baseline (3; the squashed root lists neither `private/`); the two loop
/// symlinks and the log.
const ENGINE_FILES: u64 = 611;
/// The root, `homes`, 300 homes, `nested`, both `owned/`, `loop` and `logs`.
const ENGINE_DIRS: u64 = 307;

fn config(work: &TempDir) -> NifflerConfig {
    let mut config = NifflerConfig {
        mode: OperatingMode::Scan,
        output: OutputConfig {
            db_path: work.path().join("niffler.db"),
            ..OutputConfig::default()
        },
        ..NifflerConfig::default()
    };
    config.scope.targets = vec![Lab::from_env().host.to_string()];
    config.nfs.privileged_port = PrivilegedPort::Never;
    config
}

fn export(path: &str, version: NfsVersion) -> ExportMsg {
    let host = Lab::from_env().host.to_string();
    ExportMsg::new(&host, ServerPath::from_raw_str(path), version)
}

async fn settle(work: &TempDir, report: RunReport) -> (StatsSnapshot, Findings) {
    let st = report.stats;
    assert_eq!(report.status, RunStatus::Completed, "{report:?}");
    assert!(report.phase_errors.is_empty(), "{report:?}");
    assert!(st.files_accounted(), "{st:?}");
    assert_eq!(
        st.dirs_failed + st.files_failed + st.files_timed_out + st.files_host_unavailable,
        0,
        "{st:?}"
    );
    (st, findings(&work.path().join("niffler.db")).await)
}

async fn scan(
    config: NifflerConfig,
    exports: Vec<ExportMsg>,
    work: &TempDir,
) -> (StatsSnapshot, Findings) {
    let prepared = prepare(config)
        .await
        .expect("prepare")
        .with_discovered(exports);
    let token = CancellationToken::new();
    let report = timeout(HANG_GUARD, run(prepared, token, Arc::new(NullObserver)))
        .await
        .expect("the run hung");
    settle(work, report).await
}

#[track_caller]
fn assert_hit(found: &Findings, export: &str, relative: &str, rule: &str) {
    let hits = found.get(&format!("{export}/{relative}"));
    assert!(
        hits.is_some_and(|h| h.iter().any(|(r, _)| r == rule)),
        "{export}/{relative}: {hits:?}, want {rule}"
    );
}

/// Every home is 0700 and owned by its uid. The scan runs as 65534 and learns each owner from
/// the listing.
async fn private_homes(version: NfsVersion) {
    let work = work_dir();
    let config = config(&work);
    let per_host = config.nfs.max_connections_per_host as u64;
    let (st, found) = scan(config, vec![export(lab::ENGINE, version)], &work).await;
    for uid in lab::ENGINE_HOMES {
        assert_hit(
            &found,
            lab::ENGINE,
            &format!("homes/u{uid}/.env"),
            "CredentialPatterns",
        );
        assert_hit(
            &found,
            lab::ENGINE,
            &format!("homes/u{uid}/.bash_history"),
            "HistoryFiles",
        );
    }
    assert_eq!(
        (st.dirs_walked, st.files_discovered, st.symlinks_seen),
        (ENGINE_DIRS, ENGINE_FILES, 2),
        "{st:?}"
    );
    // The root-owned `private/` and `secret`, at the root and in `nested/`.
    assert_eq!((st.dirs_denied, st.files_denied), (2, 2), "{st:?}");
    assert_eq!(st.host_cooldowns, 0, "{st:?}");
    assert!(st.conns_opened <= 4 * per_host, "{st:?}");
}

#[tokio::test]
#[ignore = "lab"]
async fn three_hundred_private_homes_are_read_as_their_owners_over_v3() {
    private_homes(NfsVersion::V3).await;
}

#[cfg(feature = "nfs4")]
#[tokio::test]
#[ignore = "lab"]
async fn three_hundred_private_homes_are_read_as_their_owners_over_v4() {
    private_homes(NfsVersion::V4).await;
}

/// `ENGINE_NESTED` is on its parent's filesystem. `NESTED` has its own, which kernel nfsd
/// crosses into (`crossmnt`); on ganesha the parent sees it vanish over NFSv3.
#[tokio::test]
#[ignore = "lab"]
async fn a_nested_export_is_walked_once() {
    let crossed = match Lab::from_env().server {
        LabServer::Kernel => (1, 0, 0),
        LabServer::Ganesha => (0, 0, 1),
    };
    for (first, second, inner, outcome) in [
        (
            lab::ENGINE,
            lab::ENGINE_NESTED,
            lab::ENGINE_NESTED,
            (1, 0, 0),
        ),
        (
            lab::ENGINE_NESTED,
            lab::ENGINE,
            lab::ENGINE_NESTED,
            (0, 1, 0),
        ),
        (lab::FIXTURES, lab::NESTED, lab::NESTED, crossed),
    ] {
        let work = work_dir();
        let mut config = config(&work);
        config.walker.tasks = 1;
        let exports = vec![
            export(first, NfsVersion::V3),
            export(second, NfsVersion::V3),
        ];
        let (st, found) = scan(config, exports, &work).await;
        assert_hit(&found, inner, "inner.env", "CredentialPatterns");
        assert_eq!(st.exports_walked, 2, "{first} first: {st:?}");
        assert_eq!(
            (st.exports_covered, st.dirs_skipped_nested, st.dirs_vanished),
            outcome,
            "{first} first: {st:?}"
        );
        if first != lab::FIXTURES {
            assert_eq!(st.files_discovered, ENGINE_FILES, "{first} first: {st:?}");
        }
    }
}

async fn restart_mid_walk(version: NfsVersion) {
    let lab = Lab::from_env();
    let _delay = Netem::delay(&lab, Duration::from_millis(20));
    let work = work_dir();
    let mut config = config(&work);
    config.nfs.connect_timeout_secs = 3;
    config.nfs.rpc_timeout_secs = 5;
    config.nfs.max_connections_per_host = 4;
    config.walker.parallel_dirs = 2;
    config.walker.retries = 10;
    config.walker.retry_delay_ms = 1000;
    config.scanner.tasks = 4;
    config.scanner.retries = 10;
    config.scanner.retry_delay_ms = 1000;
    config.health.min_samples = 1;
    config.health.cooldown_secs = 1;
    config.health.max_down_secs = 600;
    let prepared = prepare(config)
        .await
        .expect("prepare")
        .with_discovered(vec![export(lab::ENGINE, version)]);
    let stats = prepared.stats();
    let token = CancellationToken::new();
    let walk = tokio::spawn(timeout(
        HANG_GUARD,
        run(prepared, token, Arc::new(NullObserver)),
    ));
    let deadline = Instant::now() + HANG_GUARD;
    while stats.snapshot().dirs_walked < 20 {
        assert!(!walk.is_finished(), "the walk ended before the restart");
        assert!(Instant::now() < deadline, "the walk never got going");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let before = stats.snapshot();
    tokio::task::spawn_blocking(move || lab.restart_server(Duration::from_secs(3)))
        .await
        .expect("restart");

    let report = walk.await.expect("run task").expect("the run hung");
    let (st, found) = settle(&work, report).await;
    for uid in lab::ENGINE_HOMES {
        assert_hit(
            &found,
            lab::ENGINE,
            &format!("homes/u{uid}/.env"),
            "CredentialPatterns",
        );
    }
    assert_eq!(st.files_discovered, ENGINE_FILES, "{st:?}");
    assert!(
        st.errors_connection > before.errors_connection && st.conns_opened > before.conns_opened,
        "the walk never saw the outage: {before:?} then {st:?}"
    );
}

#[tokio::test]
#[ignore = "lab"]
async fn a_server_restart_in_the_middle_of_a_v3_scan_loses_nothing() {
    restart_mid_walk(NfsVersion::V3).await;
}

#[cfg(feature = "nfs4")]
#[tokio::test]
#[ignore = "lab"]
async fn a_server_restart_in_the_middle_of_a_v4_scan_loses_nothing() {
    restart_mid_walk(NfsVersion::V4).await;
}
