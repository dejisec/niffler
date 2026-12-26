use std::fs;
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::nfs::Rejection;
use crate::nfs::fake::{Fault, FaultAction, FaultOp, Meta};
use crate::scanner::testing::{E, H, Lab, config};

const F: Meta = Meta::file(0o644);
const V3: NfsVersion = NfsVersion::V3;

fn chunk(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap()
}

async fn read(
    lab: &Lab,
    job: &FileJob,
    limit: u64,
    chunk_size: u32,
) -> Result<Fetched, FetchError> {
    let cancel = CancellationToken::new();
    let retry = RetryPolicy::from_config(lab.cfg.scanner.retries, 0);
    let budget = Duration::from_secs(lab.cfg.scanner.task_timeout_secs);
    NfsFetcher::new(&lab.conns, job, chunk(chunk_size), retry, &cancel)
        .io_budget(budget)
        .counting(&lab.stats)
        .fetch(limit)
        .await
}

fn on_read(a: FaultAction) -> Fault {
    Fault::on(FaultOp::Read).action(a)
}

#[tokio::test(start_paused = true)]
async fn a_read_takes_no_more_than_the_limit_and_says_when_it_cut_the_file() {
    const MIB: usize = 1 << 20;
    // The fake answers at most 1 MiB per READ, so a larger chunk always comes back short.
    for (what, size, limit, chunk, got, truncated, reads) in [
        ("empty", 0, 64, 4, 0, false, 1),
        ("below the limit", 10, 64, 4, 10, false, 3),
        ("exactly the limit", 10, 10, 4, 10, false, 3),
        ("one over", 10, 9, 4, 9, true, 3),
        ("a whole number of chunks", 10, 8, 4, 8, true, 2),
        (
            "short reads",
            5 * MIB / 2,
            4 * MIB,
            8 * MIB,
            5 * MIB / 2,
            false,
            3,
        ),
        (
            "short reads, cut",
            3 * MIB,
            2 * MIB,
            8 * MIB,
            2 * MIB,
            true,
            2,
        ),
    ] {
        let lab = Lab::new(config());
        let body: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        lab.put("/f", &body, F);
        let r = read(&lab, &lab.job("/f"), limit as u64, chunk as u32).await;
        let r = r.unwrap();
        assert!(r.bytes == body[..got], "{what}: {} bytes", r.bytes.len());
        assert_eq!(r.truncated, truncated, "{what}");
        assert_eq!(lab.reads().len(), reads, "{what}");
    }

    let lab = Lab::new(config());
    lab.put("/f", b"x", F);
    let mut job = lab.job("/f");
    job.attrs.size = u64::MAX;
    let r = read(&lab, &job, u64::MAX, 64).await.unwrap();
    assert_eq!((&r.bytes[..], r.truncated), (&b"x"[..], false), "size lies");
    lab.fake.fault(on_read(FaultAction::EofNever));
    let r = read(&lab, &job, 1000, 64).await.unwrap();
    assert_eq!((r.bytes.len(), r.truncated), (1000, true), "endless file");
}

#[tokio::test(start_paused = true)]
async fn a_file_that_changed_since_it_was_listed_is_read_as_it_is_now() {
    for (listed, now) in [
        (&b""[..], &b"grown"[..]),
        (b"ab", b"grown well past its size"),
        (b"shrunk to less", b"ab"),
        (b"emptied", b""),
    ] {
        let lab = Lab::new(config());
        lab.put("/f", listed, F);
        let job = lab.job("/f");
        lab.put("/f", now, F);
        let r = read(&lab, &job, 64, 4).await.unwrap();
        assert_eq!((&r.bytes[..], r.truncated), (now, false));
    }

    let lab = Lab::new(config());
    lab.put("/f", b"0123456789", F);
    let job = lab.job("/f");
    let slow = FaultAction::Delay(Duration::from_secs(10));
    lab.fake.fault(on_read(slow).skip(1).times(1));
    let cut = async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        lab.put("/f", b"01", F);
    };
    let (r, ()) = tokio::join!(read(&lab, &job, 64, 4), cut);
    let r = r.unwrap();
    assert_eq!(
        (&r.bytes[..], r.truncated),
        (&b"0123"[..], false),
        "mid-read"
    );

    for lie in [FaultAction::ZeroEofWithSize, FaultAction::EmptyRead] {
        let lab = Lab::new(config());
        lab.put("/f", b"not empty", F);
        lab.fake.fault(on_read(lie.clone()));
        let e = read(&lab, &lab.job("/f"), 64, 4).await.unwrap_err();
        let short = matches!(e, FetchError::ShortRead { offset: 0, size: 9 });
        assert!(short, "{lie:?}: {e}");
        assert_eq!(e.kind(), UnreadableKind::Failed);
    }
}

#[tokio::test(start_paused = true)]
async fn a_denied_file_is_tried_as_each_likely_owner_in_order_and_then_recorded_as_denied() {
    let owned = Meta::file(0o600).owner(1000, 1000);
    let closed = Meta::file(0).owner(4000, 4000);
    for (what, meta, cycle, cap, tried, ok) in [
        ("the owner reads it", owned, true, 9, &[7, 1000][..], true),
        (
            "nobody can",
            closed,
            true,
            9,
            &[7, 4000, 500, 2000, 3000],
            false,
        ),
        ("capped", closed, true, 2, &[7, 4000], false),
        ("cycling off", owned, false, 9, &[7], false),
    ] {
        let mut cfg = config();
        (cfg.auth.uid, cfg.auth.gid) = (500, 500);
        (cfg.auth.uid_cycle, cfg.auth.max_uid_attempts) = (cycle, cap);
        let harvested = [2000, 500, 3000].map(|id| AuthCreds::new(id, id));
        let lab = Lab::with(cfg, V3, &harvested);
        lab.put("/f", b"mine", meta);
        let mut job = lab.job("/f");
        job.listed_as = Some(Arc::new(AuthCreds::new(7, 7)));
        match read(&lab, &job, 64, 64).await {
            Ok(r) => assert!(ok && r.bytes == b"mine", "{what}"),
            Err(e) => {
                assert!(!ok, "{what}: {e}");
                assert_eq!(e.kind(), UnreadableKind::Denied, "{what}");
                let FetchError::Denied { attempts, .. } = e else {
                    panic!("{what}: {e:?}");
                };
                assert_eq!(attempts, tried.len(), "{what}");
            }
        }
        assert_eq!(lab.reads(), tried, "{what}");
        assert_eq!(lab.fake.stats().connects, 1, "{what}");
        assert_eq!(lab.stats.get(Counter::Retries), 0, "{what}");
    }

    let lab = Lab::with(config(), NfsVersion::V4, &[]);
    lab.put("/f", b"mine", owned);
    let denied = FaultAction::Error(NfsError::PermissionDenied);
    let primary = Fault::on(FaultOp::Connect).uid(lab.cfg.auth.uid);
    lab.fake.fault(primary.action(denied));
    let r = read(&lab, &lab.job("/f"), 64, 64).await.unwrap();
    assert_eq!(r.bytes, b"mine", "v4 denies the first identity at mount");
}

#[tokio::test(start_paused = true)]
async fn a_failed_read_is_retried_only_when_another_try_may_help() {
    let rejected = NfsError::Rejected(Rejection::Server("nfsstat3 10006".into()));
    let busy = || NfsError::Transient("busy".into());
    let lost = || NfsError::ConnectionLost("reset".into());
    use UnreadableKind::{Failed, Vanished};
    for (what, error, times, kind, reads, connects) in [
        ("busy once", busy(), 1, None, 2, 1),
        ("always busy", busy(), 9, Some(Failed), 2, 1),
        ("lost once", lost(), 1, None, 2, 2),
        ("rejected", rejected, 9, Some(Failed), 1, 1),
        ("stale", NfsError::StaleHandle, 9, Some(Vanished), 1, 1),
        ("gone", NfsError::NotFound, 9, Some(Vanished), 1, 1),
    ] {
        let lab = Lab::new(config());
        lab.put("/f", b"x", F);
        lab.fake
            .fault(on_read(FaultAction::Error(error)).times(times));
        let r = read(&lab, &lab.job("/f"), 64, 64).await;
        assert_eq!(r.err().map(|e| e.kind()), kind, "{what}");
        assert_eq!(lab.reads().len(), reads, "{what}");
        assert_eq!(lab.stats.get(Counter::Retries), reads as u64 - 1, "{what}");
        assert_eq!(lab.fake.stats().connects, connects, "{what}");
    }

    let lab = Lab::new(config());
    lab.put("/f", b"x", F);
    let refused = NfsError::MountRefused("no".into());
    lab.fake.host(H).export(E).mount_error(refused);
    for _ in 0..2 {
        let e = read(&lab, &lab.job("/f"), 64, 64).await.unwrap_err();
        assert!(matches!(e, FetchError::ExportUnavailable(_)), "{e:?}");
    }
    let mounts = lab.fake.stats().ops.get(&FaultOp::Mount).copied();
    assert_eq!(mounts, Some(1), "a refused export is asked once");
}

#[tokio::test(start_paused = true)]
async fn a_hung_or_trickling_read_ends_with_its_time_and_its_connection_is_not_used_again() {
    let trickle = FaultAction::Delay(Duration::from_secs(20));
    for (what, action) in [("hung", FaultAction::Hang), ("trickling", trickle)] {
        let mut cfg = config();
        cfg.scanner.task_timeout_secs = 50;
        cfg.nfs.max_connections_per_host = 2;
        let lab = Lab::new(cfg);
        lab.put("/f", b"0123456789abcdef", F);
        let job = lab.job("/f");
        lab.fake.fault(on_read(action));
        let start = Instant::now();
        let e = read(&lab, &job, 64, 4).await.unwrap_err();
        assert_eq!(e.kind(), UnreadableKind::TimedOut, "{what}: {e}");
        assert_eq!(start.elapsed(), Duration::from_secs(50), "{what}");
        lab.fake.clear_faults();
        let r = read(&lab, &job, 64, 4).await.unwrap();
        assert_eq!(r.bytes, b"0123456789abcdef", "{what}");
        let s = lab.fake.stats();
        assert_eq!((s.connects, s.ops_after_cancel), (2, 0), "{what}");
    }

    let mut cfg = config();
    cfg.scanner.task_timeout_secs = 50;
    cfg.nfs.max_connections_per_host = 1;
    let lab = Lab::new(cfg);
    lab.put("/f", b"x", F);
    let job = lab.job("/f");
    lab.fake
        .fault(on_read(FaultAction::Delay(Duration::from_secs(1))));
    let host = lab.ctx.conn().unwrap();
    let key = ConnKey {
        export: lab.ctx.export.clone(),
        version: V3,
        creds: Arc::clone(lab.ctx.creds().unwrap().primary()),
    };
    let lease = lab.conns.lease(host, key).await.unwrap();
    let release = async {
        tokio::time::sleep(Duration::from_secs(600)).await;
        drop(lease);
    };
    let (r, ()) = tokio::join!(read(&lab, &job, 64, 4), release);
    assert_eq!(r.unwrap().bytes, b"x", "waiting for a connection is free");
}

#[tokio::test]
async fn only_the_regular_file_that_was_listed_is_read_from_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name);
    let listed = |name: &str| NfsAttrs::from_metadata(&fs::metadata(at(name)).unwrap());
    let read = async |name: &str, attrs: NfsAttrs, limit| {
        let path = at(name);
        let mut fetcher = LocalFetcher::new(&path, &attrs);
        let fetch = fetcher.fetch(limit);
        tokio::time::timeout(Duration::from_secs(30), fetch)
            .await
            .expect("a local read never blocks")
    };

    fs::write(at("f"), b"0123456789").unwrap();
    for (limit, len, truncated) in [(9, 9, true), (10, 10, false), (u64::MAX, 10, false)] {
        let r = read("f", listed("f"), limit).await.unwrap();
        assert_eq!(r.bytes, b"0123456789"[..len], "limit {limit}");
        assert_eq!(r.truncated, truncated, "limit {limit}");
    }
    let small = listed("f");
    fs::write(at("f"), b"grown to more").unwrap();
    assert_eq!(read("f", small, 64).await.unwrap().bytes, b"grown to more");

    let sparse = fs::File::create(at("sparse")).unwrap();
    sparse.set_len(1 << 40).unwrap();
    let r = read("sparse", listed("sparse"), 4096).await.unwrap();
    assert_eq!((r.bytes, r.truncated), (vec![0; 4096], true), "sparse");

    let fifo = std::process::Command::new("mkfifo")
        .arg(at("fifo"))
        .status();
    assert!(fifo.unwrap().success());
    std::os::unix::fs::symlink(at("f"), at("link")).unwrap();
    fs::create_dir(at("dir")).unwrap();
    fs::write(at("swapped"), b"new").unwrap();
    let before_swap = listed("f");
    fs::write(at("locked"), b"x").unwrap();
    fs::set_permissions(at("locked"), fs::Permissions::from_mode(0o0)).unwrap();
    use UnreadableKind::{Denied, Failed, Vanished};
    for (name, attrs, why, kind) in [
        ("fifo", listed("fifo"), "not a regular file", Failed),
        ("link", listed("f"), "not a regular file", Failed),
        ("dir", listed("dir"), "not a regular file", Failed),
        (
            "swapped",
            before_swap,
            "file changed since it was listed",
            Failed,
        ),
        ("gone", listed("f"), "local read: No such file", Vanished),
        (
            "locked",
            listed("locked"),
            "local read: Permission denied",
            Denied,
        ),
    ] {
        match read(name, attrs, 64).await {
            Err(e) => {
                assert!(e.to_string().starts_with(why), "{name}: {e}");
                assert_eq!(e.kind(), kind, "{name}");
            }
            // Mode 0 stops nobody when the tests run as root.
            Ok(_) => assert!(name == "locked" && fs::read(at(name)).is_ok(), "{name}"),
        }
    }
}
