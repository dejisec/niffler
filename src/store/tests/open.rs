use std::fs::Permissions;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::time::{Duration, SystemTime};

use super::*;
use crate::sys::is_root;

const MODES: [OpenMode; 3] = [OpenMode::ReadWrite, OpenMode::Existing, OpenMode::ReadOnly];
const READERS: [OpenMode; 2] = [OpenMode::Existing, OpenMode::ReadOnly];

/// The real path is what readers report.
fn temp() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap();
    (dir, path)
}

fn mode_of(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
}

fn side(db: &Path, suffix: &str) -> PathBuf {
    let mut s = db.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

fn sides(db: &Path) -> Vec<&'static str> {
    ["-wal", "-shm", "-journal"]
        .into_iter()
        .filter(|s| side(db, s).symlink_metadata().is_ok())
        .collect()
}

type State = Option<(Vec<u8>, u32, SystemTime)>;

fn state(db: &Path) -> [State; 2] {
    [db.to_owned(), side(db, "-wal")].map(|p| {
        let modified = std::fs::metadata(&p).ok()?.modified().unwrap();
        Some((std::fs::read(&p).unwrap(), mode_of(&p), modified))
    })
}

async fn open(path: &Path, mode: OpenMode) -> Result<Store, StoreError> {
    Store::open_with(path, mode, OwnerPolicy::current()).await
}

async fn closed(db: &Path) {
    let store = Store::open_rw(db).await.unwrap();
    seed(&store, &[red("a")]).await;
    store.close().await;
    assert_eq!(sides(db), [""; 0]);
}

/// The database of a scan that was killed: findings `a` and `b`, `b` only in the WAL.
async fn crashed(db: &Path) {
    let live = side(db, ".live");
    closed(&live).await;
    let store = Store::open_rw(&live).await.unwrap();
    seed(&store, &[red("b")]).await;
    std::fs::copy(&live, db).unwrap();
    std::fs::copy(side(&live, "-wal"), side(db, "-wal")).unwrap();
}

#[tokio::test]
async fn a_database_and_its_side_files_are_private() {
    let (_dir, dir) = temp();
    let db = dir.join("new.db");
    let new = Store::open_rw(&db).await.unwrap();
    seed(&new, &[red("a")]).await;
    let check = |db: &Path, what: &str| {
        assert_eq!(sides(db), ["-wal", "-shm"], "{what}");
        for file in [db.to_owned(), side(db, "-wal"), side(db, "-shm")] {
            assert_eq!(mode_of(&file), 0o600, "{what}: {}", file.display());
        }
    };
    check(&db, "new");
    for mode in [OpenMode::ReadWrite, OpenMode::Existing] {
        let db = dir.join(format!("{mode:?}.db"));
        crashed(&db).await;
        chmod(&db, 0o644);
        chmod(&side(&db, "-wal"), 0o666);
        let store = open(&db, mode).await.unwrap();
        assert_eq!(names(&all(&store).await), ["a", "b"], "{mode:?}");
        check(&db, "was readable by others");
    }
    let linked = dir.join("linked.db");
    closed(&linked).await;
    std::fs::hard_link(&linked, dir.join("other")).unwrap();
    chmod(&linked, 0o644);
    let store = Store::open_existing(&linked).await.unwrap();
    assert_eq!(names(&all(&store).await), ["a"]);
    check(&linked, "serve takes a database with another link");
}

#[tokio::test]
async fn an_unsafe_path_is_refused_and_nothing_is_changed() {
    use OpenMode::{Existing, ReadWrite};
    let (_dir, dir) = temp();
    let target = dir.join("target.db");
    closed(&target).await;
    chmod(&target, 0o644);
    let before = state(&target);
    let link = |from: PathBuf| symlink(&target, from).unwrap();
    /// What; how to break it; which file is at fault; why; the modes that refuse it.
    type Case<'a> = (&'a str, &'a dyn Fn(&Path), &'a str, &'a str, &'a [OpenMode]);
    let cases: [Case<'_>; 7] = [
        (
            "link",
            &|db| {
                std::fs::remove_file(db).unwrap();
                link(db.into());
            },
            "",
            "it is a symbolic link",
            &[ReadWrite],
        ),
        (
            "dangling link",
            &|db| {
                std::fs::remove_file(db).unwrap();
                symlink(dir.join("gone"), db).unwrap();
            },
            "",
            "it is a symbolic link",
            &[ReadWrite],
        ),
        (
            "hard link",
            &|db| std::fs::hard_link(db, side(db, ".other")).unwrap(),
            "",
            "it has other hard links",
            &[ReadWrite],
        ),
        (
            "directory",
            &|db| {
                std::fs::remove_file(db).unwrap();
                std::fs::create_dir(db).unwrap();
            },
            "",
            "it is not a regular file",
            &[ReadWrite, Existing],
        ),
        (
            "planted WAL",
            &|db| link(side(db, "-wal")),
            "-wal",
            "it is a symbolic link",
            &MODES,
        ),
        (
            "planted journal",
            &|db| link(side(db, "-journal")),
            "-journal",
            "it is a symbolic link",
            &MODES,
        ),
        (
            "planted shared memory",
            &|db| std::fs::create_dir(side(db, "-shm")).unwrap(),
            "-shm",
            "it is not a regular file",
            &MODES,
        ),
    ];
    for (what, plant, suffix, why, modes) in cases {
        let db = dir.join(format!("{what}.db"));
        closed(&db).await;
        plant(&db);
        for mode in modes {
            let err = open(&db, *mode).await.unwrap_err();
            let want = format!("refusing to use {}: {why}", side(&db, suffix).display());
            assert_eq!(err.to_string(), want, "{what}, {mode:?}");
        }
        assert_eq!(state(&target), before, "{what}");
        assert_eq!(sides(&target), [""; 0], "{what}");
    }
    assert!(!dir.join("gone").exists());
    let followed = Store::open_ro(&dir.join("link.db")).await.unwrap();
    assert_eq!(followed.path(), target, "reading through a link is fine");

    let shared = dir.join("shared");
    std::fs::create_dir(&shared).unwrap();
    chmod(&shared, 0o777);
    let db = shared.join("t.db");
    let err = Store::open_rw(&db).await.unwrap_err();
    let want = format!(
        "refusing to use {}: its directory {} is world-writable without the sticky bit",
        db.display(),
        shared.display()
    );
    assert_eq!(err.to_string(), want);
    assert!(!db.exists());
    chmod(&shared, 0o1777);
    Store::open_rw(&db).await.unwrap();
}

/// A group other than `gid` that this process may give a file to.
fn another_group(gid: u32) -> Option<u32> {
    if is_root() {
        return Some(4242);
    }
    let mut groups = [0; 64];
    // SAFETY: the buffer has room for the 64 entries announced.
    let n = unsafe { libc::getgroups(64, groups.as_mut_ptr()) };
    let n = usize::try_from(n).ok()?;
    groups[..n].iter().copied().find(|g| *g != gid)
}

/// Root and other users are played by the policy, so this needs no privileges.
#[tokio::test]
async fn the_owner_decides_who_may_use_a_database() {
    let (_dir, dir) = temp();
    let db = dir.join("t.db");
    closed(&db).await;
    if is_root() {
        chown(&db, Some(4242), Some(4242)).unwrap();
    }
    chmod(&db, 0o644);
    let meta = std::fs::metadata(&db).unwrap();
    let uid = meta.uid();
    let stranger = OwnerPolicy {
        euid: uid + 1,
        sudo: None,
    };
    let root = OwnerPolicy {
        euid: 0,
        sudo: None,
    };
    let before = state(&db);
    for (who, policy) in [("another user", stranger), ("root", root)] {
        for mode in [OpenMode::ReadWrite, OpenMode::Existing] {
            let err = Store::open_with(&db, mode, policy).await.unwrap_err();
            let want = format!(
                "refusing to use {}: it is owned by uid {uid}, not by this user or root",
                db.display()
            );
            assert_eq!(err.to_string(), want, "{who}, {mode:?}");
        }
    }
    // Regression: the side files of root's first read kept it from reading again.
    for round in 0..2 {
        let store = Store::open_with(&db, OpenMode::ReadOnly, root).await;
        let store = store.unwrap_or_else(|e| panic!("root reads, round {round}: {e}"));
        assert_eq!(names(&all(&store).await), ["a"]);
        store.close().await;
        assert_eq!(sides(&db), [""; 0], "round {round}");
    }
    assert_eq!(state(&db), before);

    let gid = another_group(meta.gid()).unwrap_or(meta.gid());
    let sudo = OwnerPolicy {
        euid: 0,
        sudo: Some((uid, gid)),
    };
    let created = dir.join("sudo.db");
    for path in [&db, &created] {
        let store = Store::open_with(path, OpenMode::ReadWrite, sudo).await;
        store.unwrap().close().await;
    }
    let meta = std::fs::metadata(&created).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (uid, gid), "created under sudo");
    assert_eq!(mode_of(&created), 0o600);
}

#[tokio::test]
async fn a_file_that_is_no_usable_database_is_refused_unchanged() {
    fn sql(db: &Path, batch: &str) {
        let c = rusqlite::Connection::open(db).unwrap();
        c.execute_batch(batch).unwrap();
    }
    fn niffler_1(db: &Path) {
        let live = side(db, ".live");
        let c = rusqlite::Connection::open(&live).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE scans (id INTEGER PRIMARY KEY, targets TEXT);
             CREATE TABLE findings (id INTEGER PRIMARY KEY, file_path TEXT);
             CREATE TABLE annotations (finding_id INTEGER PRIMARY KEY);
             INSERT INTO findings (file_path) VALUES ('/a');",
        )
        .unwrap();
        std::fs::copy(&live, db).unwrap();
        std::fs::copy(side(&live, "-wal"), side(db, "-wal")).unwrap();
        chmod(&side(db, "-wal"), 0o644);
    }
    type Is = fn(&StoreError) -> bool;
    /// What; how it is made; how readers refuse it; how a scan does (`None`: it is used).
    type Case = (&'static str, fn(&Path), Is, Option<Is>);
    let cases: [Case; 7] = [
        (
            "missing",
            |_| {},
            |e| matches!(e, StoreError::NotFound(_)),
            None,
        ),
        (
            "empty",
            |db| std::fs::write(db, b"").unwrap(),
            |e| matches!(e, StoreError::Empty(_)),
            None,
        ),
        (
            "text",
            |db| std::fs::write(db, "notes\n".repeat(999)).unwrap(),
            |e| matches!(e, StoreError::NotSqlite(_)),
            Some(|e| matches!(e, StoreError::NotSqlite(_))),
        ),
        (
            "other tables",
            |db| sql(db, "CREATE TABLE findings (x)"),
            |e| matches!(e, StoreError::Foreign(_)),
            Some(|e| matches!(e, StoreError::Foreign(_))),
        ),
        (
            "other application",
            |db| sql(db, "PRAGMA application_id = 1234"),
            |e| matches!(e, StoreError::Foreign(_)),
            Some(|e| matches!(e, StoreError::Foreign(_))),
        ),
        (
            "niffler 1",
            niffler_1,
            |e| matches!(e, StoreError::LegacyV1(_)),
            Some(|e| matches!(e, StoreError::LegacyV1(_))),
        ),
        (
            "newer niffler",
            |db| {
                sql(
                    db,
                    "PRAGMA application_id = 1313424966; PRAGMA user_version = 3",
                )
            },
            |e| {
                matches!(
                    e,
                    StoreError::TooNew {
                        found: 3,
                        supported: 2,
                        ..
                    }
                )
            },
            Some(|e| {
                matches!(
                    e,
                    StoreError::TooNew {
                        found: 3,
                        supported: 2,
                        ..
                    }
                )
            }),
        ),
    ];
    for (what, make, reader, scan) in cases {
        let (_dir, dir) = temp();
        let db = dir.join("t.db");
        make(&db);
        if db.exists() {
            chmod(&db, 0o644);
        }
        let before = state(&db);
        for mode in READERS {
            let err = open(&db, mode).await.unwrap_err();
            assert!(reader(&err), "{what}, {mode:?}: {err}");
            assert_eq!(state(&db), before, "{what}, {mode:?}");
        }
        match (open(&db, OpenMode::ReadWrite).await, scan) {
            (Ok(store), None) => {
                seed(&store, &[red("a")]).await;
                store.close().await;
                let again = Store::open_ro(&db).await.unwrap();
                assert_eq!(names(&all(&again).await), ["a"], "{what}");
            }
            (Err(err), Some(scan)) => {
                assert!(scan(&err), "{what}, scan: {err}");
                assert_eq!(state(&db), before, "{what}, scan");
            }
            (Ok(_), Some(_)) => panic!("{what}: a scan used it"),
            (Err(e), None) => panic!("{what}: {e}"),
        }
    }

    let (_dir, dir) = temp();
    let err = Store::open_rw(&dir.join("nope/t.db")).await.unwrap_err();
    assert!(matches!(err, StoreError::NoDirectory { .. }), "{err}");
    for mode in READERS {
        let err = open(&dir, mode).await.unwrap_err();
        assert!(
            err.to_string().contains("not a regular file"),
            "{mode:?}: {err}"
        );
    }
}

#[tokio::test]
async fn reading_changes_neither_the_database_nor_its_directory() {
    let (_dir, dir) = temp();
    let db = dir.join("t.db");
    closed(&db).await;
    let before = state(&db);
    for mode in [OpenMode::ReadOnly, OpenMode::Existing, OpenMode::ReadOnly] {
        let store = open(&db, mode).await.unwrap();
        assert_eq!(names(&all(&store).await), ["a"], "{mode:?}");
        store.close().await;
        assert_eq!(state(&db), before, "{mode:?}");
        assert_eq!(sides(&db), [""; 0], "{mode:?}");
    }

    let store = Store::open_ro(&db).await.unwrap();
    assert!(!store.is_writable());
    let id = all(&store).await[0].id;
    let refused = [
        store.set_starred(vec![id], true).await.err(),
        store.set_note(id, Some("n".into())).await.err(),
        store.set_triage_override(vec![id], None).await.err(),
        store.begin_scan(start(ScanKind::Scan)).await.err(),
    ];
    for (i, err) in refused.iter().enumerate() {
        assert!(matches!(err, Some(StoreError::ReadOnly)), "{i}: {err:?}");
    }
}

#[tokio::test]
async fn the_wal_of_a_killed_scan_is_read_and_only_a_writer_merges_it() {
    let (_dir, dir) = temp();
    let db = dir.join("t.db");
    crashed(&db).await;
    let before = state(&db);
    let reader = Store::open_ro(&db).await.unwrap();
    assert_eq!(names(&all(&reader).await), ["a", "b"]);
    reader.close().await;
    assert_eq!(state(&db), before);

    let serve = Store::open_existing(&db).await.unwrap();
    serve.close().await;
    assert_eq!(sides(&db), [""; 0]);
    let after = Store::open_ro(&db).await.unwrap();
    assert_eq!(names(&all(&after).await), ["a", "b"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scans_and_readers_share_a_database() {
    let (_dir, dir) = temp();
    let db = dir.join("t.db");
    closed(&db).await;
    let scan = Store::open_rw(&db).await.unwrap();
    let reader = Store::open_ro(&db).await.unwrap();
    let serve = Store::open_existing(&db).await.unwrap();
    assert_eq!(all(&reader).await.len(), 1);

    let run = |store: Store, name: &'static str| async move {
        let rec = store.begin_scan(start(ScanKind::Scan)).await.unwrap();
        for i in 0..20 {
            rec.record(&[red(&format!("{name}{i}"))]).await.unwrap();
        }
        finish(&rec, ScanOutcome::Completed).await.finding_count
    };
    let other = Store::open_rw(&db).await.unwrap();
    let runs = [
        tokio::spawn(run(scan.clone(), "x")),
        tokio::spawn(run(other.clone(), "y")),
    ];
    for r in runs {
        assert_eq!(r.await.unwrap(), 20);
    }
    for (who, store) in [("reader", &reader), ("serve", &serve)] {
        assert_eq!(all(store).await.len(), 41, "{who} sees both scans");
    }

    reader.clone().close().await;
    assert_eq!(all(&reader).await.len(), 41, "a clone was closed");
    // Whoever leaves first must not take the side files away from the others.
    for store in [reader, serve, other] {
        store.close().await;
        assert_eq!(sides(&db), ["-wal", "-shm"]);
    }
    seed(&scan, &[red("late")]).await;
    scan.close().await;
    assert_eq!(sides(&db), [""; 0]);
    let after = Store::open_ro(&db).await.unwrap();
    assert_eq!(all(&after).await.len(), 42);
}

/// Regression: an export could end before its stream's reader was back, and left side files.
#[tokio::test]
async fn closing_waits_for_a_reader_on_its_way_back_but_not_forever() {
    let (_dir, dir) = temp();
    let db = dir.join("t.db");
    closed(&db).await;
    let store = Store::open_ro(&db).await.unwrap();
    tokio::time::pause();
    let lease = store.readers().acquire().await.unwrap();
    let late = async {
        tokio::time::sleep(pool::CLOSE_WAIT / 2).await;
        assert_eq!(sides(&db), ["-wal", "-shm"]);
        drop(lease);
    };
    tokio::join!(store.close(), late);
    assert_eq!(sides(&db), [""; 0]);

    let store = Store::open_ro(&db).await.unwrap();
    let _stuck = store.readers().acquire().await.unwrap();
    let asked = tokio::time::Instant::now();
    store.close().await;
    assert_eq!(asked.elapsed(), pool::CLOSE_WAIT);
}

#[tokio::test]
async fn closing_ends_a_read_nobody_waits_for() {
    let (_dir, dir) = temp();
    let db = dir.join("t.db");
    closed(&db).await;
    let store = Store::open_existing(&db).await.unwrap();
    let (started, running) = tokio::sync::oneshot::channel();
    let read = store.read(move |tx| {
        let _ = started.send(());
        let n: i64 = tx.query_row(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1000000000)
             SELECT max(x) FROM c",
            [],
            |r| r.get(0),
        )?;
        Ok(n)
    });
    tokio::select! {
        r = read => panic!("the read ended: {r:?}"),
        r = running => r.unwrap(),
    }
    tokio::time::timeout(Duration::from_secs(30), store.close())
        .await
        .expect("the query would run for minutes");
    assert_eq!(sides(&db), [""; 0]);
}

#[test]
fn closing_waits_for_a_reader_still_being_opened() {
    let (_dir, dir) = temp();
    let db = dir.join("t.db");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        closed(&db).await;
        let pool = Arc::new(ReaderPool::new(db, Duration::ZERO, 1, None));
        let (free, busy) = std::sync::mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || busy.recv());
        tokio::select! {
            biased;
            _ = pool.acquire() => panic!("opened on a busy thread"),
            () = std::future::ready(()) => {}
        }
        let mut close = std::pin::pin!(pool.close());
        tokio::select! {
            biased;
            () = &mut close => panic!("closed while a reader was still being opened"),
            () = std::future::ready(()) => {}
        }
        drop(free);
        let _ = blocker.await.unwrap();
        close.await;
        assert_eq!(pool.idle_count(), 0);
    });
}

#[tokio::test]
async fn a_database_without_permission_is_named_as_such() {
    if is_root() {
        eprintln!("skipped: root may read and write every file");
        return;
    }
    let (_dir, dir) = temp();
    let db = dir.join("t.db");
    closed(&db).await;
    let denied = |r: Result<Store, StoreError>| match r.unwrap_err() {
        StoreError::AccessDenied {
            owner, mode, euid, ..
        } => (owner, mode, euid),
        e => panic!("{e}"),
    };
    let uid = std::fs::metadata(&db).unwrap().uid();
    chmod(&db, 0o444);
    let before = state(&db);
    let want = (uid, 0o444, uid);
    assert_eq!(denied(Store::open_rw(&db).await), want, "a scan writes");
    assert_eq!(state(&db), before);
    assert_eq!(sides(&db), [""; 0], "a refused scan leaves nothing behind");
    let serve = Store::open_existing(&db).await.unwrap();
    assert!(!serve.is_writable());
    let id = all(&serve).await[0].id;
    let err = serve.set_starred(vec![id], true).await.unwrap_err();
    assert!(matches!(err, StoreError::ReadOnly), "{err}");

    // SQLite lets one process use a file it still has open, whatever its mode.
    serve.close().await;
    chmod(&db, 0);
    for mode in MODES {
        assert_eq!(denied(open(&db, mode).await), (uid, 0, uid), "{mode:?}");
    }
}

#[tokio::test]
async fn reading_a_read_only_database_leaves_nothing_behind() {
    if is_root() {
        eprintln!("skipped: root may read and write every file");
        return;
    }
    for mode in READERS {
        let (_dir, dir) = temp();
        let db = dir.join("t.db");
        closed(&db).await;
        chmod(&db, 0o400);
        let before = state(&db);
        let first = open(&db, mode).await.unwrap();
        let second = open(&db, mode).await.unwrap();
        assert_eq!(names(&all(&first).await), ["a"], "{mode:?}");
        first.close().await;
        assert_eq!(sides(&db), ["-wal", "-shm"], "{mode:?}: still in use");
        assert_eq!(names(&all(&second).await), ["a"], "{mode:?}");
        second.close().await;
        assert_eq!(sides(&db), [""; 0], "{mode:?}");
        assert_eq!(state(&db), before, "{mode:?}");

        let killed = dir.join("killed.db");
        crashed(&killed).await;
        chmod(&killed, 0o400);
        let before = state(&killed);
        let store = open(&killed, mode).await.unwrap();
        assert_eq!(names(&all(&store).await), ["a", "b"], "{mode:?}");
        store.close().await;
        assert_eq!(state(&killed), before, "{mode:?}: findings in the WAL");
    }
}

#[test]
fn a_file_unlocked_for_a_moment_gets_its_mode_back() {
    use crate::store::open::Unlocked;
    let (_dir, dir) = temp();
    let file = dir.join("f");
    std::fs::write(&file, "x").unwrap();
    let policy = OwnerPolicy::current();
    for mode in [0o400, 0o444] {
        chmod(&file, mode);
        let unlocked = Unlocked::new(&file, policy).unwrap();
        assert_eq!(mode_of(&file), mode | 0o200);
        drop(unlocked);
        assert_eq!(mode_of(&file), mode);
    }
    let unlocked = Unlocked::new(&file, policy).unwrap();
    chmod(&file, 0o600);
    drop(unlocked);
    assert_eq!(mode_of(&file), 0o400, "tightened by a scan meanwhile");
    chmod(&file, 0o444);
    let unlocked = Unlocked::new(&file, policy).unwrap();
    chmod(&file, 0o640);
    drop(unlocked);
    assert_eq!(mode_of(&file), 0o640, "a mode set meanwhile stays");
    assert!(Unlocked::new(&file, policy).is_err(), "already writable");

    chmod(&file, 0o400);
    let stranger = OwnerPolicy {
        euid: std::fs::metadata(&file).unwrap().uid() + 1,
        sudo: None,
    };
    assert!(Unlocked::new(&file, stranger).is_err());
    std::fs::hard_link(&file, dir.join("other")).unwrap();
    assert!(Unlocked::new(&file, policy).is_err());
    assert_eq!(mode_of(&file), 0o400);
}

/// The side files of a reader killed while the database was 0400: `-shm` is in use, so SQLite
/// does not repair its mode.
#[tokio::test]
async fn stale_read_only_side_files_are_made_writable_again() {
    if is_root() {
        eprintln!("skipped: root may read and write every file");
        return;
    }
    for mode in [OpenMode::ReadWrite, OpenMode::Existing] {
        let (_dir, dir) = temp();
        let db = dir.join("t.db");
        closed(&db).await;
        chmod(&db, 0o400);
        let reader = crate::store::open::open_reader(&db, Duration::ZERO).unwrap();
        crate::store::open::classify(&reader).unwrap();
        drop(reader);
        let shm = side(&db, "-shm");
        assert_eq!(mode_of(&shm), 0o400);
        assert!(std::fs::metadata(&shm).unwrap().len() > 0);

        let killed = dir.join("killed.db");
        crashed(&killed).await;
        chmod(&side(&killed, "-wal"), 0o400);

        chmod(&db, 0o600);
        for (db, found) in [(&db, &["a"][..]), (&killed, &["a", "b"])] {
            let store = open(db, mode).await.unwrap();
            for suffix in sides(db) {
                assert_eq!(mode_of(&side(db, suffix)), 0o600, "{mode:?} {suffix}");
            }
            let rows = all(&store).await;
            assert_eq!(names(&rows), found, "{mode:?}");
            store.set_starred(vec![rows[0].id], true).await.unwrap();
            store.close().await;
            assert_eq!(sides(db), [""; 0], "{mode:?}");
        }
    }
}

#[tokio::test]
async fn an_unwritable_file_that_is_refused_is_left_alone() {
    if is_root() {
        eprintln!("skipped: root may read and write every file");
        return;
    }
    const V1: &str = "CREATE TABLE scans (x); CREATE TABLE findings (x);
                      CREATE TABLE annotations (x);";
    type Is = fn(&StoreError) -> bool;
    let cases: [(&str, &str, Is); 4] = [
        ("niffler 1", V1, |e| matches!(e, StoreError::LegacyV1(_))),
        ("foreign", "CREATE TABLE notes (x)", |e| {
            matches!(e, StoreError::Foreign(_))
        }),
        (
            "newer niffler",
            "PRAGMA application_id = 1313424966; PRAGMA user_version = 3",
            |e| matches!(e, StoreError::TooNew { .. }),
        ),
        ("empty", "", |e| {
            matches!(e, StoreError::AccessDenied { .. })
        }),
    ];
    let (_dir, dir) = temp();
    // The path becomes a URI, where these characters mean something.
    let dir = dir.join("a?b#c%41 é");
    std::fs::create_dir(&dir).unwrap();
    for (what, batch, is) in cases {
        let db = dir.join(format!("{what}.db"));
        let c = rusqlite::Connection::open(&db).unwrap();
        c.pragma_update(None, "journal_mode", "WAL").unwrap();
        c.execute_batch(batch).unwrap();
        c.close().unwrap();
        chmod(&db, 0o444);
        let before = state(&db);
        for dir_mode in [0o755, 0o555] {
            chmod(&dir, dir_mode);
            let mut refused = vec![(OpenMode::ReadWrite, open(&db, OpenMode::ReadWrite).await)];
            if what != "empty" {
                for mode in READERS {
                    refused.push((mode, open(&db, mode).await));
                }
            }
            chmod(&dir, 0o755);
            for (mode, result) in refused {
                let err = result.unwrap_err();
                assert!(is(&err), "{what}, {dir_mode:o}, {mode:?}: {err}");
            }
            assert_eq!(sides(&db), [""; 0], "{what}, {dir_mode:o}");
            assert_eq!(state(&db), before, "{what}, {dir_mode:o}");
        }
    }
}

/// Writes `db` and its `-journal` as a process killed in the middle of a transaction leaves
/// them: `committed` is in the database, and the transaction has reached the disk.
fn interrupted(db: &Path, committed: impl FnOnce(&Path)) {
    interrupted_in(
        db,
        committed,
        "CREATE TABLE half (x);
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200)
         INSERT INTO half SELECT randomblob(2000) FROM n;",
    );
}

fn interrupted_in(db: &Path, committed: impl FnOnce(&Path), write: &str) {
    let live = side(db, ".live");
    committed(&live);
    let c = rusqlite::Connection::open(&live).unwrap();
    c.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA cache_size = 1;
         BEGIN;",
    )
    .unwrap();
    c.execute_batch(write).unwrap();
    std::fs::copy(&live, db).unwrap();
    std::fs::copy(side(&live, "-journal"), side(db, "-journal")).unwrap();
    let reader = crate::store::open::open_reader(db, Duration::ZERO).unwrap();
    let err = crate::store::open::classify(&reader).unwrap_err();
    let code = err.sqlite_error().unwrap().extended_code;
    assert_eq!(code.get(), rusqlite::ffi::SQLITE_READONLY_ROLLBACK, "{err}");
}

/// As [`interrupted`], but killed when only the journal was left to delete.
fn interrupted_at_the_end(db: &Path) {
    let c = rusqlite::Connection::open(db).unwrap();
    c.execute_batch("PRAGMA journal_mode = PERSIST; BEGIN; UPDATE findings SET triage = 0;")
        .unwrap();
    let journal = side(db, "-journal");
    let mut head = std::fs::read(&journal).unwrap()[..28].to_vec();
    c.execute_batch("COMMIT").unwrap();
    // PERSIST clears the header. This count means "up to the end of the file".
    head[..8].copy_from_slice(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
    head[8..12].fill(0xff);
    let mut log = std::fs::read(&journal).unwrap();
    log[..28].copy_from_slice(&head);
    std::fs::write(&journal, log).unwrap();
}

#[tokio::test]
async fn an_interrupted_write_is_undone_only_in_our_own_database() {
    use OpenMode::{Existing, ReadOnly, ReadWrite};
    fn sql(db: &Path, batch: &str) {
        let c = rusqlite::Connection::open(db).unwrap();
        c.execute_batch(batch).unwrap();
    }
    fn only_in_the_wal(db: &Path) {
        let live = side(db, ".wal-live");
        let c = rusqlite::Connection::open(&live).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; CREATE TABLE notes (x);",
        )
        .unwrap();
        std::fs::copy(&live, db).unwrap();
        std::fs::copy(side(&live, "-wal"), side(db, "-wal")).unwrap();
    }
    /// The journal of a database that was being created, beside another database.
    fn stale(db: &Path, other: &dyn Fn(&Path)) {
        interrupted(db, |_| {});
        replaced(db, other);
    }
    fn replaced(db: &Path, other: &dyn Fn(&Path)) {
        std::fs::remove_file(db).unwrap();
        let journal = side(db, "-journal");
        std::fs::rename(&journal, side(db, ".kept")).unwrap();
        other(db);
        std::fs::rename(side(db, ".kept"), &journal).unwrap();
    }
    type Is = fn(&StoreError) -> bool;
    let unfinished: Is = |e| matches!(e, StoreError::Unfinished(_));
    let stray: Is = |e| matches!(e, StoreError::StrayJournal(_));
    let empty: Is = |e| matches!(e, StoreError::Empty(_));
    let (_dir, dir) = temp();
    let (ours, new) = (dir.join("ours.db"), dir.join("new.db"));
    closed(&ours).await;
    Store::open_rw(&new).await.unwrap().close().await;
    let copy = |from: &Path, to: &Path| {
        std::fs::copy(from, to).unwrap();
    };
    let more = dir.join("more.db");
    copy(&ours, &more);
    let store = Store::open_rw(&more).await.unwrap();
    seed(
        &store,
        &(0..999).map(|i| red(&format!("m{i}"))).collect::<Vec<_>>(),
    )
    .await;
    store.close().await;
    let store = Store::open_ro(&more).await.unwrap();
    let rows = all(&store).await;
    let in_more = names(&rows);
    store.close().await;
    let ours = |db: &Path| copy(&ours, db);
    let more = |db: &Path| copy(&more, db);
    let files = |db: &Path| {
        [db.to_owned(), side(db, "-journal"), side(db, "-wal")].map(|p| std::fs::read(p).ok())
    };
    /// What; how it is made; who refuses it and how; what the others find.
    type Case<'a> = (
        &'a str,
        &'a dyn Fn(&Path),
        &'a [(OpenMode, Is)],
        &'a [&'a str],
    );
    let nobody = MODES.map(|m| (m, stray));
    const UPDATE: &str = "UPDATE findings SET last_seen = last_seen";
    let cases: [Case<'_>; 12] = [
        (
            "being created",
            &|db| interrupted(db, |_| {}),
            &[(Existing, empty), (ReadOnly, empty)],
            &[],
        ),
        (
            "created, but for the end of the write",
            &|db| stale(db, &|db| copy(&new, db)),
            &[(Existing, empty), (ReadOnly, empty)],
            &[],
        ),
        (
            "ours",
            &|db| interrupted(db, ours),
            &[(ReadOnly, unfinished)],
            &["a"],
        ),
        (
            "ours, all pages written",
            &|db| {
                ours(db);
                interrupted_at_the_end(db);
            },
            &[(ReadOnly, unfinished)],
            &["a"],
        ),
        (
            "ours, before page 1 was in the journal",
            &|db| {
                interrupted_in(db, more, UPDATE);
                let log = std::fs::read(side(db, "-journal")).unwrap();
                let page_1 = log.windows(16).any(|w| w == b"SQLite format 3\0");
                assert!(!page_1);
            },
            &[(ReadOnly, unfinished)],
            &in_more,
        ),
        (
            "ours, beside a journal without page 1 of another one of ours",
            &|db| {
                interrupted_in(db, more, UPDATE);
                replaced(db, &ours);
            },
            &nobody,
            &[],
        ),
        (
            "ours, beside the journal of another one of ours",
            &|db| {
                interrupted(db, ours);
                replaced(db, &more);
            },
            &nobody,
            &[],
        ),
        (
            "foreign",
            &|db| interrupted(db, |db| sql(db, "CREATE TABLE notes (x)")),
            &nobody,
            &[],
        ),
        (
            "ours, beside a stale journal",
            &|db| stale(db, &ours),
            &nobody,
            &[],
        ),
        (
            "foreign, beside a stale journal",
            &|db| stale(db, &|db| sql(db, "CREATE TABLE notes (x)")),
            &nobody,
            &[],
        ),
        (
            "foreign id, beside a stale journal",
            &|db| stale(db, &|db| sql(db, "PRAGMA application_id = 1234")),
            &nobody,
            &[],
        ),
        (
            "with a WAL, beside a stale journal",
            &|db| stale(db, &only_in_the_wal),
            &nobody,
            &[],
        ),
    ];
    for (what, make, refusals, found) in cases {
        for mode in [ReadWrite, Existing, ReadOnly] {
            let case = format!("{what}, {mode:?}");
            let db = dir.join(format!("{case}.db"));
            make(&db);
            chmod(&side(&db, "-journal"), 0o400);
            let before = (files(&db), sides(&db));
            match (open(&db, mode).await, refusals.iter().find(|r| r.0 == mode)) {
                (Err(err), Some((_, is))) => {
                    assert!(is(&err), "{case}: {err}");
                    assert!(files(&db) == before.0, "{case} was changed");
                    assert_eq!(sides(&db), before.1, "{case}");
                }
                (Ok(store), None) => {
                    assert_eq!(names(&all(&store).await), found, "{case}");
                    if mode == ReadWrite {
                        seed(&store, &[red("late")]).await;
                    }
                    store.close().await;
                    assert_eq!(sides(&db), [""; 0], "{case}");
                }
                (Ok(_), Some(_)) => panic!("{case}: it was used"),
                (Err(e), None) => panic!("{case}: {e:?}"),
            }
        }
    }
    if !is_root() {
        for mode in [ReadWrite, Existing] {
            let db = dir.join(format!("read-only, {mode:?}.db"));
            interrupted(&db, ours);
            chmod(&db, 0o400);
            let before = files(&db);
            let err = open(&db, mode).await.unwrap_err();
            assert!(matches!(err, StoreError::AccessDenied { .. }), "{err}");
            assert!(files(&db) == before && mode_of(&db) == 0o400, "{mode:?}");
        }
    }
}

#[tokio::test]
async fn a_lock_held_at_open_leaves_the_database_writable() {
    let (_dir, dir) = temp();
    let db = dir.join("t.db");
    closed(&db).await;
    let scan = rusqlite::Connection::open(&db).unwrap();
    scan.execute_batch("BEGIN IMMEDIATE").unwrap();
    let serve = Store::open_existing(&db).await.unwrap();
    assert!(serve.is_writable());
    scan.execute_batch("ROLLBACK").unwrap();
    let id = all(&serve).await[0].id;
    serve.set_starred(vec![id], true).await.unwrap();
}
