use std::os::unix::fs::PermissionsExt;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::core::Triage;
use crate::store::ScanKind;
use crate::store::testing::{finding, seed_scan, stall_rows, temp_store};

/// Only reached when something hangs.
const GUARD: Duration = Duration::from_secs(30);

fn local(db: PathBuf) -> ServeOptions {
    ServeOptions {
        db,
        bind: Ipv4Addr::LOCALHOST.into(),
        port: 0,
        allow_remote: false,
        allowed_hosts: Vec::new(),
        auth: AuthMode::Random,
        read_only: false,
    }
}

async fn send(addr: SocketAddr, path: &str, header: &str) -> String {
    let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n{header}\r\n");
    conn.write_all(req.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(GUARD, conn.read_to_end(&mut reply))
        .await
        .expect("a reply")
        .unwrap();
    String::from_utf8(reply).unwrap()
}

#[tokio::test]
async fn unsafe_options_are_refused_before_the_database_is_touched() {
    let (dir, store) = temp_store().await;
    let db = store.path().to_owned();
    store.close().await;
    let loose = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(&db, loose).unwrap();
    let before = std::fs::read(&db).unwrap();
    let missing = dir.path().join("missing.db");

    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let token = |s: &str| AuthMode::Token(s.to_owned());
    let long = "a".repeat(40);
    let host_253 = "h".repeat(253);
    let host_254 = "h".repeat(254);
    let mut rows: Vec<(String, IpAddr, bool, AuthMode, &str, bool)> = Vec::new();
    for (addr, loopback) in [
        ("127.0.0.1", true),
        ("127.9.9.9", true),
        ("::1", true),
        ("::ffff:127.0.0.1", true),
        ("0.0.0.0", false),
        ("::", false),
        ("10.0.0.5", false),
        ("fe80::1", false),
        ("::ffff:10.0.0.5", false),
    ] {
        for remote in [false, true] {
            for (auth, ok) in [
                (AuthMode::Random, loopback || remote),
                (token(&long), loopback || remote),
                (AuthMode::Disabled, loopback && !remote),
            ] {
                let what = format!("{addr} remote={remote} {auth:?}");
                rows.push((what, ip(addr), remote, auth, "x.example", ok));
            }
        }
    }
    for (t, ok) in [
        ("a".repeat(31), false),
        ("Az09._~-".repeat(4), true),
        ("a".repeat(256), true),
        ("a".repeat(257), false),
        (format!("{long}/"), false),
        (format!("{long}%20"), false),
        (format!("{long};x"), false),
        (format!("{long} "), false),
        (format!("{long}\r\n"), false),
        (format!("{long}\u{e9}"), false),
    ] {
        let what = format!("token {t:?}");
        rows.push((what, ip("127.0.0.1"), false, token(&t), "x.example", ok));
    }
    for (host, ok) in [
        ("kali.local", true),
        ("docker_web-1.", true),
        (host_253.as_str(), true),
        (host_254.as_str(), false),
        ("10.0.0.1", false),
        ("::1", false),
        ("[::1]", false),
        ("kali.local:8080", false),
        ("http://kali.local", false),
        ("*", false),
        ("a b", false),
        (".", false),
        ("", false),
    ] {
        let what = format!("host {host:?}");
        rows.push((what, ip("127.0.0.1"), false, AuthMode::Random, host, ok));
    }
    for (what, bind_to, allow_remote, auth, host, ok) in rows {
        let secret = match &auth {
            AuthMode::Token(t) => Some(t.clone()),
            _ => None,
        };
        let options = ServeOptions {
            bind: bind_to,
            allow_remote,
            allowed_hosts: vec![host.to_owned()],
            auth,
            ..local(if ok { missing.clone() } else { db.clone() })
        };
        let err = bind(options).await.err().expect(&what);
        assert!(err.is_usage(), "{what}: {err}");
        if ok {
            let absent = matches!(err, WebError::Store(StoreError::NotFound(_)));
            assert!(
                absent,
                "{what} is allowed, only its database is missing: {err}"
            );
        } else {
            assert!(matches!(err, WebError::Config(_)), "{what}: {err}");
            let text = err.to_string();
            assert!(!secret.is_some_and(|s| text.contains(&s)), "{what}: {text}");
        }
    }
    assert!(!missing.exists());
    let mode = std::fs::metadata(&db).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o644, "opening it would have tightened it");
    assert_eq!(std::fs::read(&db).unwrap(), before);
}

#[tokio::test]
async fn the_printed_url_signs_in_to_that_server_only() {
    let (_dir, store) = temp_store().await;
    let db = store.path().to_owned();
    let stop = CancellationToken::new();
    let shared = "shared-token_0123456789.abcdefgh";
    let mut seen: Vec<(SocketAddr, String, String)> = Vec::new();
    let mut running = Vec::new();
    for auth in [
        AuthMode::Random,
        AuthMode::Random,
        AuthMode::Token(shared.to_owned()),
        AuthMode::Token(shared.to_owned()),
    ] {
        let server = bind(ServeOptions {
            auth,
            ..local(db.clone())
        })
        .await
        .unwrap();
        let addr = server.local_addr();
        let token = server
            .url()
            .strip_prefix(&format!("http://{addr}/?token="))
            .expect("the bound address and the token")
            .to_owned();
        assert!(server.warnings().is_empty(), "{:?}", server.warnings());
        running.push(tokio::spawn(server.run(stop.clone())));
        let landing = send(addr, &format!("/?token={token}"), "").await;
        let cookie = landing
            .lines()
            .find_map(|l| l.strip_prefix("set-cookie: "))
            .and_then(|c| c.split(';').next())
            .expect("a cookie")
            .to_owned();
        seen.push((addr, token, cookie));
    }
    for (i, (addr, token, _)) in seen.iter().enumerate() {
        for (j, (_, _, cookie)) in seen.iter().enumerate() {
            let reply = send(*addr, "/dashboard", &format!("Cookie: {cookie}\r\n")).await;
            let want = if i == j {
                "HTTP/1.1 200"
            } else {
                "HTTP/1.1 401"
            };
            assert!(reply.starts_with(want), "cookie of {j} at {i}: {reply:.80}");
        }
        let random = token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit());
        assert!(if i < 2 { random } else { token == shared }, "{i}: {token}");
    }
    assert_ne!(seen[0].1, seen[1].1);
    stop.cancel();
    for r in running {
        tokio::time::timeout(GUARD, r)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    let at = |s: &str| s.parse::<SocketAddr>().unwrap();
    for (addr, url, warned) in [
        ("[::1]:9", "http://[::1]:9/?token=t", 0),
        ("0.0.0.0:80", "http://127.0.0.1:80/?token=t", 2),
        ("[::]:80", "http://[::1]:80/?token=t", 2),
        ("10.0.0.5:80", "http://10.0.0.5:80/?token=t", 1),
    ] {
        assert_eq!(startup_url(at(addr), Some("t")), url);
        assert_eq!(warnings(at(addr), true, false).len(), warned, "{addr}");
        assert_eq!(warnings(at(addr), false, true).len(), warned + 2, "{addr}");
    }
}

#[tokio::test]
async fn an_unwritable_database_is_named_at_startup() {
    if crate::sys::is_root() {
        eprintln!("skipped: root may write every file");
        return;
    }
    let (_dir, store) = temp_store().await;
    let db = store.path().to_owned();
    store.close().await;
    for (mode, read_only, warned) in [(0o600, false, 0), (0o400, false, 1), (0o400, true, 1)] {
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(mode)).unwrap();
        let server = bind(ServeOptions {
            read_only,
            ..local(db.clone())
        })
        .await
        .unwrap();
        let got = &server.warnings;
        assert_eq!(got.len(), warned, "{mode:o} {read_only}: {got:?}");
        let named = got.iter().any(|w| w.contains(&*db.to_string_lossy()));
        assert_eq!(named, mode == 0o400 && !read_only, "{got:?}");
        let store = server.state.store.clone();
        drop(server);
        store.close().await;
    }

    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let err = bind(ServeOptions {
        port,
        ..local(db.clone())
    })
    .await;
    assert!(matches!(err, Err(WebError::PortTaken(_))));
    for file in &Store::files_at(&db)[1..] {
        assert!(!file.exists(), "a failed start left {}", file.display());
    }
}

#[tokio::test]
async fn shutdown_does_not_wait_for_a_running_export() {
    let (_dir, store) = temp_store().await;
    let f = finding("10.0.0.1", "/e", "f", "R", Triage::Red);
    seed_scan(&store, ScanKind::Scan, &[f]).await.unwrap();
    stall_rows(&store);
    let server = bind(local(store.path().to_owned())).await.unwrap();
    let addr = server.local_addr();
    let token = server.url().split_once("?token=").unwrap().1.to_owned();
    let exports = Arc::clone(&server.state.exports);
    let stop = CancellationToken::new();
    let running = tokio::spawn(server.run(stop.clone()));
    let export = tokio::spawn(async move {
        let auth = format!("Authorization: Bearer {token}\r\n");
        send(addr, "/api/export/csv?scan=all", &auth).await
    });
    tokio::time::timeout(GUARD, async {
        while exports.available_permits() == EXPORT_PERMITS {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the export starts");

    stop.cancel();
    tokio::time::timeout(GUARD, running)
        .await
        .expect("the query would run for minutes")
        .unwrap()
        .unwrap();
    let reply = export.await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
}

#[tokio::test]
async fn a_stop_ends_requests_that_do_not_finish_and_leaves_no_side_files() {
    let stuck_body = "POST /api/findings/1/note HTTP/1.1\r\nHX-Request: true\r\n\
                      Content-Type: application/x-www-form-urlencoded\r\n\
                      Expect: 100-continue\r\nContent-Length: 10\r\n";
    let slow_query = "GET /api/findings?scan=all HTTP/1.1\r\n";
    let mut ended = Vec::new();
    let cases = [
        ("a body that never arrives", stuck_body, true),
        ("a query that runs for minutes", slow_query, false),
    ];
    for (what, head, body_wanted) in cases {
        let (_dir, store) = temp_store().await;
        let f = finding("10.0.0.1", "/e", "f", "R", Triage::Red);
        seed_scan(&store, ScanKind::Scan, &[f]).await.unwrap();
        stall_rows(&store);
        let [db, wal, shm, _] = store.files();
        store.close().await;
        let mut server = bind(ServeOptions {
            auth: AuthMode::Disabled,
            ..local(db)
        })
        .await
        .unwrap();
        let addr = server.local_addr();
        server.drain = Duration::ZERO;
        let readers = Arc::clone(server.state.store.readers());
        let stop = CancellationToken::new();
        let running = tokio::spawn(server.run(stop.clone()));

        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("{head}Host: {addr}\r\n\r\n");
        conn.write_all(req.as_bytes()).await.unwrap();
        tokio::time::timeout(GUARD, async {
            if body_wanted {
                let mut reply = [0; 12];
                conn.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"HTTP/1.1 100", "{what}");
            } else {
                while readers.idle_count() > 0 {
                    tokio::task::yield_now().await;
                }
            }
        })
        .await
        .expect(what);

        stop.cancel();
        let end = tokio::time::timeout(GUARD, running).await;
        let stopped = end.is_ok_and(|r| matches!(r, Ok(Ok(()))));
        ended.push((what, stopped, wal.exists(), shm.exists()));
    }
    let clean = cases.map(|(what, ..)| (what, true, false, false));
    assert_eq!(ended, clean, "(request, stopped, -wal left, -shm left)");
}

#[tokio::test]
async fn a_stop_lets_an_open_request_finish_and_then_closes_its_connection() {
    let (_dir, store) = temp_store().await;
    let mut server = bind(ServeOptions {
        auth: AuthMode::Disabled,
        ..local(store.path().to_owned())
    })
    .await
    .unwrap();
    server.drain = GUARD * 2;
    let addr = server.local_addr();
    let stopping = server.state.shutdown.clone();
    let stop = CancellationToken::new();
    let running = tokio::spawn(server.run(stop.clone()));

    tokio::time::timeout(GUARD, async {
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /api/findings/1/note HTTP/1.1\r\nHost: {addr}\r\nHX-Request: true\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Expect: 100-continue\r\nContent-Length: 6\r\n\r\n"
        );
        conn.write_all(head.as_bytes()).await.unwrap();
        let mut reply = [0; 25];
        conn.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"HTTP/1.1 100 Continue\r\n\r\n");

        stop.cancel();
        stopping.cancelled().await;
        conn.write_all(b"note=x").await.unwrap();
        let mut reply = [0; 12];
        conn.read_exact(&mut reply)
            .await
            .expect("the open request is answered");
        assert_eq!(&reply, b"HTTP/1.1 404");
        running.await.unwrap().unwrap();
    })
    .await
    .expect("the server stops once the request is answered");
}
