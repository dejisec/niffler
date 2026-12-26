use std::io::{Read, Write};
use std::net::TcpStream;

use crate::support::{GUARD, Proc, Run, SECRET, Sandbox, side_files};

const LISTENING: &str = "Niffler web UI listening on ";
const TOKEN: &str = "env-token_0123456789.abcdefghij~ABCDEFGHIJ";

struct Server {
    proc: Proc,
    url: String,
    authority: String,
}

impl Server {
    fn start(sandbox: &Sandbox, args: &[&str], env_token: Option<&str>) -> Self {
        let mut cmd = sandbox.niffler([&["serve", "--port", "0"], args].concat());
        if let Some(token) = env_token {
            cmd.env("NIFFLER_TOKEN", token);
        }
        let proc = Proc::spawn(cmd);
        proc.wait_stdout("\n");
        let line = proc.stdout();
        let url = line.trim_end().strip_prefix(LISTENING);
        let url = url.unwrap_or_else(|| panic!("no URL: {line}")).to_owned();
        let authority = url.trim_start_matches("http://").split('/').next();
        let authority = authority.expect("host and port").to_owned();
        Self {
            proc,
            url,
            authority,
        }
    }

    fn token(&self) -> &str {
        let token = self.url.split_once("/?token=");
        token
            .unwrap_or_else(|| panic!("no token in {}", self.url))
            .1
    }

    /// Head and body of the answer; HTTP/1.0, so the body comes in one piece.
    fn get(&self, path: &str, cookie: &str) -> (String, String) {
        let mut conn = TcpStream::connect(&*self.authority).expect("connect");
        conn.set_read_timeout(Some(GUARD)).unwrap();
        let host = &self.authority;
        write!(
            conn,
            "GET {path} HTTP/1.0\r\nHost: {host}\r\nCookie: {cookie}\r\n\r\n"
        )
        .unwrap();
        let mut reply = Vec::new();
        conn.read_to_end(&mut reply).unwrap();
        let reply = String::from_utf8(reply).expect("UTF-8");
        let (head, body) = reply.split_once("\r\n\r\n").expect("a whole head");
        (head.to_owned(), body.to_owned())
    }

    fn stop(self, signal: libc::c_int) -> Run {
        self.proc.signal(signal);
        self.proc.finish().expect(0)
    }
}

#[test]
fn the_dashboard_shows_a_scan_to_the_holder_of_the_token_until_a_signal() {
    let sandbox = Sandbox::new(&[("<b>\x1b[2J.env", SECRET)]);
    sandbox.scan(&[]).expect(0);
    let db = sandbox.path("work/niffler.db");
    let before = std::fs::read(&db).unwrap();
    let shown = r"/&#60;b&#62;\x1b[2J.env";

    let server = Server::start(&sandbox, &[], None);
    let token = server.token().to_owned();
    assert_eq!(token.len(), 64, "{}", server.url);
    let (head, _) = server.get(&format!("/?token={token}"), "");
    let cookie = head
        .lines()
        .find_map(|l| l.strip_prefix("set-cookie: "))
        .and_then(|c| c.split(';').next())
        .unwrap_or_else(|| panic!("no cookie: {head}"));
    let (head, page) = server.get("/findings", cookie);
    assert!(head.starts_with("HTTP/1.0 200 "), "{head}");
    assert!(page.contains(shown), "{page}");
    assert!(!page.contains("<b>") && !page.contains('\x1b'), "{page}");
    let (head, page) = server.get("/findings", "");
    assert!(head.starts_with("HTTP/1.0 401 "), "{head}");
    assert!(!page.contains(".env"), "{page}");
    let run = server.stop(libc::SIGINT);
    assert!(!run.stderr.contains(&token), "{run}");
    assert_eq!(side_files(&db), [""; 0], "{run}");

    let server = Server::start(
        &sandbox,
        &["--bind", "::1", "--no-auth", "--read-only"],
        None,
    );
    assert!(server.url.starts_with("http://[::1]:"), "{}", server.url);
    let (_, page) = server.get("/findings", "");
    assert!(page.contains(shown), "{page}");
    let run = server.stop(libc::SIGTERM);
    assert_eq!(side_files(&db), [""; 0], "{run}");
    assert!(
        std::fs::read(&db).unwrap() == before,
        "serving changed the database"
    );
}

#[test]
fn a_chosen_token_is_used_and_never_shown_but_in_the_url() {
    let sandbox = Sandbox::new(&[]);
    sandbox.scan(&[]).expect(0);
    let warning = "visible to other local users; prefer NIFFLER_TOKEN";
    for (args, env, warned) in [
        (&["-vv"][..], Some(TOKEN), false),
        (&["-vv", "--token", TOKEN], None, true),
    ] {
        let server = Server::start(&sandbox, args, env);
        assert_eq!(server.token(), TOKEN, "{args:?}");
        let run = server.stop(libc::SIGTERM);
        assert_eq!(run.stderr.contains(warning), warned, "{run}");
        assert!(!run.stderr.contains(TOKEN), "{run}");
    }
    for (args, env, code, says) in [
        (&["serve", "--help"][..], TOKEN, 0, "NIFFLER_TOKEN"),
        (
            &["serve", "--port", "0"],
            "too-short",
            2,
            "32-256 characters",
        ),
    ] {
        let mut cmd = sandbox.niffler(args);
        cmd.env("NIFFLER_TOKEN", env);
        let run = Proc::spawn(cmd).finish().expect(code);
        let all = format!("{}{}", run.stdout, run.stderr);
        assert!(all.contains(says) && !all.contains(env), "{run}");
    }
}
