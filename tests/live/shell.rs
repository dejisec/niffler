use std::path::Path;

use niffler::core::display::escape_bytes;
use niffler::testkit::lab::{self, Lab};

use crate::support::{niffler, run, text, work_dir};

struct Session {
    stdout: String,
    stderr: String,
}

fn shell(work: &Path, args: &[&str], script: &str, code: i32) -> Session {
    let mut cmd = niffler();
    cmd.arg("shell")
        .args(args)
        .args(["-c", script])
        .current_dir(work);
    let out = run(&mut cmd, code);
    Session {
        stdout: String::from_utf8(out.stdout).expect("UTF-8"),
        stderr: text(&out.stderr),
    }
}

/// The statements that failed, in order.
#[track_caller]
fn assert_errors(session: &Session, want: &[&str]) {
    let errors: Vec<&str> = session
        .stderr
        .lines()
        .filter(|l| l.starts_with("error: "))
        .collect();
    assert!(
        errors.len() == want.len() && errors.iter().zip(want).all(|(e, w)| e.contains(w)),
        "want {want:?}, got {errors:?}\n{}",
        session.stdout
    );
}

/// Starts over `other` and switches, so everything below runs on a remounted export.
fn session(other: &str, version: &str) {
    let lab = Lab::from_env();
    let work = work_dir();
    let args = ["--nfs-version", other, "--keep-going"];
    std::fs::write(work.path().join("long.txt"), b"LONG-CONTENT-0123456789\n").unwrap();
    std::fs::write(work.path().join("short.txt"), b"short\n").unwrap();

    let dir = lab::unique_name("shell");
    let file = format!("'{dir}/dir with space/f 1.txt'");
    let script = format!(
        "open {host}; mount {rw}; version {version}; \
         mkdir {dir}; mkdir '{dir}/dir with space'; put long.txt {file}; cat {file}; \
         put short.txt {file}; put -f short.txt {file}; get {file} back.txt; \
         put long.txt {dir}/other; mv {file} {dir}/other; mv -f {file} {dir}/other; \
         get {dir}/other moved.txt; mv {dir}/other {file}; \
         ls '{dir}/dir with space'; rm {file}; rmdir '{dir}/dir with space'; rmdir {dir}; ls",
        host = lab.hostname,
        rw = lab::RW,
    );
    let s = shell(work.path(), &args, &script, 1);
    assert_errors(&s, &["use put -f", "use mv -f"]);
    let remounted = format!("remounted {} over NFSv{version}\n", lab::RW);
    assert!(
        other == version || s.stdout.contains(&remounted),
        "{}",
        s.stdout
    );
    assert_eq!(s.stdout.matches("LONG-CONTENT-0123456789\n").count(), 1);
    assert!(s.stdout.contains("\nf 1.txt\n"), "{}", s.stdout);
    assert!(!s.stdout.lines().any(|l| l == dir), "{dir} is left");
    let back = std::fs::read(work.path().join("back.txt")).unwrap();
    assert_eq!(back, b"short\n", "the longer file was truncated");
    let moved = std::fs::read(work.path().join("moved.txt")).unwrap();
    assert_eq!(moved, b"short\n", "the longer file was replaced");

    let script = format!(
        "open {}; mount {}; version {version}; cat shell/link-to-secret; cat shell/escape-link; \
         harvest home; uid 1000; ls home/alice; uid 2000; cat home/alice/.bash_history; \
         uid auto on; cat home/alice/.bash_history; scan secrets; ls names",
        lab.hostname,
        lab::FIXTURES,
    );
    let s = shell(work.path(), &args, &script, 1);
    let out = &s.stdout;
    assert_errors(&s, &["outside the export", "permission denied"]);
    assert!(out.contains("\nDB_PASSWORD="), "the link's target\n{out}");
    let owners = out.lines().find(|l| l.starts_with("harvested "));
    for id in [1000, 1001, 1002, 1003, 1004] {
        let owner = format!("{id}:{id}");
        assert!(owners.is_some_and(|l| l.contains(&owner)), "{owner}\n{out}");
    }
    assert!(out.contains("\n.bash_history\n.ssh\n"), "{out}");
    assert_eq!(out.matches("mysql -u root -p").count(), 1, "{out}");
    assert!(s.stderr.contains("(read as uid 1000)"), "{}", s.stderr);
    assert!(out.contains("  /secrets/.env  ["), "{out}");

    let mut names: Vec<&[u8]> = lab::INVENTORY
        .iter()
        .filter(|e| e.export == lab::FIXTURES)
        .filter_map(|e| e.path.strip_prefix(b"names/"))
        .collect();
    names.sort_unstable();
    let names: Vec<String> = names
        .into_iter()
        .map(|n| escape_bytes(n).into_owned())
        .collect();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[lines.len() - names.len()..], names);
}

#[test]
#[ignore = "lab"]
fn a_session_browses_transfers_and_changes_identity_over_v3() {
    session(if cfg!(feature = "nfs4") { "4" } else { "3" }, "3");
}

#[cfg(feature = "nfs4")]
#[test]
#[ignore = "lab"]
fn a_session_browses_transfers_and_changes_identity_over_v4() {
    session("3", "4");
}

#[test]
#[ignore = "lab"]
fn the_squash_test_is_right_about_every_kind_of_export() {
    let host = Lab::from_env().host.to_string();
    let work = work_dir();
    let created = "no_root_squash: CONFIRMED — a file created as uid 0 is owned by root";
    let granted = "no_root_squash: CONFIRMED — uid 0 granted READ on /";
    let mapped = "root squashed — files created as uid 65534:65534";
    for (export, dir, verdict) in [
        (lab::RW, "/", created),
        (lab::ROOT_SQUASH, "/pub", mapped),
        (lab::SECURE, "/drop", mapped),
        (lab::RO, "/", granted),
        (lab::ALL_SQUASH, "/", "root squashed — "),
    ] {
        let script = format!(r"squash-test {dir}; find --max-depth 0 '^\.[0-9a-f]{{16}}$' {dir}");
        let s = shell(work.path(), &["-t", &host, "-e", export], &script, 0);
        let lines: Vec<&str> = s.stdout.lines().collect();
        assert!(lines[0].starts_with(verdict), "{export}: {}", s.stdout);
        assert!(
            lines[1].starts_with("no matches; walked"),
            "{export}: a probe file is left\n{}",
            s.stdout
        );
    }
}
