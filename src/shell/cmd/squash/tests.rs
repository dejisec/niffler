use std::time::Instant;

use crate::nfs::fake::{FakeExport, FakeServer, Fault, FaultAction, FaultOp, Meta, Squash};
use crate::nfs::{NfsError, NfsVersion, NfsVersionPref, Rejection};
use crate::shell::ShellControl;
use crate::shell::exec::{Exec, exec as exec_cmd};
use crate::shell::out::Out;
use crate::shell::testing::{
    HOST, changes, config, exec, interrupted, mounted, mounted_with, ops, parse_line, run, until,
};

fn error(e: NfsError) -> FaultAction {
    FaultAction::Error(e)
}

fn probes(fake: &FakeServer) -> Vec<String> {
    let creates = changes(fake).into_iter().filter(|c| c.0 == FaultOp::Create);
    creates
        .map(|(_, path, uid, _)| {
            assert_eq!(uid, 0, "{path} tests another uid");
            let (_, name) = path.rsplit_once("/.").expect("a hidden name");
            assert_eq!(name.len(), 16, "{path}");
            assert!(name.bytes().all(|b| b.is_ascii_hexdigit()), "{path}");
            path
        })
        .collect()
}

struct Case {
    line: &'static str,
    /// `#` stands for the name of the probe file.
    want: &'static str,
    probes: usize,
    version: NfsVersion,
    cd: &'static str,
    export: fn(&FakeExport),
    /// Applied once mounted.
    server: fn(&FakeServer),
}

const V3: Case = Case {
    line: "squash-test tmp",
    want: "",
    probes: 1,
    version: NfsVersion::V3,
    cd: "/",
    export: |_| {},
    server: |_| {},
};
const V4: Case = Case {
    version: NfsVersion::V4,
    ..V3
};

#[tokio::test]
async fn every_squash_verdict_says_what_it_is_based_on() {
    let cases = [
        Case {
            want: "no_root_squash: CONFIRMED — a file created as uid 0 is owned by root",
            export: |e| {
                e.squash(Squash::None);
            },
            ..V3
        },
        Case {
            want: "root squashed — files created as uid 65534:65534",
            ..V3
        },
        Case {
            line: "squash-test home",
            want: "root squashed — UID 0 was denied write in /home (mode 0755 owner 1000:1000)",
            ..V3
        },
        Case {
            line: "squash-test",
            want: "root squashed — uid 0 denied READ on /p: root is squashed",
            export: |e| {
                e.read_only().dir("/p", Meta::dir(0o700).owner(1000, 1000));
            },
            ..V3
        },
        Case {
            line: "squash-test",
            want: "no_root_squash: INDICATED — uid 0 granted on /p owned by uid 1000; could also \
                   mean anonuid=1000",
            export: |e| {
                e.squash(Squash::None)
                    .read_only()
                    .dir("/p", Meta::dir(0o700).owner(1000, 1000));
            },
            ..V3
        },
        Case {
            line: "squash-test -n",
            want: "no_root_squash: CONFIRMED — uid 0 granted READ on /private (0700 0:0) while \
                   nobody was denied",
            probes: 0,
            export: |e| {
                e.squash(Squash::None).dir("/private", Meta::dir(0o700));
            },
            ..V3
        },
        Case {
            line: "squash-test -n home",
            want: "root squashed — uid 0 denied on root-owned private /home/k: root is squashed",
            probes: 0,
            export: |e| {
                e.dir("/home/k", Meta::dir(0o700));
            },
            ..V3
        },
        Case {
            line: "squash-test -n p",
            want: "root squashed — uid 0 denied READ on /p: root is squashed",
            probes: 0,
            export: |e| {
                e.dir("/p", Meta::dir(0o700).owner(1000, 1000));
            },
            ..V3
        },
        Case {
            line: "squash-test -n tmp",
            want: "squash-test inconclusive: no private object under /tmp for an ACCESS check",
            probes: 0,
            ..V3
        },
        Case {
            line: "squash-test",
            want: "root squashed — uid 0 cannot traverse to /a/b while uid 1000 can (root is \
                   mapped to an unprivileged uid)",
            probes: 0,
            cd: "a/b",
            export: |e| {
                e.dir("/a", Meta::dir(0o700).owner(1000, 1000))
                    .dir("/a/b", Meta::dir(0o777).owner(1000, 1000));
            },
            ..V4
        },
        Case {
            line: "squash-test",
            want: "root squashed — uid 0 could not mount or traverse the export (root is mapped \
                   to an unprivileged uid)",
            probes: 0,
            cd: "tmp",
            server: |f| {
                f.invalidate(HOST);
                f.fault(
                    Fault::on(FaultOp::Mount)
                        .uid(0)
                        .action(error(NfsError::PermissionDenied)),
                );
            },
            ..V3
        },
        Case {
            line: "squash-test",
            want: "squash-test inconclusive: cannot connect to 10.0.0.1: connect: transient server \
                   error: injected fault",
            probes: 0,
            server: |f| {
                f.invalidate(HOST);
                f.fault(Fault::on(FaultOp::Connect));
            },
            ..V3
        },
        Case {
            want: "squash-test inconclusive: getattr /tmp: transient server error: injected fault",
            probes: 0,
            server: |f| f.fault(Fault::on(FaultOp::Getattr).uid(0)),
            ..V3
        },
        Case {
            want: "squash-test inconclusive: create #: no space or quota exceeded",
            server: |f| {
                let full = error(NfsError::Rejected(Rejection::NoSpace));
                f.fault(Fault::on(FaultOp::Create).action(full));
            },
            ..V3
        },
        Case {
            want: "root squashed — files created as uid 65534:65534",
            probes: 2,
            server: |f| {
                let taken = error(NfsError::Rejected(Rejection::Exists));
                f.fault(Fault::on(FaultOp::Create).times(1).action(taken));
            },
            ..V3
        },
        Case {
            want: "squash-test inconclusive: two random probe names already existed in /tmp",
            probes: 2,
            server: |f| {
                let taken = error(NfsError::Rejected(Rejection::Exists));
                f.fault(Fault::on(FaultOp::Create).action(taken));
            },
            ..V3
        },
        // Over NFSv4 an owner is a name, which this client may fail to map.
        Case {
            want: "squash-test inconclusive: the server returned an owner this client cannot map \
                   to a uid (raw uid 4294967295); retry with version 3\n\
                   ACCESS check: no_root_squash: CONFIRMED — uid 0 granted READ on /private \
                   (0700 0:0) while nobody was denied",
            export: |e| {
                e.squash(Squash::None)
                    .dir("/private", Meta::dir(0o700))
                    .create_owner(u32::MAX, u32::MAX);
            },
            ..V4
        },
        Case {
            line: "squash-test",
            want: "squash-test inconclusive: owner mapping unverified on NFSv4 (raw uid 65534); \
                   retry with version 3\n\
                   ACCESS check: squash-test inconclusive: no private object under / for an \
                   ACCESS check",
            export: |e| {
                e.dir("/", Meta::dir(0o1777).owner(1000, 1000))
                    .report_owner(65534);
            },
            ..V4
        },
        Case {
            line: "squash-test",
            want: "root squashed — files created as uid 65534:65534",
            export: |e| {
                e.dir("/", Meta::dir(0o1777).owner(1000, 1000))
                    .report_owner(65534);
            },
            ..V3
        },
        Case {
            want: "root squashed — files created as uid 65534:65534",
            ..V4
        },
    ];
    for c in cases {
        let case = format!("{:?} {}: {}", c.version, c.line, c.want);
        let fake = FakeServer::new();
        fake.host(HOST).v4_path_handles();
        let e = fake.host(HOST).export("/e");
        e.dir("/tmp", Meta::dir(0o1777))
            .dir("/home", Meta::dir(0o755).owner(1000, 1000));
        (c.export)(&e);
        let mut cfg = config(1000);
        cfg.nfs.max_connections_per_host = 1;
        cfg.nfs.version = match c.version {
            NfsVersion::V3 => NfsVersionPref::V3,
            NfsVersion::V4 => NfsVersionPref::V4,
        };
        let mut s = mounted_with(&fake, cfg).await;
        run(&mut s, &format!("cd {}", c.cd)).await.unwrap();
        (c.server)(&fake);
        let (out, err, r) = exec(&mut s, c.line).await;
        r.unwrap();
        let probes = probes(&fake);
        let last = probes.last().map_or("", String::as_str);
        assert_eq!(out, format!("{}\n", c.want.replace('#', last)), "{case}");
        assert_eq!(err, "", "{case}");
        assert_eq!(probes.len(), c.probes, "{case}");
        for p in &probes {
            assert!(!fake.exists(HOST, "/e", p.as_bytes()), "{case}: {p} left");
        }
        assert_eq!(fake.stats().connects, 1, "{case}");

        let mut asked = Vec::new();
        for r in fake.journal() {
            match r.op {
                FaultOp::ReadDir => assert_eq!(r.uid, 1000, "{case}: listed as another uid"),
                FaultOp::Access => asked.push(r.uid),
                _ => {}
            }
        }
        let pairs = asked.chunks(2).all(|p| p == [0, 65534]);
        assert!(pairs, "{case}: uid 0, then nobody: {asked:?}");
        let used = c.want.contains("granted") || c.want.contains("root is squashed");
        assert_eq!(!asked.is_empty(), used, "{case}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_probe_file_is_removed_or_named_however_the_test_ends() {
    let root = "no_root_squash: CONFIRMED — a file created as uid 0 is owned by root\n";
    let stopping = "^C — stopping (press ^C again to abort)\n";
    let removed = "removed probe file #\n";
    let hang = |op| Fault::on(op).action(FaultAction::Hang);
    // `#` stands for the probe file, `$` for its bare name.
    let cases = [
        (
            "the server refuses",
            Fault::on(FaultOp::Remove),
            0,
            root,
            "warning: probe file left on server: # (rm #: transient server error: injected \
             fault)\n"
                .to_owned(),
            true,
        ),
        (
            "the connection is lost",
            Fault::on(FaultOp::Remove).action(FaultAction::DropConnection),
            0,
            root,
            "warning: probe file left on server: # (rm #: connection lost: connection dropped by \
             the fake server (connection lost: the operation may or may not have been applied))\n"
                .to_owned(),
            true,
        ),
        (
            "^C while removing",
            hang(FaultOp::Remove).times(1),
            1,
            root,
            format!("{stopping}{removed}"),
            false,
        ),
        (
            "^C twice while removing",
            hang(FaultOp::Remove).times(1),
            2,
            root,
            format!("{stopping}{removed}"),
            false,
        ),
        (
            "^C, and the server never removes it",
            hang(FaultOp::Remove),
            1,
            root,
            format!(
                "{stopping}warning: probe file left on server: # (rm $: rm timed out after 5s \
                 (connection lost: the operation may or may not have been applied))\n"
            ),
            true,
        ),
        (
            "^C while creating",
            hang(FaultOp::Create).times(1),
            1,
            "",
            format!("{stopping}removed probe file "),
            false,
        ),
    ];
    for (case, fault, presses, stdout, stderr, left) in cases {
        let fake = FakeServer::new();
        let e = fake.host(HOST).export("/e");
        e.squash(Squash::None).dir("/tmp", Meta::dir(0o1777));
        let mut s = mounted(&fake, 1000).await;
        fake.fault(fault);
        let out = Out::buffer();
        let sent = |op| ops(&fake, op) > 0;
        let hung = || match stdout {
            "" => sent(FaultOp::Create),
            _ => sent(FaultOp::Remove),
        };
        match interrupted(&mut s, "squash-test tmp", &out, presses, hung).await {
            Exec::Done(r) => assert_eq!(r.is_err(), presses == 1, "{case}"),
            Exec::Aborted => assert_eq!(presses, 2, "{case}"),
        }
        let (said, err, _) = out.take();
        assert_eq!(said, stdout, "{case}");
        if let [probe] = probes(&fake).as_slice() {
            let want = stderr.replace('#', probe).replace('$', &probe[5..]);
            assert_eq!(err, want, "{case}");
            assert_eq!(fake.exists(HOST, "/e", probe.as_bytes()), left, "{case}");
        } else {
            assert!(err.starts_with(&stderr), "{case}: {err}");
        }
        let removes = changes(&fake)
            .into_iter()
            .filter(|c| c.0 == FaultOp::Remove);
        assert!(
            { removes }.all(|c| c.2 == 0),
            "{case}: removed as another uid"
        );
        fake.clear_faults();
        assert_eq!(run(&mut s, "pwd").await.unwrap(), "/", "{case}");
    }

    let new = || {
        let fake = FakeServer::new();
        let e = fake.host(HOST).export("/e");
        e.squash(Squash::None).dir("/tmp", Meta::dir(0o1777));
        fake
    };
    // The file is made, but the answer is lost: nobody knows whether it is there.
    let fake = new();
    let mut s = mounted(&fake, 1000).await;
    fake.fault(hang(FaultOp::Create).times(1));
    let (out, err, r) = exec(&mut s, "squash-test tmp").await;
    r.unwrap();
    let (verdict, path) = out.split_once(" — a probe file may exist at ").unwrap();
    let start = format!("squash-test inconclusive: create {}: ", path.trim_end());
    assert!(verdict.starts_with(&start), "{out}");
    assert_eq!(err, format!("removed probe file {path}"));

    // A further ^C during the cleanup itself ends it, and the file is named.
    let fake = new();
    let mut s = mounted(&fake, 1000).await;
    fake.fault(hang(FaultOp::Remove));
    let (mut ctl, interrupts) = ShellControl::detached();
    let out = Out::buffer();
    let cmd = parse_line("squash-test tmp").unwrap();
    let press = async {
        for n in 1..=2 {
            until("a remove", || ops(&fake, FaultOp::Remove) == n).await;
            interrupts.send(Instant::now()).unwrap();
        }
    };
    let started = tokio::time::Instant::now();
    let run = exec_cmd(&mut s, cmd, &out, &mut ctl, Instant::now());
    let (_, ()) = tokio::join!(run, press);
    assert_eq!(started.elapsed().as_secs(), 0);
    let probe = &probes(&fake)[0];
    let named = format!("warning: probe file left on server: {probe} (interrupted)\n");
    assert_eq!(out.take().1, format!("{stopping}{named}"));
}
