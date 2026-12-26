use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use super::run;
use crate::classifier::RuleSet;
use crate::core::ServerPath;
use crate::core::display::escape_bytes;
use crate::core::inventory::{ExportSource, MisconfigKind, NfsVersion, SkipReason};
use crate::discovery::error::DiscoveryError;
use crate::discovery::export::COVERED_BY_ROOT;
use crate::discovery::harvest::MAX_HARVESTED_CREDS;
use crate::discovery::testing::{A, B, Outcome, Setup, host_text, mount_text};
use crate::nfs::fake::{FakeServer, Fault, FaultAction, FaultOp, Meta};
use crate::nfs::portmap::{PROG_MOUNT, PROG_NFS, Proto, RegistrySource, RpcMapping, RpcRegistry};
use crate::nfs::{AuthCreds, NfsError, NfsVersionPref};
use crate::pipeline::{ConnKey, ExportNamespace};

const V3: NfsVersion = NfsVersion::V3;
const V4: NfsVersion = NfsVersion::V4;
const BUILTIN: &str = "nfs 3,4/tcp; mount 3/tcp";

fn registry(source: RegistrySource, programs: &[(u32, u32, Proto)]) -> RpcRegistry {
    let mapping = |&(prog, vers, proto)| RpcMapping {
        prog,
        vers,
        proto,
        port: if prog == PROG_MOUNT { 20048 } else { 2049 },
    };
    RpcRegistry {
        mappings: programs.iter().map(mapping).collect(),
        source,
    }
}

fn dump(programs: &[(u32, u32, Proto)]) -> RpcRegistry {
    registry(RegistrySource::Dump, programs)
}

const NFS3: (u32, u32, Proto) = (PROG_NFS, 3, Proto::Tcp);
const NFS4: (u32, u32, Proto) = (PROG_NFS, 4, Proto::Tcp);
const MOUNT: (u32, u32, Proto) = (PROG_MOUNT, 3, Proto::Tcp);
const MOUNT_UDP: (u32, u32, Proto) = (PROG_MOUNT, 3, Proto::Udp);

fn refused() -> NfsError {
    NfsError::MountRefused("access denied".into())
}

fn busy() -> NfsError {
    NfsError::Transient("busy".into())
}

fn hang(op: FaultOp) -> Fault {
    Fault::on(op).action(FaultAction::Hang)
}

fn fail(op: FaultOp, e: NfsError) -> Fault {
    Fault::on(op).action(FaultAction::Error(e))
}

fn no_checks(s: &mut Setup) {
    s.cfg.discovery.root_squash_probe = false;
}

fn covered() -> Option<SkipReason> {
    Some(SkipReason::NotWalkable {
        note: COVERED_BY_ROOT.into(),
    })
}

fn at(out: &Outcome, path: &str) -> usize {
    let mut paths = out.msgs.iter().map(|(_, m)| m.export.as_str());
    paths
        .position(|p| p == path)
        .unwrap_or_else(|| panic!("{path} not queued"))
}

#[tokio::test(start_paused = true)]
async fn every_host_export_and_check_is_recorded_and_the_exports_worth_it_are_queued() {
    let fake = FakeServer::new();
    fake.host(A)
        .export("/a")
        .allowed_hosts(&["10.0.0.0/8", "@admins"]);
    fake.host(A).export("/proc");
    fake.host(B)
        .export("/home")
        .dir("/", Meta::dir(0o751).owner(3, 4));
    let out = Setup::new(&fake).run(&["192.0.2.0/29"]).await;

    let hosts: Vec<_> = out
        .hosts
        .iter()
        .map(|h| (&*h.host, h.addr, host_text(h)))
        .collect();
    assert_eq!(
        hosts,
        [
            (
                A,
                A.parse().ok(),
                format!("portmap {BUILTIN}, 2049 open, 2 exports")
            ),
            (
                B,
                B.parse().ok(),
                format!("portmap {BUILTIN}, 2049 open, 1 exports")
            ),
        ]
    );
    let discarded = SkipReason::Discarded {
        rule: "DiscardBoringExports".into(),
    };
    for (path, host, mount, groups, flags, skip) in [
        (
            "/a",
            A,
            "mounted 0:0 755",
            &["10.0.0.0/8", "@admins"][..],
            &[][..],
            None,
        ),
        ("/proc", A, "mounted 0:0 755", &[], &[], Some(discarded)),
        (
            "/home",
            B,
            "mounted 3:4 751",
            &[],
            &["InterestingExports"],
            None,
        ),
    ] {
        let e = out.export(path);
        assert_eq!((&*e.host, e.addr), (host, host.parse().ok()), "{path}");
        assert_eq!(mount_text(&e.mount), mount, "{path}");
        assert_eq!(e.groups.as_deref().unwrap(), groups, "{path}");
        let rules: Vec<_> = e.share_flags.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(rules, flags, "{path}");
        assert_eq!(e.queued, skip.is_none(), "{path}");
        assert_eq!(e.skip, skip, "{path}");
        assert_eq!(
            (e.version, e.source),
            (Some(V3), ExportSource::MountList),
            "{path}"
        );
        let kinds: BTreeSet<_> = out
            .checks
            .iter()
            .filter(|c| c.export.as_str() == path)
            .map(|c| c.kind.as_str())
            .collect();
        assert_eq!(
            kinds,
            ["insecure_port", "no_root_squash", "world_export"].into(),
            "{path}"
        );
    }
    assert_eq!(out.exports.len(), 3);
    assert_eq!(out.queued(), ["192.0.2.1 /a v3", "192.0.2.2 /home v3"]);
    assert!(
        out.msgs
            .iter()
            .all(|(_, m)| m.namespace == ExportNamespace::Export && m.nested.is_empty())
    );
    let s = &out.stats;
    assert_eq!((s.hosts_targeted, s.hosts_probed), (6, 6));
    assert_eq!((s.hosts_with_nfs, s.hosts_with_exports), (2, 2));
    assert_eq!(
        (s.exports_found, s.exports_queued, s.exports_skipped),
        (3, 2, 1)
    );
    let reported = out.checks.iter().filter(|m| m.triage().is_some()).count();
    assert_eq!(s.misconfigs_found, reported as u64);

    let mut recon = Setup::new(&fake).rig(&[A]).await;
    recon.sinks.exports = None;
    let out = recon.run().await;
    assert!(out.result.is_ok() && out.msgs.is_empty());
    assert!(
        out.exports.len() == 2 && out.exports.iter().all(|e| !e.queued),
        "recon"
    );
}

#[tokio::test(start_paused = true)]
async fn an_excluded_host_is_never_contacted() {
    const A6: &str = "2001:db8::1";
    const NAME: &str = "nas.lab";
    const CONTROL: &str = "192.0.2.77";
    const MAPPED: &str = "::ffff:192.0.2.1";
    for (what, targets, exclude, proxy) in [
        ("network", &["192.0.2.0/29"][..], "192.0.2.0/30", false),
        (
            "explicit export",
            &["192.0.2.1:/a", "192.0.2.0/30"],
            A,
            false,
        ),
        ("by its name", &["192.0.2.0/30"], NAME, false),
        ("by an address of its name", &[NAME], A, false),
        ("export of its name", &["nas.lab:/a"], A, false),
        ("by another name", &["alias.lab"], NAME, false),
        ("by its IPv6 address", &[NAME], A6, false),
        (
            "IPv6 network",
            &["2001:db8::/126"],
            "2001:DB8:0:0::/127",
            false,
        ),
        (
            "IPv6 spelled out",
            &["2001:db8:0:0:0:0:0:1", "[2001:db8::1]:/a"],
            A6,
            false,
        ),
        (
            "name through a proxy",
            &["NAS.lab.", "nas.lab:/a"],
            NAME,
            true,
        ),
        ("address through a proxy", &["192.0.2.0/30"], A, true),
        (
            "IPv4-mapped",
            &[MAPPED, "[::ffff:c000:201]:/a", "::ffff:192.0.2.1/128"],
            A,
            false,
        ),
        ("IPv4-mapped through a proxy", &[MAPPED], A, true),
        ("IPv4-mapped answer", &["mapped.lab"], A, false),
        ("by its IPv4-mapped address", &[A, NAME], MAPPED, false),
        (
            "by a name with an IPv4-mapped answer",
            &[A],
            "mapped.lab",
            false,
        ),
    ] {
        let fake = FakeServer::new();
        for h in [A, A6, NAME, MAPPED, CONTROL] {
            fake.host(h).export("/a");
        }
        let mut s = Setup::new(&fake);
        let ips = [B, A6, A].map(|a| a.parse().unwrap());
        s.dns = s.dns.with(NAME, &ips).with("alias.lab", &ips[2..]);
        s.dns = s.dns.with("mapped.lab", &[MAPPED.parse().unwrap()]);
        s.cfg.scope.exclude = vec![exclude.into()];
        s.cfg.nfs.proxy = proxy.then(|| "socks5h://127.0.0.1:1080".parse().unwrap());
        let out = s.run(&[targets, &[CONTROL]].concat()).await;
        assert_eq!(out.queued(), ["192.0.2.77 /a v3"], "{what}");
        for h in [A, A6, NAME, MAPPED] {
            assert_eq!(fake.host_stats(h).ops, [].into(), "{what}: {h} contacted");
        }
        assert_eq!(out.hosts.len(), 1, "{what}");
    }
}

/// `B` answers at once, so its export must arrive before any paused time passes, whatever
/// host `A` or its export `/a` does.
#[tokio::test(start_paused = true)]
async fn a_stuck_or_failing_step_ends_in_time_and_costs_only_its_own_host_or_export() {
    let panic = |op| Fault::on(op).action(FaultAction::Panic);
    let mounted = "/a mounted 0:0 755 queued";
    let other = "/z mounted 0:0 755 queued";
    let ok = "portmap nfs 3,4/tcp; mount 3/tcp, 2049 open, 2 exports";
    for (what, fault, limit, panics, want) in [
        (
            "portmap hangs",
            hang(FaultOp::Portmap),
            8,
            0,
            &[
                "portmap timeout, 2049 open, 1 exports",
                "/ mounted 0:0 755 queued",
            ][..],
        ),
        (
            "2049 hangs",
            hang(FaultOp::PortOpen),
            3,
            0,
            &[
                "portmap nfs 3,4/tcp; mount 3/tcp, 2049 timeout, 2 exports",
                mounted,
                other,
            ],
        ),
        (
            "listing hangs",
            hang(FaultOp::ExportList),
            11,
            0,
            &[
                "portmap nfs 3,4/tcp; mount 3/tcp, 2049 open, 1 exports",
                "/ mounted 0:0 755 queued",
            ],
        ),
        (
            "mount hangs",
            hang(FaultOp::Mount).export("/a"),
            225,
            0,
            &[ok, "/a failed: connect timed out after 225s queued", other],
        ),
        (
            "attributes hang",
            hang(FaultOp::Getattr).export("/a").times(1),
            31,
            0,
            &[ok, mounted, other],
        ),
        (
            "page hangs",
            hang(FaultOp::ReadDir).export("/a").times(1),
            605,
            0,
            &[ok, mounted, other],
        ),
        ("probe panics", panic(FaultOp::Portmap), 0, 1, &[]),
        ("host task panics", panic(FaultOp::ExportList), 0, 1, &[]),
        (
            "export panics",
            panic(FaultOp::Getattr).export("/a").times(1),
            0,
            1,
            &[ok, other],
        ),
    ] {
        let fake = FakeServer::new();
        for p in ["/a", "/z"] {
            fake.host(A).export(p);
        }
        fake.host(A).export("/").unlisted();
        fake.host(B).export("/b");
        fake.fault(fault.host(A));
        let mut s = Setup::new(&fake);
        no_checks(&mut s);
        let out = s.run(&[A, B]).await;

        let arrived = |e: &str| out.msgs[at(&out, e)].0;
        assert_eq!(arrived("/b"), Duration::ZERO, "{what}");
        if want.contains(&other) && !what.starts_with("2049") {
            assert_eq!(arrived("/z"), Duration::ZERO, "{what}");
        }
        let mut got: Vec<_> = out
            .hosts
            .iter()
            .filter(|h| &*h.host == A)
            .map(host_text)
            .collect();
        got.extend(out.exports.iter().filter(|e| &*e.host == A).map(|e| {
            let queued = if e.queued { " queued" } else { "" };
            format!("{} {}{queued}", e.export, mount_text(&e.mount))
        }));
        assert_eq!(got, want, "{what}");
        assert!(
            out.took <= Duration::from_secs(limit),
            "{what} took {:?}",
            out.took
        );
        assert_eq!(out.stats.discovery_panics, panics, "{what}");
        assert_eq!(out.stats.hosts_probed, 2, "{what}");

        // The connection of a call that was given up is not in the pool.
        fake.clear_faults();
        let key = ConnKey {
            export: ServerPath::from_raw_str("/a"),
            version: V3,
            creds: out.ctx.primary.clone(),
        };
        let mut lease = out
            .ctx
            .conns
            .lease(&out.ctx.conns.host(A), key)
            .await
            .unwrap();
        let root = lease.root().clone();
        let again = lease.call(|o| Box::pin(async move { o.getattr(&root).await }));
        assert!(again.await.is_ok(), "{what}");
        assert_eq!(fake.stats().ops_after_poison, 0, "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_host_that_lists_nothing_is_recorded_with_the_reason() {
    let closed = |host: &str| NfsError::Connect {
        addr: format!("{host}:111"),
        kind: std::io::ErrorKind::ConnectionRefused,
        detail: "connection refused".into(),
    };
    let udp = "mountd is registered on UDP only; Niffler speaks MOUNT over TCP; target a known \
               export as host:/path";
    type Prepare<'a> = Box<dyn Fn(&FakeServer) + 'a>;
    let on = |f: Fault| -> Prepare<'_> { Box::new(move |s| s.fault(f.clone())) };
    let serves = |r: RpcRegistry| -> Prepare<'_> {
        Box::new(move |s| {
            s.host(A).registry(r.clone());
        })
    };
    let builtin = |rest: &str| Some(format!("portmap {BUILTIN}, 2049 open, {rest}"));
    let auto = NfsVersionPref::Auto;
    let v3 = NfsVersionPref::V3;
    for (what, target, forced, prepare, want, failed) in [
        (
            "nothing exported",
            A,
            v3,
            Box::new(|_: &FakeServer| {}) as Prepare<'_>,
            builtin("no exports"),
            0,
        ),
        (
            "nothing exported and no v4 root",
            A,
            auto,
            Box::new(|_: &FakeServer| {}),
            builtin("unsupported: NFSv4 pseudo-root: mount refused: no such export"),
            0,
        ),
        (
            "listing refused",
            A,
            v3,
            on(fail(FaultOp::ExportList, NfsError::PermissionDenied)),
            builtin("listing failed: MOUNT EXPORT: permission denied"),
            1,
        ),
        (
            "listing and v4 root both fail",
            A,
            auto,
            Box::new(|s: &FakeServer| {
                s.fault(fail(FaultOp::ExportList, busy()));
                s.fault(fail(FaultOp::Mount, busy()));
            }),
            builtin(
                "listing failed: MOUNT EXPORT: transient server error: busy; NFSv4 pseudo-root: \
                 connect: transient server error: busy",
            ),
            1,
        ),
        (
            "portmap filtered",
            A,
            v3,
            on(fail(FaultOp::Portmap, closed(A))),
            Some("portmap closed, 2049 open, no exports".into()),
            0,
        ),
        (
            "portmap broken",
            A,
            v3,
            on(fail(FaultOp::Portmap, NfsError::Protocol("bad".into()))),
            Some("portmap failed: protocol error: bad, 2049 open, no exports".into()),
            0,
        ),
        (
            "2049 broken",
            A,
            v3,
            on(fail(
                FaultOp::PortOpen,
                NfsError::LocalResource("no fds".into()),
            )),
            Some(format!(
                "portmap {BUILTIN}, 2049 error: local resource exhausted: no fds, no exports"
            )),
            0,
        ),
        (
            "mountd on UDP only",
            A,
            v3,
            serves(dump(&[NFS3, MOUNT_UDP])),
            Some(format!(
                "portmap nfs 3/tcp; mount 3/udp, 2049 open, unsupported: {udp}"
            )),
            0,
        ),
        (
            "mountd on UDP only and no v4 root",
            A,
            auto,
            serves(dump(&[NFS4, MOUNT_UDP])),
            Some(format!(
                "portmap nfs 4/tcp; mount 3/udp, 2049 open, unsupported: {udp}; NFSv4 \
                 pseudo-root: mount refused: no such export"
            )),
            0,
        ),
        (
            "unknown name",
            "ghost.lab",
            auto,
            Box::new(|_: &FakeServer| {}),
            Some("portmap not probed, 2049 not probed, unresolved: unknown host".into()),
            1,
        ),
        (
            "no NFS there",
            B,
            auto,
            Box::new(|_: &FakeServer| {}),
            None,
            0,
        ),
        (
            "down",
            A,
            auto,
            Box::new(|s: &FakeServer| {
                s.host(A).unreachable();
            }),
            None,
            0,
        ),
    ] {
        let fake = FakeServer::new();
        fake.host(A);
        prepare(&fake);
        let mut s = Setup::new(&fake);
        s.cfg.nfs.version = forced;
        let out = s.run(&[target]).await;
        let got: Vec<_> = out.hosts.iter().map(host_text).collect();
        assert_eq!(got, Vec::from_iter(want), "{what}");
        assert_eq!(out.stats.hosts_failed, failed, "{what}");
        assert_eq!(out.stats.hosts_probed, 1, "{what}");
        assert!(out.exports.is_empty() && out.msgs.is_empty(), "{what}");
    }

    let fake = FakeServer::new();
    fake.host(A).export("/a");
    fake.fault(fail(FaultOp::ExportList, closed(A)).times(1));
    let out = Setup::new(&fake).run(&[A]).await;
    assert_eq!(
        out.queued(),
        ["192.0.2.1 /a v3"],
        "an unanswered listing is retried"
    );
}

#[tokio::test(start_paused = true)]
async fn a_mount_the_server_denies_is_told_apart_from_one_that_failed() {
    let down = NfsError::Connect {
        addr: "192.0.2.1:2049".into(),
        kind: std::io::ErrorKind::TimedOut,
        detail: "no answer".into(),
    };
    for (op, e, denied, detail) in [
        (
            FaultOp::Mount,
            refused(),
            true,
            "mount refused: access denied",
        ),
        (
            FaultOp::Mount,
            NfsError::PermissionDenied,
            true,
            "permission denied",
        ),
        (FaultOp::Mount, NfsError::NotFound, true, "not found"),
        (
            FaultOp::Mount,
            NfsError::AuthRequired(vec![390_003]),
            true,
            "export requires an authentication flavor Niffler does not speak (offered: krb5)",
        ),
        (
            FaultOp::Mount,
            busy(),
            false,
            "transient server error: busy",
        ),
        (
            FaultOp::Connect,
            down,
            false,
            "cannot connect to 192.0.2.1:2049: no answer",
        ),
        (
            FaultOp::Connect,
            NfsError::PrivilegedPort("none free".into()),
            false,
            "privileged source port unavailable: none free",
        ),
        (
            FaultOp::Connect,
            NfsError::LocalResource("no fds".into()),
            false,
            "local resource exhausted: no fds",
        ),
    ] {
        let fake = FakeServer::new();
        fake.host(A).export("/a");
        fake.host(A).export("/b");
        fake.fault(fail(op, e.clone()).export("/a"));
        let out = Setup::new(&fake).run(&[A]).await;
        let a = out.export("/a");
        let got = mount_text(&a.mount);
        let state = if denied { "denied: " } else { "failed: " };
        assert!(
            got.starts_with(state) && got.ends_with(detail),
            "{e:?}: {got}"
        );
        assert_eq!(
            a.queued, !denied,
            "{e:?}: a failed mount is left to the walker"
        );
        assert_eq!(a.skip, None, "{e:?}");
        assert!(out.export("/b").queued, "{e:?}");
        let s = &out.stats;
        let n = u64::from(denied);
        assert_eq!((s.exports_denied, s.exports_mount_denied), (n, n), "{e:?}");
        let why = format!("export not mounted: {}", &got[state.len()..]);
        for kind in [MisconfigKind::InsecurePort, MisconfigKind::NoRootSquash] {
            let (status, evidence) = out.check("/a", kind);
            assert_eq!(status.as_str(), "inconclusive", "{e:?} {kind:?}");
            assert_eq!(evidence, why, "{e:?} {kind:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn exports_are_mounted_over_a_version_the_server_has_and_the_user_allows() {
    use NfsVersionPref as Pref;
    let both = [NFS3, NFS4, MOUNT];
    let listing = || fail(FaultOp::ExportList, busy());
    let v3_fails = || fail(FaultOp::Mount, busy()).times(1);
    let explicit = "192.0.2.1:/a";
    let root = "192.0.2.1 / v4";
    let a3 = "192.0.2.1 /a v3";
    let a4 = "192.0.2.1 /a v4";
    let getport = |p: &[_]| registry(RegistrySource::GetPort, p);
    for (what, target, forced, registry, fault, queued, not_walked, mounts) in [
        (
            "both",
            A,
            Pref::Auto,
            dump(&both),
            None,
            &[a3][..],
            None,
            &[V3][..],
        ),
        (
            "v3 only allowed",
            A,
            Pref::V3,
            dump(&both),
            None,
            &[a3],
            None,
            &[V3],
        ),
        (
            "v4 only allowed",
            A,
            Pref::V4,
            dump(&both),
            None,
            &[a4],
            None,
            &[V4],
        ),
        (
            "v4 only allowed, no mountd",
            A,
            Pref::V4,
            dump(&[NFS4]),
            None,
            &[root],
            None,
            &[V4],
        ),
        (
            "v4 root cannot be listed",
            A,
            Pref::Auto,
            dump(&[NFS4]),
            Some(fail(FaultOp::ReadDir, busy())),
            &[root],
            None,
            &[V4],
        ),
        (
            "server has v4 only",
            A,
            Pref::Auto,
            dump(&[NFS4, MOUNT]),
            None,
            &[root],
            Some("mounted 0:0 755"),
            &[V4],
        ),
        (
            "v3 not seen by GETPORT",
            A,
            Pref::Auto,
            getport(&[NFS4, MOUNT]),
            None,
            &[a3],
            None,
            &[V3],
        ),
        (
            "listing fails",
            A,
            Pref::Auto,
            dump(&both),
            Some(listing()),
            &[root],
            None,
            &[V4],
        ),
        (
            "listing fails, v3 only allowed",
            A,
            Pref::V3,
            dump(&both),
            Some(listing()),
            &[],
            None,
            &[],
        ),
        (
            "listed path unknown to v4",
            A,
            Pref::V4,
            dump(&both),
            Some(fail(FaultOp::Mount, refused()).export("/a")),
            &[root],
            Some("failed: connect: mount refused: access denied"),
            &[V4],
        ),
        (
            "explicit",
            explicit,
            Pref::Auto,
            dump(&both),
            None,
            &[a3],
            None,
            &[V3],
        ),
        (
            "explicit, v4 only allowed",
            explicit,
            Pref::V4,
            dump(&both),
            None,
            &[a4],
            None,
            &[V4],
        ),
        (
            "explicit, v3 fails",
            explicit,
            Pref::Auto,
            dump(&both),
            Some(v3_fails()),
            &[a4],
            None,
            &[V4],
        ),
        (
            "explicit, v3 fails, v3 only allowed",
            explicit,
            Pref::V3,
            dump(&both),
            Some(v3_fails()),
            &[a3],
            None,
            &[],
        ),
        (
            "explicit, v3 denied",
            explicit,
            Pref::Auto,
            dump(&both),
            Some(fail(FaultOp::Mount, refused()).times(1)),
            &[],
            None,
            &[],
        ),
    ] {
        let fake = FakeServer::new();
        fake.host(A).registry(registry).export("/a");
        fake.host(A).export("/").unlisted();
        if let Some(f) = fault {
            fake.fault(f);
        }
        let mut s = Setup::new(&fake);
        no_checks(&mut s);
        s.cfg.nfs.version = forced;
        let out = s.run(&[target]).await;
        assert_eq!(out.queued(), queued, "{what}");
        for (_, m) in &out.msgs {
            let is_root = m.namespace == ExportNamespace::V4PseudoRoot;
            assert_eq!(is_root, m.export.as_str() == "/", "{what}");
        }
        let versions: Vec<_> = fake.stats().connects_by_version.into_keys().collect();
        assert_eq!(versions, mounts, "{what}");
        if let Some(mount) = not_walked {
            let a = out.export("/a");
            assert_eq!(mount_text(&a.mount), mount, "{what}");
            assert_eq!((a.queued, &a.skip), (false, &covered()), "{what}");
            assert_eq!(out.stats.exports_denied, 0, "{what}");
        }
        if target == explicit {
            let ops = fake.stats().ops;
            for op in [FaultOp::Portmap, FaultOp::PortOpen, FaultOp::ExportList] {
                assert!(
                    !ops.contains_key(&op),
                    "{what}: an explicit export needs no {op:?}"
                );
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn filesystems_below_the_v4_root_are_recorded_but_walked_only_through_it() {
    for fsid in [true, false] {
        let fake = FakeServer::new();
        let host = fake.host(A);
        host.registry(dump(&[NFS4]));
        if !fsid {
            host.v4_without_fsid();
        }
        let root = host.export("/");
        root.page_size(200)
            .dir("/same", Meta::dir(0o755))
            .file("/file", b"", Meta::file(0o644));
        for i in 0..70 {
            root.mountpoint(&format!("/fs{i:02}"), 100 + i, Meta::dir(0o755));
        }
        host.export("/fs00");
        let mut s = Setup::new(&fake);
        no_checks(&mut s);
        let out = s.run(&[A]).await;
        assert_eq!(out.queued(), ["192.0.2.1 / v4"]);
        let mut want = vec!["/".to_owned()];
        want.extend((0..64).filter(|_| fsid).map(|i| format!("/fs{i:02}")));
        let got: Vec<_> = out.exports.iter().map(|e| e.export.to_string()).collect();
        assert_eq!(got, want);
        for e in &out.exports[1..] {
            assert_eq!((e.queued, &e.skip), (false, &covered()), "{}", e.export);
            assert_eq!(e.source, ExportSource::V4PseudoRoot, "{}", e.export);
        }
        if fsid {
            assert_eq!(mount_text(&out.exports[1].mount), "mounted 0:0 755");
        }
        let pooled = &out.ctx.conns.snapshot().hosts[A];
        assert_eq!(pooled.idle, 1, "only the root is worth a pooled connection");
    }
}

/// Over one version, so that the walker recognises its directory below `/`.
#[tokio::test(start_paused = true)]
async fn a_named_export_goes_before_the_v4_root_and_over_its_version() {
    use NfsVersionPref as Pref;
    let both = &[A, "192.0.2.1:/a"][..];
    let unlisted = |fake: &FakeServer| {
        fake.host(A).export("/a").unlisted();
    };
    let unmapped = |fake: &FakeServer| {
        let nobody = Meta::file(0o644).owner(u32::MAX, 5);
        fake.host(A).export("/a").unlisted().file("/f", b"", nobody);
    };
    let list_fails = |fake: &FakeServer| fake.fault(fail(FaultOp::ExportList, busy()));
    let no_v4_mount = |fake: &FakeServer| {
        fake.host(A).export("/a").unlisted();
        fake.fault(fail(FaultOp::Mount, busy()).export("/a").skip(1));
    };
    let no_v4_listing = |fake: &FakeServer| {
        fake.host(A).export("/a").unlisted();
        fake.fault(fail(FaultOp::ReadDir, busy()).export("/a").skip(1));
    };
    let listed = |_: &FakeServer| {};
    for (what, targets, version, change, queued, v4_mounts) in [
        (
            "nothing listed",
            both,
            Pref::Auto,
            &unlisted as &dyn Fn(&FakeServer),
            &["/a v4", "/ v4"][..],
            1,
        ),
        (
            "listing fails",
            both,
            Pref::Auto,
            &list_fails,
            &["/a v4", "/ v4"],
            1,
        ),
        (
            "no v4 mount",
            both,
            Pref::Auto,
            &no_v4_mount,
            &["/a v3", "/ v4"],
            0,
        ),
        (
            "no v4 listing",
            both,
            Pref::Auto,
            &no_v4_listing,
            &["/a v3", "/ v4"],
            1,
        ),
        (
            "owner names",
            both,
            Pref::Auto,
            &unmapped,
            &["/a v3", "/ v4"],
            1,
        ),
        ("v3 only", both, Pref::V3, &unlisted, &["/a v3"], 0),
        (
            "no host target",
            &both[1..],
            Pref::Auto,
            &unlisted,
            &["/a v3"],
            0,
        ),
        ("listed", both, Pref::Auto, &listed, &["/a v3"], 0),
    ] {
        let fake = FakeServer::new();
        fake.host(A).export("/a");
        fake.host(A).export("/").unlisted();
        change(&fake);
        let mut s = Setup::new(&fake);
        s.cfg.nfs.version = version;
        let out = s.run(targets).await;
        let got: Vec<_> = out
            .msgs
            .iter()
            .map(|(_, m)| format!("{} {}", m.export, m.version.as_str()))
            .collect();
        assert_eq!(got, queued, "{what}");
        let recorded = out.export("/a").version.unwrap();
        assert_eq!(recorded, out.msgs[0].1.version, "{what}");
        let connects = fake.connects();
        let over_v4 = connects
            .iter()
            .filter(|c| c.export == "/a" && c.version == Some(V4))
            .count();
        assert_eq!(over_v4, v4_mounts, "{what}: the checks stay on v3");
    }
}

#[tokio::test(start_paused = true)]
async fn recon_leaves_a_named_export_on_the_version_it_was_checked_over() {
    let fake = FakeServer::new();
    fake.host(A).export("/a").unlisted();
    fake.host(A).export("/").unlisted();
    let mut recon = Setup::new(&fake).rig(&[A, "192.0.2.1:/a"]).await;
    recon.sinks.exports = None;
    let out = recon.run().await;
    assert_eq!(out.export("/a").version, Some(V3));
    let connects = fake.connects();
    assert!(
        !connects
            .iter()
            .any(|c| c.export == "/a" && c.version == Some(V4))
    );
}

#[tokio::test(start_paused = true)]
async fn a_named_export_stays_on_v3_when_a_rule_discards_the_v4_root() {
    let fake = FakeServer::new();
    fake.host(A).export("/a").unlisted();
    fake.host(A).export("/").unlisted();
    let mut rig = Setup::new(&fake).rig(&[A, "192.0.2.1:/a"]).await;
    let no_root = r#"
[[rules]]
name = "NoRoot"
scope = "ShareEnumeration"
match_location = "ExportPath"
match_type = "Exact"
patterns = ["/"]
action = "Discard"
"#;
    Arc::get_mut(&mut rig.ctx).unwrap().rules =
        Arc::new(RuleSet::from_toml("test.toml", no_root).unwrap());
    let out = rig.run().await;
    assert_eq!(out.msgs.len(), 1);
    assert_eq!(out.export("/a").version, Some(V3));
}

#[tokio::test(start_paused = true)]
async fn the_v4_root_waits_for_every_named_export() {
    let fake = FakeServer::new();
    fake.host(A).export("/").unlisted();
    let paths = ["/a", "/a/in", "/b", "/c", "/d", "/e"];
    for p in paths {
        fake.host(A).export(p).unlisted();
    }
    let delay = FaultAction::Delay(Duration::from_secs(5));
    fake.fault(Fault::on(FaultOp::Mount).export("/a").action(delay));
    let named: Vec<_> = paths.iter().map(|p| format!("{A}:{p}")).collect();
    let mut targets: Vec<_> = named.iter().map(String::as_str).collect();
    targets.push(A);
    let mut s = Setup::new(&fake);
    no_checks(&mut s);
    let out = s.run(&targets).await;
    assert_eq!(out.msgs.len(), 7);
    assert_eq!(at(&out, "/"), 6);
    assert!(at(&out, "/a") < at(&out, "/a/in"));
}

#[tokio::test(start_paused = true)]
async fn a_named_export_is_walked_itself_where_a_listed_one_is_left_to_the_v4_root() {
    for mountd in [false, true] {
        let fake = FakeServer::new();
        let host = fake.host(A);
        host.registry(dump(if mountd { &[NFS4, MOUNT] } else { &[NFS4] }));
        host.export("/")
            .unlisted()
            .mountpoint("/fs0", 100, Meta::dir(0o755))
            .mountpoint("/fs1", 101, Meta::dir(0o755));
        host.export("/fs0");
        host.export("/fs1");
        let mut s = Setup::new(&fake);
        no_checks(&mut s);
        let out = s.run(&[A, "192.0.2.1:/fs0"]).await;
        assert_eq!(out.queued(), ["192.0.2.1 / v4", "192.0.2.1 /fs0 v4"]);
        assert_eq!(at(&out, "/fs0"), 0, "{mountd}");
        assert_eq!(out.export("/fs0").skip, None, "{mountd}");
        assert_eq!(out.export("/fs1").skip, covered(), "{mountd}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_walker_gets_an_export_only_after_those_it_is_nested_in() {
    let nested = |out: &Outcome, p: &str| {
        let m = &out.msgs[at(out, p)].1;
        let mut n: Vec<_> = m.nested.iter().map(ToString::to_string).collect();
        n.sort_unstable();
        n
    };
    let slow = |export: &str, secs| {
        Fault::on(FaultOp::Mount)
            .export(export)
            .action(FaultAction::Delay(Duration::from_secs(secs)))
    };

    // Listed innermost first, with more nested exports than export slots.
    let paths = [
        "/srv/a/x", "/srv/a", "/srv/b", "/srv/c", "/srv/d", "/srv", "/srv2", "/no/in", "/no",
    ];
    let fake = FakeServer::new();
    for p in paths {
        fake.host(A).export(p);
    }
    fake.host(A).export("/no").mount_error(refused());
    fake.fault(slow("/srv", 5));
    fake.fault(slow("/srv/a", 2));
    let out = Setup::new(&fake).run(&[A]).await;
    assert_eq!(out.msgs.len(), paths.len() - 1, "all but the denied /no");
    at(&out, "/no/in");
    for inner in ["/srv/a", "/srv/b", "/srv/c", "/srv/d"] {
        assert!(at(&out, "/srv") < at(&out, inner), "{inner}");
    }
    assert!(at(&out, "/srv/a") < at(&out, "/srv/a/x"));
    let below = ["/srv/a", "/srv/a/x", "/srv/b", "/srv/c", "/srv/d"];
    assert_eq!(nested(&out, "/srv"), below);
    assert_eq!(nested(&out, "/srv/a"), ["/srv/a/x"]);
    for leaf in ["/srv/a/x", "/srv/b", "/srv2"] {
        assert_eq!(nested(&out, leaf), [""; 0], "{leaf}");
    }

    // The v4 root joins once /bad proves unmountable, ahead of all exports not yet started.
    let fake = FakeServer::new();
    let waiting = ["/d/x", "/e/x", "/f/x"];
    for p in ["/bad", "/a", "/b/x", "/c/x"].iter().chain(&waiting) {
        fake.host(A).export(p);
    }
    fake.host(A).export("/").unlisted();
    fake.host(A).export("/bad").mount_error(refused());
    fake.fault(slow("/", 2));
    for p in ["/a", "/b/x", "/c/x"] {
        fake.fault(slow(p, 1));
    }
    let mut s = Setup::new(&fake);
    s.cfg.nfs.version = NfsVersionPref::V4;
    let out = s.run(&[A]).await;
    let below = ["/a", "/b/x", "/c/x", "/d/x", "/e/x", "/f/x"];
    assert_eq!(nested(&out, "/"), below);
    for p in waiting {
        assert!(at(&out, "/") < at(&out, p), "{p}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_host_known_by_several_names_is_scanned_once_at_one_address() {
    const V6: &str = "2001:db8::1";
    for (what, targets, proxy, want) in [
        (
            "address and its export",
            &[A, "192.0.2.1:/a"][..],
            false,
            &[(A, A, "/a")][..],
        ),
        ("name", &["nas.lab"], false, &[("nas.lab", A, "/a")]),
        (
            "export of a name",
            &["nas.lab:/a"],
            false,
            &[("nas.lab", A, "/a")],
        ),
        (
            "name and its address",
            &["nas.lab", A],
            false,
            &[(A, A, "/a")],
        ),
        (
            "unlisted export of a name and its address",
            &["nas.lab:/hidden", "nas.lab", A],
            false,
            &[(A, A, "/a"), ("nas.lab", A, "/hidden")],
        ),
        (
            "two names",
            &["nas.lab", "nas2.lab"],
            false,
            &[("nas", A, "/a")],
        ),
        (
            "two names, one answering IPv4-mapped",
            &["nas.lab", "mapped.lab"],
            false,
            &[("", A, "/a")],
        ),
        (
            "first address dead",
            &["half.lab"],
            false,
            &[("half.lab", A, "/a")],
        ),
        ("IPv6", &["2001:db8:0::1"], false, &[(V6, V6, "/a")]),
        (
            "proxied name",
            &["nas.lab"],
            true,
            &[("nas.lab", "nas.lab", "/a")],
        ),
    ] {
        let fake = FakeServer::new();
        for h in [A, V6, "nas.lab", "::ffff:192.0.2.1"] {
            fake.host(h).export("/a");
        }
        fake.host(A).export("/hidden").unlisted();
        let mut s = Setup::new(&fake);
        no_checks(&mut s);
        let [a, b] = [A, B].map(|a| a.parse().unwrap());
        s.dns = s
            .dns
            .with("nas.lab", &[a])
            .with("nas2.lab", &[a])
            .with("half.lab", &[b, a])
            .with("mapped.lab", &["::ffff:192.0.2.1".parse().unwrap()]);
        s.cfg.nfs.proxy = proxy.then(|| "socks5h://127.0.0.1:1080".parse().unwrap());
        let out = s.run(targets).await;
        let names_here = !proxy && targets.iter().any(|t| t.contains(".lab"));
        let mut got: Vec<_> = out
            .msgs
            .iter()
            .map(|(_, m)| (&*m.host, &*m.addr, m.export.as_str()))
            .collect();
        got.sort_unstable();
        if what.starts_with("two names") {
            assert_eq!(got.len(), 1, "{got:?}");
            assert!(got[0].0.starts_with(want[0].0), "{got:?}");
            assert_eq!(got[0].1, want[0].1, "{what}");
        } else {
            assert_eq!(got, want, "{what}");
        }
        assert_eq!(out.exports.len(), want.len(), "{what}");
        for e in &out.exports {
            let ip = want[0].1.parse().ok();
            assert_eq!(e.addr, ip, "{what}");
        }
        assert_eq!(out.lookups > 0, names_here, "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_strange_export_path_is_kept_byte_for_byte_and_a_relative_one_is_not_mounted() {
    let fake = FakeServer::new();
    let mut odd: [&[u8]; 3] = [b"/d\xe9", b"/x\x1b[31m\ny", b"/\xe2\x80\xaey"];
    odd.sort_unstable();
    for p in odd {
        fake.host(A).export(&escape_bytes(p));
    }
    fake.host(A).export("relative");
    let out = Setup::new(&fake).run(&[A]).await;
    let mut got: Vec<_> = out.msgs.iter().map(|(_, m)| m.export.to_bytes()).collect();
    got.sort_unstable();
    assert_eq!(got, odd);
    for e in out.exports.iter().filter(|e| e.queued) {
        assert_eq!(mount_text(&e.mount), "mounted 0:0 755", "{}", e.export);
    }

    let r = out.export("relative");
    assert_eq!(mount_text(&r.mount), "not attempted");
    let note = "non-absolute export path".into();
    assert_eq!(r.skip, Some(SkipReason::NotWalkable { note }));
    assert!(fake.journal().iter().all(|r| r.export != "relative"));
    let kinds: Vec<_> = out
        .checks
        .iter()
        .filter(|c| c.export.as_str() == "relative")
        .map(|c| c.kind)
        .collect();
    assert_eq!(kinds, [MisconfigKind::WorldExport]);
}

#[tokio::test(start_paused = true)]
async fn owners_seen_in_an_export_are_handed_on_in_order_of_promise() {
    let nobody = u32::MAX - 1;
    let primary = AuthCreds::nobody();
    let harvest = async |root: (u32, u32), mode, owners: &[(u32, u32)]| {
        let fake = FakeServer::new();
        let e = fake.host(A).export("/a");
        e.page_size(100)
            .dir("/", Meta::dir(mode).owner(root.0, root.1));
        for (i, (uid, gid)) in owners.iter().enumerate() {
            e.file(&format!("/{i}"), b"", Meta::file(0o600).owner(*uid, *gid));
        }
        let mut s = Setup::new(&fake);
        no_checks(&mut s);
        let out = s.run(&[A]).await;
        assert_eq!(
            fake.stats().connects,
            1,
            "one connection serves the owner too"
        );
        let msg: Vec<_> = out.msgs[0]
            .1
            .harvested
            .iter()
            .map(|c| (c.uid, c.gid))
            .collect();
        assert_eq!(out.export("/a").harvested, msg);
        msg
    };
    let owners = [
        (0, 0),
        (0, 0),
        (0, 0),
        (1002, 1002),
        (1001, 1001),
        (1003, 50),
        (1003, 10),
        (1500, 1500),
        (1001, 1001),
        (nobody, 5),
        (65_534, 5),
        (primary.uid, primary.gid),
        (2000, 2000),
    ];
    let ranked = [
        (2000, 2000),
        (1001, 1001),
        (1002, 1002),
        (1003, 10),
        (1003, 50),
        (1500, 1500),
        (0, 0),
    ];
    assert_eq!(harvest((2000, 2000), 0o755, &owners).await, ranked);
    let private = harvest((2000, 2000), 0o700, &owners).await;
    assert_eq!(private, ranked, "only the root's owner can list it");
    let unlistable = harvest((nobody, 7), 0o700, &owners).await;
    assert_eq!(unlistable, []);
    let root_first = harvest((0, 5), 0o755, &[(0, 0), (9, 9)]).await;
    assert_eq!(root_first, [(9, 9), (0, 5), (0, 0)]);

    let many: Vec<_> = (0..50).map(|i| (1000 + i, 1)).collect();
    assert_eq!(
        harvest((0, 0), 0o755, &many).await,
        many[..MAX_HARVESTED_CREDS]
    );
}

#[tokio::test(start_paused = true)]
async fn a_slow_walker_holds_no_connection_hostage() {
    let fake = FakeServer::new();
    for i in 0..6 {
        fake.host(A).export(&format!("/e{i}"));
    }
    let mut s = Setup::new(&fake);
    s.cfg.nfs.max_connections_per_host = 1;
    s.queue = 1;
    let mut rig = s.rig(&[A]).await;
    let (_unused, empty) = tokio::sync::mpsc::channel(1);
    let mut exports = std::mem::replace(&mut rig.exports, empty);
    let ctx = rig.ctx.clone();
    // Takes the next export only once it got the host's only connection.
    let walker = async {
        let mut n = 0;
        loop {
            let key = ConnKey {
                export: ServerPath::from_raw_str("/e0"),
                version: V3,
                creds: ctx.primary.clone(),
            };
            drop(ctx.conns.lease(&ctx.conns.host(A), key).await.unwrap());
            if exports.recv().await.is_none() {
                return n;
            }
            n += 1;
        }
    };
    let discovery = run(rig.ctx.clone(), rig.targets, rig.sinks);
    let both = async { tokio::join!(discovery, walker) };
    let (result, walked) = tokio::time::timeout(Duration::from_secs(3600), both)
        .await
        .expect("deadlock");
    assert!(result.is_ok());
    assert_eq!(walked, 6);
}

#[tokio::test(start_paused = true)]
async fn cancelling_ends_every_stage_at_once_and_closes_its_connections() {
    for (op, v4_root) in [
        (FaultOp::Portmap, false),
        (FaultOp::ExportList, false),
        (FaultOp::Connect, false),
        (FaultOp::Mount, false),
        (FaultOp::Getattr, false),
        (FaultOp::ReadDir, false),
        (FaultOp::Access, false),
        (FaultOp::Mount, true),
        (FaultOp::Getattr, true),
        (FaultOp::ReadDir, true),
    ] {
        let fake = FakeServer::new();
        fake.host(A).export("/a").dir("/p", Meta::dir(0o700));
        if v4_root {
            fake.host(A).registry(dump(&[NFS4])).export("/");
        }
        fake.fault(hang(op));
        let rig = Setup::new(&fake).rig(&[A]).await;
        let ctx = rig.ctx.clone();
        let cancel = async {
            while !fake.stats().ops.contains_key(&op) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            ctx.token.cancel();
            tokio::time::Instant::now()
        };
        let (out, cancelled) = tokio::join!(rig.run(), cancel);
        assert!(out.result.is_ok(), "{op:?}: {:?}", out.result);
        assert_eq!(cancelled.elapsed(), Duration::ZERO, "{op:?}");
        fake.release_hangs();
        ctx.conns.shutdown().await;
        assert_eq!(fake.stats().live, 0, "{op:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_closed_consumer_stops_discovery_with_an_error_unless_it_was_cancelled() {
    let fake = FakeServer::new();
    for h in [A, B] {
        fake.host(h).export("/a");
    }
    for (closed, target) in [("walker", A), ("output", A), ("output", "ghost.lab")] {
        for cancelled in [false, true] {
            let rig = Setup::new(&fake).rig(&[target, B]).await;
            match closed {
                "walker" => drop(rig.exports),
                _ => drop(rig.events),
            }
            if cancelled {
                rig.ctx.token.cancel();
            }
            let r = run(rig.ctx.clone(), rig.targets, rig.sinks).await;
            let got = match r {
                Err(DiscoveryError::SinkClosed(which)) => Some(which),
                Err(e) => panic!("{closed}: {e}"),
                Ok(()) => None,
            };
            assert_eq!(got, (!cancelled).then_some(closed), "{target}");
            assert!(rig.ctx.token.is_cancelled(), "the other stage stops too");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn no_more_hosts_are_probed_or_listed_at_once_than_configured() {
    let fake = FakeServer::new();
    for i in 1..=12 {
        fake.host(&format!("192.0.2.{i}")).export("/a");
    }
    let second = || FaultAction::Delay(Duration::from_secs(1));
    let timed = async |op, set: fn(&mut Setup)| {
        fake.clear_faults();
        fake.fault(Fault::on(op).action(second()));
        let mut s = Setup::new(&fake);
        no_checks(&mut s);
        set(&mut s);
        let out = s.run(&["192.0.2.1-12"]).await;
        assert_eq!(out.msgs.len(), 12);
        out.took.as_secs()
    };
    // Twelve steps of one second each, `n` at a time.
    let probes = timed(FaultOp::Portmap, |s| s.cfg.discovery.probe_concurrency = 4);
    assert_eq!(probes.await, 3);
    let listings = timed(FaultOp::ExportList, |s| s.cfg.discovery.tasks = 6);
    assert_eq!(listings.await, 2);
}
