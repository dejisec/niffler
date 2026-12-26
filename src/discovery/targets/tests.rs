use std::net::IpAddr;

use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn name(s: &str) -> HostName {
    HostName::parse(s).unwrap()
}

fn strings(specs: &[&str]) -> Vec<String> {
    specs.iter().map(|s| (*s).to_owned()).collect()
}

fn scope(targets: &[&str], exclude: &[&str]) -> ScopeConfig {
    ScopeConfig {
        targets: strings(targets),
        exclude: strings(exclude),
        ..ScopeConfig::default()
    }
}

async fn build_with(
    scope: &ScopeConfig,
    resolver: &FakeResolver,
    (proxy, unchecked_proxy_names): (bool, bool),
) -> Result<TargetSet, TargetError> {
    let inputs = TargetInputs {
        scope,
        max_targets: DEFAULT_MAX_TARGETS,
        proxy,
        unchecked_proxy_names,
    };
    TargetSet::build(inputs, resolver).await
}

async fn build(scope: &ScopeConfig) -> Result<TargetSet, TargetError> {
    build_with(scope, &FakeResolver::new(), (false, false)).await
}

fn set(targets: &[&str], excluded: &[&str], max: u64) -> Result<TargetSet, TargetError> {
    let parse = |s: &&str| parse_spec(s).unwrap();
    let excluded: Vec<TargetSpec> = excluded.iter().map(parse).collect();
    let targets = targets
        .iter()
        .map(|s| (parse(s), SpecOrigin::Cli))
        .collect();
    TargetSet::from_specs(targets, Exclusions::from_specs(&excluded)?, max)
}

fn hosts(s: &TargetSet) -> Vec<String> {
    s.iter().map(|t| t.host.to_string()).collect()
}

#[test]
fn a_spec_names_exactly_one_address_range_name_or_export() {
    let v4 = |s| TargetSpec::Ip(ip(s));
    let net = |s: &str| TargetSpec::Net(s.parse().unwrap());
    let range = |a, b| TargetSpec::Range(ip(a), ip(b));
    let export = |host, path: &[u8]| TargetSpec::Export {
        host,
        export: ServerPath::from_bytes(path),
    };
    let named = |s| HostSpec::Name(name(s));
    for (raw, want) in [
        ("10.0.0.5", v4("10.0.0.5")),
        ("[2001:db8::1]", v4("2001:db8::1")),
        ("2001:DB8:0::1", v4("2001:db8::1")),
        ("10.0.0.5/24", net("10.0.0.0/24")),
        ("10.0.0.1/32", net("10.0.0.1/32")),
        ("2001:db8::5/126", net("2001:db8::4/126")),
        ("10.0.0.1-10.0.1.9", range("10.0.0.1", "10.0.1.9")),
        ("10.0.0.1-50", range("10.0.0.1", "10.0.0.50")),
        ("fe80::1-fe80::9", range("fe80::1", "fe80::9")),
        (
            "Host.Example.COM.",
            TargetSpec::Name(name("host.example.com")),
        ),
        ("nfs_01", TargetSpec::Name(name("nfs_01"))),
        (
            "10.0.0.5:/vol/data",
            export(HostSpec::Ip(ip("10.0.0.5")), b"/vol/data"),
        ),
        ("NFS01:/export/", export(named("nfs01"), b"/export")),
        ("nfs01:/", export(named("nfs01"), b"/")),
        (
            "[fe80::1]:/data",
            export(HostSpec::Ip(ip("fe80::1")), b"/data"),
        ),
        (r"host:/a\xff\\b", export(named("host"), b"/a\xff\\b")),
    ] {
        assert_eq!(parse_spec(raw), Ok(want), "{raw}");
    }
}

#[test]
fn a_spec_that_is_not_quite_valid_is_refused_with_the_reason() {
    let long_label = format!("{}.lab", "x".repeat(64));
    let long_name = ["a"; 128].join(".");
    for (raw, want) in [
        ("", "empty spec"),
        ("10.0.0.9-10.0.0.1", "range start is after its end"),
        ("10.0.0.9-3", "range start is after its end"),
        (
            "10.0.0.1-fe80::1",
            "range ends are different address families",
        ),
        (
            "10.0.0.1-300",
            "a range ends with an address or, for IPv4, a last octet",
        ),
        ("fe80::1-9z", "an IPv6 range ends with a full address"),
        ("10.0.0.256", "looks like an invalid IPv4 address"),
        ("10.0.0.256:/x", "looks like an invalid IPv4 address"),
        ("10.0.0.0/33", "invalid prefix length"),
        ("fe80::/129", "invalid prefix length"),
        (
            "::ffff:10.0.0.0/8",
            "an IPv4-mapped network needs a prefix length of 96 to 128",
        ),
        ("fe80::zz", "invalid IPv6 address"),
        ("[10.0.0.1]", "invalid IPv6 address in brackets"),
        ("[fe80::1", "missing ']' after the IPv6 address"),
        ("[fe80::1]:data", "expected [addr] or [addr]:/export"),
        ("fe80::1:/data", "bracket IPv6 addresses: [addr]:/export"),
        (
            "host:relative",
            "an export path starts with '/': host:/path",
        ),
        (
            r"host:/a\q",
            r"invalid escape in export path (write \\ for a backslash)",
        ),
        (r"host:/a\x00", "NUL in export path"),
        ("a,b", "invalid character ','"),
        ("a\u{1b}b", r"invalid character '\u{1b}'"),
        (
            "b\u{fc}cher.de",
            "non-ASCII character 'ü' (use the punycode form)",
        ),
        (".", "empty name"),
        ("a..b", "empty label"),
        ("-host", "a label starts or ends with '-'"),
        (&long_label, "label too long"),
        (&long_name, "name longer than 253 bytes"),
    ] {
        assert_eq!(parse_spec(raw), Err(want.into()), "{raw:?}");
    }
}

#[tokio::test]
async fn a_list_file_is_read_whole_or_refused_with_the_place_of_the_error() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str, text: Option<&str>| {
        let path = dir.path().join(name);
        if let Some(text) = text {
            std::fs::write(&path, text).unwrap();
        }
        path
    };
    let targets = |path: &std::path::Path| ScopeConfig {
        target_file: Some(ListSource::File(path.to_owned())),
        ..ScopeConfig::default()
    };
    let good = file(
        "good",
        Some("# header\n\n  10.0.0.1  # first\nhost:/data#1\r\n\t\n10.0.0.2\t#x"),
    );
    let s = build(&targets(&good)).await.unwrap();
    assert_eq!(hosts(&s), ["10.0.0.1", "10.0.0.2", "host"]);
    let host = s.iter().last().unwrap();
    assert_eq!(host.exports, [ServerPath::from_raw_str("/data#1")]);

    let bad = file("bad", Some("10.0.0.1\n\n10.0.0.256\n"));
    let e = build(&targets(&bad)).await.unwrap_err();
    let want = format!(
        "{}:3: invalid target '10.0.0.256': looks like an invalid IPv4 address",
        bad.display()
    );
    assert_eq!(e.to_string(), want);

    // An exclusion list that cannot be used must not be taken for "nothing excluded".
    for (path, want) in [
        (file("missing", None), "cannot read exclusion file"),
        (
            file("empty", Some("# nothing yet\n")),
            "contains no entries",
        ),
    ] {
        let scope = ScopeConfig {
            exclude_file: vec![ListSource::File(path.clone())],
            ..scope(&["10.0.0.9"], &[])
        };
        let e = build(&scope).await.unwrap_err().to_string();
        assert!(
            e.contains(want) && e.contains(&path.display().to_string()),
            "{e}"
        );
    }

    let hostile = scope(&["10.0.0.1", "a\u{1b}[2Jb"], &[]);
    let e = build(&hostile).await.unwrap_err().to_string();
    assert!(e.starts_with("command line: invalid target 'a"), "{e}");
    assert!(!e.contains('\u{1b}'), "{e:?}");
}

/// Compares the interval arithmetic with plain sets of addresses, in 64-address windows at both
/// ends and in the middle of each family.
#[test]
fn ranges_minus_exclusions_expand_to_each_address_once() {
    const WINDOW: u128 = 64;
    let v4 = |n: u128| IpAddr::V4(Ipv4Addr::from(u32::try_from(n).unwrap()));
    let v6 = |n: u128| IpAddr::V6(Ipv6Addr::from(n));
    type Address = fn(u128) -> IpAddr;
    let windows: [(u128, Address, u8); 6] = [
        (0, v4, 32),
        (0x0a00_0000, v4, 32),
        (u128::from(u32::MAX) - 63, v4, 32),
        (0, v6, 128),
        (0x2001_0db8 << 96, v6, 128),
        (u128::MAX - 63, v6, 128),
    ];
    let mut rng = fastrand::Rng::with_seed(7);
    for (base, addr, bits) in windows {
        for round in 0..200 {
            let mut pick = |max: usize, hosts_only: bool| {
                let mut specs = Vec::new();
                let mut plain = BTreeSet::new();
                for _ in 0..rng.usize(1..=max) {
                    let a = rng.u128(0..WINDOW);
                    if rng.bool() {
                        let b = rng.u128(a..WINDOW);
                        specs.push(TargetSpec::Range(addr(base + a), addr(base + b)));
                        plain.extend(a..=b);
                    } else {
                        let host_bits = rng.u8(0..=5);
                        let size = 1 << host_bits;
                        let start = a / size * size;
                        let net = IpNet::new(addr(base + start), bits - host_bits).unwrap();
                        specs.push(TargetSpec::Net(net));
                        // Only an IPv4 net above /31 has a network and a broadcast address.
                        let cut = u128::from(hosts_only && bits == 32 && host_bits > 1);
                        plain.extend(start + cut..start + size - cut);
                    }
                }
                (specs, plain)
            };
            let (targets, wanted) = pick(5, true);
            let (excluded, unwanted) = pick(4, false);
            let want: Vec<String> = wanted
                .difference(&unwanted)
                .map(|n| addr(base + n).to_string())
                .collect();
            let case = format!("window {base:#x}/{bits} round {round}: {targets:?} - {excluded:?}");
            let specs = targets.into_iter().map(|t| (t, SpecOrigin::Cli)).collect();
            let exclusions = Exclusions::from_specs(&excluded).unwrap();
            match TargetSet::from_specs(specs, exclusions, u64::MAX) {
                Ok(s) => {
                    assert_eq!(hosts(&s), want, "{case}");
                    assert_eq!(s.len(), want.len() as u64, "{case}");
                    for n in 0..WINDOW {
                        let ip = addr(base + n);
                        let is_target = want.contains(&ip.to_string());
                        assert_eq!(s.covers(ip), is_target, "{ip} {case}");
                        let is_excluded = unwanted.contains(&n);
                        assert_eq!(s.exclusions().contains_ip(ip), is_excluded, "{ip} {case}");
                    }
                }
                Err(e) => {
                    assert!(matches!(e, TargetError::AllExcluded), "{e} {case}");
                    assert!(want.is_empty(), "{case}");
                }
            }
        }
    }
}

#[test]
fn too_many_targets_are_refused_before_any_is_expanded() {
    for (targets, max, want) in [
        (&["10.0.0.0/8"][..], 16_777_213, Err(16_777_214)),
        (&["10.0.0.0/8"], 16_777_214, Ok("10.0.0.1")),
        (&["10.0.0.0/30", "a.lab", "10.9.9.9:/x"], 3, Err(4)),
        (&["10.0.0.0/30", "a.lab", "10.9.9.9:/x"], 4, Ok("10.9.9.9")),
        (&["fe80::/64"], u64::MAX - 1, Err(u64::MAX)),
        (&["::/0"], u64::MAX, Ok("::")),
    ] {
        match (set(targets, &[], max), want) {
            (Ok(s), Ok(first)) => {
                assert_eq!(s.iter().next().unwrap().host.to_string(), first);
            }
            (Err(TargetError::TooLarge { count, limit }), Err(n)) => {
                assert_eq!((count, limit), (n, max), "{targets:?}");
            }
            (got, _) => panic!("{targets:?} at most {max}: {got:?}"),
        }
    }
}

#[tokio::test]
async fn an_exclusion_covers_every_way_to_name_the_host() {
    let dns = FakeResolver::new()
        .with("nas.lab", &[ip("10.0.0.2"), ip("2001:db8::2")])
        .with("other.lab", &[ip("10.0.0.9")]);
    for (targets, exclude, want) in [
        (&["10.0.0.0/29"][..], "10.0.0.2-6", &["10.0.0.1"][..]),
        (
            &["10.0.0.0", "10.0.0.255", "10.0.1.0"],
            "10.0.0.0/24",
            &["10.0.1.0"],
        ),
        (
            &["10.0.0.2:/a", "10.0.0.1:/a"],
            "10.0.0.2/32",
            &["10.0.0.1"],
        ),
        (&["10.0.0.1-3"], "NAS.lab.", &["10.0.0.1", "10.0.0.3"]),
        (
            &["2001:db8::1-2001:db8::3"],
            "nas.lab",
            &["2001:db8::1", "2001:db8::3"],
        ),
        (
            &["2001:db8::1-2001:db8::3"],
            "2001:0DB8:0::/127",
            &["2001:db8::2", "2001:db8::3"],
        ),
        (
            &["Nas.LAB.", "nas.lab:/a", "other.lab"],
            "nas.lab",
            &["other.lab"],
        ),
        (
            &["::ffff:10.0.0.0/126", "[::ffff:10.0.0.9]:/a", "10.0.0.9"],
            "10.0.0.1-2",
            &["10.0.0.9", "10.0.0.0", "10.0.0.3"],
        ),
        (
            &["10.0.0.0-3"],
            "::ffff:10.0.0.1-::ffff:10.0.0.2",
            &["10.0.0.0", "10.0.0.3"],
        ),
        (
            &[
                "::fffe:ffff:ffff-::ffff:0:1",
                "::ffff:255.255.255.255-::1:0:0:0",
            ],
            "0.0.0.1",
            &[
                "0.0.0.0",
                "255.255.255.255",
                "::fffe:ffff:ffff",
                "::1:0:0:0",
            ],
        ),
        (&["10.0.0.1", "2001:db8::1"], "::/0", &["10.0.0.1"]),
    ] {
        let s = build_with(&scope(targets, &[exclude]), &dns, (false, false))
            .await
            .unwrap();
        assert_eq!(hosts(&s), want, "{targets:?} without {exclude}");
    }

    let e = set(&["10.0.0.1", "a.lab:/x"], &["10.0.0.0/8", "a.lab"], 9).unwrap_err();
    assert!(matches!(e, TargetError::AllExcluded), "{e}");
    let e = set(&["10.0.0.1"], &["10.0.0.1:/x"], 9).unwrap_err();
    assert_eq!(
        e.to_string(),
        "exclusions cannot name exports: '10.0.0.1:/x'"
    );
}

#[tokio::test]
async fn an_exclusion_that_cannot_be_checked_stops_the_scan() {
    let e = build(&scope(&["10.0.0.1"], &["gone.lab"]))
        .await
        .unwrap_err();
    assert!(
        matches!(&e, TargetError::ExcludeResolve { name, .. } if name == "gone.lab"),
        "{e:?}"
    );

    // Behind a proxy nothing is resolved here, so a name could be any address.
    let dns = FakeResolver::new().with("nfs.lab", &[ip("10.0.0.7")]);
    let names = scope(&["nfs.lab", "b.lab", "10.0.0.1"], &["10.0.0.0/24"]);
    let e = build_with(&names, &dns, (true, false)).await.unwrap_err();
    assert!(
        matches!(&e, TargetError::ProxyNameUnverifiable { name, count: 2 } if name == "nfs.lab"),
        "{e:?}"
    );
    let s = build_with(&names, &dns, (true, true)).await.unwrap();
    assert_eq!(hosts(&s), ["nfs.lab", "b.lab"], "explicitly allowed");
    let by_name = scope(&["nfs.lab", "b.lab"], &["nfs.lab"]);
    let s = build_with(&by_name, &dns, (true, false)).await.unwrap();
    assert_eq!(hosts(&s), ["b.lab"], "names still match names");
    assert_eq!(dns.calls(), 0);
}

#[test]
fn explicit_exports_join_their_host_once() {
    let s = set(
        &[
            "10.0.0.0/30",
            "10.0.0.2:/x",
            "10.0.0.2:/x/",
            "10.0.0.2:/y",
            "10.0.0.9:/a",
            "b.lab:/b",
            "a.lab",
            "A.lab.:/c",
        ],
        &[],
        6,
    )
    .unwrap();
    let got: Vec<_> = s
        .iter()
        .map(|t| {
            let exports: Vec<_> = t.exports.iter().map(ToString::to_string).collect();
            (t.host.to_string(), t.discover, exports.join(" "))
        })
        .collect();
    let want = [
        ("10.0.0.2", true, "/x /y"),
        ("10.0.0.9", false, "/a"),
        ("10.0.0.1", true, ""),
        ("b.lab", false, "/b"),
        ("a.lab", true, "/c"),
    ];
    assert_eq!(got, want.map(|(h, d, e)| (h.to_owned(), d, e.to_owned())));
    assert_eq!(s.len(), 5);
    assert!(s.covers(ip("10.0.0.9")) && !s.covers(ip("10.0.0.3")));
    assert!(set(&[], &["10.0.0.1"], 9).unwrap().is_empty());
}

#[tokio::test]
async fn one_host_is_an_address_or_a_name_resolved_here_or_by_the_proxy() {
    let dns = FakeResolver::new().with("nfs.lab", &[ip("10.0.0.7"), ip("10.0.0.8")]);
    for (raw, proxy, want) in [
        ("10.0.0.5", false, Some(("10.0.0.5", "10.0.0.5"))),
        (
            " [2001:DB8::1] ",
            true,
            Some(("2001:db8::1", "2001:db8::1")),
        ),
        ("NFS.lab", false, Some(("nfs.lab", "10.0.0.7"))),
        ("NFS.lab", true, Some(("nfs.lab", "nfs.lab"))),
        ("gone.lab", false, None),
        ("10.0.0.0/24", false, None),
        ("", false, None),
    ] {
        let got = resolve_host(raw, &dns, proxy).await.ok();
        let got = got.map(|h| (h.label.to_string(), h.addr.to_string(), h.ip));
        let want = want.map(|(l, a)| (l.to_owned(), a.to_owned(), a.parse().ok()));
        assert_eq!(got, want, "{raw:?} proxy {proxy}");
    }
    assert_eq!(dns.calls(), 2, "one lookup per name resolved here");

    let system = SystemResolver {
        timeout: Duration::from_secs(60),
    };
    let ips = system.resolve(&name("localhost")).await.unwrap();
    let unique: BTreeSet<_> = ips.iter().collect();
    assert!(
        ips.iter().all(IpAddr::is_loopback) && unique.len() == ips.len(),
        "{ips:?}"
    );
}
