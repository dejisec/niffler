//! Target and exclusion specs, a lazy target set over merged address intervals, and host
//! resolution.

mod ranges;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ipnet::{IpNet, Ipv4AddrRange, Ipv6AddrRange};

use crate::config::{ListSource, NifflerConfig, ScopeConfig, defaults};
use crate::core::ServerPath;
use crate::core::display::{sanitize, unescape};

pub use super::error::TargetError;

pub type Reason = Cow<'static, str>;

pub const DEFAULT_MAX_TARGETS: u64 = defaults::MAX_TARGETS;

/// Names listed one by one when `--unchecked-proxy-names` lets them through.
const LISTED_UNCHECKED_NAMES: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostName(Box<str>);

impl HostName {
    /// ASCII only, lowercased, one trailing '.' stripped; total 1..=253 bytes, labels 1..=63,
    /// label chars `[a-z0-9-_]`, no label starts or ends with '-'.
    pub fn parse(s: &str) -> Result<Self, Reason> {
        let s = s.strip_suffix('.').unwrap_or(s);
        if s.is_empty() {
            return Err("empty name".into());
        }
        if let Some(c) = s.chars().find(|c| !c.is_ascii()) {
            return Err(format!("non-ASCII character {c:?} (use the punycode form)").into());
        }
        if s.len() > 253 {
            return Err("name longer than 253 bytes".into());
        }
        let name = s.to_ascii_lowercase();
        for label in name.split('.') {
            if let Some(c) = label
                .chars()
                .find(|&c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            {
                return Err(format!("invalid character {c:?}").into());
            }
            if label.is_empty() {
                return Err("empty label".into());
            }
            if label.len() > 63 {
                return Err("label too long".into());
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err("a label starts or ends with '-'".into());
            }
        }
        Ok(Self(name.into()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostSpec {
    Ip(IpAddr),
    Name(HostName),
}

impl fmt::Display for HostSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Name(n) => f.write_str(n.as_str()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetSpec {
    Ip(IpAddr),
    Net(IpNet),
    /// Inclusive, same family, start <= end.
    Range(IpAddr, IpAddr),
    Name(HostName),
    Export {
        host: HostSpec,
        export: ServerPath,
    },
}

impl fmt::Display for TargetSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Net(net) => write!(f, "{net}"),
            Self::Range(a, b) => write!(f, "{a}-{b}"),
            Self::Name(n) => f.write_str(n.as_str()),
            Self::Export {
                host: HostSpec::Ip(IpAddr::V6(ip)),
                export,
            } => write!(f, "[{ip}]:{export}"),
            Self::Export { host, export } => write!(f, "{host}:{export}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecOrigin {
    Cli,
    File { path: PathBuf, line: usize },
    Stdin { line: usize },
}

impl fmt::Display for SpecOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli => f.write_str("command line"),
            Self::File { path, line } => write!(f, "{}:{line}", path.display()),
            Self::Stdin { line } => write!(f, "stdin:{line}"),
        }
    }
}

/// The caller strips comments and trims.
pub fn parse_spec(raw: &str) -> Result<TargetSpec, Reason> {
    if raw.is_empty() {
        return Err("empty spec".into());
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (inner, after) = rest
            .split_once(']')
            .ok_or("missing ']' after the IPv6 address")?;
        let ip = IpAddr::V6(parse_v6(inner)?);
        return match after.strip_prefix(':') {
            None if after.is_empty() => Ok(TargetSpec::Ip(ip)),
            Some(path) if path.starts_with('/') => Ok(TargetSpec::Export {
                host: HostSpec::Ip(ip),
                export: parse_export(path)?,
            }),
            _ => Err("expected [addr] or [addr]:/export".into()),
        };
    }
    if let Ok(net) = raw.parse::<IpNet>() {
        if let IpNet::V6(n) = net
            && n.addr().to_ipv4_mapped().is_some()
            && n.prefix_len() < 96
        {
            return Err("an IPv4-mapped network needs a prefix length of 96 to 128".into());
        }
        return Ok(TargetSpec::Net(net.trunc()));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(TargetSpec::Ip(ip));
    }
    if let Some((left, right)) = raw.split_once('-')
        && let Ok(start) = left.parse::<IpAddr>()
    {
        return parse_range(start, right);
    }
    if let Some((left, _)) = raw.split_once('/')
        && left.parse::<IpAddr>().is_ok()
    {
        return Err("invalid prefix length".into());
    }
    if let Some((host, rest)) = raw.split_once(":/") {
        if host.contains(':') {
            return Err("bracket IPv6 addresses: [addr]:/export".into());
        }
        let host = match host.parse::<Ipv4Addr>() {
            Ok(ip) => HostSpec::Ip(IpAddr::V4(ip)),
            Err(_) => HostSpec::Name(parse_name(host)?),
        };
        let export = parse_export(&format!("/{rest}"))?;
        return Ok(TargetSpec::Export { host, export });
    }
    if let Some((_, rest)) = raw.split_once(':') {
        return Err(if rest.contains(':') {
            "invalid IPv6 address".into()
        } else {
            "an export path starts with '/': host:/path".into()
        });
    }
    parse_name(raw).map(TargetSpec::Name)
}

fn parse_v6(s: &str) -> Result<Ipv6Addr, Reason> {
    s.parse()
        .map_err(|_| "invalid IPv6 address in brackets".into())
}

fn parse_range(start: IpAddr, right: &str) -> Result<TargetSpec, Reason> {
    let end = match (start, right.parse::<IpAddr>()) {
        (_, Ok(end)) => end,
        (IpAddr::V4(s), Err(_)) => {
            let last: u8 = right
                .parse()
                .map_err(|_| "a range ends with an address or, for IPv4, a last octet")?;
            let [a, b, c, _] = s.octets();
            IpAddr::V4(Ipv4Addr::new(a, b, c, last))
        }
        (IpAddr::V6(_), Err(_)) => return Err("an IPv6 range ends with a full address".into()),
    };
    if start.is_ipv4() != end.is_ipv4() {
        return Err("range ends are different address families".into());
    }
    if start > end {
        return Err("range start is after its end".into());
    }
    Ok(TargetSpec::Range(start, end))
}

/// `path` starts with '/'.
fn parse_export(path: &str) -> Result<ServerPath, Reason> {
    let mut bytes =
        unescape(path).map_err(|_| r"invalid escape in export path (write \\ for a backslash)")?;
    if bytes.contains(&0) {
        return Err("NUL in export path".into());
    }
    if bytes.len() > 1 && bytes.ends_with(b"/") {
        bytes.pop();
    }
    Ok(ServerPath::from_bytes(&bytes))
}

fn parse_name(raw: &str) -> Result<HostName, Reason> {
    let numeric = raw.bytes().any(|b| b.is_ascii_digit())
        && raw
            .split('.')
            .all(|l| l.bytes().all(|b| b.is_ascii_digit()));
    if numeric {
        return Err("looks like an invalid IPv4 address".into());
    }
    HostName::parse(raw)
}

fn parse_host(raw: &str) -> Result<HostSpec, Reason> {
    if raw.is_empty() {
        return Err("empty spec".into());
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return Ok(HostSpec::Ip(IpAddr::V6(parse_v6(inner)?)));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(HostSpec::Ip(ip));
    }
    parse_name(raw).map(HostSpec::Name)
}

/// `HOST` or `HOST:/EXPORT`; the export is returned as typed.
pub fn parse_server(raw: &str) -> Result<(HostSpec, Option<String>), TargetError> {
    let raw = raw.trim();
    let refuse = |reason| invalid(SpecOrigin::Cli, raw, reason);
    match parse_spec(raw).map_err(refuse)? {
        TargetSpec::Ip(ip) => Ok((HostSpec::Ip(ip), None)),
        TargetSpec::Name(name) => Ok((HostSpec::Name(name), None)),
        TargetSpec::Export { host, .. } => {
            let at = raw.find(":/").map_or(raw.len(), |i| i + 1);
            Ok((host, Some(raw[at..].to_owned())))
        }
        TargetSpec::Net(_) | TargetSpec::Range(..) => {
            Err(refuse("the shell opens one server, not a range".into()))
        }
    }
}

/// A `#` starts a comment at the start of a line or after whitespace.
fn strip_comment(line: &str) -> &str {
    let mut after_space = true;
    for (i, c) in line.char_indices() {
        if c == '#' && after_space {
            return &line[..i];
        }
        after_space = c.is_whitespace();
    }
    line
}

fn invalid(origin: SpecOrigin, raw: &str, reason: Reason) -> TargetError {
    TargetError::InvalidSpec {
        origin,
        spec: sanitize(raw).into_owned(),
        reason,
    }
}

type Specs = Vec<(TargetSpec, SpecOrigin)>;

fn cli_specs(raw: &[String]) -> Result<Specs, TargetError> {
    raw.iter()
        .map(|s| {
            let s = s.trim();
            parse_spec(s)
                .map(|spec| (spec, SpecOrigin::Cli))
                .map_err(|r| invalid(SpecOrigin::Cli, s, r))
        })
        .collect()
}

fn parse_lines(text: &str, origin: impl Fn(usize) -> SpecOrigin) -> Result<Specs, TargetError> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let s = strip_comment(line).trim();
        if s.is_empty() {
            continue;
        }
        match parse_spec(s) {
            Ok(spec) => out.push((spec, origin(i + 1))),
            Err(r) => return Err(invalid(origin(i + 1), s, r)),
        }
    }
    Ok(out)
}

async fn read_list(what: &'static str, src: &ListSource) -> Result<Specs, TargetError> {
    let owned = src.clone();
    let read = tokio::task::spawn_blocking(move || match owned {
        ListSource::Stdin => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).map(|_| s)
        }
        ListSource::File(p) => std::fs::read_to_string(p),
    })
    .await
    .map_err(std::io::Error::other)
    .and_then(|r| r);
    let text = read.map_err(|source| TargetError::File {
        what,
        path: match src {
            ListSource::Stdin => PathBuf::from("-"),
            ListSource::File(p) => p.clone(),
        },
        source,
    })?;
    let specs = match src {
        ListSource::Stdin => parse_lines(&text, |line| SpecOrigin::Stdin { line })?,
        ListSource::File(p) => parse_lines(&text, |line| SpecOrigin::File {
            path: p.clone(),
            line,
        })?,
    };
    if specs.is_empty() {
        return Err(TargetError::NoTargets {
            what,
            from: match src {
                ListSource::Stdin => "from stdin".to_owned(),
                ListSource::File(p) => format!("'{}'", p.display()),
            },
        });
    }
    Ok(specs)
}

pub struct TargetInputs<'a> {
    pub scope: &'a ScopeConfig,
    pub max_targets: u64,
    /// No local DNS.
    pub proxy: bool,
    pub unchecked_proxy_names: bool,
}

impl<'a> From<&'a NifflerConfig> for TargetInputs<'a> {
    fn from(cfg: &'a NifflerConfig) -> Self {
        Self {
            scope: &cfg.scope,
            max_targets: cfg.discovery.max_targets,
            proxy: cfg.nfs.proxy.is_some(),
            unchecked_proxy_names: cfg.discovery.unchecked_proxy_names,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostTarget {
    pub host: HostSpec,
    /// Probe the host and list its exports; otherwise only `exports` are scanned.
    pub discover: bool,
    pub exports: Vec<ServerPath>,
}

/// Every address of an excluded net counts, network and broadcast included.
#[derive(Debug, Clone, Default)]
pub struct Exclusions {
    v4: Vec<RangeInclusive<u32>>,
    v6: Vec<RangeInclusive<u128>>,
    names: BTreeSet<HostName>,
}

impl Exclusions {
    pub fn from_specs<'a>(
        specs: impl IntoIterator<Item = &'a TargetSpec>,
    ) -> Result<Self, TargetError> {
        let mut e = Self::default();
        for spec in specs {
            match spec {
                TargetSpec::Ip(ip) => push_span(&mut e.v4, &mut e.v6, *ip, *ip),
                TargetSpec::Net(net) => {
                    push_net(&mut e.v4, &mut e.v6, *net, (net.network(), net.broadcast()));
                }
                TargetSpec::Range(a, b) => push_span(&mut e.v4, &mut e.v6, *a, *b),
                TargetSpec::Name(n) => {
                    e.names.insert(n.clone());
                }
                TargetSpec::Export { .. } => {
                    return Err(TargetError::ExportInExclusion {
                        spec: spec.to_string(),
                    });
                }
            }
        }
        e.normalize();
        Ok(e)
    }

    fn add_ips(&mut self, ips: &[IpAddr]) {
        for &ip in ips {
            push_span(&mut self.v4, &mut self.v6, ip, ip);
        }
        self.normalize();
    }

    fn normalize(&mut self) {
        self.v4 = ranges::merge(std::mem::take(&mut self.v4));
        self.v6 = ranges::merge(std::mem::take(&mut self.v6));
    }

    #[must_use]
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(a) => ranges::contains(&self.v4, u32::from(a)),
            IpAddr::V6(a) => ranges::contains(&self.v6, u128::from(a)),
        }
    }

    #[must_use]
    pub fn contains_name(&self, n: &HostName) -> bool {
        self.names.contains(n)
    }

    #[must_use]
    pub fn has_ip_rules(&self) -> bool {
        !self.v4.is_empty() || !self.v6.is_empty()
    }
}

/// `::ffff:0:0/96`: connecting to one of these reaches the IPv4 host.
const MAPPED: RangeInclusive<u128> = 0xffff_0000_0000..=0xffff_ffff_ffff;

/// `a..=b` in `IpAddr` order, where every IPv4 address sorts before every IPv6 one.
/// IPv4-mapped addresses are stored as IPv4.
fn push_span(
    v4: &mut Vec<RangeInclusive<u32>>,
    v6: &mut Vec<RangeInclusive<u128>>,
    a: IpAddr,
    b: IpAddr,
) {
    match (a, b) {
        _ if a > b => {}
        (IpAddr::V4(x), IpAddr::V4(y)) => v4.push(u32::from(x)..=u32::from(y)),
        (IpAddr::V6(x), IpAddr::V6(y)) => push_v6(v4, v6, u128::from(x), u128::from(y)),
        (IpAddr::V4(x), IpAddr::V6(y)) => {
            v4.push(u32::from(x)..=u32::MAX);
            push_v6(v4, v6, 0, u128::from(y));
        }
        (IpAddr::V6(_), IpAddr::V4(_)) => {}
    }
}

/// A network wider than the IPv4-mapped block, such as `::/0`, means its IPv6 addresses only.
fn push_net(
    v4: &mut Vec<RangeInclusive<u32>>,
    v6: &mut Vec<RangeInclusive<u128>>,
    net: IpNet,
    (a, b): (IpAddr, IpAddr),
) {
    if matches!(net, IpNet::V6(n) if n.prefix_len() < 96) {
        push_span(&mut Vec::new(), v6, a, b);
    } else {
        push_span(v4, v6, a, b);
    }
}

fn push_v6(
    v4: &mut Vec<RangeInclusive<u32>>,
    v6: &mut Vec<RangeInclusive<u128>>,
    a: u128,
    b: u128,
) {
    let (first, last) = (*MAPPED.start(), *MAPPED.end());
    if b < first || a > last {
        v6.push(a..=b);
        return;
    }
    if a < first {
        v6.push(a..=first - 1);
    }
    if b > last {
        v6.push(last + 1..=b);
    }
    v4.push((a.max(first) - first) as u32..=(b.min(last) - first) as u32);
}

/// IPv4 prefixes shorter than /31 skip network and broadcast.
fn host_bounds(net: IpNet) -> (IpAddr, IpAddr) {
    match net {
        IpNet::V4(n) if n.prefix_len() < 31 => (
            IpAddr::V4(Ipv4Addr::from(u32::from(n.network()) + 1)),
            IpAddr::V4(Ipv4Addr::from(u32::from(n.broadcast()) - 1)),
        ),
        _ => (net.network(), net.broadcast()),
    }
}

fn push_unique(paths: &mut Vec<ServerPath>, p: ServerPath) {
    if !paths.contains(&p) {
        paths.push(p);
    }
}

/// The scan's targets minus its exclusions, as merged intervals that are never materialised.
#[derive(Debug, Clone)]
pub struct TargetSet {
    v4: Vec<RangeInclusive<u32>>,
    v6: Vec<RangeInclusive<u128>>,
    explicit_ips: Vec<HostTarget>,
    explicit_index: HashSet<IpAddr>,
    names: Vec<HostTarget>,
    exclusions: Exclusions,
    total: u64,
}

impl TargetSet {
    pub async fn build(
        inputs: TargetInputs<'_>,
        resolver: &dyn Resolve,
    ) -> Result<Self, TargetError> {
        let scope = inputs.scope;
        let mut targets = cli_specs(&scope.targets)?;
        if let Some(src) = &scope.target_file {
            targets.extend(read_list("target", src).await?);
        }
        let mut excluded = cli_specs(&scope.exclude)?;
        for src in &scope.exclude_file {
            excluded.extend(read_list("exclusion", src).await?);
        }
        let mut exclusions = Exclusions::from_specs(excluded.iter().map(|(s, _)| s))?;
        if inputs.proxy {
            if !exclusions.names.is_empty() {
                tracing::warn!(
                    "--proxy disables local DNS: name exclusions match name targets only, not their addresses"
                );
            }
        } else {
            for name in exclusions.names.clone() {
                let ips = resolver.resolve(&name).await.map_err(|source| {
                    TargetError::ExcludeResolve {
                        name: name.to_string(),
                        source,
                    }
                })?;
                exclusions.add_ips(&ips);
            }
        }
        let set = Self::from_specs(targets, exclusions, inputs.max_targets)?;
        if inputs.proxy && set.exclusions.has_ip_rules() && !set.names.is_empty() {
            if !inputs.unchecked_proxy_names {
                return Err(TargetError::ProxyNameUnverifiable {
                    name: set.names[0].host.to_string(),
                    count: set.names.len(),
                });
            }
            for t in set.names.iter().take(LISTED_UNCHECKED_NAMES) {
                tracing::warn!(
                    "{}: not checked against IP exclusions (--unchecked-proxy-names)",
                    t.host
                );
            }
            let more = set.names.len().saturating_sub(LISTED_UNCHECKED_NAMES);
            if more > 0 {
                tracing::warn!(
                    "{more} more name targets not checked against IP exclusions (--unchecked-proxy-names)"
                );
            }
        }
        Ok(set)
    }

    /// [`TargetSet::build`] without I/O or DNS.
    pub fn from_specs(
        targets: Vec<(TargetSpec, SpecOrigin)>,
        exclusions: Exclusions,
        max_targets: u64,
    ) -> Result<Self, TargetError> {
        let given = !targets.is_empty();
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        let mut explicit: Vec<(IpAddr, Vec<ServerPath>)> = Vec::new();
        let mut explicit_at: HashMap<IpAddr, usize> = HashMap::new();
        let mut names: Vec<HostTarget> = Vec::new();
        let mut name_at: HashMap<HostName, usize> = HashMap::new();
        for (spec, _) in targets {
            let mut name_entry = |n: HostName| {
                *name_at.entry(n).or_insert_with_key(|n| {
                    names.push(HostTarget {
                        host: HostSpec::Name(n.clone()),
                        discover: false,
                        exports: Vec::new(),
                    });
                    names.len() - 1
                })
            };
            match spec {
                TargetSpec::Ip(ip) => push_span(&mut v4, &mut v6, ip, ip),
                TargetSpec::Net(net) => {
                    push_net(&mut v4, &mut v6, net, host_bounds(net));
                }
                TargetSpec::Range(a, b) => push_span(&mut v4, &mut v6, a, b),
                TargetSpec::Name(n) => {
                    let i = name_entry(n);
                    names[i].discover = true;
                }
                TargetSpec::Export {
                    host: HostSpec::Name(n),
                    export,
                } => {
                    let i = name_entry(n);
                    push_unique(&mut names[i].exports, export);
                }
                TargetSpec::Export {
                    host: HostSpec::Ip(ip),
                    export,
                } => {
                    let ip = ip.to_canonical();
                    let i = *explicit_at.entry(ip).or_insert_with(|| {
                        explicit.push((ip, Vec::new()));
                        explicit.len() - 1
                    });
                    push_unique(&mut explicit[i].1, export);
                }
            }
        }
        let mut v4 = ranges::subtract(&ranges::merge(v4), &exclusions.v4);
        let mut v6 = ranges::subtract(&ranges::merge(v6), &exclusions.v6);

        let (mut covered4, mut covered6) = (Vec::new(), Vec::new());
        let mut explicit_ips = Vec::with_capacity(explicit.len());
        for (ip, exports) in explicit {
            if exclusions.contains_ip(ip) {
                tracing::warn!("{ip} is excluded; its explicit exports are not scanned");
                continue;
            }
            let discover = match ip {
                IpAddr::V4(a) => ranges::contains(&v4, u32::from(a)),
                IpAddr::V6(a) => ranges::contains(&v6, u128::from(a)),
            };
            if discover {
                push_span(&mut covered4, &mut covered6, ip, ip);
            }
            explicit_ips.push(HostTarget {
                host: HostSpec::Ip(ip),
                discover,
                exports,
            });
        }
        v4 = ranges::subtract(&v4, &ranges::merge(covered4));
        v6 = ranges::subtract(&v6, &ranges::merge(covered6));

        names.retain(|t| match &t.host {
            HostSpec::Name(n) if exclusions.contains_name(n) => {
                if !t.exports.is_empty() {
                    tracing::warn!("{n} is excluded; its explicit exports are not scanned");
                }
                false
            }
            _ => true,
        });

        let total = ranges::count(&v4)
            .saturating_add(ranges::count(&v6))
            .saturating_add(explicit_ips.len() as u128)
            .saturating_add(names.len() as u128);
        let total = u64::try_from(total).unwrap_or(u64::MAX);
        if total > max_targets {
            return Err(TargetError::TooLarge {
                count: total,
                limit: max_targets,
            });
        }
        if given && total == 0 {
            return Err(TargetError::AllExcluded);
        }
        let explicit_index = explicit_ips
            .iter()
            .filter_map(|t| match t.host {
                HostSpec::Ip(ip) => Some(ip),
                HostSpec::Name(_) => None,
            })
            .collect();
        Ok(Self {
            v4,
            v6,
            explicit_ips,
            explicit_index,
            names,
            exclusions,
            total,
        })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    #[must_use]
    pub fn len(&self) -> u64 {
        self.total
    }

    /// Whether `ip` is a target in its own right: a range address or an explicit IP.
    #[must_use]
    pub fn covers(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.explicit_index.contains(&ip)
            || match ip {
                IpAddr::V4(a) => ranges::contains(&self.v4, u32::from(a)),
                IpAddr::V6(a) => ranges::contains(&self.v6, u128::from(a)),
            }
    }

    #[must_use]
    pub fn exclusions(&self) -> &Exclusions {
        &self.exclusions
    }

    /// Explicit IPs, then every range address in ascending order (IPv4, then IPv6), then names.
    pub fn iter(&self) -> impl Iterator<Item = HostTarget> + Send + '_ {
        let v4 = self.v4.iter().flat_map(|r| {
            Ipv4AddrRange::new(Ipv4Addr::from(*r.start()), Ipv4Addr::from(*r.end())).map(IpAddr::V4)
        });
        let v6 = self.v6.iter().flat_map(|r| {
            Ipv6AddrRange::new(Ipv6Addr::from(*r.start()), Ipv6Addr::from(*r.end())).map(IpAddr::V6)
        });
        self.explicit_ips
            .iter()
            .cloned()
            .chain(v4.chain(v6).map(|ip| HostTarget {
                host: HostSpec::Ip(ip),
                discover: true,
                exports: Vec::new(),
            }))
            .chain(self.names.iter().cloned())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("no addresses found")]
    NoAddresses,
    #[error("timed out after {0:?}")]
    Timeout(Duration),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[async_trait::async_trait]
pub trait Resolve: Send + Sync {
    /// The addresses of `name`, deduplicated, in resolver order; never empty on success.
    async fn resolve(&self, name: &HostName) -> Result<Vec<IpAddr>, ResolveError>;
}

pub struct SystemResolver {
    pub timeout: Duration,
}

#[async_trait::async_trait]
impl Resolve for SystemResolver {
    async fn resolve(&self, name: &HostName) -> Result<Vec<IpAddr>, ResolveError> {
        let found = tokio::time::timeout(self.timeout, tokio::net::lookup_host((name.as_str(), 0)))
            .await
            .map_err(|_| ResolveError::Timeout(self.timeout))??;
        let mut seen = HashSet::new();
        let ips: Vec<IpAddr> = found
            .map(|a| a.ip())
            .filter(|ip| seen.insert(*ip))
            .collect();
        if ips.is_empty() {
            return Err(ResolveError::NoAddresses);
        }
        Ok(ips)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub struct FakeResolver {
    answers: HashMap<String, Vec<IpAddr>>,
    calls: std::sync::atomic::AtomicUsize,
}

#[cfg(any(test, feature = "test-support"))]
impl FakeResolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with(mut self, name: &str, ips: &[IpAddr]) -> Self {
        self.answers.insert(name.to_ascii_lowercase(), ips.to_vec());
        self
    }

    #[must_use]
    pub fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[async_trait::async_trait]
impl Resolve for FakeResolver {
    async fn resolve(&self, name: &HostName) -> Result<Vec<IpAddr>, ResolveError> {
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match self.answers.get(name.as_str()) {
            Some(ips) if ips.is_empty() => Err(ResolveError::NoAddresses),
            Some(ips) => Ok(ips.clone()),
            None => Err(ResolveError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "unknown host",
            ))),
        }
    }
}

/// `label` names the host in `FileRef.host`, store rows and logs; `addr` is what `ConnectorFactory`
/// and `ConnectionManager::host()` get (an IP literal, or the name under a proxy).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NfsHost {
    pub label: Arc<str>,
    pub addr: Arc<str>,
    pub ip: Option<IpAddr>,
}

impl NfsHost {
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        let addr: Arc<str> = ip.to_string().into();
        Self {
            label: Arc::clone(&addr),
            addr,
            ip: Some(ip),
        }
    }

    /// Left to the proxy's remote DNS.
    #[must_use]
    pub fn proxied(name: &HostName) -> Self {
        let addr: Arc<str> = name.as_str().into();
        Self {
            label: Arc::clone(&addr),
            addr,
            ip: None,
        }
    }

    #[must_use]
    pub fn resolved(name: &HostName, ip: IpAddr) -> Self {
        Self {
            label: name.as_str().into(),
            addr: ip.to_string().into(),
            ip: Some(ip),
        }
    }
}

/// Under a proxy a name is kept for remote DNS; otherwise its first resolved address is used.
pub async fn resolve_host(
    spec: &str,
    resolver: &dyn Resolve,
    proxy: bool,
) -> Result<NfsHost, TargetError> {
    let raw = spec.trim();
    match parse_host(raw).map_err(|r| invalid(SpecOrigin::Cli, raw, r))? {
        HostSpec::Ip(ip) => Ok(NfsHost::from_ip(ip)),
        HostSpec::Name(name) if proxy => Ok(NfsHost::proxied(&name)),
        HostSpec::Name(name) => {
            let failed = |source| TargetError::Resolve {
                name: name.to_string(),
                source,
            };
            let ips = resolver.resolve(&name).await.map_err(failed)?;
            let ip = *ips
                .first()
                .ok_or_else(|| failed(ResolveError::NoAddresses))?;
            Ok(NfsHost::resolved(&name, ip))
        }
    }
}
