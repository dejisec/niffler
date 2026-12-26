use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::types::{DirLimits, NfsVersion};
use crate::config::{defaults, limits};

/// Source-port policy for NFS connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum PrivilegedPort {
    /// As root or with CAP_NET_BIND_SERVICE; not with --proxy
    #[default]
    Auto,
    /// Stop if no such port can be used; not with --proxy
    Always,
    /// Use ordinary ports; most Linux exports refuse them
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortCaps {
    pub root: bool,
    pub linux: bool,
    pub reserved_bindable: bool,
}

impl PrivilegedPort {
    /// Whether connections bind a reserved source port. `caps` is only called for
    /// `Auto` or `Always` without a proxy.
    pub fn resolve(
        self,
        proxied: bool,
        caps: impl FnOnce() -> PortCaps,
    ) -> Result<bool, NfsSetupError> {
        match (self, proxied) {
            (Self::Never, _) | (Self::Auto, true) => Ok(false),
            (Self::Always, true) => Err(NfsSetupError::PrivilegedPortWithProxy),
            (Self::Auto, false) => {
                let c = caps();
                Ok((c.root || c.linux) && c.reserved_bindable)
            }
            (Self::Always, false) => {
                if caps().reserved_bindable {
                    Ok(true)
                } else {
                    Err(NfsSetupError::PrivilegedPortUnavailable)
                }
            }
        }
    }
}

/// Which NFS protocol version to use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum NfsVersionPref {
    /// NFSv3 where the server offers it, otherwise NFSv4
    #[default]
    #[value(name = "auto")]
    Auto,
    /// Never NFSv4
    #[value(name = "3")]
    V3,
    /// Only NFSv4, except to fetch the export list
    #[value(name = "4")]
    V4,
}

impl NfsVersionPref {
    #[must_use]
    pub const fn forced(self) -> Option<NfsVersion> {
        match self {
            Self::Auto => None,
            Self::V3 => Some(NfsVersion::V3),
            Self::V4 => Some(NfsVersion::V4),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::V3 => "3",
            Self::V4 => "4",
        }
    }
}

impl fmt::Display for NfsVersionPref {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for NfsVersionPref {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for NfsVersionPref {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = NfsVersionPref;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("\"auto\", \"3\" or \"4\"")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v.to_ascii_lowercase().as_str() {
                    "auto" => Ok(NfsVersionPref::Auto),
                    "3" | "v3" => Ok(NfsVersionPref::V3),
                    "4" | "v4" => Ok(NfsVersionPref::V4),
                    _ => Err(E::invalid_value(serde::de::Unexpected::Str(v), &self)),
                }
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                match v {
                    3 => Ok(NfsVersionPref::V3),
                    4 => Ok(NfsVersionPref::V4),
                    _ => Err(E::invalid_value(serde::de::Unexpected::Signed(v), &self)),
                }
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                match v {
                    3 => Ok(NfsVersionPref::V3),
                    4 => Ok(NfsVersionPref::V4),
                    _ => Err(E::invalid_value(serde::de::Unexpected::Unsigned(v), &self)),
                }
            }
        }
        d.deserialize_any(Visitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHost {
    Ip(IpAddr),
    Name(String),
}

/// A SOCKS5 proxy: `socks5://HOST:PORT` resolves target names locally; `socks5h://HOST:PORT`
/// and a bare `HOST:PORT` send them to the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub host: ProxyHost,
    pub port: u16,
    pub remote_dns: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyParseError {
    #[error("unsupported proxy scheme '{0}' (use socks5:// or socks5h://)")]
    UnsupportedScheme(String),
    #[error("proxy credentials are not supported")]
    Credentials,
    #[error("unexpected path or trailing characters in proxy {0:?} (expected HOST:PORT)")]
    Trailing(String),
    #[error("proxy {0:?} has no port (expected HOST:PORT)")]
    MissingPort(String),
    #[error("proxy {0:?} has an invalid host")]
    InvalidHost(String),
    #[error("invalid proxy port {0:?} (expected 1-65535)")]
    InvalidPort(String),
}

impl FromStr for ProxyConfig {
    type Err = ProxyParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (remote_dns, authority) = match s.split_once("://") {
            Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
                "socks5" => (false, rest),
                "socks5h" => (true, rest),
                _ => return Err(ProxyParseError::UnsupportedScheme(scheme.to_owned())),
            },
            None => (true, s),
        };
        if authority.contains('@') {
            return Err(ProxyParseError::Credentials);
        }
        if authority.contains(['/', '?', '#']) {
            return Err(ProxyParseError::Trailing(s.to_owned()));
        }
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (ip, after) = bracketed
                .split_once(']')
                .ok_or_else(|| ProxyParseError::InvalidHost(s.to_owned()))?;
            let ip: std::net::Ipv6Addr = ip
                .parse()
                .map_err(|_| ProxyParseError::InvalidHost(s.to_owned()))?;
            let port = match after.strip_prefix(':') {
                Some(p) => p,
                None if after.is_empty() => return Err(ProxyParseError::MissingPort(s.to_owned())),
                None => return Err(ProxyParseError::Trailing(s.to_owned())),
            };
            (ProxyHost::Ip(IpAddr::V6(ip)), port)
        } else {
            let (host, port) = authority
                .rsplit_once(':')
                .ok_or_else(|| ProxyParseError::MissingPort(s.to_owned()))?;
            let valid_name = !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'));
            if !valid_name {
                return Err(ProxyParseError::InvalidHost(s.to_owned()));
            }
            let host = host
                .parse::<IpAddr>()
                .map_or_else(|_| ProxyHost::Name(host.to_owned()), ProxyHost::Ip);
            (host, port)
        };
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| ProxyParseError::InvalidPort(port.to_owned()))?;
        Ok(Self {
            host,
            port,
            remote_dns,
        })
    }
}

impl fmt::Display for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.remote_dns { "socks5h" } else { "socks5" };
        match &self.host {
            ProxyHost::Ip(IpAddr::V6(ip)) => write!(f, "{scheme}://[{ip}]:{}", self.port),
            ProxyHost::Ip(ip) => write!(f, "{scheme}://{ip}:{}", self.port),
            ProxyHost::Name(name) => write!(f, "{scheme}://{name}:{}", self.port),
        }
    }
}

impl Serialize for ProxyConfig {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ProxyConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <std::borrow::Cow<'de, str>>::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConnectOptions {
    pub privileged_port: PrivilegedPort,
    pub proxy: Option<ProxyConfig>,
    pub connect_timeout: Duration,
    pub rpc_timeout: Duration,
    /// One whole directory listing, every page.
    pub dir_timeout: Duration,
    pub max_dir_entries: usize,
    /// The largest RPC reply record accepted.
    pub max_reply_bytes: u32,
    /// The AUTH_SYS machine name.
    pub client_name: String,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            privileged_port: PrivilegedPort::default(),
            proxy: None,
            connect_timeout: Duration::from_secs(defaults::CONNECT_TIMEOUT_SECS),
            rpc_timeout: Duration::from_secs(defaults::RPC_TIMEOUT_SECS),
            dir_timeout: Duration::from_secs(defaults::DIR_TIMEOUT_SECS),
            max_dir_entries: defaults::MAX_DIR_ENTRIES,
            max_reply_bytes: defaults::MAX_REPLY_BYTES,
            client_name: defaults::CLIENT_NAME.to_owned(),
        }
    }
}

/// 1-64 characters of `[A-Za-z0-9._-]`, so the name is a plain token on the wire and in logs.
#[must_use]
pub fn valid_client_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl ConnectOptions {
    /// Fails on a value outside `config::limits` or a malformed `client_name`.
    pub(crate) fn check_values(&self) -> Result<(), NfsSetupError> {
        let ranges = [
            (
                "nfs.connect_timeout_secs",
                self.connect_timeout.as_secs(),
                limits::CONNECT_TIMEOUT_SECS,
            ),
            (
                "nfs.rpc_timeout_secs",
                self.rpc_timeout.as_secs(),
                limits::RPC_TIMEOUT_SECS,
            ),
            (
                "nfs.dir_timeout_secs",
                self.dir_timeout.as_secs(),
                limits::DIR_TIMEOUT_SECS,
            ),
            (
                "nfs.max_dir_entries",
                u64::try_from(self.max_dir_entries).unwrap_or(u64::MAX),
                limits::MAX_DIR_ENTRIES,
            ),
            (
                "nfs.max_reply_bytes",
                u64::from(self.max_reply_bytes),
                limits::MAX_REPLY_BYTES,
            ),
        ];
        for (key, value, range) in ranges {
            if !range.contains(&value) {
                return Err(NfsSetupError::OutOfRange {
                    key,
                    value,
                    range: format!("{}..={}", range.start(), range.end()),
                });
            }
        }
        if !valid_client_name(&self.client_name) {
            return Err(NfsSetupError::InvalidClientName);
        }
        Ok(())
    }

    /// At least one entry, so a listing always makes progress.
    #[must_use]
    pub fn dir_limits(&self) -> DirLimits {
        DirLimits {
            max_entries: self.max_dir_entries.max(1),
            timeout: self.dir_timeout,
        }
    }

    /// The longest one operation can legitimately take: a v4 setattr spans up to ten RPCs,
    /// after a credential change queued ahead of it.
    #[must_use]
    pub fn max_op_time(&self) -> Duration {
        self.rpc_timeout * 11 + SLACK
    }

    /// A v4 listing may wait `dir_timeout` for a listing permit and then run for another.
    #[must_use]
    pub fn max_list_time(&self) -> Duration {
        self.dir_timeout * 2 + SLACK
    }

    /// v3: connects to portmap, MOUNT and NFS, one more after a refusal, and six RPCs (two
    /// GETPORTs, MNT, UMNT, GETATTR, FSINFO). v4: the relay's upstream connect, then the minor
    /// ladder under one connect plus six RPCs, which leaves two connects of slack.
    #[must_use]
    pub fn max_connect_time(&self) -> Duration {
        self.connect_timeout * 4 + self.rpc_timeout * 6 + SLACK
    }
}

const SLACK: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum NfsSetupError {
    #[error(
        "privileged_port = \"always\" but this process cannot bind a source port below 1024; run as root (on Linux: or grant CAP_NET_BIND_SERVICE), or use --privileged-port auto|never"
    )]
    PrivilegedPortUnavailable,
    #[error("privileged_port = \"always\" cannot be combined with a proxy")]
    PrivilegedPortWithProxy,
    #[error("cannot resolve proxy {spec}")]
    ProxyResolve {
        spec: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{key} must be within {range}, got {value}")]
    OutOfRange {
        key: &'static str,
        value: u64,
        range: String,
    },
    #[error("client_name must be 1-64 characters of [A-Za-z0-9._-]")]
    InvalidClientName,
    #[error("this connector factory has fixed connectors and cannot change its options")]
    NotRebuildable,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_ports_are_used_only_when_wanted_and_possible() {
        use PrivilegedPort::{Always, Auto, Never};
        // (policy, proxied, root, linux, bindable, want)
        for (policy, proxied, root, linux, bindable, want) in [
            (Auto, false, true, false, true, Ok(true)),
            (Auto, false, false, true, true, Ok(true)),
            (Auto, false, false, false, true, Ok(false)),
            (Auto, false, true, true, false, Ok(false)),
            (Always, false, false, false, true, Ok(true)),
            (Always, false, true, true, false, Err("cannot bind")),
        ] {
            let caps = || PortCaps {
                root,
                linux,
                reserved_bindable: bindable,
            };
            let row = format!("{policy:?} {root} {linux} {bindable}");
            match (policy.resolve(proxied, caps), want) {
                (Ok(got), Ok(want)) => assert_eq!(got, want, "{row}"),
                (Err(NfsSetupError::PrivilegedPortUnavailable), Err(_)) => {}
                (got, want) => panic!("{row}: {got:?}, want {want:?}"),
            }
        }
        let unasked = || -> PortCaps { panic!("probed for a port it will not use") };
        for (policy, proxied) in [(Never, false), (Never, true), (Auto, true)] {
            assert!(!policy.resolve(proxied, unasked).unwrap(), "{policy:?}");
        }
        assert!(matches!(
            Always.resolve(true, unasked),
            Err(NfsSetupError::PrivilegedPortWithProxy)
        ));
    }

    #[test]
    fn a_proxy_address_says_who_resolves_names() {
        let name = || ProxyHost::Name("proxy.lab".into());
        let v6 = || ProxyHost::Ip("::1".parse().unwrap());
        for (spec, host, port, remote_dns, shown) in [
            ("socks5://proxy.lab:1080", name(), 1080, false, None),
            ("socks5h://proxy.lab:65535", name(), 65535, true, None),
            (
                "SOCKS5://proxy.lab:1",
                name(),
                1,
                false,
                Some("socks5://proxy.lab:1"),
            ),
            (
                "proxy.lab:1080",
                name(),
                1080,
                true,
                Some("socks5h://proxy.lab:1080"),
            ),
            ("socks5://[::1]:1080", v6(), 1080, false, None),
            ("[::1]:9", v6(), 9, true, Some("socks5h://[::1]:9")),
            (
                "socks5://127.0.0.1:9",
                ProxyHost::Ip([127, 0, 0, 1].into()),
                9,
                false,
                None,
            ),
        ] {
            let got: ProxyConfig = spec.parse().unwrap_or_else(|e| panic!("{spec}: {e}"));
            assert_eq!(got.to_string(), shown.unwrap_or(spec));
            assert_eq!(
                got,
                ProxyConfig {
                    host,
                    port,
                    remote_dns
                },
                "{spec}"
            );
        }
    }

    #[test]
    fn a_malformed_proxy_address_is_refused() {
        use ProxyParseError as E;
        type Whole = fn(String) -> E;
        let whole: [(&str, Whole); 9] = [
            ("proxy.lab", E::MissingPort),
            ("[::1]", E::MissingPort),
            ("socks5://h:1/x", E::Trailing),
            ("[::1]x:1", E::Trailing),
            (":1080", E::InvalidHost),
            ("::1:1080", E::InvalidHost),
            ("[::1:1080", E::InvalidHost),
            ("[h]:1080", E::InvalidHost),
            ("h\x1b:1080", E::InvalidHost),
        ];
        let mut rows: Vec<(&str, E)> = whole.map(|(s, e)| (s, e(s.to_owned()))).into();
        rows.extend([
            ("http://h:1", E::UnsupportedScheme("http".into())),
            ("socks5://u:p@h:1", E::Credentials),
            ("u@h:1", E::Credentials),
            ("h:0", E::InvalidPort("0".into())),
            ("h:65536", E::InvalidPort("65536".into())),
            ("h:", E::InvalidPort(String::new())),
        ]);
        for (spec, want) in rows {
            assert_eq!(spec.parse::<ProxyConfig>(), Err(want), "{spec}");
        }
    }
}
