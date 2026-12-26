//! Scan and shell configuration: defaults < TOML file < explicit command-line flags.

pub mod defaults;
mod error;
pub mod limits;
mod load;
mod model;
mod template;
mod validate;

pub use error::{ConfigError, Problem};
pub use model::{
    AuthConfig, DiscoveryConfig, DisplayMode, HealthConfig, ListSource, NfsConfig, NifflerConfig,
    OperatingMode, OutputConfig, RulesConfig, ScannerConfig, ScopeConfig, ScopeKind, ShellSettings,
    WalkerConfig,
};

pub use crate::nfs::options::{NfsVersionPref, PrivilegedPort, ProxyConfig};
