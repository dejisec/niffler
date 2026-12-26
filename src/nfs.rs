pub(crate) mod auth;
pub(crate) mod connector;
pub(crate) mod error;
#[cfg(any(test, feature = "test-support"))]
pub mod fake;
#[cfg(test)]
mod lab;
pub(crate) mod mount;
pub(crate) mod net;
pub(crate) mod ops;
pub mod options;
pub mod portmap;
pub(crate) mod probe;
pub(crate) mod rpc;
pub(crate) mod socks5;
pub mod types;
pub(crate) mod v3;
#[cfg(feature = "nfs4")]
pub(crate) mod v4;
pub(crate) mod xdr;

/// Concurrent NFSv4 directory listings per host; a v4 `read_dir` past this waits inside the
/// call, so the walker runs at most this many listing workers per v4 export.
pub(crate) const V4_LISTING_PERMITS_PER_HOST: usize = 4;

pub use auth::{AuthCreds, MAX_AUX_GIDS};
pub use connector::{
    ConnectorFactory, NfsConnector, Resolved, ServiceProbe, SourcePorts, backend_info,
};
pub use error::{NfsError, NfsResult, Rejection};
pub use net::Host;
pub use ops::{Closer, NfsOps};
pub use options::{
    ConnectOptions, NfsSetupError, NfsVersionPref, PortCaps, PrivilegedPort, ProxyConfig,
    ProxyHost, ProxyParseError,
};
pub use types::{
    CreateMode, DirCursor, DirEntry, DirLimits, DirListing, DirPage, FileName, FsStat, IoLimits,
    NfsAttrs, NfsExport, NfsFh, NfsFileType, NfsVersion, NodeKind, RawExport, ReadResult,
    RpcServices, SetAttrs, export_server_path,
};
