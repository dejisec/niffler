use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::HeaderValue;
use axum::http::header::ACCEPT_ENCODING;
use axum::middleware;
use axum::response::Response;
use axum::routing::{get, post};
use axum::serve::Listener;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tower_http::classify::ServerErrorsFailureClass;
use tower_http::compression::CompressionLayer;
use tower_http::compression::predicate::{DefaultPredicate, NotForContentType, Predicate};
use tower_http::trace::TraceLayer;
use tracing::Span;

use super::assets::serve_static;
use super::export::{self, EXPORT_PERMITS};
use super::handlers;
use super::security::{self, SecurityConfig, Token};
use crate::store::{Store, StoreError};

const MAX_BODY_BYTES: usize = 256 * 1024;
/// How long open requests may take to finish after a stop.
const DRAIN_LIMIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub db: PathBuf,
    pub bind: IpAddr,
    pub port: u16,
    /// Required for a non-loopback `bind`.
    pub allow_remote: bool,
    /// Host names accepted besides IP literals and `localhost`.
    pub allowed_hosts: Vec<String>,
    pub auth: AuthMode,
    pub read_only: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub enum AuthMode {
    /// A fresh random token per start.
    Random,
    /// `--token` / `NIFFLER_TOKEN`; checked by [`ServeOptions::validate`].
    Token(String),
    /// `--no-auth`, loopback only.
    Disabled,
}

impl fmt::Debug for AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random => f.write_str("Random"),
            Self::Token(_) => f.write_str("Token(<redacted>)"),
            Self::Disabled => f.write_str("Disabled"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WebError {
    #[error("{0}")]
    Config(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(
        "cannot listen on {0}: another program is using the port; choose one with --port, or use \
         --port 0 for a free one"
    )]
    PortTaken(SocketAddr),
    #[error("cannot listen on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot generate access token: {0}")]
    Token(#[source] std::io::Error),
    #[error("server error: {0}")]
    Io(#[from] std::io::Error),
}

impl WebError {
    /// A refused option or database the user pointed at (exit 2).
    #[must_use]
    pub fn is_usage(&self) -> bool {
        match self {
            Self::Config(_) => true,
            Self::Store(e) => e.is_usage(),
            Self::PortTaken(_) | Self::Bind { .. } | Self::Token(_) | Self::Io(_) => false,
        }
    }
}

fn is_loopback(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

fn token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-')
}

fn check_allowed_host(h: &str) -> Result<(), WebError> {
    let bad = |why: &str| Err(WebError::Config(format!("--allow-host {h}: {why}")));
    if h.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok()
    {
        return bad("IP addresses are always allowed; list only host names");
    }
    if h.contains("://") || h.contains('/') || h.contains(':') {
        return bad("give a bare host name, without a scheme or port (ports are never checked)");
    }
    let valid = (1..=253).contains(&h.len())
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !h.trim_end_matches('.').is_empty();
    if valid {
        Ok(())
    } else {
        bad("a host name is 1-253 characters from A-Z a-z 0-9 . _ -")
    }
}

impl ServeOptions {
    pub fn validate(&self) -> Result<(), WebError> {
        let loopback = is_loopback(self.bind);
        if self.auth == AuthMode::Disabled && (self.allow_remote || !loopback) {
            return Err(WebError::Config(
                "--no-auth cannot be combined with --allow-remote or a --bind address that is not \
                 loopback: without a token anyone who reaches the port could read the results"
                    .to_owned(),
            ));
        }
        if !loopback && !self.allow_remote {
            return Err(WebError::Config(format!(
                "refusing to expose harvested secrets on {}; pass --allow-remote \
                 (and prefer an SSH tunnel)",
                self.bind
            )));
        }
        if let AuthMode::Token(t) = &self.auth
            && (!(32..=256).contains(&t.len()) || !t.bytes().all(token_char))
        {
            return Err(WebError::Config(
                "the access token (--token or NIFFLER_TOKEN) must be 32-256 characters from \
                 A-Z a-z 0-9 . _ ~ -; leave it out for a random one"
                    .to_owned(),
            ));
        }
        self.allowed_hosts
            .iter()
            .try_for_each(|h| check_allowed_host(h))
    }
}

pub(crate) struct AppState {
    pub store: Store,
    pub security: SecurityConfig,
    /// With `--read-only`, or when the file could not be opened for writing.
    pub read_only: bool,
    pub exports: Arc<Semaphore>,
    /// Cancelled by [`BoundServer::run`] when its token fires; ends every export body.
    pub shutdown: CancellationToken,
}

impl AppState {
    pub(crate) fn new(store: Store, security: SecurityConfig) -> Self {
        Self {
            read_only: !store.is_writable(),
            store,
            security,
            exports: Arc::new(Semaphore::new(EXPORT_PERMITS)),
            shutdown: CancellationToken::new(),
        }
    }
}

/// A listening server; print [`url`](Self::url) and [`warnings`](Self::warnings), then
/// [`run`](Self::run) it.
pub struct BoundServer {
    listener: TcpListener,
    router: Router,
    state: Arc<AppState>,
    local_addr: SocketAddr,
    url: String,
    warnings: Vec<String>,
    drain: Duration,
}

impl BoundServer {
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Serves until `shutdown` is cancelled, then drains open requests for up to 5 seconds and
    /// closes the connections still open. Running exports end with an error at once instead of
    /// being waited for. The store closes after the last request.
    pub async fn run(self, shutdown: CancellationToken) -> Result<(), WebError> {
        let Self {
            mut listener,
            router,
            state,
            drain,
            ..
        } = self;
        let store = state.store.clone();
        let stop = state.shutdown.clone();
        drop(state);
        let service = TowerToHyperService::new(router);
        let mut conns = JoinSet::new();
        loop {
            let (io, _) = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                // The trait method, which outlives accept errors.
                conn = Listener::accept(&mut listener) => conn,
            };
            while conns.try_join_next().is_some() {}
            conns.spawn(serve_connection(io, service.clone(), stop.clone()));
        }
        stop.cancel();
        drop((listener, service));
        let drained = async { while conns.join_next().await.is_some() {} };
        if tokio::time::timeout(drain, drained).await.is_err() {
            tracing::warn!("closing {} connection(s) still open", conns.len());
            conns.shutdown().await;
        }
        // Every connection task is joined, so this is the last handle and removes the side files.
        store.close().await;
        Ok(())
    }
}

async fn serve_connection(
    io: TcpStream,
    service: TowerToHyperService<Router>,
    stop: CancellationToken,
) {
    let builder = auto::Builder::new(TokioExecutor::new());
    let mut conn = std::pin::pin!(builder.serve_connection(TokioIo::new(io), service));
    let end = tokio::select! {
        end = conn.as_mut() => end,
        () = stop.cancelled() => {
            conn.as_mut().graceful_shutdown();
            conn.await
        }
    };
    if let Err(e) = end {
        tracing::trace!("connection ended: {e:#}");
    }
}

/// Opens the store without creating a file or running DDL.
pub async fn bind(opts: ServeOptions) -> Result<BoundServer, WebError> {
    opts.validate()?;
    let store = if opts.read_only {
        Store::open_ro(&opts.db).await?
    } else {
        Store::open_existing(&opts.db).await?
    };
    let front = match Front::new(&opts).await {
        Ok(front) => front,
        Err(e) => {
            // Dropping it could leave its side files.
            store.close().await;
            return Err(e);
        }
    };
    let mut warnings = front.warnings;
    if !opts.read_only && !store.is_writable() {
        warnings.push(format!(
            "{} is not writable: stars, review marks, severity overrides and notes cannot be \
             changed; make it writable and restart to edit",
            opts.db.display()
        ));
    }
    let state = Arc::new(AppState::new(store, front.security));
    let router = build_router(Arc::clone(&state));
    Ok(BoundServer {
        listener: front.listener,
        router,
        state,
        local_addr: front.local_addr,
        url: front.url,
        warnings,
        drain: DRAIN_LIMIT,
    })
}

/// The part of a server that needs no store.
struct Front {
    listener: TcpListener,
    local_addr: SocketAddr,
    url: String,
    warnings: Vec<String>,
    security: SecurityConfig,
}

impl Front {
    async fn new(opts: &ServeOptions) -> Result<Self, WebError> {
        let addr = SocketAddr::new(opts.bind, opts.port);
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| match source.kind() {
                std::io::ErrorKind::AddrInUse => WebError::PortTaken(addr),
                _ => WebError::Bind { addr, source },
            })?;
        let local_addr = listener.local_addr()?;
        let token = match &opts.auth {
            AuthMode::Random => Some(Token::generate().map_err(WebError::Token)?),
            AuthMode::Token(s) => Some(Token::from_validated(s.clone())),
            AuthMode::Disabled => None,
        };
        Ok(Self {
            listener,
            local_addr,
            url: startup_url(local_addr, token.as_ref().map(Token::as_str)),
            warnings: warnings(local_addr, token.is_some(), opts.read_only),
            security: SecurityConfig::new(token, &opts.allowed_hosts).map_err(WebError::Token)?,
        })
    }
}

/// An unspecified bind is browsed through loopback.
fn browse_addr(local: SocketAddr) -> SocketAddr {
    let ip = match local.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, local.port())
}

fn startup_url(local: SocketAddr, token: Option<&str>) -> String {
    let addr = browse_addr(local);
    match token {
        Some(t) => format!("http://{addr}/?token={t}"),
        None => format!("http://{addr}/"),
    }
}

/// Never contains the token, so the caller may log them.
fn warnings(local: SocketAddr, auth: bool, read_only: bool) -> Vec<String> {
    let port = local.port();
    let query = if auth { "?token=…" } else { "" };
    let mut w = Vec::new();
    if local.ip().is_unspecified() {
        w.push(format!(
            "listening on all interfaces ({local}); reachable at \
             http://<interface-ip>:{port}/{query}"
        ));
    }
    if !is_loopback(local.ip()) {
        w.push(format!(
            "traffic is unencrypted HTTP; prefer an SSH tunnel: ssh -L 8080:{} <host>, \
             then open http://localhost:8080/{query}",
            browse_addr(local)
        ));
    }
    if !auth {
        w.push("authentication disabled; Host and CSRF checks still apply".to_owned());
    }
    if read_only {
        w.push(
            "read-only: stars, review marks, severity overrides and notes cannot be changed"
                .to_owned(),
        );
    }
    w
}

/// The compression layer answers 406 to a request that refuses an uncompressed reply, but only
/// after the handler has made its change, so that refusal is left out.
async fn accept_uncompressed(mut req: Request) -> Request {
    let headers = req.headers_mut();
    let sent = headers.get_all(ACCEPT_ENCODING).iter();
    let accepted: Vec<&str> = sent
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter(|coding| !refuses_identity(coding))
        .chain(["identity;q=0.001"])
        .collect();
    if let Ok(value) = HeaderValue::from_str(&accepted.join(",")) {
        headers.insert(ACCEPT_ENCODING, value);
    }
    req
}

fn refuses_identity(coding: &str) -> bool {
    coding.split_once(';').is_some_and(|(name, weight)| {
        let weight = weight.trim().trim_start_matches(['q', 'Q', '=']);
        name.trim().eq_ignore_ascii_case("identity") && weight.parse() == Ok(0.0_f32)
    })
}

/// The last `.layer` is outermost: headers cover every response, including the guard's.
pub(crate) fn build_router(state: Arc<AppState>) -> Router {
    let mut routes = Router::new()
        .route("/", get(handlers::root_redirect))
        .route("/dashboard", get(handlers::dashboard))
        .route("/findings", get(handlers::findings))
        .route("/hosts", get(handlers::hosts))
        .route("/scans", get(handlers::scans))
        .route("/api/findings", get(handlers::api_findings))
        .route("/api/findings/{id}", get(handlers::api_finding_detail))
        .route("/api/host-exports", get(handlers::api_host_exports))
        .route("/api/export/{format}", get(export::download));
    if !state.read_only {
        routes = routes
            .route("/api/findings/bulk", post(handlers::api_findings_bulk))
            .route("/api/findings/{id}/star", post(handlers::api_finding_star))
            .route(
                "/api/findings/{id}/review",
                post(handlers::api_finding_review),
            )
            .route("/api/findings/{id}/note", post(handlers::api_finding_note));
    }
    routes
        .route("/static/{*path}", get(serve_static))
        .fallback(handlers::not_found)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(state.clone(), security::guard))
        .layer(CompressionLayer::new().compress_when(
            DefaultPredicate::new().and(NotForContentType::const_new("font/")),
        ))
        .layer(middleware::map_request(accept_uncompressed))
        .layer(middleware::from_fn(security::security_headers))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|r: &Request| {
                    tracing::debug_span!("http", method = %r.method(), path = %r.uri().path())
                })
                .on_request(())
                .on_response(|r: &Response, latency: Duration, _: &Span| {
                    tracing::debug!(status = r.status().as_u16(), ?latency, "response");
                })
                .on_failure(
                    |class: ServerErrorsFailureClass, latency: Duration, _: &Span| match class {
                        ServerErrorsFailureClass::StatusCode(_) => {
                            tracing::debug!(%class, ?latency, "request failed");
                        }
                        ServerErrorsFailureClass::Error(_) => {
                            tracing::warn!(%class, ?latency, "response failed");
                        }
                    },
                ),
        )
        .with_state(state)
}

#[cfg(test)]
mod tests;
