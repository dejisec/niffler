//! The request guard (Host allowlist, token auth, CSRF defence) and the security headers every
//! response carries.

use std::fmt::Write as _;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use askama::Template;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};

use super::assets::urls;
use super::error::AppError;
use super::server::AppState;
use super::templates::{LandingPage, UnauthorizedPage};
use crate::core::display::escape;

pub(crate) const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; \
    frame-ancestors 'none'; base-uri 'none'";

/// The only paths a landing page refreshes to; anything else lands on `/`.
const PAGE_ROUTES: [&str; 5] = ["/", "/dashboard", "/findings", "/hosts", "/scans"];
const MAX_HOST_ECHO: usize = 253;
const SESSION_HINT: &str =
    "Session expired or missing token: open the URL printed by `niffler serve`";

/// The access token: 32 random bytes as 64 lowercase hex characters, or a validated `--token`.
pub(crate) struct Token(Box<str>);

impl Token {
    pub(crate) fn generate() -> io::Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(io::Error::other)?;
        Ok(Self(hex(&bytes).into()))
    }

    pub(crate) fn from_validated(s: String) -> Self {
        Self(s.into_boxed_str())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    fn matches(&self, candidate: &str) -> bool {
        ct_eq(self.0.as_bytes(), candidate.as_bytes())
    }
}

pub(crate) struct SecurityConfig {
    token: Option<Token>,
    /// Cookies are scoped by host, not port, so two servers reached through `localhost` need
    /// distinct names.
    cookie_name: String,
    allowed_hosts: Vec<String>,
}

impl SecurityConfig {
    pub(crate) fn new(token: Option<Token>, allowed_hosts: &[String]) -> io::Result<Self> {
        let mut id = [0u8; 6];
        getrandom::fill(&mut id).map_err(io::Error::other)?;
        Ok(Self {
            token,
            cookie_name: format!("niffler_{}", hex(&id)),
            allowed_hosts: allowed_hosts.iter().map(|h| normalize_name(h)).collect(),
        })
    }

    /// Only the name is checked: a DNS-rebinding attacker controls the name, while tunnels and
    /// port forwards legitimately change the port.
    pub(crate) fn host_allowed(&self, host_header: &str) -> bool {
        let Some((name, _)) = split_host_port(host_header) else {
            return false;
        };
        let name = normalize_name(name);
        if let Some(inner) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
            return inner.parse::<Ipv6Addr>().is_ok();
        }
        name.parse::<Ipv4Addr>().is_ok()
            || name == "localhost"
            || self.allowed_hosts.contains(&name)
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn normalize_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    match lower.strip_suffix('.') {
        Some(stripped) => stripped.to_owned(),
        None => lower,
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `[::1]:8080` → (`[::1]`, 8080), `localhost` → (`localhost`, none); anything that is not a
/// single name with an optional numeric port is `None`.
fn split_host_port(h: &str) -> Option<(&str, Option<u16>)> {
    let (name, rest) = if h.starts_with('[') {
        let end = h.find(']')?;
        h.split_at(end + 1)
    } else {
        h.find(':').map_or((h, ""), |i| h.split_at(i))
    };
    if name.is_empty() {
        return None;
    }
    let port = match rest.strip_prefix(':') {
        None if rest.is_empty() => None,
        None => return None,
        Some("") => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => Some(p.parse().ok()?),
        Some(_) => return None,
    };
    Some((name, port))
}

fn cookie_values<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(move |pair| {
            let (k, v) = pair.trim().split_once('=')?;
            (k.trim() == name).then_some(v.trim())
        })
}

/// The refresh target never reflects the request path: browsers normalize `/\evil.example/` to
/// `//evil.example/`.
fn landing_target(path: &str, pairs: &[(String, String)]) -> String {
    let path = if PAGE_ROUTES.contains(&path) {
        path
    } else {
        "/"
    };
    let rest: Vec<&(String, String)> = pairs.iter().filter(|(k, _)| k != "token").collect();
    match serde_urlencoded::to_string(&rest) {
        Ok(qs) if !qs.is_empty() => format!("{path}?{qs}"),
        _ => path.to_owned(),
    }
}

enum Auth {
    Landing(String),
    Bearer,
    Cookie,
    Denied,
}

fn authenticate(sec: &SecurityConfig, token: &Token, req: &Request) -> Auth {
    let pairs: Vec<(String, String)> = req
        .uri()
        .query()
        .and_then(|q| serde_urlencoded::from_str(q).ok())
        .unwrap_or_default();
    let mut given = pairs.iter().filter(|(k, _)| k == "token").peekable();
    if given.peek().is_some() {
        let read = matches!(*req.method(), Method::GET | Method::HEAD);
        return if read && given.all(|(_, v)| token.matches(v)) {
            Auth::Landing(landing_target(req.uri().path(), &pairs))
        } else {
            Auth::Denied
        };
    }
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"));
    if let Some((_, candidate)) = bearer {
        return if token.matches(candidate.trim()) {
            Auth::Bearer
        } else {
            Auth::Denied
        };
    }
    if cookie_values(req.headers(), &sec.cookie_name).any(|v| token.matches(v)) {
        Auth::Cookie
    } else {
        Auth::Denied
    }
}

fn is_htmx(headers: &HeaderMap) -> bool {
    headers
        .get("hx-request")
        .is_some_and(|v| v.as_bytes() == b"true")
}

/// A cross-site form cannot set `HX-Request`, and a cross-site fetch with it needs a preflight
/// that is never granted. Origin is compared with Host, so tunnels (both `localhost:9999`) pass.
fn csrf_check(req: &Request, host: &str) -> Result<(), &'static str> {
    let h = req.headers();
    if !is_htmx(h) {
        return Err("missing HX-Request");
    }
    if let Some(site) = h.get("sec-fetch-site")
        && !matches!(site.as_bytes(), b"same-origin" | b"none")
    {
        return Err("Sec-Fetch-Site is not same-origin");
    }
    if let Some(origin) = h.get(header::ORIGIN) {
        let same = origin
            .to_str()
            .ok()
            .and_then(|o| o.strip_prefix("http://"))
            .is_some_and(|authority| authority.eq_ignore_ascii_case(host));
        if !same {
            return Err("Origin does not match Host");
        }
    }
    Ok(())
}

fn plain(status: StatusCode, body: impl Into<String>) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body.into(),
    )
        .into_response()
}

fn page(status: StatusCode, t: &impl Template) -> Response {
    match t.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(e) => AppError::Render(e).into_response(),
    }
}

/// `None` when there is no Host (nor URI authority) or more than one Host header.
fn host_of(req: &Request) -> Option<String> {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    match (hosts.next(), hosts.next()) {
        (Some(h), None) => Some(String::from_utf8_lossy(h.as_bytes()).into_owned()),
        (None, _) => req.uri().authority().map(|a| a.as_str().to_owned()),
        (Some(_), Some(_)) => None,
    }
}

fn misdirected(host: &str) -> Response {
    let name = split_host_port(host).map_or(host, |(n, _)| n);
    let name: String = escape(name).chars().take(MAX_HOST_ECHO).collect();
    plain(
        StatusCode::MISDIRECTED_REQUEST,
        format!(
            "Host name '{name}' is not allowed: use an IP address or localhost, \
             or restart with --allow-host {name}"
        ),
    )
}

fn landing(sec: &SecurityConfig, token: &Token, target: String) -> Response {
    let mut resp = page(
        StatusCode::OK,
        &LandingPage {
            css: &urls().css,
            theme_js: &urls().theme_js,
            target,
        },
    );
    let cookie = format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict",
        sec.cookie_name,
        token.as_str()
    );
    if resp.status() == StatusCode::OK
        && let Ok(v) = HeaderValue::from_str(&cookie)
    {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

fn unauthorized(req: &Request) -> Response {
    let mut resp = if is_htmx(req.headers()) {
        plain(StatusCode::UNAUTHORIZED, SESSION_HINT)
    } else {
        page(
            StatusCode::UNAUTHORIZED,
            &UnauthorizedPage {
                css: &urls().css,
                theme_js: &urls().theme_js,
            },
        )
    };
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

/// Host, then auth (static assets are public), then CSRF for anything but a read.
pub(crate) async fn guard(State(app): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let sec = &app.security;
    let Some(host) = host_of(&req) else {
        return plain(StatusCode::BAD_REQUEST, "missing or repeated Host header");
    };
    if !sec.host_allowed(&host) {
        tracing::debug!("request for a host name that is not allowed");
        return misdirected(&host);
    }
    if req.uri().path().starts_with("/static/") {
        return next.run(req).await;
    }
    let mut bearer = false;
    if let Some(token) = &sec.token {
        match authenticate(sec, token, &req) {
            Auth::Landing(target) => return landing(sec, token, target),
            Auth::Bearer => bearer = true,
            Auth::Cookie => {}
            Auth::Denied => {
                tracing::debug!("unauthenticated request");
                return unauthorized(&req);
            }
        }
    }
    let read = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !bearer
        && !read
        && let Err(why) = csrf_check(&req, &host)
    {
        tracing::debug!(why, "cross-site request blocked");
        return plain(StatusCode::FORBIDDEN, "cross-site request blocked");
    }
    next.run(req).await
}

pub(crate) async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

#[cfg(test)]
pub(crate) const TEST_TOKEN: &str =
    "t0k3nt0k3nt0k3nt0k3nt0k3nt0k3nt0k3nt0k3nt0k3nt0k3nt0k3nt0k3nt0k3";

#[cfg(test)]
pub(crate) const TEST_COOKIE: &str = "niffler_test";

#[cfg(test)]
impl SecurityConfig {
    pub(crate) fn for_tests() -> Self {
        Self {
            token: Some(Token::from_validated(TEST_TOKEN.to_owned())),
            cookie_name: TEST_COOKIE.to_owned(),
            allowed_hosts: Vec::new(),
        }
    }

    pub(crate) fn without_token(self) -> Self {
        Self {
            token: None,
            ..self
        }
    }
}
