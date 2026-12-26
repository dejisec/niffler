use std::sync::OnceLock;

use axum::extract::{Path, RawQuery};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rust_embed::Embed;

use super::security::hex;

#[derive(Embed)]
#[folder = "static/"]
pub(crate) struct StaticAssets;

const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const REVALIDATE: &str = "no-cache";

/// Templates never spell an asset path themselves.
pub(crate) struct AssetUrls {
    pub css: String,
    pub app_js: String,
    pub theme_js: String,
    pub htmx_js: String,
}

fn version(sha256: &[u8; 32]) -> String {
    hex(&sha256[..8])
}

fn asset_url(path: &str) -> String {
    match StaticAssets::get(path) {
        Some(file) => format!("/static/{path}?v={}", version(&file.metadata.sha256_hash())),
        None => format!("/static/{path}"),
    }
}

pub(crate) fn urls() -> &'static AssetUrls {
    static URLS: OnceLock<AssetUrls> = OnceLock::new();
    URLS.get_or_init(|| AssetUrls {
        css: asset_url("css/niffler.css"),
        app_js: asset_url("js/app.js"),
        theme_js: asset_url("js/theme.js"),
        htmx_js: asset_url("js/htmx.min.js"),
    })
}

fn mime_for_path(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("json") => "application/json",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Weak comparison (RFC 9110 §8.8.3.2): the `W/` prefix is ignored on both sides.
fn none_match(if_none_match: &str, opaque: &str) -> bool {
    if_none_match
        .split(',')
        .map(str::trim)
        .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == opaque)
}

/// The ETag is weak because the compression layer forwards it unchanged on the gzip
/// representation, and a strong validator must differ per representation.
pub(crate) async fn serve_static(
    Path(path): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(file) = StaticAssets::get(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let sha256 = file.metadata.sha256_hash();
    let opaque = format!("\"{}\"", hex(&sha256));
    let etag = format!("W/{opaque}");
    let current = version(&sha256);
    let fingerprinted = query.as_deref().is_some_and(|q| {
        q.split('&')
            .any(|p| p.strip_prefix("v=") == Some(current.as_str()))
    });
    let cache = if fingerprinted { IMMUTABLE } else { REVALIDATE };
    let revalidated = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| none_match(v, &opaque));
    if revalidated {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag.as_str()),
                (header::CACHE_CONTROL, cache),
            ],
        )
            .into_response();
    }
    (
        [
            (header::CONTENT_TYPE, mime_for_path(&path)),
            (header::ETAG, etag.as_str()),
            (header::CACHE_CONTROL, cache),
        ],
        file.data,
    )
        .into_response()
}
