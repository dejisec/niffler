//! Streamed downloads over the store's `stream_findings` and the exporter's `spawn_export`.
//! This layer owns admission (two at a time), HEAD, failure detection before the status line
//! and shutdown; a failure after the status line aborts the body instead of truncating it.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderValue, Method, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use tokio::sync::OwnedSemaphorePermit;
use tokio_stream::{Stream, StreamExt};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use super::error::AppError;
use super::scope::resolve_scope_id;
use super::server::AppState;
use super::state::{FindingsForm, FindingsState, MAX_EXPORT_IDS, decode, parse_ids};
use crate::output::export::{ExportFormat, ExportOptions, order_for, scope_label, spawn_export};
use crate::store::{FindingQuery, Scope, StreamOptions};

pub(crate) const EXPORT_PERMITS: usize = 2;
const EXPORT_STALL: Duration = Duration::from_secs(60);

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct IdsForm {
    ids: Option<String>,
}

/// With `ids` the selection is authoritative (no other filter applies); otherwise the
/// findings state and its scope.
async fn export_query(app: &AppState, query: Option<&str>) -> Result<FindingQuery, AppError> {
    if let Some(ids) = decode::<IdsForm>(query)?.ids {
        return Ok(FindingQuery {
            ids: Some(parse_ids(&ids, MAX_EXPORT_IDS)?),
            ..FindingQuery::default()
        });
    }
    let state = FindingsState::parse(decode::<FindingsForm>(query)?)?;
    let resolved = resolve_scope_id(&app.store, state.scope).await?;
    let scope = resolved.store_scope().unwrap_or(Scope::All);
    Ok(state.resolve(resolved).query(scope))
}

/// `(label in the Markdown header, file name part)`.
fn scope_names(q: &FindingQuery) -> (String, String) {
    match (&q.ids, q.scope) {
        (Some(ids), _) => (
            format!("selected findings ({})", ids.len()),
            "selected".to_owned(),
        ),
        (None, scope @ Scope::All) => (scope_label(scope), "all".to_owned()),
        (None, scope @ Scope::Scan(id)) => (scope_label(scope), format!("scan-{id}")),
    }
}

/// `GET|HEAD /api/export/{json,jsonl,csv,tsv,markdown}`; downloads always neutralize (no
/// `raw`). HEAD validates exactly like GET but takes no permit and runs no query.
pub(crate) async fn download(
    State(app): State<Arc<AppState>>,
    method: Method,
    Path(format): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let format = <ExportFormat as clap::ValueEnum>::from_str(&format, false)
        .map_err(|_| AppError::NotFound("export format"))?;
    let mut q = export_query(&app, query.as_deref()).await?;
    order_for(format, &mut q);
    let (label, file_scope) = scope_names(&q);
    let disposition = format!(
        "attachment; filename=\"niffler-{file_scope}-{}.{}\"",
        Utc::now().format("%Y%m%dT%H%MZ"),
        format.extension()
    );
    let headers = [
        (
            header::CONTENT_TYPE,
            HeaderValue::from_static(format.mime()),
        ),
        (
            header::CONTENT_DISPOSITION,
            HeaderValue::try_from(disposition)
                .map_err(|e| AppError::Export(io::Error::other(e)))?,
        ),
        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
    ];
    if method == Method::HEAD {
        return Ok((headers, Body::empty()).into_response());
    }
    let permit = Arc::clone(&app.exports)
        .try_acquire_owned()
        .map_err(|_| AppError::TooManyExports)?;
    let stream = app
        .store
        .stream_findings(
            q,
            StreamOptions {
                stall_timeout: Some(EXPORT_STALL),
            },
        )
        .await?;
    let chunks = spawn_export(stream, format, ExportOptions { raw: false }, label);
    let body = ExportBody::start(chunks, app.shutdown.clone(), permit).await?;
    Ok((headers, Body::from_stream(body)).into_response())
}

/// The response body: the first chunk (already checked), then the rest. It holds the export
/// permit until it ends or hyper drops it (client gone), and ends with an error once the
/// server shuts down; ending drops the exporter's stream, which interrupts the query.
struct ExportBody<S> {
    first: Option<Bytes>,
    inner: Option<S>,
    shutdown: Pin<Box<WaitForCancellationFutureOwned>>,
    permit: Option<OwnedSemaphorePermit>,
}

impl<S> ExportBody<S>
where
    S: Stream<Item = io::Result<Vec<u8>>> + Unpin,
{
    /// Waits for the first item, so a query or writer failure is a 500 and never a 200 with
    /// an empty or partial file. A stream that ends without any item is a failure too:
    /// `spawn_export` always yields at least one chunk on success.
    async fn start(
        mut inner: S,
        shutdown: CancellationToken,
        permit: OwnedSemaphorePermit,
    ) -> Result<Self, AppError> {
        let first = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Err(AppError::ShuttingDown),
            first = inner.next() => first,
        };
        match first {
            Some(Ok(chunk)) => Ok(Self {
                first: (!chunk.is_empty()).then(|| Bytes::from(chunk)),
                inner: Some(inner),
                shutdown: Box::pin(shutdown.cancelled_owned()),
                permit: Some(permit),
            }),
            Some(Err(e)) => Err(AppError::Export(e)),
            None => Err(AppError::Export(io::Error::other(
                "the export ended without any output",
            ))),
        }
    }

    fn end(&mut self) {
        self.first = None;
        self.inner = None;
        self.permit = None;
    }
}

impl<S> Stream for ExportBody<S>
where
    S: Stream<Item = io::Result<Vec<u8>>> + Unpin,
{
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.inner.is_none() {
            return Poll::Ready(None);
        }
        if this.shutdown.as_mut().poll(cx).is_ready() {
            this.end();
            return Poll::Ready(Some(Err(io::Error::other("server shutting down"))));
        }
        if let Some(chunk) = this.first.take() {
            return Poll::Ready(Some(Ok(chunk)));
        }
        loop {
            let Some(inner) = this.inner.as_mut() else {
                return Poll::Ready(None);
            };
            match ready!(Pin::new(inner).poll_next(cx)) {
                Some(Ok(chunk)) if chunk.is_empty() => {}
                Some(Ok(chunk)) => return Poll::Ready(Some(Ok(Bytes::from(chunk)))),
                end => {
                    this.end();
                    return Poll::Ready(end.map(|r| r.map(Bytes::from)));
                }
            }
        }
    }
}
