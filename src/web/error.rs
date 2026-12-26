//! Request errors: every failure becomes a status code, a log line and a text body (fragments,
//! APIs, mutations) or an error page (full pages).

use askama::Template;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};

use super::templates::{Chrome, ErrorPage};
use crate::store::StoreError;

#[derive(Debug, thiserror::Error)]
pub(crate) enum AppError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0} not found")]
    NotFound(&'static str),
    #[error("the database is open read-only")]
    ReadOnly,
    #[error("{0}")]
    TooLarge(String),
    #[error("{0}")]
    Unprocessable(String),
    #[error("database is busy (a scan may be writing); retry shortly")]
    Busy,
    #[error("database error (see server log)")]
    Store(#[source] StoreError),
    #[error("page rendering failed (see server log)")]
    Render(#[from] askama::Error),
    #[error("two exports are already running; retry when one finishes")]
    TooManyExports,
    #[error("export failed (see server log)")]
    Export(#[source] std::io::Error),
    #[error("the server is shutting down")]
    ShuttingDown,
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        match e {
            e if e.is_busy() => Self::Busy,
            StoreError::FindingNotFound(_) => Self::NotFound("finding"),
            StoreError::ScanNotFound(_) => Self::NotFound("scan"),
            StoreError::ReadOnly => Self::ReadOnly,
            e => Self::Store(e),
        }
    }
}

impl AppError {
    pub(crate) const fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::ReadOnly => StatusCode::CONFLICT,
            Self::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Unprocessable(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::TooManyExports => StatusCode::TOO_MANY_REQUESTS,
            Self::Busy | Self::ShuttingDown => StatusCode::SERVICE_UNAVAILABLE,
            Self::Store(_) | Self::Render(_) | Self::Export(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn log(&self) {
        if self.status().is_server_error() {
            tracing::error!(
                error = %self,
                source = ?std::error::Error::source(self),
                "request failed"
            );
        } else {
            tracing::debug!(error = %self, "request rejected");
        }
    }

    fn with_retry(&self, mut resp: Response) -> Response {
        if matches!(self, Self::Busy) {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        resp
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        self.log();
        let resp = (
            self.status(),
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            self.to_string(),
        )
            .into_response();
        self.with_retry(resp)
    }
}

#[derive(Debug)]
pub(crate) struct PageError(pub AppError);

impl<E: Into<AppError>> From<E> for PageError {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}

impl IntoResponse for PageError {
    fn into_response(self) -> Response {
        let e = self.0;
        e.log();
        let status = e.status();
        let page = ErrorPage {
            chrome: Chrome::bare(),
            status: status.as_u16(),
            title: status.canonical_reason().unwrap_or("Error"),
            message: e.to_string(),
        };
        let resp = match page.render() {
            Ok(html) => (status, Html(html)).into_response(),
            Err(err) => {
                tracing::error!(error = %err, "error page rendering failed");
                (status, e.to_string()).into_response()
            }
        };
        e.with_retry(resp)
    }
}
