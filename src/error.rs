//! API errors (BACKEND §6). Every error a client sees is one of a fixed set of bodies. Nothing
//! here echoes identifiers, content, remote errors or Rust type names; detail goes to the log only.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// An error answered to a client. The `Display` text of `Internal` is logged, never sent.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// `400 {"error":"invalid request body"}` and the other fixed 400 texts.
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    /// `400 {"error":"validation error: <field>"}`; the field name only, never a value.
    #[error("validation error: {0}")]
    Validation(String),
    #[error("unauthorized")]
    Unauthorized,
    /// A failed step-up or a role that may not do this. One identical body.
    #[error("forbidden")]
    Forbidden,
    /// Missing or hidden: byte-identical in both cases.
    #[error("not found")]
    NotFound,
    #[error("conflict")]
    Conflict,
    #[error("resync")]
    Resync,
    #[error("too large")]
    TooLarge,
    #[error("unsupported media type")]
    UnsupportedMediaType,
    #[error("rate limited")]
    RateLimited,
    #[error("internal: {0}")]
    Internal(String),
}

impl ApiError {
    pub fn internal(e: impl std::fmt::Display) -> Self {
        ApiError::Internal(e.to_string())
    }

    pub fn status(&self) -> StatusCode {
        match self {
            ApiError::BadRequest(_) | ApiError::Validation(_) => StatusCode::BAD_REQUEST,
            ApiError::Unauthorized => StatusCode::UNAUTHORIZED,
            ApiError::Forbidden => StatusCode::FORBIDDEN,
            ApiError::NotFound => StatusCode::NOT_FOUND,
            ApiError::Conflict => StatusCode::CONFLICT,
            ApiError::Resync => StatusCode::GONE,
            ApiError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            ApiError::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ApiError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            ApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// The exact text sent in `{"error": …}`.
    pub fn public_text(&self) -> String {
        match self {
            ApiError::BadRequest(t) => (*t).to_string(),
            ApiError::Validation(field) => format!("validation error: {field}"),
            ApiError::Unauthorized => "unauthorized".into(),
            ApiError::Forbidden => "forbidden".into(),
            ApiError::NotFound => "not found".into(),
            ApiError::Conflict => "conflict".into(),
            ApiError::Resync => "resync".into(),
            ApiError::TooLarge => "too large".into(),
            ApiError::UnsupportedMediaType => "unsupported media type".into(),
            ApiError::RateLimited => "rate limited".into(),
            ApiError::Internal(_) => "internal error".into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let ApiError::Internal(detail) = &self {
            tracing::error!(target: "homebrew_server", "internal error: {detail}");
        }
        (self.status(), Json(json!({ "error": self.public_text() }))).into_response()
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        ApiError::Internal(format!("sqlite: {e}"))
    }
}

impl From<crate::db::DbError> for ApiError {
    fn from(e: crate::db::DbError) -> Self {
        ApiError::Internal(e.to_string())
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// Fixed 400 texts (BACKEND §6).
pub mod bad {
    pub const BODY: &str = "invalid request body";
    pub const LIMIT: &str = "invalid limit";
    pub const CURSOR: &str = "invalid cursor";
    pub const REF: &str = "invalid ref";
    pub const REFS: &str = "invalid refs";
    pub const START: &str = "invalid start";
}
