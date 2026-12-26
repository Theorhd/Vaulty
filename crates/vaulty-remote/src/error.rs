use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use thiserror::Error;
use vaulty_core::CoreError;
use vaulty_mcp::McpError;
use vaulty_vault::VaultError;

/// Errors produced by `vaulty-remote` HTTP handlers, OAuth, JWT, pairing, and state store.
#[derive(Debug, Error)]
pub enum RemoteError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error(transparent)]
    Mcp(#[from] McpError),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("too many requests: {0}")]
    TooManyRequests(String),

    #[error("internal error: {0}")]
    Internal(String),

    #[error("tunnel error: {0}")]
    Tunnel(String),
}

impl RemoteError {
    fn http_mapping(&self) -> (StatusCode, &'static str, String) {
        match self {
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "unauthorized", msg.clone()),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, "forbidden", msg.clone()),
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, "bad_request", msg.clone()),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found", msg.clone()),
            Self::TooManyRequests(msg) => (
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                msg.clone(),
            ),
            Self::Tunnel(msg) => {
                tracing::warn!(error = %msg, "remote tunnel error");
                (
                    StatusCode::BAD_GATEWAY,
                    "tunnel_error",
                    "upstream tunnel error".to_string(),
                )
            }
            Self::Core(err) => {
                tracing::error!(error = %err, "internal core error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal server error".to_string(),
                )
            }
            Self::Vault(err) => {
                tracing::error!(error = %err, "internal vault error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal server error".to_string(),
                )
            }
            Self::Mcp(err) => {
                tracing::error!(error = %err, "internal mcp error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal server error".to_string(),
                )
            }
            Self::Internal(err) => {
                tracing::error!(error = %err, "internal remote error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal server error".to_string(),
                )
            }
        }
    }
}

impl IntoResponse for RemoteError {
    fn into_response(self) -> Response {
        let (status, code, description) = self.http_mapping();
        let body = Json(json!({
            "error": code,
            "error_description": description,
        }));
        (status, body).into_response()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use serde_json::Value;

    async fn decode_response(err: RemoteError) -> (StatusCode, Value) {
        let resp = err.into_response();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn maps_client_errors_to_expected_http_statuses() {
        let (status, body) = decode_response(RemoteError::Unauthorized("bad token".into())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "unauthorized");
        assert_eq!(body["error_description"], "bad token");

        let (status, body) = decode_response(RemoteError::Forbidden("denied".into())).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "forbidden");
        assert_eq!(body["error_description"], "denied");

        let (status, body) = decode_response(RemoteError::BadRequest("missing field".into())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "bad_request");
        assert_eq!(body["error_description"], "missing field");

        let (status, body) = decode_response(RemoteError::NotFound("no client".into())).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "not_found");
        assert_eq!(body["error_description"], "no client");

        let (status, body) = decode_response(RemoteError::Tunnel("cloudflared down".into())).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(body["error"], "tunnel_error");
        assert!(!body.to_string().contains("cloudflared down"));
    }

    #[tokio::test]
    async fn internal_errors_never_leak_raw_details() {
        let secret_marker = "sk-super-secret-leak-marker";
        for err in [
            RemoteError::Internal(format!("db failed with {secret_marker}")),
            RemoteError::Core(CoreError::ConfigValidation(secret_marker.into())),
            RemoteError::Vault(VaultError::NotInitialized(secret_marker.into())),
            RemoteError::Mcp(McpError::Transport(secret_marker.into())),
        ] {
            let (status, body) = decode_response(err).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(body["error"], "internal_error");
            assert_eq!(body["error_description"], "internal server error");
            assert!(!body.to_string().contains(secret_marker));
        }
    }
}
