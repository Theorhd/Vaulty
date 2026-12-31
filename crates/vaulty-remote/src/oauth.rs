use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, Form, FromRequest, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vaulty_mcp::McpHub;
use vaulty_vault::SecretStore;
use zeroize::Zeroizing;

use crate::error::RemoteError;
use crate::jwt::{
    issue_access_token_with_epoch, validate_jwt_structure, verify_access_token, JwtClaims,
    ACCESS_TOKEN_TTL_SECS,
};
use crate::pairing::PairingManager;
use crate::state_store::{
    constant_time_eq_hex, generate_random_hex, sha256_hex, unix_now, StateStore,
};

/// Lifetime for an interactive consent CSRF nonce (5 minutes).
pub const CONSENT_TTL_SECS: u64 = 300;
/// Lifetime for a single-use OAuth 2.1 authorization code (2 minutes).
pub const AUTH_CODE_TTL_SECS: u64 = 120;
/// Lifetime for rotated OAuth refresh tokens (30 days).
pub const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 86_400;
/// Maximum HTTP request body size accepted on OAuth endpoints (16 KiB).
pub const MAX_OAUTH_BODY_BYTES: usize = 16 * 1024;
/// Maximum number of redirect URIs accepted per DCR client registration.
pub const MAX_REDIRECT_URIS: usize = 8;
/// Maximum byte length of a single redirect URI.
pub const MAX_REDIRECT_URI_LEN: usize = 2048;
/// Maximum number of DCR requests permitted per sliding window.
pub const MAX_DCR_PER_WINDOW: usize = 20;
/// Sliding window duration for DCR rate limiting.
pub const DCR_WINDOW_SECS: u64 = 60;

const MAX_PENDING_CONSENT: usize = 512;
const MAX_AUTH_CODES: usize = 512;
const MAX_CLIENT_NAME_CHARS: usize = 128;
const CSRF_COOKIE_NAME: &str = "vaulty_csrf";
const CONSENT_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'";
const PAIRING_DISABLED_MSG: &str =
    "Pairing mode is disabled. Run `vaulty pair` or press `p` in the TUI.";

#[derive(Clone)]
struct PendingConsent {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    profile: String,
    expose_user_secrets: bool,
    cookie_token_hash: String,
    expires_at_unix: u64,
}

#[derive(Clone)]
struct AuthCodeRecord {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    profile: String,
    expires_at_unix: u64,
}

/// Shared state and service logic for Vaulty's embedded OAuth 2.1 / PKCE S256 / DCR server.
pub struct OAuthService {
    pub state_store: Arc<StateStore>,
    pub pairing: Arc<PairingManager>,
    pub vault: Arc<dyn SecretStore>,
    pub hub: Arc<McpHub>,
    pub public_url: Arc<StdRwLock<Option<String>>>,
    pub local_port: u16,
    pub default_cloud_profile: Arc<StdRwLock<String>>,
    /// Keyed by SHA-256 hex digest of the CSRF nonce.
    pending_consent: StdMutex<HashMap<String, PendingConsent>>,
    /// Keyed by SHA-256 hex digest of the authorization code.
    auth_codes: StdMutex<HashMap<String, AuthCodeRecord>>,
    dcr_timestamps: StdMutex<VecDeque<Instant>>,
}

/// Alias matching design doc naming (`OAuthState` / `OAuthService`).
pub type OAuthState = OAuthService;

impl fmt::Debug for OAuthService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending_count = self
            .pending_consent
            .lock()
            .map(|m| m.len())
            .unwrap_or_default();
        let auth_code_count = self.auth_codes.lock().map(|m| m.len()).unwrap_or_default();
        f.debug_struct("OAuthService")
            .field("state_store", &self.state_store)
            .field("pairing", &self.pairing)
            .field("vault", &"[REDACTED]")
            .field("hub", &self.hub)
            .field("base_url", &self.base_url())
            .field("local_port", &self.local_port)
            .field("default_cloud_profile", &self.default_profile())
            .field("pending_consent_count", &pending_count)
            .field("auth_codes_count", &auth_code_count)
            .finish()
    }
}

impl OAuthService {
    /// Creates a new [`OAuthService`] instance.
    #[must_use]
    pub fn new(
        state_store: Arc<StateStore>,
        pairing: Arc<PairingManager>,
        vault: Arc<dyn SecretStore>,
        hub: Arc<McpHub>,
        public_url: Arc<StdRwLock<Option<String>>>,
        local_port: u16,
        default_cloud_profile: Arc<StdRwLock<String>>,
    ) -> Self {
        Self {
            state_store,
            pairing,
            vault,
            hub,
            public_url,
            local_port,
            default_cloud_profile,
            pending_consent: StdMutex::new(HashMap::new()),
            auth_codes: StdMutex::new(HashMap::new()),
            dcr_timestamps: StdMutex::new(VecDeque::new()),
        }
    }

    /// Returns the externally advertised base URL, falling back to `http://127.0.0.1:<local_port>`.
    #[must_use]
    pub fn base_url(&self) -> String {
        let guard = self
            .public_url
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(url) = guard.as_deref() {
            let trimmed = url.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        format!("http://127.0.0.1:{}", self.local_port)
    }

    fn default_profile(&self) -> String {
        let guard = self
            .default_cloud_profile
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let trimmed = guard.trim();
        if trimmed.is_empty() {
            "default".to_string()
        } else {
            trimmed.to_string()
        }
    }

    fn check_dcr_rate_limit(&self) -> Result<(), RemoteError> {
        let now = Instant::now();
        let window = Duration::from_secs(DCR_WINDOW_SECS);
        let mut timestamps = self
            .dcr_timestamps
            .lock()
            .map_err(|_| RemoteError::Internal("dcr rate limit lock poisoned".into()))?;
        while let Some(&front) = timestamps.front() {
            if now.duration_since(front) >= window {
                timestamps.pop_front();
            } else {
                break;
            }
        }
        if timestamps.len() >= MAX_DCR_PER_WINDOW {
            return Err(RemoteError::TooManyRequests(
                "client registration rate limit exceeded".into(),
            ));
        }
        timestamps.push_back(now);
        Ok(())
    }

    /// Revokes an OAuth client, deleting its tokens and invalidating its active JWTs.
    pub fn revoke_client(&self, client_id: &str) -> Result<bool, RemoteError> {
        self.state_store.revoke_client(client_id)
    }

    /// Verifies an Ed25519 OAuth JWT access token:
    /// 1. Validates basic 3-part dot-separated JWT structure and length cap before touching the vault.
    /// 2. Reads the existing signing seed read-only (failing closed if no seed exists yet).
    /// 3. Verifies signature, header, timestamps, `iss`, `aud`, and `sub == client_id`.
    /// 4. Verifies in O(1) that the client still exists, matches `token_epoch`, and `jti` is unrevoked.
    pub fn verify_oauth_jwt(&self, token: &str) -> Result<JwtClaims, RemoteError> {
        validate_jwt_structure(token)?;
        let Some(seed) = self.vault.get_oauth_signing_seed()? else {
            return Err(RemoteError::Unauthorized("invalid JWT".into()));
        };
        let base = self.base_url();
        let claims = verify_access_token(&seed, token, &base, &base, unix_now())?;
        if !self
            .state_store
            .is_client_token_valid(&claims.client_id, &claims.jti, claims.epoch)
        {
            return Err(RemoteError::Unauthorized(
                "JWT or client has been revoked".into(),
            ));
        }
        Ok(claims)
    }
}

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS on rendered pages.
#[must_use]
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn sanitize_client_name(raw: Option<&str>) -> String {
    let filtered: String = raw
        .unwrap_or_default()
        .chars()
        .filter(|&ch| {
            !ch.is_control()
                && !matches!(
                    ch,
                    '\u{061C}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    let trimmed = filtered.trim();
    if trimmed.is_empty() {
        "MCP Client".to_string()
    } else {
        trimmed.chars().take(MAX_CLIENT_NAME_CHARS).collect()
    }
}

fn find_hash_key_ct<V>(map: &HashMap<String, V>, candidate_hash: &str) -> Option<String> {
    let mut matched: Option<String> = None;
    for key in map.keys() {
        if constant_time_eq_hex(key, candidate_hash) {
            matched = Some(key.clone());
        }
    }
    matched
}

/// Validates an OAuth redirect URI per OAuth 2.1 / RFC 8252:
/// accepts ONLY `https://` with non-empty host (no fragment, no embedded credentials)
/// OR `http://127.0.0.1` / `http://localhost` / `http://[::1]` (no fragment, no credentials).
#[must_use]
pub fn is_allowed_redirect_uri(uri: &str) -> bool {
    if uri.is_empty() || uri.len() > MAX_REDIRECT_URI_LEN || uri.trim() != uri {
        return false;
    }
    if uri.bytes().any(|b| b.is_ascii_control()) || uri.contains('\\') || uri.contains('#') {
        return false;
    }
    let lower = uri.to_ascii_lowercase();
    let rest = if let Some(after) = lower.strip_prefix("https://") {
        after
    } else if let Some(after) = lower.strip_prefix("http://") {
        after
    } else {
        return false;
    };
    let Some(first_after_scheme) = rest.chars().next() else {
        return false;
    };
    if first_after_scheme == '/' || first_after_scheme == '\\' {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or(rest);
    let authority = authority.split('?').next().unwrap_or(authority);
    if authority.is_empty() || authority.contains('@') {
        return false;
    }

    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    if parsed.cannot_be_a_base() || parsed.fragment().is_some() {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match parsed.scheme() {
        "https" => parsed.host_str().is_some_and(|host| !host.is_empty()),
        "http" => matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")),
        _ => false,
    }
}

/// Computes `BASE64URL_NOPAD(SHA256(code_verifier))` for PKCE S256 verification.
#[must_use]
pub fn compute_pkce_s256(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn is_valid_pkce_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn is_valid_pkce_s256_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && URL_SAFE_NO_PAD
            .decode(challenge)
            .is_ok_and(|decoded| decoded.len() == 32)
}

fn build_csrf_cookie(base_url: &str, token: &str) -> Result<HeaderValue, RemoteError> {
    let secure_attr = if base_url.to_ascii_lowercase().starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let val = format!(
        "{CSRF_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/oauth/authorize{secure_attr}"
    );
    HeaderValue::from_str(&val)
        .map_err(|err| RemoteError::Internal(format!("invalid CSRF cookie header: {err}")))
}

fn build_clear_csrf_cookie(base_url: &str) -> HeaderValue {
    if base_url.to_ascii_lowercase().starts_with("https://") {
        HeaderValue::from_static(
            "vaulty_csrf=; HttpOnly; SameSite=Strict; Path=/oauth/authorize; Secure; Max-Age=0",
        )
    } else {
        HeaderValue::from_static(
            "vaulty_csrf=; HttpOnly; SameSite=Strict; Path=/oauth/authorize; Max-Age=0",
        )
    }
}

fn extract_csrf_cookie(headers: &HeaderMap) -> Option<String> {
    let mut found: Option<String> = None;
    let prefix = format!("{CSRF_COOKIE_NAME}=");
    for raw_header in headers.get_all(header::COOKIE) {
        let Ok(header_str) = raw_header.to_str() else {
            return None;
        };
        for part in header_str.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix(&prefix) {
                if val.is_empty() || val.len() > 256 || found.is_some() {
                    return None;
                }
                found = Some(val.to_string());
            }
        }
    }
    found
}

/// Builds the Axum router exposing OAuth 2.1 metadata, DCR, authorization, and token endpoints.
pub fn oauth_router(svc: Arc<OAuthService>) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/oauth/register", post(register_client))
        .route("/oauth/authorize", get(authorize_get).post(authorize_post))
        .route("/oauth/token", post(token_endpoint))
        .layer(DefaultBodyLimit::max(MAX_OAUTH_BODY_BYTES))
        .with_state(svc)
}

async fn protected_resource_metadata(State(svc): State<Arc<OAuthService>>) -> Json<Value> {
    let base = svc.base_url();
    Json(json!({
        "resource": base,
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
    }))
}

async fn authorization_server_metadata(State(svc): State<Arc<OAuthService>>) -> Json<Value> {
    let base = svc.base_url();
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    }))
}

#[derive(Debug, Deserialize)]
struct RegisterClientRequest {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

#[derive(Debug, Serialize)]
struct RegisterClientResponse {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    grant_types: [&'static str; 2],
    response_types: [&'static str; 1],
    token_endpoint_auth_method: &'static str,
}

async fn register_client(
    State(svc): State<Arc<OAuthService>>,
    Json(req): Json<RegisterClientRequest>,
) -> Response {
    if let Err(err) = svc.check_dcr_rate_limit() {
        return map_remote_error_no_store(err);
    }

    if req.redirect_uris.is_empty() {
        return map_remote_error_no_store(RemoteError::BadRequest(
            "redirect_uris must be a non-empty array".into(),
        ));
    }
    if req.redirect_uris.len() > MAX_REDIRECT_URIS {
        return map_remote_error_no_store(RemoteError::BadRequest(format!(
            "redirect_uris may contain at most {MAX_REDIRECT_URIS} entries"
        )));
    }
    for uri in &req.redirect_uris {
        if !is_allowed_redirect_uri(uri) {
            return map_remote_error_no_store(RemoteError::BadRequest(
                "invalid redirect_uri: must be https:// or loopback http:// without fragments or credentials".into(),
            ));
        }
    }

    let bounded_name = sanitize_client_name(req.client_name.as_deref());
    let profile = svc
        .pairing
        .active_profile()
        .unwrap_or_else(|| svc.default_profile());
    let state_store = Arc::clone(&svc.state_store);
    let redirect_uris = req.redirect_uris;

    let register_result = tokio::task::spawn_blocking(move || {
        state_store.register_client(&bounded_name, redirect_uris, &profile)
    })
    .await;

    let record = match register_result {
        Ok(Ok(record)) => record,
        Ok(Err(err)) => return map_remote_error_no_store(err),
        Err(join_err) => {
            return map_remote_error_no_store(RemoteError::Internal(format!(
                "client registration task failed: {join_err}"
            )));
        }
    };

    let body = RegisterClientResponse {
        client_id: record.client_id,
        client_name: record.client_name,
        redirect_uris: record.redirect_uris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
    };

    (
        StatusCode::CREATED,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::PRAGMA, HeaderValue::from_static("no-cache")),
        ],
        Json(body),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    state: Option<String>,
}

async fn authorize_get(
    State(svc): State<Arc<OAuthService>>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    // Check pairing gate first so closed pairing never acts as a client_id/redirect_uri oracle.
    if !svc.pairing.is_open() {
        return map_authorize_error(RemoteError::Forbidden(PAIRING_DISABLED_MSG.into()), None);
    }

    if query.client_id.trim().is_empty() {
        return map_authorize_error(
            RemoteError::BadRequest("client_id is required".into()),
            None,
        );
    }
    let Some(client) = svc.state_store.get_client(&query.client_id) else {
        return map_authorize_error(RemoteError::BadRequest("unknown client_id".into()), None);
    };

    if query.redirect_uri.is_empty()
        || !client
            .redirect_uris
            .iter()
            .any(|u| u == &query.redirect_uri)
        || !is_allowed_redirect_uri(&query.redirect_uri)
    {
        return map_authorize_error(
            RemoteError::BadRequest(
                "redirect_uri does not match registered client redirect_uris".into(),
            ),
            None,
        );
    }

    if query.response_type != "code" {
        return map_authorize_error(
            RemoteError::BadRequest("unsupported response_type: must be 'code'".into()),
            None,
        );
    }

    if query.code_challenge_method != "S256" || !is_valid_pkce_s256_challenge(&query.code_challenge)
    {
        return map_authorize_error(
            RemoteError::BadRequest(
                "PKCE S256 code_challenge must be a 43-character unpadded base64url SHA-256 digest"
                    .into(),
            ),
            None,
        );
    }

    let Some(profile) = svc.pairing.active_profile() else {
        return map_authorize_error(RemoteError::Forbidden(PAIRING_DISABLED_MSG.into()), None);
    };
    let servers = svc.hub.profile_servers(&profile);
    let expose_user_secrets = svc.hub.profile_expose_user_secrets(&profile);

    let now = unix_now();
    let csrf_nonce = generate_random_hex(32);
    if let Some(ref st) = query.state {
        if st.len() > 1024 {
            return map_authorize_error(
                RemoteError::BadRequest(
                    "state parameter exceeds maximum length (1024 bytes)".into(),
                ),
                None,
            );
        }
    }
    let csrf_nonce_hash = sha256_hex(csrf_nonce.as_str());
    let cookie_token = generate_random_hex(32);
    let cookie_token_hash = sha256_hex(cookie_token.as_str());

    {
        let Ok(mut pending) = svc.pending_consent.lock() else {
            return map_authorize_error(
                RemoteError::Internal("pending consent lock poisoned".into()),
                None,
            );
        };
        pending.retain(|_, entry| entry.expires_at_unix > now);
        if pending.len() >= MAX_PENDING_CONSENT {
            return map_authorize_error(
                RemoteError::BadRequest("too many pending authorization requests".into()),
                None,
            );
        }
        pending.insert(
            csrf_nonce_hash,
            PendingConsent {
                client_id: client.client_id.clone(),
                client_name: client.client_name.clone(),
                redirect_uri: query.redirect_uri.clone(),
                code_challenge: query.code_challenge,
                state: query.state,
                profile: profile.clone(),
                expose_user_secrets,
                cookie_token_hash,
                expires_at_unix: now.saturating_add(CONSENT_TTL_SECS),
            },
        );
    }

    let base_url = svc.base_url();
    let cookie_header = match build_csrf_cookie(&base_url, cookie_token.as_str()) {
        Ok(hv) => hv,
        Err(err) => return map_authorize_error(err, None),
    };

    let html = render_consent_html(
        &client.client_name,
        &query.redirect_uri,
        &profile,
        &servers,
        expose_user_secrets,
        csrf_nonce.as_str(),
        None,
    );

    consent_html_response(StatusCode::OK, html, Some(cookie_header))
}

fn consent_html_response(
    status: StatusCode,
    html: String,
    set_cookie: Option<HeaderValue>,
) -> Response {
    let mut resp = (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(CONSENT_CSP),
            ),
        ],
        Html(html),
    )
        .into_response();
    if let Some(cookie) = set_cookie {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

fn render_consent_html(
    client_name: &str,
    redirect_uri: &str,
    profile: &str,
    servers: &[String],
    expose_user_secrets: bool,
    csrf_nonce: &str,
    error_message: Option<&str>,
) -> String {
    let escaped_client = html_escape(client_name);
    let escaped_redirect = html_escape(redirect_uri);
    let escaped_profile = html_escape(profile);
    let escaped_nonce = html_escape(csrf_nonce);

    let servers_html = if servers.is_empty() {
        "<li><em>No upstream servers enabled in this profile</em></li>".to_string()
    } else {
        servers
            .iter()
            .map(|srv| format!("<li><code>{}</code></li>", html_escape(srv)))
            .collect::<Vec<_>>()
            .join("\n          ")
    };

    let secrets_notice_html = if expose_user_secrets {
        r#"<div class="warning"><strong>Notice:</strong> This profile allows blind injection of user-namespace secrets (subject to approval policies).</div>"#.to_string()
    } else {
        String::new()
    };

    let error_html = match error_message {
        Some(msg) => format!(
            r#"<div class="error" role="alert">{}</div>"#,
            html_escape(msg)
        ),
        None => String::new(),
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize {escaped_client} — Vaulty</title>
  <style>
    :root {{ color-scheme: dark; }}
    body {{
      margin: 0; padding: 2rem 1rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0d1117; color: #e6edf3;
      display: flex; justify-content: center; align-items: flex-start; min-height: 100vh;
    }}
    .card {{
      width: 100%; max-width: 460px; background: #161b22;
      border: 1px solid #30363d; border-radius: 12px; padding: 1.75rem;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
    }}
    h1 {{ margin: 0 0 0.5rem; font-size: 1.25rem; color: #f0f6fc; }}
    p {{ margin: 0.4rem 0; color: #8b949e; font-size: 0.92rem; line-height: 1.45; }}
    .highlight {{ color: #e6edf3; font-weight: 600; word-break: break-word; }}
    .section {{
      margin: 1rem 0; padding: 0.85rem 1rem; background: #0d1117;
      border: 1px solid #21262d; border-radius: 8px;
    }}
    .warning {{
      margin: 0.85rem 0; padding: 0.7rem 0.9rem; border-radius: 8px;
      background: #2f230a; border: 1px solid #9e6a03; color: #e3b341; font-size: 0.88rem;
    }}
    .error {{
      margin: 0.85rem 0; padding: 0.7rem 0.9rem; border-radius: 8px;
      background: #30171a; border: 1px solid #f85149; color: #ffa198; font-size: 0.88rem;
    }}
    .section-title {{ font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; color: #8b949e; margin-bottom: 0.4rem; }}
    ul {{ margin: 0.25rem 0 0; padding-left: 1.25rem; }}
    li {{ margin: 0.25rem 0; color: #c9d1d9; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88rem; color: #79c0ff; }}
    label {{ display: block; margin: 1rem 0 0.4rem; font-size: 0.9rem; font-weight: 600; }}
    input[type="text"] {{
      width: 100%; box-sizing: border-box; padding: 0.65rem 0.75rem;
      font-size: 1.15rem; letter-spacing: 0.25em; text-align: center;
      background: #0d1117; color: #f0f6fc; border: 1px solid #30363d; border-radius: 8px;
    }}
    .actions {{ display: flex; gap: 0.75rem; margin-top: 1.25rem; }}
    button {{
      flex: 1; padding: 0.65rem 1rem; border: none; border-radius: 8px;
      font-size: 0.95rem; font-weight: 600; cursor: pointer;
    }}
    .btn-approve {{ background: #238636; color: #ffffff; }}
    .btn-deny {{ background: #21262d; color: #f85149; border: 1px solid #30363d; }}
  </style>
</head>
<body>
  <main class="card">
    <h1>Authorize MCP Client</h1>
    <p><span class="highlight">{escaped_client}</span> is requesting access to your Vaulty MCP hub.</p>
    <p>Redirect URI: <code>{escaped_redirect}</code></p>
    <div class="section">
      <div class="section-title">Target Profile: <span class="highlight">{escaped_profile}</span></div>
      <div class="section-title">Exposed Servers</div>
      <ul>
          {servers_html}
      </ul>
    </div>
    {secrets_notice_html}
    {error_html}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrf_nonce" value="{escaped_nonce}">
      <label for="pin">Enter 6-Digit Pairing PIN</label>
      <input id="pin" name="pin" type="text" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" placeholder="000000">
      <div class="actions">
        <button type="submit" name="action" value="approve" class="btn-approve">Approve</button>
        <button type="submit" name="action" value="deny" class="btn-deny" formnovalidate>Deny</button>
      </div>
    </form>
  </main>
</body>
</html>"#
    )
}

#[derive(Deserialize)]
struct AuthorizeForm {
    #[serde(default)]
    csrf_nonce: String,
    #[serde(default)]
    pin: String,
    #[serde(default)]
    action: String,
}

async fn authorize_post(
    State(svc): State<Arc<OAuthService>>,
    headers: HeaderMap,
    Form(form): Form<AuthorizeForm>,
) -> Response {
    let base_url = svc.base_url();
    let clear_cookie = build_clear_csrf_cookie(&base_url);

    let nonce = form.csrf_nonce.trim();
    if nonce.is_empty() {
        return map_authorize_error(
            RemoteError::Forbidden("missing or invalid authorization request nonce".into()),
            None,
        );
    }
    let Some(cookie_token) = extract_csrf_cookie(&headers) else {
        return map_authorize_error(
            RemoteError::Forbidden("missing or invalid authorization session cookie".into()),
            None,
        );
    };

    let nonce_hash = sha256_hex(nonce);
    let cookie_hash = sha256_hex(&cookie_token);
    let now = unix_now();
    let pending = {
        let Ok(mut map) = svc.pending_consent.lock() else {
            return map_authorize_error(
                RemoteError::Internal("pending consent lock poisoned".into()),
                Some(clear_cookie),
            );
        };
        map.retain(|_, entry| entry.expires_at_unix > now);
        let matched_key = find_hash_key_ct(&map, &nonce_hash);
        if let Some(ref key) = matched_key {
            let cookie_ok = map
                .get(key)
                .is_some_and(|entry| constant_time_eq_hex(&entry.cookie_token_hash, &cookie_hash));
            if !cookie_ok {
                return map_authorize_error(
                    RemoteError::Forbidden("invalid or expired authorization request".into()),
                    None,
                );
            }
        }
        matched_key.and_then(|key| map.remove(&key))
    };

    let Some(pending) = pending else {
        return map_authorize_error(
            RemoteError::Forbidden("invalid or expired authorization request".into()),
            Some(clear_cookie),
        );
    };

    if pending.expires_at_unix <= now {
        return map_authorize_error(
            RemoteError::Forbidden("authorization request expired".into()),
            Some(clear_cookie),
        );
    }

    if form.action == "deny" {
        return match build_redirect_url(
            &pending.redirect_uri,
            &[("error", "access_denied")],
            pending.state.as_deref(),
        ) {
            Ok(location) => redirect_302(&location, clear_cookie),
            Err(err) => map_authorize_error(err, Some(clear_cookie)),
        };
    }

    if !form.action.is_empty() && form.action != "approve" {
        return map_authorize_error(
            RemoteError::BadRequest("invalid consent action".into()),
            Some(clear_cookie),
        );
    }

    // Verify client still exists and pairing profile matches before touching the pairing window.
    if svc.state_store.get_client(&pending.client_id).is_none() {
        return map_authorize_error(
            RemoteError::Forbidden("client is unknown or has been revoked".into()),
            Some(clear_cookie),
        );
    }

    match svc.pairing.active_profile() {
        Some(active) if active == pending.profile => {}
        Some(_) => {
            return map_authorize_error(
                RemoteError::Forbidden(
                    "pairing profile changed; please restart authorization".into(),
                ),
                Some(clear_cookie),
            );
        }
        None => {
            return map_authorize_error(
                RemoteError::Forbidden(PAIRING_DISABLED_MSG.into()),
                Some(clear_cookie),
            );
        }
    }

    let verified_profile = match svc.pairing.verify_pin(form.pin.trim()) {
        Ok(profile) => profile,
        Err(err) => {
            let can_retry = svc.pairing.is_open()
                && pending.expires_at_unix > unix_now()
                && svc.pairing.active_profile().as_deref() == Some(pending.profile.as_str());
            if can_retry {
                let retry_now = unix_now();
                let reinserted = match svc.pending_consent.lock() {
                    Ok(mut map) => {
                        map.retain(|_, entry| entry.expires_at_unix > retry_now);
                        if map.len() < MAX_PENDING_CONSENT {
                            map.insert(nonce_hash, pending.clone());
                            true
                        } else {
                            false
                        }
                    }
                    Err(_) => false,
                };
                if reinserted {
                    let servers = svc.hub.profile_servers(&pending.profile);
                    let html = render_consent_html(
                        &pending.client_name,
                        &pending.redirect_uri,
                        &pending.profile,
                        &servers,
                        pending.expose_user_secrets,
                        nonce,
                        Some("Invalid pairing PIN. Please try again."),
                    );
                    return consent_html_response(StatusCode::FORBIDDEN, html, None);
                }
            }
            return map_authorize_error(err, Some(clear_cookie));
        }
    };

    // Re-check against concurrent pairing restart swapping the profile between GET and POST.
    if verified_profile != pending.profile {
        return map_authorize_error(
            RemoteError::Forbidden("pairing profile changed; please restart authorization".into()),
            Some(clear_cookie),
        );
    }

    // Re-verify client existence before issuing an authorization code.
    if svc.state_store.get_client(&pending.client_id).is_none() {
        return map_authorize_error(
            RemoteError::Forbidden("client is unknown or has been revoked".into()),
            Some(clear_cookie),
        );
    }

    let auth_code = generate_random_hex(32);
    let auth_code_hash = sha256_hex(auth_code.as_str());
    let code_now = unix_now();
    {
        let Ok(mut codes) = svc.auth_codes.lock() else {
            return map_authorize_error(
                RemoteError::Internal("auth codes lock poisoned".into()),
                Some(clear_cookie),
            );
        };
        codes.retain(|_, rec| rec.expires_at_unix > code_now);
        if codes.len() >= MAX_AUTH_CODES {
            return map_authorize_error(
                RemoteError::BadRequest("too many pending authorization codes".into()),
                Some(clear_cookie),
            );
        }
        codes.insert(
            auth_code_hash,
            AuthCodeRecord {
                client_id: pending.client_id,
                redirect_uri: pending.redirect_uri.clone(),
                code_challenge: pending.code_challenge,
                profile: verified_profile,
                expires_at_unix: code_now.saturating_add(AUTH_CODE_TTL_SECS),
            },
        );
    }

    match build_redirect_url(
        &pending.redirect_uri,
        &[("code", auth_code.as_str())],
        pending.state.as_deref(),
    ) {
        Ok(location) => redirect_302(&location, clear_cookie),
        Err(err) => map_authorize_error(err, Some(clear_cookie)),
    }
}

fn build_redirect_url(
    base_redirect_uri: &str,
    params: &[(&str, &str)],
    state: Option<&str>,
) -> Result<String, RemoteError> {
    let mut url = Url::parse(base_redirect_uri)
        .map_err(|err| RemoteError::Internal(format!("invalid redirect URI: {err}")))?;
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
        if let Some(st) = state {
            pairs.append_pair("state", st);
        }
    }
    Ok(url.into())
}

fn redirect_302(location: &str, clear_cookie: HeaderValue) -> Response {
    let Ok(header_val) = HeaderValue::from_str(location) else {
        return map_authorize_error(
            RemoteError::Internal("invalid redirect location".into()),
            Some(clear_cookie),
        );
    };
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, header_val),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
            (header::SET_COOKIE, clear_cookie),
        ],
    )
        .into_response()
}

fn map_authorize_error(err: RemoteError, clear_cookie: Option<HeaderValue>) -> Response {
    let mut resp = map_remote_error_no_store(err);
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Some(cookie) = clear_cookie {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

#[derive(Deserialize)]
struct TokenRequest {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
}

async fn token_endpoint(State(svc): State<Arc<OAuthService>>, req: Request) -> Response {
    let is_json = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));

    let params = if is_json {
        match Json::<TokenRequest>::from_request(req, &()).await {
            Ok(Json(parsed)) => parsed,
            Err(rejection) => {
                if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    return oauth_token_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "invalid_request",
                        "request body exceeds maximum allowed size",
                    );
                }
                return oauth_token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "malformed JSON token request",
                );
            }
        }
    } else {
        match Form::<TokenRequest>::from_request(req, &()).await {
            Ok(Form(parsed)) => parsed,
            Err(rejection) => {
                if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    return oauth_token_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "invalid_request",
                        "request body exceeds maximum allowed size",
                    );
                }
                return oauth_token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "malformed form-urlencoded token request",
                );
            }
        }
    };

    match params.grant_type.as_str() {
        "authorization_code" | "refresh_token" => {
            let svc_clone = Arc::clone(&svc);
            match tokio::task::spawn_blocking(move || {
                if params.grant_type == "authorization_code" {
                    handle_authorization_code_grant(&svc_clone, params)
                } else {
                    handle_refresh_token_grant(&svc_clone, params)
                }
            })
            .await
            {
                Ok(resp) => resp,
                Err(join_err) => map_remote_error_no_store(RemoteError::Internal(format!(
                    "token grant task failed: {join_err}"
                ))),
            }
        }
        "" => oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "grant_type is required",
        ),
        _ => oauth_token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported grant_types are authorization_code and refresh_token",
        ),
    }
}

fn handle_authorization_code_grant(svc: &OAuthService, params: TokenRequest) -> Response {
    let Some(code) = params.code.filter(|s| !s.is_empty()) else {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code is required",
        );
    };
    let Some(redirect_uri) = params.redirect_uri.filter(|s| !s.is_empty()) else {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is required",
        );
    };
    let Some(client_id) = params.client_id.filter(|s| !s.is_empty()) else {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client_id is required",
        );
    };
    let Some(code_verifier) = params.code_verifier.filter(|s| !s.is_empty()) else {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code_verifier is required",
        );
    };

    if !is_valid_pkce_verifier(&code_verifier) {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "invalid PKCE code_verifier format or length",
        );
    }

    let code_hash = sha256_hex(&code);
    let now = unix_now();
    let record = {
        let Ok(mut codes) = svc.auth_codes.lock() else {
            return map_remote_error_no_store(RemoteError::Internal(
                "auth codes lock poisoned".into(),
            ));
        };
        codes.retain(|_, rec| rec.expires_at_unix > now);
        find_hash_key_ct(&codes, &code_hash).and_then(|key| codes.remove(&key))
    };

    let Some(record) = record else {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "invalid, expired, or already used authorization code",
        );
    };

    if record.expires_at_unix <= now {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "authorization code expired",
        );
    }

    if record.client_id != client_id || record.redirect_uri != redirect_uri {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "client_id or redirect_uri mismatch",
        );
    }

    let computed_challenge = compute_pkce_s256(&code_verifier);
    let pkce_matches: bool = computed_challenge
        .as_bytes()
        .ct_eq(record.code_challenge.as_bytes())
        .into();
    if !pkce_matches {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE code_verifier verification failed",
        );
    }

    let base = svc.base_url();
    let refresh_token = generate_random_hex(32);
    let access_token = match svc.state_store.complete_authorization_code_grant(
        &client_id,
        &record.profile,
        refresh_token.as_str(),
        REFRESH_TOKEN_TTL_SECS,
        |cid, prof, epoch| {
            let seed = svc
                .vault
                .get_or_create_oauth_signing_seed()
                .map_err(RemoteError::Vault)?;
            let (jwt, jti, exp) = issue_access_token_with_epoch(
                &seed,
                &base,
                &base,
                cid,
                prof,
                ACCESS_TOKEN_TTL_SECS,
                epoch,
            )?;
            Ok((jwt, jti, exp))
        },
    ) {
        Ok((jwt, _, _)) => jwt,
        Err(RemoteError::NotFound(msg)) => {
            return oauth_token_error(StatusCode::BAD_REQUEST, "invalid_client", &msg);
        }
        Err(RemoteError::Unauthorized(msg)) => {
            return oauth_token_error(StatusCode::BAD_REQUEST, "invalid_grant", &msg);
        }
        Err(err) => return map_remote_error_no_store(err),
    };

    token_success_response(access_token, refresh_token)
}

fn handle_refresh_token_grant(svc: &OAuthService, params: TokenRequest) -> Response {
    let Some(old_refresh_token) = params.refresh_token.filter(|s| !s.is_empty()) else {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "refresh_token is required",
        );
    };

    let base = svc.base_url();
    let new_refresh_token = generate_random_hex(32);
    let access_token = match svc.state_store.rotate_refresh_token_and_issue(
        &old_refresh_token,
        new_refresh_token.as_str(),
        params.client_id.as_deref(),
        REFRESH_TOKEN_TTL_SECS,
        |cid, prof, epoch| {
            let seed = svc
                .vault
                .get_or_create_oauth_signing_seed()
                .map_err(RemoteError::Vault)?;
            let (jwt, jti, exp) = issue_access_token_with_epoch(
                &seed,
                &base,
                &base,
                cid,
                prof,
                ACCESS_TOKEN_TTL_SECS,
                epoch,
            )?;
            Ok((jwt, jti, exp))
        },
    ) {
        Ok((_, _, jwt, _, _)) => jwt,
        Err(RemoteError::Unauthorized(msg)) => {
            return oauth_token_error(StatusCode::BAD_REQUEST, "invalid_grant", &msg);
        }
        Err(RemoteError::NotFound(msg)) => {
            return oauth_token_error(StatusCode::BAD_REQUEST, "invalid_client", &msg);
        }
        Err(err) => return map_remote_error_no_store(err),
    };

    token_success_response(access_token, new_refresh_token)
}

fn token_success_response(
    access_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
) -> Response {
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::PRAGMA, HeaderValue::from_static("no-cache")),
        ],
        Json(json!({
            "access_token": access_token.as_str(),
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECS,
            "refresh_token": refresh_token.as_str(),
            "scope": "mcp",
        })),
    )
        .into_response()
}

fn oauth_token_error(status: StatusCode, code: &str, description: &str) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::PRAGMA, HeaderValue::from_static("no-cache")),
        ],
        Json(json!({
            "error": code,
            "error_description": description,
        })),
    )
        .into_response()
}

fn map_remote_error_no_store(err: RemoteError) -> Response {
    let mut resp = match &err {
        RemoteError::Core(_)
        | RemoteError::Vault(_)
        | RemoteError::Mcp(_)
        | RemoteError::Internal(_) => {
            tracing::error!(error = %err, "oauth endpoint internal error");
            return oauth_token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "internal server error",
            );
        }
        _ => err.into_response(),
    };
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use tempfile::tempdir;
    use tower::ServiceExt;
    use vaulty_core::config::{Config, ProfileConfig, ServerConfig, TransportKind};
    use vaulty_mcp::secret_proxy::InMemoryAuditSink;
    use vaulty_mcp::transport::DefaultTransportFactory;
    use vaulty_vault::InMemorySecretStore;

    fn test_config() -> Config {
        let mut cfg = Config::default();
        cfg.servers.insert(
            "github".to_string(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("echo".to_string()),
                args: vec![],
                env: Default::default(),
                url: None,
                headers: Default::default(),
                lifecycle: Default::default(),
                idle_timeout_secs: 300,
                managed_npm: None,
            },
        );
        cfg.servers.insert(
            "postgres".to_string(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("echo".to_string()),
                args: vec![],
                env: Default::default(),
                url: None,
                headers: Default::default(),
                lifecycle: Default::default(),
                idle_timeout_secs: 300,
                managed_npm: None,
            },
        );
        cfg.servers.insert(
            "disabled_srv".to_string(),
            ServerConfig {
                enabled: false,
                transport: TransportKind::Stdio,
                command: Some("echo".to_string()),
                args: vec![],
                env: Default::default(),
                url: None,
                headers: Default::default(),
                lifecycle: Default::default(),
                idle_timeout_secs: 300,
                managed_npm: None,
            },
        );
        cfg.profiles.insert(
            "work".to_string(),
            ProfileConfig {
                servers: vec![
                    "github".to_string(),
                    "postgres".to_string(),
                    "disabled_srv".to_string(),
                ],
                expose_user_secrets: true,
                tools: Default::default(),
                assets: Vec::new(),
            },
        );
        cfg.profiles.insert(
            "safe".to_string(),
            ProfileConfig {
                servers: vec!["github".to_string()],
                expose_user_secrets: false,
                tools: Default::default(),
                assets: Vec::new(),
            },
        );
        cfg
    }

    fn setup_service(public_url: Option<String>) -> (tempfile::TempDir, Arc<OAuthService>, Router) {
        setup_service_with_config(public_url, test_config())
    }

    fn setup_service_with_config(
        public_url: Option<String>,
        cfg: Config,
    ) -> (tempfile::TempDir, Arc<OAuthService>, Router) {
        let dir = tempdir().unwrap();
        let state_store = Arc::new(StateStore::new(dir.path().join("state.json")).unwrap());
        let pairing = Arc::new(PairingManager::new());
        let vault: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::unlocked());
        let hub = Arc::new(McpHub::new(
            cfg,
            Arc::clone(&vault),
            Arc::new(InMemoryAuditSink::new()),
            Arc::new(DefaultTransportFactory),
        ));
        let svc = Arc::new(OAuthService::new(
            state_store,
            pairing,
            vault,
            hub,
            Arc::new(StdRwLock::new(public_url)),
            4173,
            Arc::new(StdRwLock::new("work".to_string())),
        ));
        let router = oauth_router(Arc::clone(&svc));
        (dir, svc, router)
    }

    async fn json_body(resp: Response) -> Value {
        let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn text_body(resp: Response) -> String {
        let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn form_encode(pairs: &[(&str, &str)]) -> String {
        let mut ser = url_serialize_pairs(pairs);
        if ser.ends_with('&') {
            ser.pop();
        }
        ser
    }

    fn url_serialize_pairs(pairs: &[(&str, &str)]) -> String {
        let mut url = Url::parse("http://localhost/").unwrap();
        {
            let mut qp = url.query_pairs_mut();
            for (k, v) in pairs {
                qp.append_pair(k, v);
            }
        }
        url.query().unwrap_or("").to_string()
    }

    fn extract_csrf_nonce(html: &str) -> String {
        let marker = r#"name="csrf_nonce" value=""#;
        let start = html.find(marker).unwrap() + marker.len();
        let end = html[start..].find('"').unwrap() + start;
        html[start..end].to_string()
    }

    fn extract_cookie_pair(resp: &Response) -> String {
        let raw = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        raw.split(';').next().unwrap().trim().to_string()
    }

    fn assert_consent_headers(resp: &Response, expect_secure_cookie: bool) {
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_FRAME_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "DENY"
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-referrer"
        );
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("form-action 'self'"));
        assert!(csp.contains("base-uri 'none'"));

        if let Some(sc) = resp.headers().get(header::SET_COOKIE) {
            let sc_str = sc.to_str().unwrap();
            assert!(sc_str.contains("HttpOnly"));
            assert!(sc_str.contains("SameSite=Strict"));
            assert!(sc_str.contains("Path=/oauth/authorize"));
            assert_eq!(sc_str.contains("Secure"), expect_secure_cookie);
        }
    }

    fn assert_token_no_cache_headers(resp: &Response) {
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers()
                .get(header::PRAGMA)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-cache"
        );
    }

    async fn register_test_client(router: &Router, name: &str, redirect_uri: &str) -> String {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "client_name": name,
                            "redirect_uris": [redirect_uri],
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        json_body(resp).await["client_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn get_consent_nonce_and_cookie(
        router: &Router,
        authorize_uri: &str,
    ) -> (String, String) {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(authorize_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cookie = extract_cookie_pair(&resp);
        let nonce = extract_csrf_nonce(&text_body(resp).await);
        (nonce, cookie)
    }

    async fn approve_and_get_code(
        router: &Router,
        svc: &OAuthService,
        profile: &str,
        authorize_uri: &str,
    ) -> String {
        let dto =
            svc.pairing
                .start_pairing(profile, Some("https://vaulty.example/mcp".into()), 300);
        let (nonce, cookie) = get_consent_nonce_and_cookie(router, authorize_uri).await;
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, cookie)
                    .body(Body::from(form_encode(&[
                        ("csrf_nonce", &nonce),
                        ("pin", dto.pin.expose()),
                        ("action", "approve"),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-referrer"
        );
        assert!(resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
        Url::parse(
            resp.headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned()
    }

    #[tokio::test]
    async fn oauth_metadata_endpoints_advertise_s256_and_public_url() {
        let (_dir, svc, router) = setup_service(None);

        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-protected-resource")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let pr = json_body(resp).await;
        assert_eq!(pr["resource"], "http://127.0.0.1:4173");
        assert_eq!(
            pr["authorization_servers"],
            json!(["http://127.0.0.1:4173"])
        );
        assert_eq!(pr["bearer_methods_supported"], json!(["header"]));

        *svc.public_url.write().unwrap() =
            Some("https://vaulty-demo.trycloudflare.com/".to_string());

        let resp_as = router
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_as.status(), StatusCode::OK);
        let meta = json_body(resp_as).await;
        assert_eq!(meta["issuer"], "https://vaulty-demo.trycloudflare.com");
        assert_eq!(
            meta["authorization_endpoint"],
            "https://vaulty-demo.trycloudflare.com/oauth/authorize"
        );
        assert_eq!(
            meta["token_endpoint"],
            "https://vaulty-demo.trycloudflare.com/oauth/token"
        );
        assert_eq!(
            meta["registration_endpoint"],
            "https://vaulty-demo.trycloudflare.com/oauth/register"
        );
        assert_eq!(meta["response_types_supported"], json!(["code"]));
        assert_eq!(
            meta["grant_types_supported"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(
            meta["token_endpoint_auth_methods_supported"],
            json!(["none"])
        );

        let dbg = format!("{svc:?}");
        assert!(dbg.contains("OAuthService"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn dcr_rejects_non_https_non_loopback_and_malformed_redirect_uris() {
        let (_dir, _svc, router) = setup_service(Some("https://vaulty.example".into()));

        assert!(is_allowed_redirect_uri(
            "https://claude.ai/api/mcp/auth_callback"
        ));
        assert!(is_allowed_redirect_uri("http://127.0.0.1:8765/cb"));
        assert!(is_allowed_redirect_uri("http://localhost:3000/cb"));
        assert!(is_allowed_redirect_uri("http://[::1]:9000/cb"));

        for bad in [
            "http://evil.example/cb",
            "http://127.0.0.1.evil.com/cb",
            "http://localhost.evil.com/cb",
            "https://user:pass@claude.ai/cb",
            "https://user@claude.ai/cb",
            "https://@claude.ai/cb",
            "https://claude.ai/cb#fragment",
            "http://127.0.0.1:8080/cb#frag",
            "https:///missing-host",
            r"https:\\evil.com",
            r"https://\evil.com",
            "https:evil.com/cb",
            " https://claude.ai/cb",
            "https://claude.ai/cb ",
            "https://claude.ai/\ncb",
            "data:text/html,<script>alert(1)</script>",
            "javascript:alert(1)",
            "file:///etc/passwd",
        ] {
            assert!(!is_allowed_redirect_uri(bad), "should reject {bad}");
        }

        // Spot-check invalid URIs through DCR endpoint within the rate limit window
        for bad in [
            "http://evil.example/cb",
            "https://@claude.ai/cb",
            r"https:\\evil.com",
            "data:text/html,hi",
        ] {
            let payload = json!({
                "client_name": "Bad Client",
                "redirect_uris": [bad],
            });
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/register")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "DCR should reject {bad}"
            );
        }

        // Empty redirect_uris rejected
        let empty_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"client_name":"Empty","redirect_uris":[]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(empty_resp.status(), StatusCode::BAD_REQUEST);

        // > 8 redirect_uris rejected
        let too_many_uris: Vec<String> = (0..9)
            .map(|i| format!("https://claude.ai/cb/{i}"))
            .collect();
        let too_many_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"client_name":"Many","redirect_uris": too_many_uris}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(too_many_resp.status(), StatusCode::BAD_REQUEST);

        // Valid DCR strips control & bidi override chars from client_name
        let ok_resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "client_name": "Cl\u{202E}au\x07de\u{2066}\u{200F}",
                            "redirect_uris": [
                                "https://claude.ai/api/mcp/auth_callback",
                                "http://127.0.0.1:4321/cb"
                            ]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::CREATED);
        assert_token_no_cache_headers(&ok_resp);
        let body = json_body(ok_resp).await;
        assert!(body["client_id"].as_str().unwrap().starts_with("client_"));
        assert_eq!(body["client_name"], "Claude");
        assert_eq!(body["token_endpoint_auth_method"], "none");
        assert_eq!(
            body["grant_types"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(body["response_types"], json!(["code"]));
    }

    #[tokio::test]
    async fn dcr_rate_limit_and_body_size_limits_enforced() {
        let (_dir, _svc, router) = setup_service(Some("https://vaulty.example".into()));

        let oversized_json = format!(
            r#"{{"client_name":"{}"}}"#,
            "x".repeat(MAX_OAUTH_BODY_BYTES + 128)
        );
        let reg_413 = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(oversized_json.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let tok_json_413 = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(oversized_json))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_json_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_token_no_cache_headers(&tok_json_413);

        let oversized_form = format!(
            "grant_type=refresh_token&refresh_token={}",
            "a".repeat(MAX_OAUTH_BODY_BYTES + 128)
        );
        let tok_form_413 = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(oversized_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_form_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_token_no_cache_headers(&tok_form_413);

        for i in 0..MAX_DCR_PER_WINDOW {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/register")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({"client_name": format!("c-{i}"), "redirect_uris": ["https://claude.ai/cb"]})
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
        }

        let limited = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"client_name":"overflow","redirect_uris":["https://claude.ai/cb"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_token_no_cache_headers(&limited);
    }

    #[tokio::test]
    async fn verify_oauth_jwt_fails_closed_without_seed_and_rejects_revoked_client_after_reload() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let pairing = Arc::new(PairingManager::new());
        let vault: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::unlocked());
        let hub = Arc::new(McpHub::new(
            test_config(),
            Arc::clone(&vault),
            Arc::new(InMemoryAuditSink::new()),
            Arc::new(DefaultTransportFactory),
        ));
        let state_store1 = Arc::new(StateStore::new(state_path.clone()).unwrap());
        let svc1 = Arc::new(OAuthService::new(
            state_store1,
            Arc::clone(&pairing),
            Arc::clone(&vault),
            Arc::clone(&hub),
            Arc::new(StdRwLock::new(Some("https://vaulty.example".into()))),
            4173,
            Arc::new(StdRwLock::new("work".into())),
        ));

        // Malformed bearer before any seed exists must NOT create a vault signing seed
        assert!(svc1.verify_oauth_jwt("not-a-jwt").is_err());
        assert!(vault.get_oauth_signing_seed().unwrap().is_none());
        // Well-formed bearer when no seed exists must fail closed without creating a seed
        assert!(svc1.verify_oauth_jwt("aaa.bbb.ccc").is_err());
        assert!(vault.get_oauth_signing_seed().unwrap().is_none());

        let router1 = oauth_router(Arc::clone(&svc1));
        let client_id = register_test_client(
            &router1,
            "Claude",
            "https://claude.ai/api/mcp/auth_callback",
        )
        .await;
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = compute_pkce_s256(verifier);
        let auth_uri = format!(
            "/oauth/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ])
        );
        let code = approve_and_get_code(&router1, &svc1, "work", &auth_uri).await;
        let tok_resp = router1
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("grant_type", "authorization_code"),
                        ("code", &code),
                        ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                        ("client_id", &client_id),
                        ("code_verifier", verifier),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        let jwt = json_body(tok_resp).await["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(svc1.verify_oauth_jwt(&jwt).is_ok());

        // Revoke client and reload StateStore from disk (simulating daemon restart)
        assert!(svc1.revoke_client(&client_id).unwrap());
        let state_store2 = Arc::new(StateStore::new(state_path).unwrap());
        let svc2 = OAuthService::new(
            state_store2,
            pairing,
            vault,
            hub,
            Arc::new(StdRwLock::new(Some("https://vaulty.example".into()))),
            4173,
            Arc::new(StdRwLock::new("work".into())),
        );
        assert!(svc2.verify_oauth_jwt(&jwt).is_err());
    }

    #[tokio::test]
    async fn authorize_closed_pairing_no_oracle_headers_xss_and_csrf_cookie_binding() {
        let mut cfg = test_config();
        let xss_server = "srv<img src=x onerror=alert(1)>";
        let xss_profile = "prof<svg onload=alert(2)>";
        cfg.servers.insert(
            xss_server.to_string(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("echo".to_string()),
                args: vec![],
                env: Default::default(),
                url: None,
                headers: Default::default(),
                lifecycle: Default::default(),
                idle_timeout_secs: 300,
                managed_npm: None,
            },
        );
        cfg.profiles.insert(
            xss_profile.to_string(),
            ProfileConfig {
                servers: vec![xss_server.to_string(), "github".to_string()],
                expose_user_secrets: true,
                tools: Default::default(),
                assets: Vec::new(),
            },
        );

        let (_dir, svc, router) =
            setup_service_with_config(Some("https://vaulty.example".into()), cfg);

        let xss_name = r#"<script>alert("xss")</script>'&"#;
        let xss_redirect = "https://claude.ai/cb?a=1&b=%22%3Cscript%3E";
        let client_id = register_test_client(&router, xss_name, xss_redirect).await;

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = compute_pkce_s256(verifier);

        let closed_known_uri = format!(
            "/oauth/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", xss_redirect),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("state", "st123"),
            ])
        );
        let closed_unknown_uri = format!(
            "/oauth/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", "client_does_not_exist"),
                ("redirect_uri", "https://evil.example/cb"),
                ("code_challenge", "bad"),
                ("code_challenge_method", "plain"),
            ])
        );

        // Both known and unknown client_id return the exact same closed-pairing error (no oracle)
        let r_known = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&closed_known_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let r_unknown = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&closed_unknown_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_known.status(), StatusCode::FORBIDDEN);
        assert_eq!(r_unknown.status(), StatusCode::FORBIDDEN);
        assert_eq!(text_body(r_known).await, text_body(r_unknown).await);

        // Open pairing for xss_profile
        svc.pairing
            .start_pairing(xss_profile, Some("https://vaulty.example/mcp".into()), 300);

        // Reject plain PKCE and invalid S256 challenge length
        let plain_uri = format!(
            "/oauth/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", xss_redirect),
                ("code_challenge", &challenge),
                ("code_challenge_method", "plain"),
            ])
        );
        assert_eq!(
            router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(&plain_uri)
                        .body(Body::empty())
                        .unwrap()
                )
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );

        let short_challenge_uri = format!(
            "/oauth/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", xss_redirect),
                ("code_challenge", "short"),
                ("code_challenge_method", "S256"),
            ])
        );
        assert_eq!(
            router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(&short_challenge_uri)
                        .body(Body::empty())
                        .unwrap()
                )
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );

        // Valid GET renders escaped HTML, expose_user_secrets warning, security headers & Secure cookie
        let ok_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&closed_known_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_consent_headers(&ok_resp, true);
        let cookie = extract_cookie_pair(&ok_resp);
        let html = text_body(ok_resp).await;
        assert!(!html.contains(r#"<script>alert("xss")</script>"#));
        assert!(html.contains(r#"&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;&#x27;&amp;"#));
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!html.contains("<svg onload=alert(2)>"));
        assert!(html.contains("&lt;svg onload=alert(2)&gt;"));
        assert!(html.contains("https://claude.ai/cb?a=1&amp;b=%22%3Cscript%3E"));
        assert!(html.contains("user-namespace secrets"));
        assert!(!html.contains("disabled_srv"));

        // Nonce is stored hashed (raw nonce not present as key in map)
        let nonce = extract_csrf_nonce(&html);
        assert!(!svc.pending_consent.lock().unwrap().contains_key(&nonce));
        assert!(svc
            .pending_consent
            .lock()
            .unwrap()
            .contains_key(&sha256_hex(&nonce)));

        let deny_form = form_encode(&[("csrf_nonce", &nonce), ("action", "deny")]);

        // Missing CSRF cookie rejected without consuming pending consent
        assert_eq!(
            router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/authorize")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(deny_form.clone()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // Wrong CSRF cookie rejected without consuming pending consent
        assert_eq!(
            router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/authorize")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .header(header::COOKIE, "vaulty_csrf=deadbeef")
                        .body(Body::from(deny_form.clone()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // Valid nonce + matching cookie denies and clears cookie
        let deny_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, cookie.clone())
                    .body(Body::from(deny_form.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deny_resp.status(), StatusCode::FOUND);
        assert!(deny_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
        let loc = deny_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let qp: HashMap<_, _> = Url::parse(loc)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        assert_eq!(qp.get("error").map(String::as_str), Some("access_denied"));
        assert_eq!(qp.get("state").map(String::as_str), Some("st123"));

        // Replay rejected
        assert_eq!(
            router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/authorize")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .header(header::COOKIE, cookie)
                        .body(Body::from(deny_form))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn authorize_post_rejects_profile_swap_and_rerenders_wrong_pin_until_lockout() {
        let (_dir, svc, router) = setup_service(None);
        let client_id = register_test_client(&router, "Local", "http://127.0.0.1:8765/cb").await;
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = compute_pkce_s256(verifier);
        let auth_uri = format!(
            "/oauth/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", "http://127.0.0.1:8765/cb"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ])
        );

        // HTTP loopback omits Secure attribute on cookie; safe profile hides secrets warning
        let dto_safe = svc.pairing.start_pairing("safe", None, 300);
        let resp_safe = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&auth_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_consent_headers(&resp_safe, false);
        let cookie_safe = extract_cookie_pair(&resp_safe);
        let html_safe = text_body(resp_safe).await;
        assert!(!html_safe.contains("user-namespace secrets"));
        let nonce_safe = extract_csrf_nonce(&html_safe);

        // Swap active pairing profile from "safe" to "work" between GET and POST -> rejected
        let dto_work = svc.pairing.start_pairing("work", None, 300);
        let swap_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, cookie_safe)
                    .body(Body::from(form_encode(&[
                        ("csrf_nonce", &nonce_safe),
                        ("pin", dto_work.pin.expose()),
                        ("action", "approve"),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(swap_resp.status(), StatusCode::FORBIDDEN);
        assert!(
            svc.pairing.is_open(),
            "swap must not consume new pairing window"
        );
        let _ = dto_safe;

        // Wrong PIN attempts 1-2 re-render consent HTML with 403 + error banner; 3rd locks out
        let (nonce_w, cookie_w) = get_consent_nonce_and_cookie(&router, &auth_uri).await;
        let wrong_pin = if dto_work.pin.expose() == "000000" {
            "000001"
        } else {
            "000000"
        };
        for attempt in 1..=2 {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/authorize")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .header(header::COOKIE, cookie_w.clone())
                        .body(Body::from(form_encode(&[
                            ("csrf_nonce", &nonce_w),
                            ("pin", wrong_pin),
                            ("action", "approve"),
                        ])))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "attempt {attempt}");
            assert_consent_headers(&resp, false);
            let body = text_body(resp).await;
            assert!(body.contains("Invalid pairing PIN"));
            assert!(body.contains(&nonce_w));
        }

        let lockout_resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, cookie_w)
                    .body(Body::from(form_encode(&[
                        ("csrf_nonce", &nonce_w),
                        ("pin", wrong_pin),
                        ("action", "approve"),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lockout_resp.status(), StatusCode::FORBIDDEN);
        assert!(!svc.pairing.is_open());
    }

    #[tokio::test]
    async fn full_oauth21_pkce_flow_bounds_mismatches_reuse_detection_and_revocation() {
        let (_dir, svc, router) = setup_service(Some("https://vaulty.example".into()));
        let client_id =
            register_test_client(&router, "Claude", "https://claude.ai/api/mcp/auth_callback")
                .await;
        let other_client_id =
            register_test_client(&router, "Other", "https://other.example/cb").await;

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = compute_pkce_s256(verifier);
        let auth_uri = format!(
            "/oauth/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("state", "csrf-client-state"),
            ])
        );

        // Expired pending consent nonce rejected
        let dto_exp = svc.pairing.start_pairing("work", None, 300);
        let (nonce_exp, cookie_exp) = get_consent_nonce_and_cookie(&router, &auth_uri).await;
        svc.pending_consent
            .lock()
            .unwrap()
            .get_mut(&sha256_hex(&nonce_exp))
            .unwrap()
            .expires_at_unix = 0;
        let expired_consent_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, cookie_exp)
                    .body(Body::from(form_encode(&[
                        ("csrf_nonce", &nonce_exp),
                        ("pin", dto_exp.pin.expose()),
                        ("action", "approve"),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(expired_consent_resp.status(), StatusCode::FORBIDDEN);

        // Code verifier boundary lengths (<43, >128) & invalid chars rejected
        for bad_verifier in [
            "a".repeat(42),
            "a".repeat(129),
            format!("{}!", "a".repeat(42)),
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/token")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(form_encode(&[
                            ("grant_type", "authorization_code"),
                            ("code", "dummy"),
                            ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                            ("client_id", &client_id),
                            ("code_verifier", &bad_verifier),
                        ])))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_token_no_cache_headers(&resp);
            assert_eq!(json_body(resp).await["error"], "invalid_grant");
        }

        // Expired auth code rejected
        let code_exp = approve_and_get_code(&router, &svc, "work", &auth_uri).await;
        svc.auth_codes
            .lock()
            .unwrap()
            .get_mut(&sha256_hex(&code_exp))
            .unwrap()
            .expires_at_unix = 0;
        let exp_code_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("grant_type", "authorization_code"),
                        ("code", &code_exp),
                        ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                        ("client_id", &client_id),
                        ("code_verifier", verifier),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exp_code_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(exp_code_resp).await["error"], "invalid_grant");

        // Mismatched client_id / redirect_uri on authorization_code grant rejected
        let code_bad_cid = approve_and_get_code(&router, &svc, "work", &auth_uri).await;
        let bad_cid_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("grant_type", "authorization_code"),
                        ("code", &code_bad_cid),
                        ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                        ("client_id", &other_client_id),
                        ("code_verifier", verifier),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_cid_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(bad_cid_resp).await["error"], "invalid_grant");

        let code_bad_ru = approve_and_get_code(&router, &svc, "work", &auth_uri).await;
        let bad_ru_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("grant_type", "authorization_code"),
                        ("code", &code_bad_ru),
                        ("redirect_uri", "https://other.example/cb"),
                        ("client_id", &client_id),
                        ("code_verifier", verifier),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_ru_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(bad_ru_resp).await["error"], "invalid_grant");

        // Valid authorization code exchange (stored hashed)
        let code = approve_and_get_code(&router, &svc, "work", &auth_uri).await;
        assert!(!svc.auth_codes.lock().unwrap().contains_key(&code));
        assert!(svc
            .auth_codes
            .lock()
            .unwrap()
            .contains_key(&sha256_hex(&code)));

        let token_body = form_encode(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
            ("client_id", &client_id),
            ("code_verifier", verifier),
        ]);
        let token_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(token_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_resp.status(), StatusCode::OK);
        assert_token_no_cache_headers(&token_resp);
        let tok_json = json_body(token_resp).await;
        let jwt1 = tok_json["access_token"].as_str().unwrap().to_string();
        let rt1 = tok_json["refresh_token"].as_str().unwrap().to_string();
        let claims1 = svc.verify_oauth_jwt(&jwt1).unwrap();
        assert_eq!(claims1.client_id, client_id);
        assert_eq!(claims1.profile, "work");

        // Auth code replay rejected
        assert_eq!(
            router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/token")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(token_body))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );

        // Refresh grant with mismatched client_id fails WITHOUT destroying rt1
        let mismatch_rt_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("grant_type", "refresh_token"),
                        ("refresh_token", &rt1),
                        ("client_id", &other_client_id),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mismatch_rt_resp.status(), StatusCode::BAD_REQUEST);
        assert_token_no_cache_headers(&mismatch_rt_resp);
        assert_eq!(json_body(mismatch_rt_resp).await["error"], "invalid_grant");

        // Legitimate refresh rotation succeeds (JSON payload)
        let refresh_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "grant_type": "refresh_token",
                            "refresh_token": rt1,
                            "client_id": client_id,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(refresh_resp.status(), StatusCode::OK);
        assert_token_no_cache_headers(&refresh_resp);
        let refreshed_json = json_body(refresh_resp).await;
        let jwt2 = refreshed_json["access_token"].as_str().unwrap().to_string();
        let rt2 = refreshed_json["refresh_token"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(rt1, rt2);
        assert!(svc.verify_oauth_jwt(&jwt2).is_ok());

        // Presenting old rt1 triggers reuse detection -> invalidates rt2 AND jwt2
        let reuse_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("grant_type", "refresh_token"),
                        ("refresh_token", &rt1),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reuse_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(reuse_resp).await["error"], "invalid_grant");
        assert!(svc.verify_oauth_jwt(&jwt2).is_err());

        let rt2_after_reuse = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("grant_type", "refresh_token"),
                        ("refresh_token", &rt2),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rt2_after_reuse.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(rt2_after_reuse).await["error"], "invalid_grant");

        // Internal error maps to RFC 6749 §5.2 "server_error"
        let err_resp = map_remote_error_no_store(RemoteError::Internal("secret-detail".into()));
        assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_token_no_cache_headers(&err_resp);
        let err_json = json_body(err_resp).await;
        assert_eq!(err_json["error"], "server_error");
        assert!(!err_json.to_string().contains("secret-detail"));

        // Unsupported grant_type rejected
        let bad_grant = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("grant_type=client_credentials"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_grant.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_body(bad_grant).await["error"],
            "unsupported_grant_type"
        );
    }
}
