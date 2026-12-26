use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};

use axum::extract::{Form, FromRequest, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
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
use zeroize::Zeroizing;

use crate::error::RemoteError;
use crate::jwt::{issue_access_token, verify_access_token, JwtClaims, ACCESS_TOKEN_TTL_SECS};
use crate::pairing::PairingManager;
use crate::state_store::{generate_random_hex, unix_now, StateStore};
use vaulty_vault::SecretStore;

/// Lifetime for an interactive consent CSRF nonce (5 minutes).
pub const CONSENT_TTL_SECS: u64 = 300;
/// Lifetime for a single-use OAuth 2.1 authorization code (2 minutes).
pub const AUTH_CODE_TTL_SECS: u64 = 120;
/// Lifetime for rotated OAuth refresh tokens (30 days).
pub const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 86_400;

const MAX_PENDING_CONSENT: usize = 512;
const MAX_AUTH_CODES: usize = 512;
const PAIRING_DISABLED_MSG: &str =
    "Pairing mode is disabled. Run `vaulty pair` or press `p` in the TUI.";

#[derive(Clone)]
struct PendingConsent {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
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
    pending_consent: StdMutex<HashMap<String, PendingConsent>>,
    auth_codes: StdMutex<HashMap<String, AuthCodeRecord>>,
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

    /// Revokes an OAuth client, deleting its tokens and invalidating its active JWT JTIs.
    pub fn revoke_client(&self, client_id: &str) -> Result<bool, RemoteError> {
        self.state_store.revoke_client(client_id)
    }

    /// Verifies an Ed25519 OAuth JWT access token (signature, `exp`, `iss`, `aud`, and revocation).
    pub fn verify_oauth_jwt(&self, token: &str) -> Result<JwtClaims, RemoteError> {
        let seed = self.vault.get_or_create_oauth_signing_seed()?;
        let base = self.base_url();
        let claims = verify_access_token(&seed, token, &base, &base, unix_now())?;
        if self.state_store.is_jti_revoked(&claims.jti) {
            return Err(RemoteError::Unauthorized("JWT has been revoked".into()));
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

/// Validates an OAuth redirect URI per OAuth 2.1 / RFC 8252:
/// accepts ONLY `https://` with non-empty host (no fragment, no embedded credentials)
/// OR `http://127.0.0.1` / `http://localhost` / `http://[::1]` (no fragment, no credentials).
#[must_use]
pub fn is_allowed_redirect_uri(uri: &str) -> bool {
    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    if parsed.cannot_be_a_base() {
        return false;
    }
    if parsed.fragment().is_some() || uri.contains('#') {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    // Reject ambiguous triple-slash authorities (`https:///path`) where WHATWG and RFC 3986
    // parsers disagree on empty host vs host promotion.
    let lower = uri.to_ascii_lowercase();
    if lower.starts_with("https:///") || lower.starts_with("http:///") {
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
) -> Result<Response, RemoteError> {
    if req.redirect_uris.is_empty() {
        return Err(RemoteError::BadRequest(
            "redirect_uris must be a non-empty array".into(),
        ));
    }
    for uri in &req.redirect_uris {
        if !is_allowed_redirect_uri(uri) {
            return Err(RemoteError::BadRequest(
                "invalid redirect_uri: must be https:// or loopback http:// without fragments or credentials".into(),
            ));
        }
    }

    let client_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("MCP Client");
    let bounded_name: String = client_name.chars().take(128).collect();
    let profile = svc
        .pairing
        .active_profile()
        .unwrap_or_else(|| svc.default_profile());

    let record = svc
        .state_store
        .register_client(&bounded_name, req.redirect_uris, &profile)?;

    let body = RegisterClientResponse {
        client_id: record.client_id,
        client_name: record.client_name,
        redirect_uris: record.redirect_uris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
    };

    Ok((StatusCode::CREATED, Json(body)).into_response())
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
) -> Result<Response, RemoteError> {
    if query.client_id.trim().is_empty() {
        return Err(RemoteError::BadRequest("client_id is required".into()));
    }
    let Some(client) = svc.state_store.get_client(&query.client_id) else {
        return Err(RemoteError::BadRequest("unknown client_id".into()));
    };

    if query.redirect_uri.is_empty()
        || !client
            .redirect_uris
            .iter()
            .any(|u| u == &query.redirect_uri)
        || !is_allowed_redirect_uri(&query.redirect_uri)
    {
        return Err(RemoteError::BadRequest(
            "redirect_uri does not match registered client redirect_uris".into(),
        ));
    }

    if query.response_type != "code" {
        return Err(RemoteError::BadRequest(
            "unsupported response_type: must be 'code'".into(),
        ));
    }

    if query.code_challenge.trim().is_empty()
        || query.code_challenge.len() > 256
        || query.code_challenge_method != "S256"
    {
        return Err(RemoteError::BadRequest(
            "PKCE code_challenge and code_challenge_method=S256 are required".into(),
        ));
    }

    if !svc.pairing.is_open() {
        return Err(RemoteError::Forbidden(PAIRING_DISABLED_MSG.into()));
    }

    let profile = svc
        .pairing
        .active_profile()
        .unwrap_or_else(|| svc.default_profile());
    let servers = svc.hub.profile_servers(&profile);

    let now = unix_now();
    let csrf_nonce = generate_random_hex(32).as_str().to_string();
    {
        let mut pending = svc
            .pending_consent
            .lock()
            .map_err(|_| RemoteError::Internal("pending consent lock poisoned".into()))?;
        pending.retain(|_, entry| entry.expires_at_unix > now);
        if pending.len() >= MAX_PENDING_CONSENT {
            return Err(RemoteError::BadRequest(
                "too many pending authorization requests".into(),
            ));
        }
        pending.insert(
            csrf_nonce.clone(),
            PendingConsent {
                client_id: client.client_id.clone(),
                redirect_uri: query.redirect_uri.clone(),
                code_challenge: query.code_challenge,
                state: query.state,
                expires_at_unix: now.saturating_add(CONSENT_TTL_SECS),
            },
        );
    }

    let html = render_consent_html(
        &client.client_name,
        &query.redirect_uri,
        &profile,
        &servers,
        &csrf_nonce,
    );

    Ok((
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                ),
            ),
        ],
        Html(html),
    )
        .into_response())
}

fn render_consent_html(
    client_name: &str,
    redirect_uri: &str,
    profile: &str,
    servers: &[String],
    csrf_nonce: &str,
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
    Form(form): Form<AuthorizeForm>,
) -> Result<Response, RemoteError> {
    if form.csrf_nonce.trim().is_empty() {
        return Err(RemoteError::Forbidden(
            "missing or invalid authorization request nonce".into(),
        ));
    }

    let now = unix_now();
    let pending = {
        let mut map = svc
            .pending_consent
            .lock()
            .map_err(|_| RemoteError::Internal("pending consent lock poisoned".into()))?;
        map.retain(|_, entry| entry.expires_at_unix > now);
        map.remove(&form.csrf_nonce)
    };

    let Some(pending) = pending else {
        return Err(RemoteError::Forbidden(
            "invalid or expired authorization request".into(),
        ));
    };

    if pending.expires_at_unix <= now {
        return Err(RemoteError::Forbidden(
            "authorization request expired".into(),
        ));
    }

    if form.action == "deny" {
        let location = build_redirect_url(
            &pending.redirect_uri,
            &[("error", "access_denied")],
            pending.state.as_deref(),
        )?;
        return redirect_302(&location);
    }

    if !form.action.is_empty() && form.action != "approve" {
        return Err(RemoteError::BadRequest("invalid consent action".into()));
    }

    let verified_profile = match svc.pairing.verify_pin(form.pin.trim()) {
        Ok(profile) => profile,
        Err(err) => {
            if svc.pairing.is_open() && pending.expires_at_unix > unix_now() {
                if let Ok(mut map) = svc.pending_consent.lock() {
                    map.insert(form.csrf_nonce, pending);
                }
            }
            return Err(err);
        }
    };

    let auth_code = generate_random_hex(32).as_str().to_string();
    let code_now = unix_now();
    {
        let mut codes = svc
            .auth_codes
            .lock()
            .map_err(|_| RemoteError::Internal("auth codes lock poisoned".into()))?;
        codes.retain(|_, rec| rec.expires_at_unix > code_now);
        if codes.len() >= MAX_AUTH_CODES {
            return Err(RemoteError::BadRequest(
                "too many pending authorization codes".into(),
            ));
        }
        codes.insert(
            auth_code.clone(),
            AuthCodeRecord {
                client_id: pending.client_id,
                redirect_uri: pending.redirect_uri.clone(),
                code_challenge: pending.code_challenge,
                profile: verified_profile,
                expires_at_unix: code_now.saturating_add(AUTH_CODE_TTL_SECS),
            },
        );
    }

    let location = build_redirect_url(
        &pending.redirect_uri,
        &[("code", &auth_code)],
        pending.state.as_deref(),
    )?;
    redirect_302(&location)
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

fn redirect_302(location: &str) -> Result<Response, RemoteError> {
    let header_val = HeaderValue::from_str(location)
        .map_err(|err| RemoteError::Internal(format!("invalid redirect location: {err}")))?;
    Ok((
        StatusCode::FOUND,
        [
            (header::LOCATION, header_val),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
    )
        .into_response())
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
            Err(_) => {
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
            Err(_) => {
                return oauth_token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "malformed form-urlencoded token request",
                );
            }
        }
    };

    match params.grant_type.as_str() {
        "authorization_code" => handle_authorization_code_grant(&svc, params),
        "refresh_token" => handle_refresh_token_grant(&svc, params),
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

    let now = unix_now();
    let record = {
        let Ok(mut codes) = svc.auth_codes.lock() else {
            return internal_token_error("auth codes lock poisoned");
        };
        codes.retain(|_, rec| rec.expires_at_unix > now);
        codes.remove(&code)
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

    if svc.state_store.get_client(&client_id).is_none() {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "unknown or revoked client",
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

    let refresh_token = generate_random_hex(32);
    if let Err(err) = svc.state_store.store_refresh_token(
        refresh_token.as_str(),
        &client_id,
        &record.profile,
        REFRESH_TOKEN_TTL_SECS,
    ) {
        return map_remote_error_no_store(err);
    }

    issue_token_pair_response(svc, &client_id, &record.profile, refresh_token)
}

fn handle_refresh_token_grant(svc: &OAuthService, params: TokenRequest) -> Response {
    let Some(old_refresh_token) = params.refresh_token.filter(|s| !s.is_empty()) else {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "refresh_token is required",
        );
    };

    let new_refresh_token = generate_random_hex(32);
    let (client_id, profile) = match svc.state_store.rotate_refresh_token(
        &old_refresh_token,
        new_refresh_token.as_str(),
        REFRESH_TOKEN_TTL_SECS,
    ) {
        Ok(pair) => pair,
        Err(RemoteError::Unauthorized(msg)) => {
            return oauth_token_error(StatusCode::BAD_REQUEST, "invalid_grant", &msg);
        }
        Err(err) => return map_remote_error_no_store(err),
    };

    if params
        .client_id
        .as_deref()
        .is_some_and(|cid| !cid.is_empty() && cid != client_id)
    {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "client_id mismatch",
        );
    }

    if svc.state_store.get_client(&client_id).is_none() {
        return oauth_token_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "unknown or revoked client",
        );
    }

    issue_token_pair_response(svc, &client_id, &profile, new_refresh_token)
}

fn issue_token_pair_response(
    svc: &OAuthService,
    client_id: &str,
    profile: &str,
    refresh_token: Zeroizing<String>,
) -> Response {
    let seed = match svc.vault.get_or_create_oauth_signing_seed() {
        Ok(seed) => seed,
        Err(err) => return map_remote_error_no_store(RemoteError::Vault(err)),
    };

    let base = svc.base_url();
    let (access_token, jti, exp_unix) = match issue_access_token(
        &seed,
        &base,
        &base,
        client_id,
        profile,
        ACCESS_TOKEN_TTL_SECS,
    ) {
        Ok(tuple) => tuple,
        Err(err) => return map_remote_error_no_store(err),
    };

    svc.state_store.record_issued_jti(client_id, &jti, exp_unix);
    if let Err(err) = svc.state_store.touch_client(client_id) {
        return map_remote_error_no_store(err);
    }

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

fn internal_token_error(msg: &str) -> Response {
    map_remote_error_no_store(RemoteError::Internal(msg.into()))
}

fn map_remote_error_no_store(err: RemoteError) -> Response {
    let mut resp = err.into_response();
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
            },
        );
        cfg
    }

    fn setup_service(public_url: Option<String>) -> (tempfile::TempDir, Arc<OAuthService>, Router) {
        let dir = tempdir().unwrap();
        let state_store = Arc::new(StateStore::new(dir.path().join("state.json")).unwrap());
        let pairing = Arc::new(PairingManager::new());
        let vault: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::unlocked());
        let hub = Arc::new(McpHub::new(
            test_config(),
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

    #[tokio::test]
    async fn oauth_metadata_endpoints_advertise_s256_and_public_url() {
        let (_dir, svc, router) = setup_service(None);

        // Fallback to local 127.0.0.1:<local_port> when no tunnel is active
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

        // Update public_url with trailing slash to ensure normalization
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

        // Debug must redact vault secrets and internal maps
        let dbg = format!("{svc:?}");
        assert!(dbg.contains("OAuthService"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn dcr_rejects_non_https_non_loopback_redirect_uris() {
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
            "https://claude.ai/cb#fragment",
            "http://127.0.0.1:8080/cb#frag",
            "https:///missing-host",
            "javascript:alert(1)",
            "file:///etc/passwd",
        ] {
            assert!(!is_allowed_redirect_uri(bad), "should reject {bad}");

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

        // Mixed valid + invalid rejected
        let mixed_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"client_name":"Mixed","redirect_uris":["https://claude.ai/cb","http://evil.com/cb"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mixed_resp.status(), StatusCode::BAD_REQUEST);

        // Valid DCR succeeds with 201 Created
        let ok_resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback","http://127.0.0.1:4321/cb"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::CREATED);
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
    async fn authorize_blocked_when_pairing_closed_and_escapes_xss_in_consent_html() {
        let (_dir, svc, router) = setup_service(Some("https://vaulty.example".into()));

        let xss_name = r#"<script>alert("xss")</script>'&"#;
        let reg_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "client_name": xss_name,
                            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_resp.status(), StatusCode::CREATED);
        let client_id = json_body(reg_resp).await["client_id"]
            .as_str()
            .unwrap()
            .to_string();

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = compute_pkce_s256(verifier);

        // Pairing closed -> 403 Forbidden with clear CLI/TUI instruction
        let closed_uri = format!(
            "/oauth/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("state", "st123"),
            ])
        );
        let closed_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&closed_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(closed_resp.status(), StatusCode::FORBIDDEN);
        let closed_text = text_body(closed_resp).await;
        assert!(closed_text.contains(PAIRING_DISABLED_MSG));

        // Open pairing for "work"
        svc.pairing
            .start_pairing("work", Some("https://vaulty.example/mcp".into()), 300);

        // Reject plain PKCE and mismatched redirect_uri
        let plain_uri = format!(
            "/oauth/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "plain"),
            ])
        );
        let plain_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&plain_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(plain_resp.status(), StatusCode::BAD_REQUEST);

        let mismatch_uri = format!(
            "/oauth/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", &client_id),
                ("redirect_uri", "https://evil.example/cb"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ])
        );
        let mismatch_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&mismatch_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mismatch_resp.status(), StatusCode::BAD_REQUEST);

        // Valid GET /oauth/authorize renders escaped HTML consent page
        let ok_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&closed_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let html = text_body(ok_resp).await;
        assert!(!html.contains(r#"<script>alert("xss")</script>"#));
        assert!(html.contains(r#"&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;&#x27;&amp;"#));
        assert!(html.contains("work"));
        assert!(html.contains("github"));
        assert!(html.contains("postgres"));
        assert!(!html.contains("disabled_srv"));

        // Deny action redirects 302 with access_denied and consumes csrf_nonce
        let nonce = extract_csrf_nonce(&html);
        let deny_form = form_encode(&[("csrf_nonce", &nonce), ("action", "deny")]);
        let deny_resp = router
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
            .unwrap();
        assert_eq!(deny_resp.status(), StatusCode::FOUND);
        let loc = deny_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let parsed = Url::parse(loc).unwrap();
        let qp: HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(qp.get("error").map(String::as_str), Some("access_denied"));
        assert_eq!(qp.get("state").map(String::as_str), Some("st123"));

        // Replaying consumed csrf_nonce must be rejected with 403
        let replay_resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(deny_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn full_oauth21_pkce_flow_rotation_replay_protection_and_revocation() {
        let (_dir, svc, router) = setup_service(Some("https://vaulty.example".into()));

        // 1. DCR registration
        let reg_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg_resp.status(), StatusCode::CREATED);
        let client_id = json_body(reg_resp).await["client_id"]
            .as_str()
            .unwrap()
            .to_string();

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let wrong_verifier = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let challenge = compute_pkce_s256(verifier);

        let authorize_uri = format!(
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

        // 2. Open pairing & test 3 wrong PIN attempts lock out the window
        let dto1 =
            svc.pairing
                .start_pairing("work", Some("https://vaulty.example/mcp".into()), 300);
        let wrong_pin = if dto1.pin.expose() == "000000" {
            "000001"
        } else {
            "000000"
        };

        let consent_resp1 = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&authorize_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(consent_resp1.status(), StatusCode::OK);
        let nonce1 = extract_csrf_nonce(&text_body(consent_resp1).await);

        for attempt in 1..=3 {
            let body = form_encode(&[
                ("csrf_nonce", &nonce1),
                ("pin", wrong_pin),
                ("action", "approve"),
            ]);
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/oauth/authorize")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "attempt {attempt}");
        }
        assert!(!svc.pairing.is_open(), "3 wrong PINs must lock out pairing");

        // Even with the right PIN after lockout, nonce1 is burned and pairing is closed
        let post_lockout = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("csrf_nonce", &nonce1),
                        ("pin", dto1.pin.expose()),
                        ("action", "approve"),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_lockout.status(), StatusCode::FORBIDDEN);

        // 3. Re-open pairing -> approve -> test wrong PKCE verifier rejected (and consumes code)
        let dto2 =
            svc.pairing
                .start_pairing("work", Some("https://vaulty.example/mcp".into()), 300);
        let consent_resp2 = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&authorize_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let nonce2 = extract_csrf_nonce(&text_body(consent_resp2).await);

        let approve2 = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("csrf_nonce", &nonce2),
                        ("pin", dto2.pin.expose()),
                        ("action", "approve"),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(approve2.status(), StatusCode::FOUND);
        let code1 = Url::parse(
            approve2
                .headers()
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
        .into_owned();

        let bad_pkce_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("grant_type", "authorization_code"),
                        ("code", &code1),
                        ("redirect_uri", "https://claude.ai/api/mcp/auth_callback"),
                        ("client_id", &client_id),
                        ("code_verifier", wrong_verifier),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_pkce_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            bad_pkce_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-store"
        );
        assert_eq!(json_body(bad_pkce_resp).await["error"], "invalid_grant");

        // 4. Re-open pairing -> valid PIN -> valid PKCE verifier issues JWT + refresh token
        let dto3 =
            svc.pairing
                .start_pairing("work", Some("https://vaulty.example/mcp".into()), 300);
        let consent_resp3 = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&authorize_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let nonce3 = extract_csrf_nonce(&text_body(consent_resp3).await);

        let approve3 = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_encode(&[
                        ("csrf_nonce", &nonce3),
                        ("pin", dto3.pin.expose()),
                        ("action", "approve"),
                    ])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(approve3.status(), StatusCode::FOUND);
        assert!(
            !svc.pairing.is_open(),
            "valid PIN must close pairing window"
        );

        let loc3 = Url::parse(
            approve3
                .headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .unwrap();
        let qp3: HashMap<_, _> = loc3.query_pairs().into_owned().collect();
        assert_eq!(
            qp3.get("state").map(String::as_str),
            Some("csrf-client-state")
        );
        let code2 = qp3.get("code").unwrap().clone();

        let token_body = form_encode(&[
            ("grant_type", "authorization_code"),
            ("code", &code2),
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
        assert_eq!(
            token_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-store"
        );
        let tok_json = json_body(token_resp).await;
        assert_eq!(tok_json["token_type"], "Bearer");
        assert_eq!(tok_json["expires_in"], ACCESS_TOKEN_TTL_SECS);
        assert_eq!(tok_json["scope"], "mcp");
        let jwt1 = tok_json["access_token"].as_str().unwrap().to_string();
        let rt1 = tok_json["refresh_token"].as_str().unwrap().to_string();

        let claims1 = svc.verify_oauth_jwt(&jwt1).unwrap();
        assert_eq!(claims1.client_id, client_id);
        assert_eq!(claims1.profile, "work");

        // 5. Auth code replay rejected
        let replay_code_resp = router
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
            .unwrap();
        assert_eq!(replay_code_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(replay_code_resp).await["error"], "invalid_grant");

        // 6. Refresh token rotation (via JSON fallback!) invalidates old refresh token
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
        assert_eq!(
            refresh_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap(),
            "no-store"
        );
        let refreshed_json = json_body(refresh_resp).await;
        let jwt2 = refreshed_json["access_token"].as_str().unwrap().to_string();
        let rt2 = refreshed_json["refresh_token"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(rt1, rt2);
        assert!(svc.verify_oauth_jwt(&jwt2).is_ok());

        // Old refresh token replay rejected
        let old_rt_replay = router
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
        assert_eq!(old_rt_replay.status(), StatusCode::BAD_REQUEST);

        // Unsupported grant_type rejected
        let bad_grant = router
            .clone()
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

        // 7. Revoking client immediately rejects previously valid JWTs and remaining refresh tokens
        assert!(svc.revoke_client(&client_id).unwrap());
        assert!(svc.verify_oauth_jwt(&jwt1).is_err());
        assert!(svc.verify_oauth_jwt(&jwt2).is_err());

        let revoked_rt_resp = router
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
        assert_eq!(revoked_rt_resp.status(), StatusCode::BAD_REQUEST);
    }
}
