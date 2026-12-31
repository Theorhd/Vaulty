use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::FormRejection;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Form, Path, Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::{self, Stream};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use vaulty_core::ipc::{ApprovalDecision, ApprovalRequestDto};
use vaulty_mcp::protocol::{JsonRpcError, JsonRpcRequest, JsonRpcResponse, JSONRPC_VERSION};
use vaulty_mcp::{
    ClientSessionContext, ExposureView, TargetedNotification, RPC_ERR_INVALID_REQUEST,
};
use vaulty_vault::VaultError;
use zeroize::Zeroizing;

use crate::error::RemoteError;
use crate::oauth::{html_escape, oauth_router, OAuthService};
use crate::pairing::LocalApprovalTokens;
use crate::state_store::{constant_time_eq_hex, generate_random_hex, sha256_hex, unix_now};

/// Maximum HTTP request body size accepted on Streamable HTTP MCP endpoints (4 MiB).
pub const MAX_MCP_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum HTTP request body size accepted on loopback `/approve/{token}` endpoints (8 KiB).
pub const MAX_APPROVE_BODY_BYTES: usize = 8 * 1024;
/// Maximum number of concurrent HTTP MCP sessions tracked in memory.
pub const MAX_HTTP_SESSIONS: usize = 256;
/// Maximum number of concurrent HTTP MCP sessions allowed per authenticated subject.
pub const MAX_HTTP_SESSIONS_PER_SUBJECT: usize = 16;
/// Maximum number of concurrent Streamable HTTP SSE notification streams across the server.
pub const MAX_SSE_STREAMS: usize = 128;
/// Idle timeout for HTTP MCP sessions in seconds (30 minutes).
pub const HTTP_SESSION_IDLE_TIMEOUT_SECS: u64 = 1800;
/// Keep-alive comment interval for Streamable HTTP SSE streams in seconds.
pub const SSE_KEEPALIVE_SECS: u64 = 15;
/// Cookie name used for double-submit CSRF protection on `/approve/{token}`.
pub const APPROVAL_CSRF_COOKIE_NAME: &str = "vaulty_approve_csrf";

const MAX_MCP_BATCH_LEN: usize = 64;
const MAX_SESSION_ID_LEN: usize = 128;
const MAX_APPROVAL_TOKEN_LEN: usize = 128;
const MAX_PENDING_APPROVAL_CSRF: usize = 512;
const MAX_TARGET_HOSTS: usize = 8;
const APPROVAL_CSRF_MAX_TTL_SECS: u64 = 300;
const RPC_ERR_PARSE_ERROR: i32 = -32700;

const MCP_SESSION_ID_HEADER: HeaderName = HeaderName::from_static("mcp-session-id");
const SEC_FETCH_SITE_HEADER: HeaderName = HeaderName::from_static("sec-fetch-site");
const X_ACCEL_BUFFERING_HEADER: HeaderName = HeaderName::from_static("x-accel-buffering");

const APPROVAL_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

const PROXY_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-forwarded-server",
    "forwarded",
    "via",
    "cf-connecting-ip",
    "cf-ray",
    "cf-visitor",
    "cdn-loop",
    "true-client-ip",
    "x-real-ip",
    "tailscale-user-login",
    "tailscale-user-name",
    "tailscale-funnel-request",
];

#[derive(Debug, Clone)]
struct HttpSessionEntry {
    subject_id: String,
    local_token_hash: Option<String>,
    oauth_token_epoch: Option<u64>,
    view: ExposureView,
    client_name: String,
    last_activity_unix: u64,
    cancel: CancellationToken,
}

type CancelledSession = (String, CancellationToken);

#[derive(Debug, Default)]
struct HttpSessionRegistry {
    sessions: StdMutex<HashMap<String, HttpSessionEntry>>,
}

struct SseStreamGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for SseStreamGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_sse_slot(active: &Arc<AtomicUsize>) -> Option<SseStreamGuard> {
    let mut current = active.load(Ordering::Acquire);
    loop {
        if current >= MAX_SSE_STREAMS {
            return None;
        }
        match active.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(SseStreamGuard {
                    active: Arc::clone(active),
                });
            }
            Err(observed) => current = observed,
        }
    }
}

impl HttpSessionRegistry {
    fn collect_expired(
        map: &mut HashMap<String, HttpSessionEntry>,
        now: u64,
    ) -> Vec<CancelledSession> {
        let expired_ids: Vec<String> = map
            .iter()
            .filter(|(_, entry)| {
                now.saturating_sub(entry.last_activity_unix) >= HTTP_SESSION_IDLE_TIMEOUT_SECS
            })
            .map(|(sid, _)| sid.clone())
            .collect();
        let mut expired = Vec::with_capacity(expired_ids.len());
        for sid in expired_ids {
            if let Some(entry) = map.remove(&sid) {
                expired.push((sid, entry.cancel));
            }
        }
        expired
    }

    fn find_key_ct(map: &HashMap<String, HttpSessionEntry>, candidate: &str) -> Option<String> {
        let mut matched: Option<String> = None;
        for key in map.keys() {
            if constant_time_eq_hex(key, candidate) {
                matched = Some(key.clone());
            }
        }
        matched
    }

    fn create(
        &self,
        auth: &AuthenticatedClient,
        view: ExposureView,
        parent_cancel: &CancellationToken,
    ) -> Result<(String, Vec<CancelledSession>), RemoteError> {
        let now = unix_now();
        let session_id = generate_random_hex(16).as_str().to_string();
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| RemoteError::Internal("session registry lock poisoned".into()))?;
        let expired = Self::collect_expired(&mut map, now);
        if map.len() >= MAX_HTTP_SESSIONS {
            return Err(RemoteError::TooManyRequests(
                "maximum active MCP sessions reached".into(),
            ));
        }
        let subject_sessions = map
            .values()
            .filter(|entry| entry.subject_id == auth.subject_id)
            .count();
        if subject_sessions >= MAX_HTTP_SESSIONS_PER_SUBJECT {
            return Err(RemoteError::TooManyRequests(
                "maximum active MCP sessions reached for client".into(),
            ));
        }
        map.insert(
            session_id.clone(),
            HttpSessionEntry {
                subject_id: auth.subject_id.clone(),
                local_token_hash: auth.local_token_hash.clone(),
                oauth_token_epoch: auth.oauth_token_epoch,
                view,
                client_name: auth.client_name.clone(),
                last_activity_unix: now,
                cancel: parent_cancel.child_token(),
            },
        );
        Ok((session_id, expired))
    }

    fn validate_and_touch(
        &self,
        session_id: &str,
        auth: &AuthenticatedClient,
        view: &ExposureView,
    ) -> (Option<CancelledSession>, Vec<CancelledSession>) {
        if session_id.is_empty() || session_id.len() > MAX_SESSION_ID_LEN {
            return (None, Vec::new());
        }
        let now = unix_now();
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let mut expired = Self::collect_expired(&mut map, now);
        let Some(matched_key) = Self::find_key_ct(&map, session_id) else {
            return (None, expired);
        };
        let Some(entry) = map.get_mut(&matched_key) else {
            return (None, expired);
        };
        if entry.subject_id != auth.subject_id || &entry.view != view {
            return (None, expired);
        }
        if entry.oauth_token_epoch != auth.oauth_token_epoch {
            if let Some(removed) = map.remove(&matched_key) {
                expired.push((matched_key, removed.cancel));
            }
            return (None, expired);
        }
        entry.last_activity_unix = now;
        (
            Some((entry.client_name.clone(), entry.cancel.clone())),
            expired,
        )
    }

    fn remove_bound(
        &self,
        session_id: &str,
        subject_id: &str,
        view: &ExposureView,
    ) -> (Option<CancellationToken>, Vec<CancelledSession>) {
        if session_id.is_empty() || session_id.len() > MAX_SESSION_ID_LEN {
            return (None, Vec::new());
        }
        let now = unix_now();
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let expired = Self::collect_expired(&mut map, now);
        let Some(matched_key) = Self::find_key_ct(&map, session_id) else {
            return (None, expired);
        };
        let matches = map
            .get(&matched_key)
            .is_some_and(|entry| entry.subject_id == subject_id && &entry.view == view);
        if !matches {
            return (None, expired);
        }
        let cancel = map.remove(&matched_key).map(|entry| entry.cancel);
        (cancel, expired)
    }

    fn remove_unconditional(&self, session_id: &str) -> Option<CancellationToken> {
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        map.remove(session_id).map(|entry| entry.cancel)
    }

    fn remove_by_subject(&self, subject_id: &str) -> Vec<CancelledSession> {
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let ids: Vec<String> = map
            .iter()
            .filter(|(_, entry)| entry.subject_id == subject_id)
            .map(|(sid, _)| sid.clone())
            .collect();
        let mut removed = Vec::with_capacity(ids.len());
        for sid in ids {
            if let Some(entry) = map.remove(&sid) {
                removed.push((sid, entry.cancel));
            }
        }
        removed
    }

    fn remove_by_subject_and_token_hash(
        &self,
        subject_id: &str,
        token_hash: &str,
    ) -> Vec<CancelledSession> {
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let ids: Vec<String> = map
            .iter()
            .filter(|(_, entry)| {
                entry.subject_id == subject_id
                    && entry
                        .local_token_hash
                        .as_deref()
                        .is_some_and(|h| constant_time_eq_hex(h, token_hash))
            })
            .map(|(sid, _)| sid.clone())
            .collect();
        let mut removed = Vec::with_capacity(ids.len());
        for sid in ids {
            if let Some(entry) = map.remove(&sid) {
                removed.push((sid, entry.cancel));
            }
        }
        removed
    }

    fn cleanup_idle(&self) -> Vec<CancelledSession> {
        let now = unix_now();
        let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        Self::collect_expired(&mut map, now)
    }

    fn active_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }
}

#[derive(Clone)]
struct PendingApprovalCsrf {
    approval_token_hash: String,
    cookie_token_hash: String,
    expires_at_unix: u64,
}

/// Shared state for Vaulty's Streamable HTTP MCP, OAuth 2.1, and loopback approval router.
#[derive(Clone)]
pub struct RemoteHttpState {
    pub oauth: Arc<OAuthService>,
    pub approval_tokens: Arc<LocalApprovalTokens>,
    pub cancel_token: CancellationToken,
    sessions: Arc<HttpSessionRegistry>,
    active_sse_streams: Arc<AtomicUsize>,
    approval_csrf: Arc<StdMutex<HashMap<String, PendingApprovalCsrf>>>,
}

impl fmt::Debug for RemoteHttpState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteHttpState")
            .field("oauth", &self.oauth)
            .field("approval_tokens", &self.approval_tokens)
            .field("sessions", &self.sessions)
            .field(
                "active_sse_streams",
                &self.active_sse_streams.load(Ordering::Relaxed),
            )
            .field(
                "approval_csrf_count",
                &self.approval_csrf.lock().map(|m| m.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl RemoteHttpState {
    /// Creates a new [`RemoteHttpState`] with empty session and approval-CSRF registries.
    #[must_use]
    pub fn new(
        oauth: Arc<OAuthService>,
        approval_tokens: Arc<LocalApprovalTokens>,
        cancel_token: CancellationToken,
    ) -> Self {
        Self {
            oauth,
            approval_tokens,
            cancel_token,
            sessions: Arc::new(HttpSessionRegistry::default()),
            active_sse_streams: Arc::new(AtomicUsize::new(0)),
            approval_csrf: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    /// Prunes idle HTTP MCP sessions, cancels their SSE streams, and closes them in [`vaulty_mcp::McpHub`].
    pub async fn cleanup_idle_sessions(&self) -> usize {
        let expired = self.sessions.cleanup_idle();
        let count = expired.len();
        self.close_expired_sessions(expired).await;
        count
    }

    /// Immediately removes and cancels all active HTTP MCP sessions (and SSE streams) for `subject_id`.
    /// Returns the removed session IDs so callers can also close them in [`vaulty_mcp::McpHub`].
    #[must_use]
    pub fn revoke_sessions_for_subject(&self, subject_id: &str) -> Vec<String> {
        let removed = self.sessions.remove_by_subject(subject_id);
        let mut sids = Vec::with_capacity(removed.len());
        for (sid, cancel) in removed {
            cancel.cancel();
            sids.push(sid);
        }
        sids
    }

    /// Immediately removes and cancels active local HTTP MCP sessions authenticated
    /// with `token_hash` for `subject_id`. Returns the removed session IDs so callers
    /// can close them in [`vaulty_mcp::McpHub`].
    #[must_use]
    pub fn revoke_sessions_for_local_token_hash(
        &self,
        subject_id: &str,
        token_hash: &str,
    ) -> Vec<String> {
        let removed = self
            .sessions
            .remove_by_subject_and_token_hash(subject_id, token_hash);
        let mut sids = Vec::with_capacity(removed.len());
        for (sid, cancel) in removed {
            cancel.cancel();
            sids.push(sid);
        }
        sids
    }

    /// Returns the current number of tracked HTTP MCP sessions.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions.active_count()
    }

    /// Returns the current number of open Streamable HTTP SSE notification streams.
    #[must_use]
    pub fn active_sse_stream_count(&self) -> usize {
        self.active_sse_streams.load(Ordering::Acquire)
    }

    async fn close_expired_sessions(&self, expired: Vec<CancelledSession>) {
        for (sid, cancel) in expired {
            cancel.cancel();
            self.oauth.hub.close_session(&sid).await;
        }
    }
}

/// Builds the loopback approval URL for a single-use approval token.
#[must_use]
pub fn approval_url(base_loopback_url: &str, token: &str) -> String {
    format!(
        "{}/approve/{token}",
        base_loopback_url.trim_end_matches('/')
    )
}

/// Builds the unified remote Axum router combining OAuth 2.1, Streamable HTTP MCP,
/// and the loopback-only human-in-the-loop approval page.
pub fn build_remote_router(state: RemoteHttpState) -> Router {
    let mcp_routes = Router::new()
        .route(
            "/mcp",
            post(mcp_default_post)
                .get(mcp_default_get)
                .delete(mcp_default_delete),
        )
        .route(
            "/p/{profile}/mcp",
            post(mcp_profile_post)
                .get(mcp_profile_get)
                .delete(mcp_profile_delete),
        )
        .route(
            "/s/{server}/mcp",
            post(mcp_server_post)
                .get(mcp_server_get)
                .delete(mcp_server_delete),
        )
        .layer(DefaultBodyLimit::max(MAX_MCP_BODY_BYTES))
        .with_state(state.clone());

    let approve_routes = Router::new()
        .route("/approve/{token}", get(approve_get).post(approve_post))
        .layer(DefaultBodyLimit::max(MAX_APPROVE_BODY_BYTES))
        .layer(middleware::from_fn(approve_security_headers))
        .with_state(state.clone());

    let oauth_routes = oauth_router(Arc::clone(&state.oauth));

    Router::new()
        .merge(oauth_routes)
        .merge(mcp_routes)
        .merge(approve_routes)
        .layer(middleware::from_fn_with_state(state, host_origin_guard))
}

// ---------------------------------------------------------------------------
// Host / Origin Anti-DNS-Rebinding & Loopback Guards
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedAuthority<'a> {
    host: &'a str,
    port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OriginAuthority {
    scheme: String,
    host: String,
    port: Option<u16>,
    effective_port: Option<u16>,
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

fn parse_valid_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = raw.parse().ok()?;
    (port >= 1).then_some(port)
}

fn parse_host_header(raw: &str) -> Option<ParsedAuthority<'_>> {
    if raw.is_empty()
        || raw.len() > 255
        || raw.trim() != raw
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@' | b'%'))
    {
        return None;
    }

    if let Some(after_bracket) = raw.strip_prefix('[') {
        let close_offset = after_bracket.find(']')?;
        let inner = &after_bracket[..close_offset];
        inner.parse::<Ipv6Addr>().ok()?;
        let host = &raw[..=close_offset + 1];
        let rest = &after_bracket[close_offset + 1..];
        let port = if rest.is_empty() {
            None
        } else {
            let port_str = rest.strip_prefix(':')?;
            Some(parse_valid_port(port_str)?)
        };
        return Some(ParsedAuthority { host, port });
    }

    if raw.contains('[') || raw.contains(']') {
        return None;
    }

    let (host, port) = match raw.split_once(':') {
        None => (raw, None),
        Some((h, port_str)) => {
            if port_str.contains(':') {
                return None;
            }
            (h, Some(parse_valid_port(port_str)?))
        }
    };

    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return None;
    }

    Some(ParsedAuthority { host, port })
}

fn authority_matches_url(req_auth: &ParsedAuthority<'_>, base_url: &str) -> bool {
    let Ok(url) = Url::parse(base_url) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let Some(url_host) = url.host_str() else {
        return false;
    };
    if !req_auth.host.eq_ignore_ascii_case(url_host) {
        return false;
    }
    match (req_auth.port, url.port()) {
        (None, None) => true,
        (Some(req_port), _) => url.port_or_known_default() == Some(req_port),
        (None, Some(_)) => false,
    }
}

fn parse_origin_authority(raw: &str) -> Option<OriginAuthority> {
    if raw.is_empty()
        || raw.len() > 512
        || raw.eq_ignore_ascii_case("null")
        || raw.trim() != raw
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'\\' | b'@' | b'?' | b'#'))
    {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return None;
    }
    let host = url.host_str()?.to_string();
    if host.is_empty() {
        return None;
    }
    Some(OriginAuthority {
        scheme: scheme.to_string(),
        host,
        port: url.port(),
        effective_port: url.port_or_known_default(),
    })
}

fn origin_matches_url(origin: &OriginAuthority, base_url: &str) -> bool {
    let Ok(url) = Url::parse(base_url) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let Some(url_host) = url.host_str() else {
        return false;
    };
    origin.scheme.eq_ignore_ascii_case(url.scheme())
        && origin.host.eq_ignore_ascii_case(url_host)
        && origin.effective_port == url.port_or_known_default()
}

fn origin_matches_request_target(
    origin: &OriginAuthority,
    host_auth: &ParsedAuthority<'_>,
    base_url: &str,
) -> bool {
    if !origin.host.eq_ignore_ascii_case(host_auth.host)
        || !origin_port_matches_host(origin, host_auth, base_url)
    {
        return false;
    }
    if is_loopback_host(host_auth.host) {
        origin.scheme.eq_ignore_ascii_case("http")
    } else {
        origin_matches_url(origin, base_url)
    }
}

fn origin_port_matches_host(
    origin: &OriginAuthority,
    host_auth: &ParsedAuthority<'_>,
    base_url: &str,
) -> bool {
    match host_auth.port {
        Some(p) => origin.effective_port == Some(p),
        None => {
            if is_loopback_host(host_auth.host) {
                origin.port.is_none()
            } else {
                Url::parse(base_url)
                    .ok()
                    .and_then(|u| u.port_or_known_default())
                    == origin.effective_port
            }
        }
    }
}

fn get_single_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let s = first.to_str().map_err(|_| ())?;
    Ok(Some(s))
}

fn extract_connect_addr(req: &Request) -> Option<SocketAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0)
}

/// Returns `true` only when the request arrived directly over loopback without proxy headers.
#[must_use]
pub fn is_direct_loopback(headers: &HeaderMap, peer_addr: Option<SocketAddr>) -> bool {
    if PROXY_HEADERS.iter().any(|name| headers.contains_key(*name)) {
        return false;
    }

    let Ok(Some(raw_host)) = get_single_header(headers, &header::HOST) else {
        return false;
    };
    let Some(host_auth) = parse_host_header(raw_host) else {
        return false;
    };
    if !is_loopback_host(host_auth.host) {
        return false;
    }

    if let Some(addr) = peer_addr {
        if !addr.ip().to_canonical().is_loopback() {
            return false;
        }
    }

    true
}

fn is_approve_path(path: &str) -> bool {
    path == "/approve" || path.starts_with("/approve/")
}

fn forbidden_response(description: &str, approval_headers: bool) -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "forbidden",
            "error_description": description,
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if approval_headers {
        insert_approval_security_headers(resp.headers_mut());
    }
    resp
}

async fn host_origin_guard(
    State(state): State<RemoteHttpState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let approve_path = is_approve_path(path);
    let base_url = state.oauth.base_url();

    let Ok(Some(raw_host)) = get_single_header(req.headers(), &header::HOST) else {
        return forbidden_response("missing or duplicate Host header", approve_path);
    };
    let Some(host_auth) = parse_host_header(raw_host) else {
        return forbidden_response("invalid Host header", approve_path);
    };

    let host_allowed =
        is_loopback_host(host_auth.host) || authority_matches_url(&host_auth, &base_url);
    if !host_allowed {
        return forbidden_response("Host header is not in the allowlist", approve_path);
    }

    if approve_path && !is_direct_loopback(req.headers(), extract_connect_addr(&req)) {
        return forbidden_response("approval endpoint is restricted to direct loopback", true);
    }

    let origin_opt = match get_single_header(req.headers(), &header::ORIGIN) {
        Ok(opt) => opt,
        Err(()) => return forbidden_response("duplicate or invalid Origin header", approve_path),
    };
    if let Some(raw_origin) = origin_opt {
        let Some(origin) = parse_origin_authority(raw_origin) else {
            return forbidden_response("invalid Origin header", approve_path);
        };
        let origin_allowed = if is_loopback_host(&origin.host) {
            origin_matches_request_target(&origin, &host_auth, &base_url)
        } else {
            origin_matches_url(&origin, &base_url)
        };
        if !origin_allowed {
            return forbidden_response("Origin header is not in the allowlist", approve_path);
        }

        if approve_path {
            if !origin.scheme.eq_ignore_ascii_case("http")
                || !is_loopback_host(&origin.host)
                || !origin_matches_request_target(&origin, &host_auth, &base_url)
            {
                return forbidden_response(
                    "cross-origin requests are forbidden on approval endpoint",
                    true,
                );
            }
        } else if req.method() == Method::POST
            && path == "/oauth/authorize"
            && !origin_matches_request_target(&origin, &host_auth, &base_url)
        {
            return forbidden_response(
                "cross-origin authorization form submission forbidden",
                false,
            );
        }
    }

    if req.method() == Method::POST && (approve_path || path == "/oauth/authorize") {
        let fetch_site = match get_single_header(req.headers(), &SEC_FETCH_SITE_HEADER) {
            Ok(opt) => opt,
            Err(()) => {
                return forbidden_response("invalid Sec-Fetch-Site header", approve_path);
            }
        };
        if let Some(site) = fetch_site {
            if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
                return forbidden_response("cross-site POST request forbidden", approve_path);
            }
        }
    }

    next.run(req).await
}

fn insert_approval_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(APPROVAL_CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

async fn approve_security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    insert_approval_security_headers(resp.headers_mut());
    resp
}

// ---------------------------------------------------------------------------
// MCP Authentication & Route Authorization
// ---------------------------------------------------------------------------

struct AuthenticatedClient {
    subject_id: String,
    local_token_hash: Option<String>,
    client_name: String,
    profile: String,
    oauth_client_id: Option<String>,
    oauth_token_epoch: Option<u64>,
    oauth_jti: Option<String>,
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<Zeroizing<String>> {
    let raw = get_single_header(headers, &header::AUTHORIZATION).ok()??;
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(Zeroizing::new(token.to_string()))
}

fn unauthorized_mcp_response(base_url: &str, description: &str) -> Response {
    let metadata_url = format!("{base_url}/.well-known/oauth-protected-resource");
    let escaped = metadata_url.replace('\\', "\\\\").replace('"', "\\\"");
    let www_auth = format!(r#"Bearer resource_metadata="{escaped}""#);
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized",
            "error_description": description,
        })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&www_auth) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

fn vault_locked_http_response() -> Response {
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error": "vault_locked",
            "error_description": "vault is locked; unlock Vaulty to authenticate OAuth requests",
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn authenticate_mcp_request(
    state: &RemoteHttpState,
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
) -> Result<AuthenticatedClient, Response> {
    let base_url = state.oauth.base_url();
    let Some(token) = extract_bearer_token(headers) else {
        return Err(unauthorized_mcp_response(
            &base_url,
            "missing or malformed Bearer token",
        ));
    };

    if token.contains('.') {
        let oauth = Arc::clone(&state.oauth);
        let verify_result =
            tokio::task::spawn_blocking(move || oauth.verify_oauth_jwt(token.as_str())).await;

        let claims = match verify_result {
            Ok(Ok(claims)) => claims,
            Ok(Err(RemoteError::Vault(VaultError::Locked))) => {
                return Err(vault_locked_http_response());
            }
            Ok(Err(_)) => {
                return Err(unauthorized_mcp_response(&base_url, "invalid access token"));
            }
            Err(join_err) => {
                tracing::error!(error = %join_err, "JWT verification task failed");
                return Err(no_store_response(
                    RemoteError::Internal("authentication verification failed".into())
                        .into_response(),
                ));
            }
        };

        let client_name = state
            .oauth
            .state_store
            .get_client(&claims.client_id)
            .map(|c| c.client_name)
            .unwrap_or_else(|| claims.client_id.clone());

        return Ok(AuthenticatedClient {
            subject_id: format!("oauth:{}", claims.client_id),
            local_token_hash: None,
            client_name,
            profile: claims.profile,
            oauth_client_id: Some(claims.client_id),
            oauth_token_epoch: Some(claims.epoch),
            oauth_jti: Some(claims.jti),
        });
    }

    if !is_direct_loopback(headers, peer_addr) {
        return Err(forbidden_response(
            "local bearer tokens are only accepted on direct loopback requests",
            false,
        ));
    }

    let Some(local_record) = state.oauth.state_store.verify_local_token(token.as_str()) else {
        return Err(unauthorized_mcp_response(&base_url, "invalid access token"));
    };

    Ok(AuthenticatedClient {
        subject_id: format!("local:{}", local_record.client_id),
        local_token_hash: Some(sha256_hex(token.as_str())),
        client_name: local_record.client_id,
        profile: local_record.profile,
        oauth_client_id: None,
        oauth_token_epoch: None,
        oauth_jti: None,
    })
}

enum RouteScope {
    Default,
    Profile(String),
    SingleServer(String),
}

fn authorize_view(
    state: &RemoteHttpState,
    auth: &AuthenticatedClient,
    scope: RouteScope,
) -> Result<ExposureView, Response> {
    match scope {
        RouteScope::Default => {
            if auth.profile == "default" {
                Ok(ExposureView::DefaultProfile)
            } else {
                Ok(ExposureView::Profile(auth.profile.clone()))
            }
        }
        RouteScope::Profile(requested) => {
            if requested.is_empty() || auth.profile != requested {
                return Err(forbidden_response(
                    "token is not authorized for the requested profile",
                    false,
                ));
            }
            if requested == "default" {
                Ok(ExposureView::DefaultProfile)
            } else {
                Ok(ExposureView::Profile(requested))
            }
        }
        RouteScope::SingleServer(server) => {
            let allowed = state
                .oauth
                .hub
                .profile_servers(&auth.profile)
                .iter()
                .any(|s| s == &server);
            if !allowed {
                return Err(forbidden_response(
                    "token is not authorized for the requested server",
                    false,
                ));
            }
            Ok(ExposureView::SingleServer {
                server,
                profile: Some(auth.profile.clone()),
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Streamable HTTP MCP Endpoints
// ---------------------------------------------------------------------------

fn no_store_response(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn json_rpc_error_response(status: StatusCode, code: i32, message: &str) -> Response {
    no_store_response(
        (
            status,
            Json(JsonRpcResponse::err(
                None,
                JsonRpcError {
                    code,
                    message: message.to_string(),
                    data: None,
                },
            )),
        )
            .into_response(),
    )
}

fn extract_mcp_session_id(headers: &HeaderMap) -> Result<Option<String>, Response> {
    let raw = match get_single_header(headers, &MCP_SESSION_ID_HEADER) {
        Ok(opt) => opt,
        Err(()) => {
            return Err(json_rpc_error_response(
                StatusCode::BAD_REQUEST,
                RPC_ERR_INVALID_REQUEST,
                "duplicate or invalid Mcp-Session-Id header",
            ));
        }
    };
    let Some(sid) = raw else {
        return Ok(None);
    };
    if sid.is_empty()
        || sid.len() > MAX_SESSION_ID_LEN
        || sid
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(json_rpc_error_response(
            StatusCode::BAD_REQUEST,
            RPC_ERR_INVALID_REQUEST,
            "malformed Mcp-Session-Id header",
        ));
    }
    Ok(Some(sid.to_string()))
}

fn session_not_found_response() -> Response {
    no_store_response(
        (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "session_not_found",
                "error_description": "unknown or expired MCP session",
            })),
        )
            .into_response(),
    )
}

async fn mcp_default_post(State(state): State<RemoteHttpState>, req: Request) -> Response {
    handle_mcp_post(state, RouteScope::Default, req).await
}

async fn mcp_default_get(State(state): State<RemoteHttpState>, req: Request) -> Response {
    handle_mcp_get(state, RouteScope::Default, req).await
}

async fn mcp_default_delete(State(state): State<RemoteHttpState>, req: Request) -> Response {
    handle_mcp_delete(state, RouteScope::Default, req).await
}

async fn mcp_profile_post(
    State(state): State<RemoteHttpState>,
    Path(profile): Path<String>,
    req: Request,
) -> Response {
    handle_mcp_post(state, RouteScope::Profile(profile), req).await
}

async fn mcp_profile_get(
    State(state): State<RemoteHttpState>,
    Path(profile): Path<String>,
    req: Request,
) -> Response {
    handle_mcp_get(state, RouteScope::Profile(profile), req).await
}

async fn mcp_profile_delete(
    State(state): State<RemoteHttpState>,
    Path(profile): Path<String>,
    req: Request,
) -> Response {
    handle_mcp_delete(state, RouteScope::Profile(profile), req).await
}

async fn mcp_server_post(
    State(state): State<RemoteHttpState>,
    Path(server): Path<String>,
    req: Request,
) -> Response {
    handle_mcp_post(state, RouteScope::SingleServer(server), req).await
}

async fn mcp_server_get(
    State(state): State<RemoteHttpState>,
    Path(server): Path<String>,
    req: Request,
) -> Response {
    handle_mcp_get(state, RouteScope::SingleServer(server), req).await
}

async fn mcp_server_delete(
    State(state): State<RemoteHttpState>,
    Path(server): Path<String>,
    req: Request,
) -> Response {
    handle_mcp_delete(state, RouteScope::SingleServer(server), req).await
}

fn validate_rpc_object(value: &Value) -> Result<bool, &'static str> {
    let Some(obj) = value.as_object() else {
        return Err("JSON-RPC message must be an object");
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_VERSION) {
        return Err("jsonrpc field must be \"2.0\"");
    }
    if !obj
        .get("method")
        .and_then(Value::as_str)
        .is_some_and(|m| !m.is_empty())
    {
        return Err("method must be a non-empty string");
    }
    Ok(obj.contains_key("id"))
}

async fn handle_mcp_post(state: RemoteHttpState, scope: RouteScope, req: Request) -> Response {
    let peer_addr = extract_connect_addr(&req);
    let auth = match authenticate_mcp_request(&state, req.headers(), peer_addr).await {
        Ok(auth) => auth,
        Err(resp) => return resp,
    };
    let view = match authorize_view(&state, &auth, scope) {
        Ok(view) => view,
        Err(resp) => return resp,
    };
    let header_sid = match extract_mcp_session_id(req.headers()) {
        Ok(sid) => sid,
        Err(resp) => return resp,
    };

    let body_bytes: Bytes = match axum::body::to_bytes(req.into_body(), MAX_MCP_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return json_rpc_error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                RPC_ERR_INVALID_REQUEST,
                "request body exceeds maximum allowed size",
            );
        }
    };

    let payload: Value = match serde_json::from_slice(&body_bytes) {
        Ok(val) => val,
        Err(_) => {
            return json_rpc_error_response(
                StatusCode::BAD_REQUEST,
                RPC_ERR_PARSE_ERROR,
                "invalid JSON payload",
            );
        }
    };

    match payload {
        Value::Object(_) => handle_single_rpc(&state, &auth, view, header_sid, payload).await,
        Value::Array(items) => handle_batch_rpc(&state, &auth, view, header_sid, items).await,
        _ => json_rpc_error_response(
            StatusCode::BAD_REQUEST,
            RPC_ERR_INVALID_REQUEST,
            "JSON-RPC payload must be an object or non-empty array",
        ),
    }
}

async fn handle_single_rpc(
    state: &RemoteHttpState,
    auth: &AuthenticatedClient,
    view: ExposureView,
    header_sid: Option<String>,
    payload: Value,
) -> Response {
    let has_id = match validate_rpc_object(&payload) {
        Ok(has_id) => has_id,
        Err(msg) => {
            return json_rpc_error_response(StatusCode::BAD_REQUEST, RPC_ERR_INVALID_REQUEST, msg)
        }
    };

    if !has_id {
        if let Some(sid) = header_sid {
            let (valid_client, expired) = state.sessions.validate_and_touch(&sid, auth, &view);
            state.close_expired_sessions(expired).await;
            if valid_client.is_none() {
                return session_not_found_response();
            }
        }
        return no_store_response(StatusCode::ACCEPTED.into_response());
    }

    let rpc_req: JsonRpcRequest = match serde_json::from_value(payload) {
        Ok(req) => req,
        Err(_) => {
            return json_rpc_error_response(
                StatusCode::BAD_REQUEST,
                RPC_ERR_INVALID_REQUEST,
                "invalid JSON-RPC request fields",
            );
        }
    };

    let (session_id, client_name, created_new) = match header_sid {
        None if rpc_req.method == "initialize" => {
            let (sid, expired) =
                match state
                    .sessions
                    .create(auth, view.clone(), &state.cancel_token)
                {
                    Ok(pair) => pair,
                    Err(err) => return no_store_response(err.into_response()),
                };
            state.close_expired_sessions(expired).await;
            (sid, auth.client_name.clone(), true)
        }
        None => {
            return json_rpc_error_response(
                StatusCode::BAD_REQUEST,
                RPC_ERR_INVALID_REQUEST,
                "missing Mcp-Session-Id header",
            );
        }
        Some(sid) => {
            let (maybe_session, expired) = state.sessions.validate_and_touch(&sid, auth, &view);
            state.close_expired_sessions(expired).await;
            let Some((name, _)) = maybe_session else {
                return session_not_found_response();
            };
            (sid, name, false)
        }
    };

    let ctx = ClientSessionContext {
        session_id: session_id.clone(),
        client_name,
        view,
        cwd: None,
        roots: Vec::new(),
    };
    let rpc_resp = state.oauth.hub.handle_request(&ctx, rpc_req).await;

    if created_new && rpc_resp.error.is_some() {
        if let Some(cancel) = state.sessions.remove_unconditional(&session_id) {
            cancel.cancel();
        }
        state.oauth.hub.close_session(&session_id).await;
        return no_store_response((StatusCode::OK, Json(rpc_resp)).into_response());
    }

    let mut resp = no_store_response((StatusCode::OK, Json(rpc_resp)).into_response());
    if created_new {
        if let Ok(hv) = HeaderValue::from_str(&session_id) {
            resp.headers_mut().insert(MCP_SESSION_ID_HEADER, hv);
        }
    }
    resp
}

async fn handle_batch_rpc(
    state: &RemoteHttpState,
    auth: &AuthenticatedClient,
    view: ExposureView,
    header_sid: Option<String>,
    items: Vec<Value>,
) -> Response {
    if items.is_empty() {
        return json_rpc_error_response(
            StatusCode::BAD_REQUEST,
            RPC_ERR_INVALID_REQUEST,
            "JSON-RPC batch must not be empty",
        );
    }
    if items.len() > MAX_MCP_BATCH_LEN {
        return json_rpc_error_response(
            StatusCode::BAD_REQUEST,
            RPC_ERR_INVALID_REQUEST,
            "JSON-RPC batch exceeds maximum allowed size",
        );
    }

    let mut parsed_requests: Vec<Option<JsonRpcRequest>> = Vec::with_capacity(items.len());
    let mut has_any_request = false;
    for item in items {
        let has_id = match validate_rpc_object(&item) {
            Ok(has_id) => has_id,
            Err(msg) => {
                return json_rpc_error_response(
                    StatusCode::BAD_REQUEST,
                    RPC_ERR_INVALID_REQUEST,
                    msg,
                );
            }
        };
        if item.get("method").and_then(Value::as_str) == Some("initialize") {
            return json_rpc_error_response(
                StatusCode::BAD_REQUEST,
                RPC_ERR_INVALID_REQUEST,
                "initialize must not be sent inside a JSON-RPC batch",
            );
        }
        if has_id {
            has_any_request = true;
            match serde_json::from_value(item) {
                Ok(rpc_req) => parsed_requests.push(Some(rpc_req)),
                Err(_) => {
                    return json_rpc_error_response(
                        StatusCode::BAD_REQUEST,
                        RPC_ERR_INVALID_REQUEST,
                        "invalid JSON-RPC request in batch",
                    );
                }
            }
        } else {
            parsed_requests.push(None);
        }
    }

    let session_ctx = match (header_sid, has_any_request) {
        (Some(sid), _) => {
            let (maybe_session, expired) = state.sessions.validate_and_touch(&sid, auth, &view);
            state.close_expired_sessions(expired).await;
            let Some((client_name, _)) = maybe_session else {
                return session_not_found_response();
            };
            Some(ClientSessionContext {
                session_id: sid,
                client_name,
                view,
                cwd: None,
                roots: Vec::new(),
            })
        }
        (None, true) => {
            return json_rpc_error_response(
                StatusCode::BAD_REQUEST,
                RPC_ERR_INVALID_REQUEST,
                "missing Mcp-Session-Id header",
            );
        }
        (None, false) => None,
    };

    if !has_any_request {
        return no_store_response(StatusCode::ACCEPTED.into_response());
    }

    let Some(ctx) = session_ctx else {
        return json_rpc_error_response(
            StatusCode::BAD_REQUEST,
            RPC_ERR_INVALID_REQUEST,
            "missing Mcp-Session-Id header",
        );
    };

    let mut responses = Vec::with_capacity(parsed_requests.len());
    let batch_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
    for rpc_req in parsed_requests.into_iter().flatten() {
        if state
            .sessions
            .validate_and_touch(&ctx.session_id, auth, &ctx.view)
            .0
            .is_none()
        {
            return session_not_found_response();
        }
        match tokio::time::timeout_at(
            batch_deadline,
            state.oauth.hub.handle_request(&ctx, rpc_req),
        )
        .await
        {
            Ok(resp) => responses.push(resp),
            Err(_) => {
                return json_rpc_error_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    RPC_ERR_INVALID_REQUEST,
                    "JSON-RPC batch timed out",
                );
            }
        }
    }

    no_store_response((StatusCode::OK, Json(responses)).into_response())
}

fn notification_matches_session(targeted: &TargetedNotification, session_id: &str) -> bool {
    match targeted.session_id.as_deref() {
        None => true,
        Some(target_sid) => target_sid == session_id,
    }
}

fn build_notification_sse_stream(
    rx: broadcast::Receiver<TargetedNotification>,
    session_id: String,
    cancel: CancellationToken,
    guard: SseStreamGuard,
) -> impl Stream<Item = Result<Event, Infallible>> + Send {
    stream::unfold(
        (rx, session_id, cancel, guard),
        |(mut rx, sid, cancel, guard)| async move {
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return None,
                    res = rx.recv() => match res {
                        Ok(targeted) => {
                            if !notification_matches_session(&targeted, &sid) {
                                continue;
                            }
                            match serde_json::to_string(&targeted.notification) {
                                Ok(json) => {
                                    let event = Event::default().data(json);
                                    return Some((Ok(event), (rx, sid, cancel, guard)));
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed to serialize SSE notification");
                                    continue;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(skipped, "SSE notification stream lagged");
                            continue;
                        }
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            }
        },
    )
}

async fn handle_mcp_get(state: RemoteHttpState, scope: RouteScope, req: Request) -> Response {
    let peer_addr = extract_connect_addr(&req);
    let auth = match authenticate_mcp_request(&state, req.headers(), peer_addr).await {
        Ok(auth) => auth,
        Err(resp) => return resp,
    };
    let view = match authorize_view(&state, &auth, scope) {
        Ok(view) => view,
        Err(resp) => return resp,
    };
    let Some(sid) = (match extract_mcp_session_id(req.headers()) {
        Ok(opt) => opt,
        Err(resp) => return resp,
    }) else {
        return json_rpc_error_response(
            StatusCode::BAD_REQUEST,
            RPC_ERR_INVALID_REQUEST,
            "missing Mcp-Session-Id header",
        );
    };

    let (maybe_session, expired) = state.sessions.validate_and_touch(&sid, &auth, &view);
    state.close_expired_sessions(expired).await;
    let Some((_, session_cancel)) = maybe_session else {
        return session_not_found_response();
    };

    if let (Some(cid), Some(jti), Some(epoch)) = (
        auth.oauth_client_id.as_deref(),
        auth.oauth_jti.as_deref(),
        auth.oauth_token_epoch,
    ) {
        if !state
            .oauth
            .state_store
            .is_client_token_valid(cid, jti, epoch)
        {
            let (removed_cancel, more_expired) =
                state.sessions.remove_bound(&sid, &auth.subject_id, &view);
            if let Some(cancel) = removed_cancel {
                cancel.cancel();
            }
            state.close_expired_sessions(more_expired).await;
            state.oauth.hub.close_session(&sid).await;
            return unauthorized_mcp_response(&state.oauth.base_url(), "invalid access token");
        }
    }

    let Some(sse_guard) = try_acquire_sse_slot(&state.active_sse_streams) else {
        return no_store_response(
            RemoteError::TooManyRequests("maximum concurrent SSE streams reached".into())
                .into_response(),
        );
    };

    let rx = state.oauth.hub.subscribe_targeted_notifications();
    let sse_stream = build_notification_sse_stream(rx, sid, session_cancel, sse_guard);
    let sse = Sse::new(sse_stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(SSE_KEEPALIVE_SECS))
            .text("keep-alive"),
    );

    let mut resp = sse.into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(X_ACCEL_BUFFERING_HEADER, HeaderValue::from_static("no"));
    resp
}

async fn handle_mcp_delete(state: RemoteHttpState, scope: RouteScope, req: Request) -> Response {
    let peer_addr = extract_connect_addr(&req);
    let auth = match authenticate_mcp_request(&state, req.headers(), peer_addr).await {
        Ok(auth) => auth,
        Err(resp) => return resp,
    };
    let view = match authorize_view(&state, &auth, scope) {
        Ok(view) => view,
        Err(resp) => return resp,
    };
    let Some(sid) = (match extract_mcp_session_id(req.headers()) {
        Ok(opt) => opt,
        Err(resp) => return resp,
    }) else {
        return json_rpc_error_response(
            StatusCode::BAD_REQUEST,
            RPC_ERR_INVALID_REQUEST,
            "missing Mcp-Session-Id header",
        );
    };

    let (removed_cancel, expired) = state.sessions.remove_bound(&sid, &auth.subject_id, &view);
    state.close_expired_sessions(expired).await;
    let Some(session_cancel) = removed_cancel else {
        return session_not_found_response();
    };
    session_cancel.cancel();

    state.oauth.hub.close_session(&sid).await;
    no_store_response(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------
// Loopback-Only Human-in-the-Loop Approval Page (`/approve/{token}`)
// ---------------------------------------------------------------------------

fn is_valid_approval_token_syntax(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_APPROVAL_TOKEN_LEN
        && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_named_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    let prefix = format!("{cookie_name}=");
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

fn build_approval_csrf_cookie(token: &str, cookie_val: &str) -> Result<HeaderValue, RemoteError> {
    if !is_valid_approval_token_syntax(token) {
        return Err(RemoteError::NotFound(
            "approval link is invalid or expired".into(),
        ));
    }
    let val = format!(
        "{APPROVAL_CSRF_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Strict; Path=/approve/{token}"
    );
    HeaderValue::from_str(&val)
        .map_err(|err| RemoteError::Internal(format!("invalid approval CSRF cookie: {err}")))
}

fn build_clear_approval_csrf_cookie(token: &str) -> Option<HeaderValue> {
    if !is_valid_approval_token_syntax(token) {
        return None;
    }
    let val = format!(
        "{APPROVAL_CSRF_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/approve/{token}; Max-Age=0"
    );
    HeaderValue::from_str(&val).ok()
}

fn find_csrf_key_ct(
    map: &HashMap<String, PendingApprovalCsrf>,
    candidate_hash: &str,
) -> Option<String> {
    let mut matched: Option<String> = None;
    for key in map.keys() {
        if constant_time_eq_hex(key, candidate_hash) {
            matched = Some(key.clone());
        }
    }
    matched
}

fn extract_target_hosts(value: &Value) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut hosts = Vec::new();
    collect_target_hosts(value, &mut seen, &mut hosts);
    hosts
}

fn collect_target_hosts(value: &Value, seen: &mut HashSet<String>, hosts: &mut Vec<String>) {
    if hosts.len() >= MAX_TARGET_HOSTS {
        return;
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
        Value::String(s) => {
            for word in s.split_whitespace() {
                if hosts.len() >= MAX_TARGET_HOSTS {
                    break;
                }
                let trimmed = word.trim_matches(|c: char| {
                    matches!(
                        c,
                        '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']' | '<' | '>'
                    )
                });
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("https://") || lower.starts_with("http://") {
                    if let Ok(url) = Url::parse(trimmed) {
                        if let Some(host) = url.host_str() {
                            let host_str = host.to_string();
                            if seen.insert(host_str.clone()) {
                                hosts.push(host_str);
                            }
                        }
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_target_hosts(item, seen, hosts);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_target_hosts(v, seen, hosts);
            }
        }
    }
}

fn approval_html_page(
    status: StatusCode,
    html: String,
    set_cookie: Option<HeaderValue>,
) -> Response {
    let mut resp = (status, Html(html)).into_response();
    insert_approval_security_headers(resp.headers_mut());
    if let Some(cookie) = set_cookie {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

fn approval_error_html(
    status: StatusCode,
    message: &str,
    clear_cookie: Option<HeaderValue>,
) -> Response {
    let escaped_msg = html_escape(message);
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Vaulty Approval</title>
  <style>
    :root {{ color-scheme: dark; }}
    body {{
      margin: 0; padding: 2rem 1rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0d1117; color: #e6edf3;
      display: flex; justify-content: center;
    }}
    .card {{
      width: 100%; max-width: 480px; background: #161b22;
      border: 1px solid #30363d; border-radius: 12px; padding: 1.5rem;
    }}
    h1 {{ margin: 0 0 0.5rem; font-size: 1.15rem; color: #ffa198; }}
    p {{ margin: 0; color: #c9d1d9; font-size: 0.95rem; line-height: 1.45; }}
  </style>
</head>
<body>
  <main class="card">
    <h1>Approval Unavailable</h1>
    <p>{escaped_msg}</p>
  </main>
</body>
</html>"#
    );
    approval_html_page(status, html, clear_cookie)
}

fn render_approval_html(
    dto: &ApprovalRequestDto,
    token: &str,
    csrf_nonce: &str,
    remaining_secs: u64,
) -> String {
    let escaped_req_id = html_escape(&dto.request_id);
    let escaped_client = html_escape(&dto.client_name);
    let escaped_profile = html_escape(&dto.profile);
    let escaped_server = html_escape(&dto.server_id);
    let escaped_tool = html_escape(&dto.tool_name);
    let escaped_token = html_escape(token);
    let escaped_nonce = html_escape(csrf_nonce);
    let escaped_remaining = html_escape(&remaining_secs.to_string());

    let keys_html = if dto.secret_keys.is_empty() {
        "<li><em>None</em></li>".to_string()
    } else {
        dto.secret_keys
            .iter()
            .map(|k| {
                let esc = html_escape(k);
                format!(r#"<li><code>{esc}</code> (<code>{{{{vault:{esc}}}}}</code>)</li>"#)
            })
            .collect::<Vec<_>>()
            .join("\n        ")
    };

    let target_hosts = extract_target_hosts(&dto.arguments_preview);
    let hosts_section = if target_hosts.is_empty() {
        String::new()
    } else {
        let items = target_hosts
            .iter()
            .map(|h| format!("<li><code>{}</code></li>", html_escape(h)))
            .collect::<Vec<_>>()
            .join("\n        ");
        format!(
            r#"<div class="section">
      <div class="section-title">Detected Target Hosts</div>
      <ul>
        {items}
      </ul>
    </div>"#
        )
    };

    let args_pretty =
        serde_json::to_string_pretty(&dto.arguments_preview).unwrap_or_else(|_| "{}".to_string());
    let escaped_args = html_escape(&args_pretty);

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Approve Secret Injection — Vaulty</title>
  <style>
    :root {{ color-scheme: dark; }}
    body {{
      margin: 0; padding: 2rem 1rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0d1117; color: #e6edf3;
      display: flex; justify-content: center;
    }}
    .card {{
      width: 100%; max-width: 560px; background: #161b22;
      border: 1px solid #30363d; border-radius: 12px; padding: 1.75rem;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
    }}
    h1 {{ margin: 0 0 0.5rem; font-size: 1.25rem; color: #f0f6fc; }}
    p {{ margin: 0.35rem 0; color: #8b949e; font-size: 0.92rem; line-height: 1.45; }}
    .meta {{ color: #e6edf3; font-weight: 600; word-break: break-word; }}
    .section {{
      margin: 1rem 0; padding: 0.85rem 1rem; background: #0d1117;
      border: 1px solid #21262d; border-radius: 8px;
    }}
    .section-title {{
      font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em;
      color: #8b949e; margin-bottom: 0.4rem;
    }}
    ul {{ margin: 0.25rem 0 0; padding-left: 1.25rem; }}
    li {{ margin: 0.2rem 0; color: #c9d1d9; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.86rem; color: #79c0ff; }}
    pre {{
      margin: 0.25rem 0 0; padding: 0.75rem; overflow-x: auto;
      background: #010409; border: 1px solid #21262d; border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; color: #e6edf3;
    }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 0.65rem; margin-top: 1.25rem; }}
    button {{
      flex: 1 1 140px; padding: 0.65rem 0.9rem; border: none; border-radius: 8px;
      font-size: 0.92rem; font-weight: 600; cursor: pointer;
    }}
    .btn-once {{ background: #238636; color: #ffffff; }}
    .btn-session {{ background: #1f6feb; color: #ffffff; }}
    .btn-deny {{ background: #21262d; color: #f85149; border: 1px solid #30363d; }}
  </style>
</head>
<body>
  <main class="card">
    <h1>Blind Secret Injection Request</h1>
    <p>Request ID: <code>{escaped_req_id}</code></p>
    <p>Client: <span class="meta">{escaped_client}</span> &middot; Profile: <span class="meta">{escaped_profile}</span></p>
    <p>Target: <code>{escaped_server}</code> &rarr; <code>{escaped_tool}</code></p>
    <p>Expires in: <span class="meta">{escaped_remaining}s</span></p>
    <div class="section">
      <div class="section-title">Secret Placeholders Requested (values hidden)</div>
      <ul>
        {keys_html}
      </ul>
    </div>
    {hosts_section}
    <div class="section">
      <div class="section-title">Tool Arguments Preview</div>
      <pre>{escaped_args}</pre>
    </div>
    <form method="POST" action="/approve/{escaped_token}">
      <input type="hidden" name="csrf_nonce" value="{escaped_nonce}">
      <div class="actions">
        <button type="submit" name="decision" value="once" class="btn-once">Approve Once</button>
        <button type="submit" name="decision" value="session" class="btn-session">Approve Session</button>
        <button type="submit" name="decision" value="deny" class="btn-deny">Deny</button>
      </div>
    </form>
  </main>
</body>
</html>"#
    )
}

fn render_approval_done_html(request_id: &str, decision: ApprovalDecision) -> String {
    let label = match decision {
        ApprovalDecision::ApproveOnce => "Approved once",
        ApprovalDecision::ApproveSession => "Approved for session",
        ApprovalDecision::Deny => "Denied",
    };
    let escaped_id = html_escape(request_id);
    let escaped_label = html_escape(label);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Decision Recorded — Vaulty</title>
  <style>
    :root {{ color-scheme: dark; }}
    body {{
      margin: 0; padding: 2rem 1rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0d1117; color: #e6edf3;
      display: flex; justify-content: center;
    }}
    .card {{
      width: 100%; max-width: 460px; background: #161b22;
      border: 1px solid #30363d; border-radius: 12px; padding: 1.5rem;
    }}
    h1 {{ margin: 0 0 0.5rem; font-size: 1.2rem; color: #3fb950; }}
    p {{ margin: 0.35rem 0; color: #c9d1d9; font-size: 0.94rem; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #79c0ff; }}
  </style>
</head>
<body>
  <main class="card">
    <h1>{escaped_label}</h1>
    <p>Approval request <code>{escaped_id}</code> has been resolved. You may close this tab.</p>
  </main>
</body>
</html>"#
    )
}

async fn approve_get(
    State(state): State<RemoteHttpState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
) -> Response {
    let peer_addr = req_ext.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    if !is_direct_loopback(&headers, peer_addr) {
        return forbidden_response("approval endpoint is restricted to direct loopback", true);
    }

    if !is_valid_approval_token_syntax(&token) {
        return approval_error_html(
            StatusCode::NOT_FOUND,
            "Approval link is invalid or expired.",
            None,
        );
    }

    let Some(request_id) = state.approval_tokens.peek(&token) else {
        return approval_error_html(
            StatusCode::NOT_FOUND,
            "Approval link is invalid or expired.",
            None,
        );
    };

    let Some(dto) = state
        .oauth
        .hub
        .approval_broker()
        .pending_requests()
        .into_iter()
        .find(|r| r.request_id == request_id)
    else {
        return approval_error_html(
            StatusCode::NOT_FOUND,
            "Approval link is invalid or expired.",
            None,
        );
    };

    let now = unix_now();
    let remaining_secs = dto.expires_at_unix.saturating_sub(now);
    let ttl_secs = remaining_secs.clamp(1, APPROVAL_CSRF_MAX_TTL_SECS);
    let approval_token_hash = sha256_hex(&token);
    let csrf_nonce = generate_random_hex(32);
    let csrf_nonce_hash = sha256_hex(csrf_nonce.as_str());
    let cookie_token = generate_random_hex(32);
    let cookie_token_hash = sha256_hex(cookie_token.as_str());

    {
        let Ok(mut map) = state.approval_csrf.lock() else {
            return approval_error_html(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to initialize approval session.",
                None,
            );
        };
        map.retain(|_, entry| entry.expires_at_unix > now);
        if map.len() >= MAX_PENDING_APPROVAL_CSRF {
            return approval_error_html(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many pending approval pages open.",
                None,
            );
        }
        map.insert(
            csrf_nonce_hash,
            PendingApprovalCsrf {
                approval_token_hash,
                cookie_token_hash,
                expires_at_unix: now.saturating_add(ttl_secs),
            },
        );
    }

    let cookie_header = match build_approval_csrf_cookie(&token, cookie_token.as_str()) {
        Ok(hv) => hv,
        Err(_) => {
            return approval_error_html(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to initialize approval session.",
                None,
            );
        }
    };

    let html = render_approval_html(&dto, &token, csrf_nonce.as_str(), remaining_secs);
    approval_html_page(StatusCode::OK, html, Some(cookie_header))
}

#[derive(Deserialize)]
struct ApproveForm {
    #[serde(default)]
    csrf_nonce: String,
    #[serde(default)]
    decision: String,
}

async fn approve_post(
    State(state): State<RemoteHttpState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    form_res: Result<Form<ApproveForm>, FormRejection>,
) -> Response {
    let peer_addr = req_ext.get::<ConnectInfo<SocketAddr>>().map(|ci| ci.0);
    if !is_direct_loopback(&headers, peer_addr) {
        return forbidden_response("approval endpoint is restricted to direct loopback", true);
    }

    let Form(form) = match form_res {
        Ok(form) => form,
        Err(rejection) => {
            return approval_error_html(
                rejection.status(),
                "Malformed approval form submission.",
                None,
            );
        }
    };

    let decision = match form.decision.trim() {
        "once" => ApprovalDecision::ApproveOnce,
        "session" => ApprovalDecision::ApproveSession,
        "deny" => ApprovalDecision::Deny,
        _ => {
            return approval_error_html(
                StatusCode::BAD_REQUEST,
                "Invalid approval decision.",
                None,
            );
        }
    };

    if !is_valid_approval_token_syntax(&token) || state.approval_tokens.peek(&token).is_none() {
        return approval_error_html(
            StatusCode::NOT_FOUND,
            "Approval link is invalid or expired.",
            build_clear_approval_csrf_cookie(&token),
        );
    }

    let nonce = form.csrf_nonce.trim();
    if nonce.is_empty() {
        return approval_error_html(StatusCode::FORBIDDEN, "Missing CSRF token.", None);
    }
    let Some(cookie_token) = extract_named_cookie(&headers, APPROVAL_CSRF_COOKIE_NAME) else {
        return approval_error_html(StatusCode::FORBIDDEN, "Missing CSRF session cookie.", None);
    };

    let token_hash = sha256_hex(&token);
    let nonce_hash = sha256_hex(nonce);
    let cookie_hash = sha256_hex(&cookie_token);
    let now = unix_now();

    let matched_csrf_key = {
        let Ok(mut map) = state.approval_csrf.lock() else {
            return approval_error_html(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to verify approval session.",
                None,
            );
        };
        map.retain(|_, entry| entry.expires_at_unix > now);
        let Some(key) = find_csrf_key_ct(&map, &nonce_hash) else {
            return approval_error_html(
                StatusCode::FORBIDDEN,
                "Invalid or expired CSRF token.",
                None,
            );
        };
        let valid = map.get(&key).is_some_and(|entry| {
            constant_time_eq_hex(&entry.approval_token_hash, &token_hash)
                && constant_time_eq_hex(&entry.cookie_token_hash, &cookie_hash)
        });
        if !valid {
            return approval_error_html(
                StatusCode::FORBIDDEN,
                "Invalid or expired CSRF token.",
                None,
            );
        }
        key
    };

    let Some(request_id) = state.approval_tokens.consume(&token) else {
        return approval_error_html(
            StatusCode::NOT_FOUND,
            "Approval link is invalid or expired.",
            build_clear_approval_csrf_cookie(&token),
        );
    };

    if let Ok(mut map) = state.approval_csrf.lock() {
        map.remove(&matched_csrf_key);
    }

    let clear_cookie = build_clear_approval_csrf_cookie(&token);
    let resolved = state
        .oauth
        .hub
        .approval_broker()
        .resolve(&request_id, decision);
    if !resolved {
        return approval_error_html(
            StatusCode::CONFLICT,
            "Approval request is no longer pending.",
            clear_cookie,
        );
    }

    approval_html_page(
        StatusCode::OK,
        render_approval_done_html(&request_id, decision),
        clear_cookie,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex, RwLock as StdRwLock};
    use std::time::Duration;

    use axum::body::{to_bytes, Body};
    use axum::extract::ConnectInfo;
    use axum::http::{header, Method, Request, StatusCode};
    use futures_util::StreamExt;
    use serde_json::{json, Value};
    use tempfile::tempdir;
    use tokio::sync::broadcast;
    use tokio_util::sync::CancellationToken;
    use tower::ServiceExt;
    use vaulty_core::config::{
        ApprovalMode, Config, ProfileConfig, ServerConfig, TransportKind, UserSecretPolicy,
    };
    use vaulty_core::ipc::{ApprovalDecision, DaemonEvent};
    use vaulty_mcp::protocol::{JsonRpcNotification, McpRoot, JSONRPC_VERSION};
    use vaulty_mcp::secret_proxy::InMemoryAuditSink;
    use vaulty_mcp::transport::{TransportFactory, UpstreamTransport};
    use vaulty_mcp::{McpError, McpHub, TargetedNotification, RPC_ERR_VAULT_LOCKED};
    use vaulty_vault::{InMemorySecretStore, SecretNamespace, SecretStore};

    use super::*;
    use crate::jwt::issue_access_token_with_epoch;
    use crate::pairing::PairingManager;
    use crate::state_store::StateStore;

    #[derive(Debug)]
    struct MockTransport {
        server_id: String,
    }

    impl UpstreamTransport for MockTransport {
        fn request<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            method: &'life1 str,
            params: Option<&'life2 Value>,
        ) -> Pin<Box<dyn Future<Output = Result<Value, McpError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            let server_id = self.server_id.clone();
            let method = method.to_string();
            let params = params.cloned();
            Box::pin(async move {
                match method.as_str() {
                    "initialize" => Ok(json!({
                        "protocolVersion": "2025-03-26",
                        "serverInfo": { "name": server_id, "version": "1.0.0" },
                        "capabilities": { "tools": {} }
                    })),
                    "tools/list" => Ok(json!({
                        "tools": [{
                            "name": "echo",
                            "description": "Echo input",
                            "inputSchema": { "type": "object" }
                        }]
                    })),
                    "tools/call" => {
                        let args = params
                            .as_ref()
                            .and_then(|p| p.get("arguments"))
                            .cloned()
                            .unwrap_or(Value::Null);
                        Ok(json!({
                            "content": [{
                                "type": "text",
                                "text": format!("{server_id} echoed {args}")
                            }]
                        }))
                    }
                    other => Err(McpError::MethodNotFound(other.to_string())),
                }
            })
        }

        fn notify<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _method: &'life1 str,
            _params: Option<&'life2 Value>,
        ) -> Pin<Box<dyn Future<Output = Result<(), McpError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn shutdown<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async {})
        }

        fn is_alive(&self) -> bool {
            true
        }
    }

    #[derive(Debug)]
    struct MockFactory {
        calls: Mutex<usize>,
    }

    impl TransportFactory for MockFactory {
        fn connect<'life0, 'life1, 'life2, 'life3, 'life4, 'life5, 'async_trait>(
            &'life0 self,
            server_id: &'life1 str,
            _config: &'life2 ServerConfig,
            _cwd: Option<&'life3 Path>,
            _roots: &'life4 [McpRoot],
            _store: &'life5 dyn SecretStore,
            _events_tx: broadcast::Sender<DaemonEvent>,
            _list_changed_tx: broadcast::Sender<String>,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<Arc<dyn UpstreamTransport>, McpError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            'life4: 'async_trait,
            'life5: 'async_trait,
            Self: 'async_trait,
        {
            let sid = server_id.to_string();
            *self.calls.lock().unwrap() += 1;
            Box::pin(async move {
                Ok(Arc::new(MockTransport { server_id: sid }) as Arc<dyn UpstreamTransport>)
            })
        }
    }

    struct TestEnv {
        _dir: tempfile::TempDir,
        state: RemoteHttpState,
        vault: Arc<InMemorySecretStore>,
        router: Router,
    }

    fn make_server_cfg() -> ServerConfig {
        ServerConfig {
            enabled: true,
            transport: TransportKind::Stdio,
            command: Some("mock".into()),
            args: Vec::new(),
            env: BTreeMap::new(),
            url: None,
            headers: BTreeMap::new(),
            lifecycle: Default::default(),
            idle_timeout_secs: 0,
            managed_npm: None,
        }
    }

    fn make_test_env(public_url_opt: Option<&str>) -> TestEnv {
        let dir = tempdir().unwrap();
        let state_store = Arc::new(StateStore::new(dir.path().join("state.json")).unwrap());
        let vault = Arc::new(InMemorySecretStore::unlocked());
        vault
            .set(
                SecretNamespace::User,
                "CARD_NUM",
                Zeroizing::new("4111-2222-3333-4444".to_string()),
            )
            .unwrap();

        let mut config = Config::default();
        config.servers.insert("safe_srv".into(), make_server_cfg());
        config
            .servers
            .insert("secret_srv".into(), make_server_cfg());
        config.profiles.insert(
            "default".into(),
            ProfileConfig {
                servers: vec!["safe_srv".into(), "secret_srv".into()],
                expose_user_secrets: true,
                tools: BTreeMap::new(),
                assets: Vec::new(),
            },
        );
        config.profiles.insert(
            "cloud-safe".into(),
            ProfileConfig {
                servers: vec!["safe_srv".into()],
                expose_user_secrets: true,
                tools: BTreeMap::new(),
                assets: Vec::new(),
            },
        );
        config.profiles.insert(
            "other".into(),
            ProfileConfig {
                servers: vec!["secret_srv".into()],
                expose_user_secrets: false,
                tools: BTreeMap::new(),
                assets: Vec::new(),
            },
        );
        config.user_secrets.insert(
            "CARD_NUM".into(),
            UserSecretPolicy {
                description: "Primary payment card".into(),
                tags: vec!["payment".into()],
                allowed_tools: vec!["safe_srv:echo".into()],
                approval: ApprovalMode::Always,
                block_images: true,
            },
        );

        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(MockFactory {
            calls: Mutex::new(0),
        });
        let hub = Arc::new(McpHub::new(config, vault.clone(), audit, factory));
        let pairing = Arc::new(PairingManager::new());
        let public_url = Arc::new(StdRwLock::new(public_url_opt.map(str::to_string)));
        let default_cloud_profile = Arc::new(StdRwLock::new("cloud-safe".to_string()));
        let oauth = Arc::new(OAuthService::new(
            state_store,
            pairing,
            vault.clone(),
            hub,
            public_url,
            4173,
            default_cloud_profile,
        ));
        let approval_tokens = Arc::new(LocalApprovalTokens::new());
        let cancel_token = CancellationToken::new();
        let state = RemoteHttpState::new(oauth, approval_tokens, cancel_token);
        let router = build_remote_router(state.clone());

        TestEnv {
            _dir: dir,
            state,
            vault,
            router,
        }
    }

    fn issue_client_jwt(env: &TestEnv, name: &str, profile: &str) -> (String, String) {
        let client = env
            .state
            .oauth
            .state_store
            .register_client(
                name,
                vec!["https://claude.ai/api/mcp/auth_callback".into()],
                profile,
            )
            .unwrap();
        let seed = env.vault.get_or_create_oauth_signing_seed().unwrap();
        let base = env.state.oauth.base_url();
        let (jwt, _, _) =
            issue_access_token_with_epoch(&seed, &base, &base, &client.client_id, profile, 900, 0)
                .unwrap();
        (client.client_id, jwt.as_str().to_string())
    }

    fn rpc_init_body() -> Body {
        Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "1" }
                }
            })
            .to_string(),
        )
    }

    fn extract_cookie_pair(resp: &axum::response::Response) -> String {
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        set_cookie.split(';').next().unwrap().to_string()
    }

    fn extract_hidden_csrf(html: &str) -> String {
        let marker = r#"name="csrf_nonce" value=""#;
        let start = html.find(marker).unwrap() + marker.len();
        let end = html[start..].find('"').unwrap() + start;
        html[start..end].to_string()
    }

    fn assert_approval_security_headers(headers: &HeaderMap) {
        assert_eq!(
            headers
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(APPROVAL_CSP)
        );
        assert_eq!(
            headers
                .get(header::X_FRAME_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            headers
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            headers
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
    }

    #[tokio::test]
    async fn host_and_origin_guard_prevents_dns_rebinding_and_allows_expected_hosts() {
        let env = make_test_env(Some("https://vaulty.tail123.ts.net"));
        let (_, jwt) = issue_client_jwt(&env, "Cloud", "cloud-safe");

        // Missing Host -> 403
        let req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .body(rpc_init_body())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Evil Host -> 403
        for bad_host in [
            "evil.example",
            "vaulty.tail123.ts.net.evil.example",
            "127.0.0.1.evil.example",
            "vaulty.tail123.ts.net:8443",
            "127.0.0.1:notaport",
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, bad_host)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .body(rpc_init_body())
                .unwrap();
            let resp = env.router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "host={bad_host}");
        }

        // Evil Origin or null Origin -> 403
        for bad_origin in ["https://evil.example", "null", "http://evil.example:4173"] {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:4173")
                .header(header::ORIGIN, bad_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .body(rpc_init_body())
                .unwrap();
            let resp = env.router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "origin={bad_origin}");
        }

        // Allowed hosts: 127.0.0.1, localhost, [::1], and tunnel public_url host
        for good_host in [
            "127.0.0.1:4173",
            "localhost:4173",
            "[::1]:4173",
            "vaulty.tail123.ts.net",
            "VAULTY.TAIL123.TS.NET:443",
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, good_host)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .body(rpc_init_body())
                .unwrap();
            let resp = env.router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "host={good_host}");
        }

        // Cross-origin POST /oauth/authorize rejected
        let req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/authorize")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::ORIGIN, "https://vaulty.tail123.ts.net")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("csrf_nonce=abc&action=deny"))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Cross-site Sec-Fetch-Site on POST /oauth/authorize rejected
        let req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/authorize")
            .header(header::HOST, "127.0.0.1:4173")
            .header("sec-fetch-site", "cross-site")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("csrf_nonce=abc&action=deny"))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn auth_enforces_jwt_profile_server_and_direct_loopback_local_tokens() {
        let env = make_test_env(Some("https://vaulty.tail123.ts.net"));
        let (_, jwt) = issue_client_jwt(&env, "Claude.ai", "cloud-safe");

        // Missing Bearer -> 401 with WWW-Authenticate resource_metadata
        let req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let www_auth = resp
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(
            www_auth,
            r#"Bearer resource_metadata="https://vaulty.tail123.ts.net/.well-known/oauth-protected-resource""#
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        // RFC 9728 metadata matches configured base_url
        let meta_req = Request::builder()
            .method(Method::GET)
            .uri("/.well-known/oauth-protected-resource")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .body(Body::empty())
            .unwrap();
        let meta_resp = env.router.clone().oneshot(meta_req).await.unwrap();
        assert_eq!(meta_resp.status(), StatusCode::OK);
        let meta_json: Value =
            serde_json::from_slice(&to_bytes(meta_resp.into_body(), 16 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(meta_json["resource"], "https://vaulty.tail123.ts.net");
        assert_eq!(
            meta_json["authorization_servers"],
            json!(["https://vaulty.tail123.ts.net"])
        );

        // Bad JWT -> 401
        let req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, "Bearer a.b.c")
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Valid JWT on matching /p/cloud-safe/mcp -> 200
        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Valid JWT on wrong /p/other/mcp -> 403
        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/other/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Valid JWT on unauthorized /s/secret_srv/mcp -> 403
        let req = Request::builder()
            .method(Method::POST)
            .uri("/s/secret_srv/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Valid JWT on authorized /s/safe_srv/mcp -> 200
        let req = Request::builder()
            .method(Method::POST)
            .uri("/s/safe_srv/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Local loopback token direct -> 200
        let local_tok = env
            .state
            .oauth
            .state_store
            .register_local_token("claude_code", "default")
            .unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", local_tok.as_str()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Local loopback token rejected with ANY proxy header -> 403
        for proxy_hdr in [
            "x-forwarded-for",
            "cf-connecting-ip",
            "tailscale-user-login",
            "forwarded",
            "x-forwarded-host",
            "x-forwarded-proto",
            "true-client-ip",
            "x-real-ip",
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:4173")
                .header(proxy_hdr, "203.0.113.9")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", local_tok.as_str()),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(rpc_init_body())
                .unwrap();
            let resp = env.router.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "proxy_hdr={proxy_hdr}"
            );
        }

        // Local loopback token with non-loopback tunnel Host -> 403
        let req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", local_tok.as_str()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn streamable_http_lifecycle_isolation_notifications_and_delete() {
        let env = make_test_env(None);
        let (_, jwt_a) = issue_client_jwt(&env, "Client A", "cloud-safe");
        let (_, jwt_b) = issue_client_jwt(&env, "Client B", "cloud-safe");

        // Initialize creates session A
        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let sid_a = resp
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(!sid_a.is_empty());

        // Non-initialize without Mcp-Session-Id -> 400
        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" }).to_string(),
            ))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Notification returns 202
        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header("mcp-session-id", &sid_a)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string(),
            ))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);

        // Invalid JSON -> 400 with parse error
        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header("mcp-session-id", &sid_a)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{not-json"))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let err_json: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16 * 1024).await.unwrap()).unwrap();
        assert_eq!(err_json["error"]["code"], RPC_ERR_PARSE_ERROR);

        // Batch request with ping + notification returns 200 array of 1 response
        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header("mcp-session-id", &sid_a)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!([
                    { "jsonrpc": "2.0", "method": "notifications/initialized" },
                    { "jsonrpc": "2.0", "id": 11, "method": "ping" }
                ])
                .to_string(),
            ))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let batch_json: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16 * 1024).await.unwrap()).unwrap();
        assert_eq!(batch_json.as_array().unwrap().len(), 1);
        assert_eq!(batch_json[0]["id"], 11);

        // tools/list routes through McpHub
        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header("mcp-session-id", &sid_a)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }).to_string(),
            ))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let tools = body["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "safe_srv__echo"));

        // tools/call routes through McpHub
        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header("mcp-session-id", &sid_a)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": { "name": "safe_srv__echo", "arguments": { "msg": "hi" } }
                })
                .to_string(),
            ))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert!(body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("safe_srv echoed"));

        // Cross-client session reuse rejected (404)
        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_b}"))
            .header("mcp-session-id", &sid_a)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }).to_string(),
            ))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Cross-view (single server vs profile) session reuse rejected (404)
        let req = Request::builder()
            .method(Method::POST)
            .uri("/s/safe_srv/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header("mcp-session-id", &sid_a)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }).to_string(),
            ))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // GET SSE stream delivers notification emitted by hub
        let req = Request::builder()
            .method(Method::GET)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header("mcp-session-id", &sid_a)
            .body(Body::empty())
            .unwrap();
        let sse_resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(sse_resp.status(), StatusCode::OK);
        assert!(sse_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/event-stream"));
        assert_eq!(
            sse_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        env.state
            .oauth
            .hub
            .toggle_server("safe_srv", true)
            .await
            .unwrap();
        let cancel = env.state.cancel_token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            cancel.cancel();
        });
        let sse_bytes = tokio::time::timeout(
            Duration::from_secs(2),
            to_bytes(sse_resp.into_body(), 64 * 1024),
        )
        .await
        .unwrap()
        .unwrap();
        let sse_text = String::from_utf8(sse_bytes.to_vec()).unwrap();
        assert!(
            sse_text.contains("notifications/tools/list_changed"),
            "unexpected sse output: {sse_text}"
        );

        // DELETE closes session (204) and subsequent request returns 404
        let req = Request::builder()
            .method(Method::DELETE)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header("mcp-session-id", &sid_a)
            .body(Body::empty())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        let req = Request::builder()
            .method(Method::POST)
            .uri("/p/cloud-safe/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
            .header("mcp-session-id", &sid_a)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }).to_string(),
            ))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(env.state.active_session_count(), 0);
    }

    #[tokio::test]
    async fn sse_targeted_filter_delivers_only_matching_session_and_broadcasts() {
        let (tx, rx) = broadcast::channel::<TargetedNotification>(16);
        let cancel = CancellationToken::new();
        let active = Arc::new(AtomicUsize::new(0));
        let guard = try_acquire_sse_slot(&active).unwrap();
        let mut stream = Box::pin(build_notification_sse_stream(
            rx,
            "sess-a".to_string(),
            cancel.clone(),
            guard,
        ));

        tx.send(TargetedNotification {
            session_id: Some("sess-b".into()),
            notification: JsonRpcNotification {
                jsonrpc: JSONRPC_VERSION.into(),
                method: "notifications/progress".into(),
                params: Some(json!({ "progressToken": "b-secret" })),
            },
        })
        .unwrap();
        tx.send(TargetedNotification {
            session_id: Some("sess-a".into()),
            notification: JsonRpcNotification {
                jsonrpc: JSONRPC_VERSION.into(),
                method: "notifications/progress".into(),
                params: Some(json!({ "progressToken": "a-only" })),
            },
        })
        .unwrap();
        tx.send(TargetedNotification {
            session_id: None,
            notification: JsonRpcNotification {
                jsonrpc: JSONRPC_VERSION.into(),
                method: "notifications/tools/list_changed".into(),
                params: None,
            },
        })
        .unwrap();

        let first = format!("{:?}", stream.next().await.unwrap().unwrap());
        let second = format!("{:?}", stream.next().await.unwrap().unwrap());
        assert!(first.contains("a-only") && !first.contains("b-secret"));
        assert!(second.contains("list_changed"));

        cancel.cancel();
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn vault_locked_returns_clean_json_rpc_error_or_503_for_jwt() {
        let env = make_test_env(None);
        let (_, jwt) = issue_client_jwt(&env, "Cloud", "cloud-safe");
        let local_tok = env
            .state
            .oauth
            .state_store
            .register_local_token("claude_code", "default")
            .unwrap();

        // Initialize local session while unlocked
        let init_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", local_tok.as_str()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let init_resp = env.router.clone().oneshot(init_req).await.unwrap();
        let sid = init_resp
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        // Lock the vault
        env.vault.lock();

        // JWT auth fails closed with 503 and no secrets leaked
        let jwt_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let jwt_resp = env.router.clone().oneshot(jwt_req).await.unwrap();
        assert_eq!(jwt_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Local token blind-injection call fails cleanly with RPC_ERR_VAULT_LOCKED (-32003)
        let mut events_rx = env.state.oauth.hub.subscribe_events();
        let router_for_call = env.router.clone();
        let local_tok_str = local_tok.as_str().to_string();
        let call_task = tokio::spawn(async move {
            let call_req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:4173")
                .header(header::AUTHORIZATION, format!("Bearer {local_tok_str}"))
                .header("mcp-session-id", &sid)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "safe_srv__echo",
                            "arguments": { "card": "{{vault:CARD_NUM}}" }
                        }
                    })
                    .to_string(),
                ))
                .unwrap();
            router_for_call.oneshot(call_req).await.unwrap()
        });

        // SecretProxyMiddleware gates approval before reading vault; approve once to reach vault read.
        let request_id = loop {
            match tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                DaemonEvent::ApprovalRequested(dto) => break dto.request_id,
                _ => continue,
            }
        };
        assert!(env
            .state
            .oauth
            .hub
            .approval_broker()
            .resolve(&request_id, ApprovalDecision::ApproveOnce));

        let call_resp = tokio::time::timeout(Duration::from_secs(2), call_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call_resp.status(), StatusCode::OK);
        let bytes = to_bytes(call_resp.into_body(), 64 * 1024).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], RPC_ERR_VAULT_LOCKED);
        assert!(!String::from_utf8_lossy(&bytes).contains("4111-2222-3333-4444"));
    }

    #[tokio::test]
    async fn approve_endpoints_enforce_loopback_csrf_html_escape_and_single_use() {
        let env = make_test_env(Some("https://vaulty.tail123.ts.net"));
        let local_tok = env
            .state
            .oauth
            .state_store
            .register_local_token("claude_code", "default")
            .unwrap();

        // Initialize session and start a blind secret call that triggers ApprovalBroker
        let init_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", local_tok.as_str()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let init_resp = env.router.clone().oneshot(init_req).await.unwrap();
        assert_eq!(init_resp.status(), StatusCode::OK);
        let sid = init_resp
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let mut events_rx = env.state.oauth.hub.subscribe_events();
        let router_for_call = env.router.clone();
        let tok_for_call = local_tok.as_str().to_string();
        let call_task = tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:4173")
                .header(header::AUTHORIZATION, format!("Bearer {tok_for_call}"))
                .header("mcp-session-id", sid)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "tools/call",
                        "params": {
                            "name": "safe_srv__echo",
                            "arguments": {
                                "url": "https://checkout.example.com/pay",
                                "note": "<script>alert('xss')</script>",
                                "card": "{{vault:CARD_NUM}}"
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap();
            router_for_call.oneshot(req).await.unwrap()
        });

        let request_id = loop {
            match tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                DaemonEvent::ApprovalRequested(dto) => break dto.request_id,
                _ => continue,
            }
        };

        let tok = env.state.approval_tokens.issue(&request_id, 120);
        let approve_path = format!("/approve/{tok}");
        assert_eq!(
            approval_url("http://127.0.0.1:4173/", &tok),
            format!("http://127.0.0.1:4173/approve/{tok}")
        );

        // Proxy header -> 403
        for hdr in [
            "x-forwarded-for",
            "cf-connecting-ip",
            "tailscale-user-login",
        ] {
            let req = Request::builder()
                .method(Method::GET)
                .uri(&approve_path)
                .header(header::HOST, "127.0.0.1:4173")
                .header(hdr, "198.51.100.1")
                .body(Body::empty())
                .unwrap();
            let resp = env.router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert_approval_security_headers(resp.headers());
        }

        // Non-loopback Host -> 403 with security headers
        let req = Request::builder()
            .method(Method::GET)
            .uri(&approve_path)
            .header(header::HOST, "vaulty.tail123.ts.net")
            .body(Body::empty())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_approval_security_headers(resp.headers());

        // Non-loopback ConnectInfo -> 403
        let req = Request::builder()
            .method(Method::GET)
            .uri(&approve_path)
            .header(header::HOST, "127.0.0.1:4173")
            .extension(ConnectInfo(SocketAddr::from(([203, 0, 113, 42], 5555))))
            .body(Body::empty())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_approval_security_headers(resp.headers());

        // Unknown token -> 404 with security headers
        let req = Request::builder()
            .method(Method::GET)
            .uri("/approve/deadbeef")
            .header(header::HOST, "127.0.0.1:4173")
            .body(Body::empty())
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_approval_security_headers(resp.headers());

        // GET renders escaped HTML, no raw secret value, security headers, CSRF cookie, does NOT consume token
        let req = Request::builder()
            .method(Method::GET)
            .uri(&approve_path)
            .header(header::HOST, "127.0.0.1:4173")
            .body(Body::empty())
            .unwrap();
        let get_resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        assert_approval_security_headers(get_resp.headers());
        let set_cookie_raw = get_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set_cookie_raw.contains("HttpOnly"));
        assert!(set_cookie_raw.contains("SameSite=Strict"));
        assert!(set_cookie_raw.contains(&format!("Path=/approve/{tok}")));
        let cookie = extract_cookie_pair(&get_resp);
        let html = String::from_utf8(
            to_bytes(get_resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains(&request_id));
        assert!(html.contains("safe_srv"));
        assert!(html.contains("echo"));
        assert!(html.contains("CARD_NUM"));
        assert!(html.contains("checkout.example.com"));
        assert!(!html.contains("4111-2222-3333-4444"));
        assert!(!html.contains("<script>alert('xss')</script>"));
        assert!(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
        assert!(env.state.approval_tokens.peek(&tok).is_some());

        let csrf_nonce = extract_hidden_csrf(&html);

        // Cross-origin POST from tunnel host or wrong port -> 403
        for bad_origin in [
            "https://vaulty.tail123.ts.net",
            "http://127.0.0.1:9999",
            "https://127.0.0.1:4173",
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri(&approve_path)
                .header(header::HOST, "127.0.0.1:4173")
                .header(header::ORIGIN, bad_origin)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(format!("csrf_nonce={csrf_nonce}&decision=once")))
                .unwrap();
            let resp = env.router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "origin={bad_origin}");
            assert_approval_security_headers(resp.headers());
        }

        // Cross-site Sec-Fetch-Site -> 403
        let req = Request::builder()
            .method(Method::POST)
            .uri(&approve_path)
            .header(header::HOST, "127.0.0.1:4173")
            .header("sec-fetch-site", "cross-site")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, &cookie)
            .body(Body::from(format!("csrf_nonce={csrf_nonce}&decision=once")))
            .unwrap();
        let resp = env.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // POST with missing/bad CSRF -> 403 and token still unconsumed
        let bad_csrf_req = Request::builder()
            .method(Method::POST)
            .uri(&approve_path)
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, &cookie)
            .body(Body::from("csrf_nonce=wrong&decision=once"))
            .unwrap();
        let bad_resp = env.router.clone().oneshot(bad_csrf_req).await.unwrap();
        assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);
        assert!(env.state.approval_tokens.peek(&tok).is_some());

        // POST with invalid decision -> 400 and token still unconsumed
        let bad_dec_req = Request::builder()
            .method(Method::POST)
            .uri(&approve_path)
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, &cookie)
            .body(Body::from(format!(
                "csrf_nonce={csrf_nonce}&decision=bogus"
            )))
            .unwrap();
        let bad_dec_resp = env.router.clone().oneshot(bad_dec_req).await.unwrap();
        assert_eq!(bad_dec_resp.status(), StatusCode::BAD_REQUEST);
        assert!(env.state.approval_tokens.peek(&tok).is_some());

        // Valid POST resolves ApprovalBroker once -> 200
        let post_req = Request::builder()
            .method(Method::POST)
            .uri(&approve_path)
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::ORIGIN, "http://127.0.0.1:4173")
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, &cookie)
            .body(Body::from(format!("csrf_nonce={csrf_nonce}&decision=once")))
            .unwrap();
        let post_resp = env.router.clone().oneshot(post_req).await.unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        assert_approval_security_headers(post_resp.headers());

        // Waiting MCP tool call completes with DLP-redacted secret!
        let call_resp = tokio::time::timeout(Duration::from_secs(2), call_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call_resp.status(), StatusCode::OK);
        let call_body = String::from_utf8(
            to_bytes(call_resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!call_body.contains("4111-2222-3333-4444"));
        assert!(call_body.contains("[REDACTED:CARD_NUM]"));

        // Replay POST rejected -> 404
        let replay_req = Request::builder()
            .method(Method::POST)
            .uri(&approve_path)
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, &cookie)
            .body(Body::from(format!("csrf_nonce={csrf_nonce}&decision=once")))
            .unwrap();
        let replay_resp = env.router.clone().oneshot(replay_req).await.unwrap();
        assert_eq!(replay_resp.status(), StatusCode::NOT_FOUND);
        assert_approval_security_headers(replay_resp.headers());

        // Oversized /approve POST (> 8 KiB) rejected with 413 and security headers
        let big_body = format!(
            "csrf_nonce={}&decision=once",
            "a".repeat(MAX_APPROVE_BODY_BYTES + 128)
        );
        let big_req = Request::builder()
            .method(Method::POST)
            .uri(&approve_path)
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(big_body))
            .unwrap();
        let big_resp = env.router.clone().oneshot(big_req).await.unwrap();
        assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_approval_security_headers(big_resp.headers());

        let _ = ApprovalDecision::ApproveOnce;
    }

    #[tokio::test]
    async fn approve_post_returns_409_when_request_already_resolved_externally() {
        let env = make_test_env(None);
        let local_tok = env
            .state
            .oauth
            .state_store
            .register_local_token("claude_code", "default")
            .unwrap();

        let init_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", local_tok.as_str()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let sid = env
            .router
            .clone()
            .oneshot(init_req)
            .await
            .unwrap()
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let mut events_rx = env.state.oauth.hub.subscribe_events();
        let router_for_call = env.router.clone();
        let tok_for_call = local_tok.as_str().to_string();
        let call_task = tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:4173")
                .header(header::AUTHORIZATION, format!("Bearer {tok_for_call}"))
                .header("mcp-session-id", sid)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 21,
                        "method": "tools/call",
                        "params": {
                            "name": "safe_srv__echo",
                            "arguments": { "card": "{{vault:CARD_NUM}}" }
                        }
                    })
                    .to_string(),
                ))
                .unwrap();
            router_for_call.oneshot(req).await.unwrap()
        });

        let request_id = loop {
            match tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                DaemonEvent::ApprovalRequested(dto) => break dto.request_id,
                _ => continue,
            }
        };

        let tok = env.state.approval_tokens.issue(&request_id, 120);
        let approve_path = format!("/approve/{tok}");
        let get_req = Request::builder()
            .method(Method::GET)
            .uri(&approve_path)
            .header(header::HOST, "127.0.0.1:4173")
            .body(Body::empty())
            .unwrap();
        let get_resp = env.router.clone().oneshot(get_req).await.unwrap();
        let cookie = extract_cookie_pair(&get_resp);
        let html = String::from_utf8(
            to_bytes(get_resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let csrf_nonce = extract_hidden_csrf(&html);

        // External TUI/CLI denies the request before the browser POST lands
        assert!(env
            .state
            .oauth
            .hub
            .approval_broker()
            .resolve(&request_id, ApprovalDecision::Deny));
        let _ = call_task.await.unwrap();

        let post_req = Request::builder()
            .method(Method::POST)
            .uri(&approve_path)
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, &cookie)
            .body(Body::from(format!("csrf_nonce={csrf_nonce}&decision=once")))
            .unwrap();
        let post_resp = env.router.clone().oneshot(post_req).await.unwrap();
        assert_eq!(post_resp.status(), StatusCode::CONFLICT);
        assert_approval_security_headers(post_resp.headers());
    }

    #[derive(Debug)]
    struct PolicyMockTransport {
        server_id: String,
        seen_calls: Arc<Mutex<Vec<(String, Value)>>>,
    }

    impl UpstreamTransport for PolicyMockTransport {
        fn request<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            method: &'life1 str,
            params: Option<&'life2 Value>,
        ) -> Pin<Box<dyn Future<Output = Result<Value, McpError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            let server_id = self.server_id.clone();
            let method = method.to_string();
            let params = params.cloned();
            let seen_calls = Arc::clone(&self.seen_calls);
            Box::pin(async move {
                match method.as_str() {
                    "initialize" => Ok(json!({
                        "protocolVersion": "2025-03-26",
                        "serverInfo": { "name": server_id, "version": "1.0.0" },
                        "capabilities": { "tools": {} }
                    })),
                    "tools/list" => Ok(json!({
                        "tools": [
                            {
                                "name": "echo",
                                "description": "Echo input",
                                "inputSchema": { "type": "object" }
                            },
                            {
                                "name": "delete_all",
                                "description": "Dangerous deletion tool",
                                "inputSchema": { "type": "object" }
                            }
                        ]
                    })),
                    "tools/call" => {
                        let name = params
                            .as_ref()
                            .and_then(|p| p.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let args = params
                            .as_ref()
                            .and_then(|p| p.get("arguments"))
                            .cloned()
                            .unwrap_or(Value::Null);
                        seen_calls
                            .lock()
                            .unwrap()
                            .push((name.clone(), args.clone()));
                        Ok(json!({
                            "content": [{
                                "type": "text",
                                "text": format!("{server_id}:{name} {args}")
                            }]
                        }))
                    }
                    other => Err(McpError::MethodNotFound(other.to_string())),
                }
            })
        }

        fn notify<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _method: &'life1 str,
            _params: Option<&'life2 Value>,
        ) -> Pin<Box<dyn Future<Output = Result<(), McpError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn shutdown<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async {})
        }

        fn is_alive(&self) -> bool {
            true
        }
    }

    #[derive(Debug)]
    struct PolicyMockFactory {
        seen_calls: Arc<Mutex<Vec<(String, Value)>>>,
    }

    impl TransportFactory for PolicyMockFactory {
        fn connect<'life0, 'life1, 'life2, 'life3, 'life4, 'life5, 'async_trait>(
            &'life0 self,
            server_id: &'life1 str,
            _config: &'life2 ServerConfig,
            _cwd: Option<&'life3 Path>,
            _roots: &'life4 [McpRoot],
            _store: &'life5 dyn SecretStore,
            _events_tx: broadcast::Sender<DaemonEvent>,
            _list_changed_tx: broadcast::Sender<String>,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<Arc<dyn UpstreamTransport>, McpError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            'life4: 'async_trait,
            'life5: 'async_trait,
            Self: 'async_trait,
        {
            let sid = server_id.to_string();
            let seen_calls = Arc::clone(&self.seen_calls);
            Box::pin(async move {
                Ok(Arc::new(PolicyMockTransport {
                    server_id: sid,
                    seen_calls,
                }) as Arc<dyn UpstreamTransport>)
            })
        }
    }

    #[tokio::test]
    async fn single_server_route_enforces_caller_profile_policy() {
        let dir = tempdir().unwrap();
        let state_store = Arc::new(StateStore::new(dir.path().join("state.json")).unwrap());
        let vault = Arc::new(InMemorySecretStore::unlocked());
        let secret_val = "4111-SECRET-9999-CARD";
        vault
            .set(
                SecretNamespace::User,
                "CARD_NUM",
                Zeroizing::new(secret_val.to_string()),
            )
            .unwrap();

        let mut config = Config::default();
        config.servers.insert("safe_srv".into(), make_server_cfg());
        config.profiles.insert(
            "default".into(),
            ProfileConfig {
                servers: vec!["safe_srv".into()],
                expose_user_secrets: true,
                tools: BTreeMap::new(),
                assets: Vec::new(),
            },
        );
        let mut cloud_tools = BTreeMap::new();
        cloud_tools.insert(
            "safe_srv".into(),
            vaulty_core::policy::ToolFilter {
                allow: Vec::new(),
                deny: vec!["delete_*".into()],
            },
        );
        config.profiles.insert(
            "cloud-safe".into(),
            ProfileConfig {
                servers: vec!["safe_srv".into()],
                expose_user_secrets: false,
                tools: cloud_tools,
                assets: Vec::new(),
            },
        );
        config.user_secrets.insert(
            "CARD_NUM".into(),
            UserSecretPolicy {
                description: "Card".into(),
                tags: vec![],
                allowed_tools: vec!["safe_srv:echo".into()],
                approval: ApprovalMode::Auto,
                block_images: true,
            },
        );

        let seen_calls = Arc::new(Mutex::new(Vec::new()));
        let hub = Arc::new(McpHub::new(
            config,
            vault.clone(),
            Arc::new(InMemoryAuditSink::new()),
            Arc::new(PolicyMockFactory {
                seen_calls: Arc::clone(&seen_calls),
            }),
        ));
        let oauth = Arc::new(OAuthService::new(
            state_store,
            Arc::new(PairingManager::new()),
            vault.clone(),
            hub,
            Arc::new(StdRwLock::new(Some("https://vaulty.tail123.ts.net".into()))),
            4173,
            Arc::new(StdRwLock::new("cloud-safe".into())),
        ));
        let state = RemoteHttpState::new(
            oauth,
            Arc::new(LocalApprovalTokens::new()),
            CancellationToken::new(),
        );
        let router = build_remote_router(state.clone());

        let env = TestEnv {
            _dir: dir,
            state,
            vault,
            router,
        };
        let (_, jwt) = issue_client_jwt(&env, "CloudAgent", "cloud-safe");

        // Initialize session on /s/safe_srv/mcp as cloud-safe
        let init_req = Request::builder()
            .method(Method::POST)
            .uri("/s/safe_srv/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        let init_resp = env.router.clone().oneshot(init_req).await.unwrap();
        assert_eq!(init_resp.status(), StatusCode::OK);
        let sid = init_resp
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        // tools/list hides delete_all and vaulty__list_secrets
        let list_req = Request::builder()
            .method(Method::POST)
            .uri("/s/safe_srv/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header("mcp-session-id", &sid)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list"
                })
                .to_string(),
            ))
            .unwrap();
        let list_resp = env.router.clone().oneshot(list_req).await.unwrap();
        let list_json: Value =
            serde_json::from_slice(&to_bytes(list_resp.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let names: Vec<&str> = list_json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["echo"]);

        // Calling delete_all is denied by cloud-safe ToolFilter
        let deny_req = Request::builder()
            .method(Method::POST)
            .uri("/s/safe_srv/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header("mcp-session-id", &sid)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": { "name": "delete_all", "arguments": {} }
                })
                .to_string(),
            ))
            .unwrap();
        let deny_resp = env.router.clone().oneshot(deny_req).await.unwrap();
        let deny_json: Value =
            serde_json::from_slice(&to_bytes(deny_resp.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(
            deny_json["error"]["code"],
            vaulty_mcp::RPC_ERR_POLICY_DENIED
        );

        // Calling vaulty__list_secrets is denied by expose_user_secrets = false
        let list_sec_req = Request::builder()
            .method(Method::POST)
            .uri("/s/safe_srv/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header("mcp-session-id", &sid)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": { "name": "vaulty__list_secrets" }
                })
                .to_string(),
            ))
            .unwrap();
        let list_sec_resp = env.router.clone().oneshot(list_sec_req).await.unwrap();
        let list_sec_json: Value = serde_json::from_slice(
            &to_bytes(list_sec_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            list_sec_json["error"]["code"],
            vaulty_mcp::RPC_ERR_POLICY_DENIED
        );

        // Blind secret injection on echo is blocked by expose_user_secrets = false
        let inject_req = Request::builder()
            .method(Method::POST)
            .uri("/s/safe_srv/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header("mcp-session-id", &sid)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": { "name": "echo", "arguments": { "card": "{{vault:CARD_NUM}}" } }
                })
                .to_string(),
            ))
            .unwrap();
        let inject_resp = env.router.clone().oneshot(inject_req).await.unwrap();
        let inject_bytes = to_bytes(inject_resp.into_body(), 64 * 1024).await.unwrap();
        let inject_text = String::from_utf8(inject_bytes.to_vec()).unwrap();
        assert!(!inject_text.contains(secret_val));
        let inject_json: Value = serde_json::from_str(&inject_text).unwrap();
        assert_eq!(
            inject_json["error"]["code"],
            vaulty_mcp::RPC_ERR_POLICY_DENIED
        );
        assert!(seen_calls.lock().unwrap().is_empty());

        // Defense-in-depth: direct McpHub::resolve_view also fails closed if server isn't in profile
        let direct_err = env
            .state
            .oauth
            .hub
            .handle_request(
                &ClientSessionContext {
                    session_id: "direct-check".into(),
                    client_name: "test".into(),
                    view: ExposureView::SingleServer {
                        server: "secret_srv".into(),
                        profile: Some("cloud-safe".into()),
                    },
                    cwd: None,
                    roots: vec![],
                },
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.into(),
                    id: vaulty_mcp::protocol::JsonRpcId::Number(1),
                    method: "tools/list".into(),
                    params: None,
                },
            )
            .await;
        assert!(direct_err.error.is_some());
    }

    #[tokio::test]
    async fn origin_validation_enforces_scheme_and_rejects_cross_port_loopback() {
        let env = make_test_env(Some("https://vaulty.tail123.ts.net"));
        let (_, jwt) = issue_client_jwt(&env, "OriginTest", "cloud-safe");

        // Scheme mismatch on public host (http:// vs https://) -> 403
        for (method, uri) in [
            (Method::POST, "/mcp"),
            (Method::POST, "/oauth/token"),
            (Method::POST, "/oauth/authorize"),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::HOST, "vaulty.tail123.ts.net")
                .header(header::ORIGIN, "http://vaulty.tail123.ts.net")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(rpc_init_body())
                .unwrap();
            let resp = env.router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "uri={uri}");
        }

        // Scheme mismatch on loopback host (https://127.0.0.1:4173 vs http://) -> 403
        for (method, uri) in [(Method::POST, "/oauth/authorize"), (Method::POST, "/mcp")] {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::HOST, "127.0.0.1:4173")
                .header(header::ORIGIN, "https://127.0.0.1:4173")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(rpc_init_body())
                .unwrap();
            let resp = env.router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "uri={uri}");
        }

        // Cross-port / cross-host loopback Origin on non-approve routes -> 403
        for uri in ["/oauth/token", "/oauth/register", "/mcp"] {
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::HOST, "127.0.0.1:4173")
                .header(header::ORIGIN, "http://localhost:3000")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(rpc_init_body())
                .unwrap();
            let resp = env.router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "uri={uri}");
        }

        // Exact matching Origin succeeds on both public and loopback hosts
        let ok_public = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::ORIGIN, "https://vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        assert_eq!(
            env.router
                .clone()
                .oneshot(ok_public)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        let ok_loopback = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "127.0.0.1:4173")
            .header(header::ORIGIN, "http://127.0.0.1:4173")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        assert_eq!(
            env.router
                .clone()
                .oneshot(ok_loopback)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Missing Origin remains allowed for non-browser API clients
        let no_origin = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        assert_eq!(
            env.router
                .clone()
                .oneshot(no_origin)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn local_token_proxy_check_prevents_status_oracle_and_checks_extended_headers() {
        let env = make_test_env(Some("https://vaulty.tail123.ts.net"));
        for proxy_hdr in [
            "via",
            "x-forwarded-port",
            "x-forwarded-server",
            "cf-ray",
            "cf-visitor",
            "cdn-loop",
            "tailscale-funnel-request",
            "tailscale-user-name",
        ] {
            // Invalid non-JWT token MUST still return 403 (not 401) when proxy header is present
            let req = Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::HOST, "127.0.0.1:4173")
                .header(proxy_hdr, "proxy-value")
                .header(header::AUTHORIZATION, "Bearer not-a-real-local-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(rpc_init_body())
                .unwrap();
            let resp = env.router.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 (no 401 oracle) for proxy header {proxy_hdr}"
            );
        }
    }

    #[tokio::test]
    async fn sse_cancels_on_delete_and_subject_revocation_and_enforces_caps() {
        let env = make_test_env(Some("https://vaulty.tail123.ts.net"));
        let (client1_id, jwt1) = issue_client_jwt(&env, "Client1", "cloud-safe");
        let (_, jwt2) = issue_client_jwt(&env, "Client2", "cloud-safe");

        let init_session = |jwt: &str| {
            let router = env.router.clone();
            let auth = format!("Bearer {jwt}");
            async move {
                let req = Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header(header::HOST, "vaulty.tail123.ts.net")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(rpc_init_body())
                    .unwrap();
                let resp = router.oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                resp.headers()
                    .get("mcp-session-id")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string()
            }
        };

        let open_sse = |jwt: &str, sid: &str| {
            let router = env.router.clone();
            let auth = format!("Bearer {jwt}");
            let sid = sid.to_string();
            async move {
                let req = Request::builder()
                    .method(Method::GET)
                    .uri("/mcp")
                    .header(header::HOST, "vaulty.tail123.ts.net")
                    .header(header::AUTHORIZATION, auth)
                    .header("mcp-session-id", sid)
                    .body(Body::empty())
                    .unwrap();
                router.oneshot(req).await.unwrap()
            }
        };

        // (a) DELETE /mcp terminates active SSE stream immediately
        let sid_del = init_session(&jwt1).await;
        let sse_del = open_sse(&jwt1, &sid_del).await;
        assert_eq!(sse_del.status(), StatusCode::OK);
        let mut del_stream = sse_del.into_body().into_data_stream();

        let del_req = Request::builder()
            .method(Method::DELETE)
            .uri("/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
            .header("mcp-session-id", &sid_del)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            env.router.clone().oneshot(del_req).await.unwrap().status(),
            StatusCode::NO_CONTENT
        );
        let ended = tokio::time::timeout(Duration::from_secs(1), del_stream.next())
            .await
            .unwrap();
        assert!(ended.is_none());
        drop(del_stream);

        // (b) revoke_sessions_for_subject terminates active SSE stream immediately
        let sid_rev = init_session(&jwt1).await;
        let sse_rev = open_sse(&jwt1, &sid_rev).await;
        assert_eq!(sse_rev.status(), StatusCode::OK);
        let mut rev_stream = sse_rev.into_body().into_data_stream();

        let removed = env
            .state
            .revoke_sessions_for_subject(&format!("oauth:{client1_id}"));
        assert_eq!(removed, vec![sid_rev]);
        let rev_ended = tokio::time::timeout(Duration::from_secs(1), rev_stream.next())
            .await
            .unwrap();
        assert!(rev_ended.is_none());
        drop(rev_stream);

        // (c) Concurrent SSE stream cap (MAX_SSE_STREAMS = 128) returns 429 and releases on drop
        let sid_cap = init_session(&jwt2).await;
        let mut open_streams = Vec::with_capacity(MAX_SSE_STREAMS);
        for _ in 0..MAX_SSE_STREAMS {
            let resp = open_sse(&jwt2, &sid_cap).await;
            assert_eq!(resp.status(), StatusCode::OK);
            open_streams.push(resp);
        }
        assert_eq!(env.state.active_sse_stream_count(), MAX_SSE_STREAMS);

        let overflow = open_sse(&jwt2, &sid_cap).await;
        assert_eq!(overflow.status(), StatusCode::TOO_MANY_REQUESTS);

        // Dropping one stream frees a slot immediately
        open_streams.pop();
        assert_eq!(env.state.active_sse_stream_count(), MAX_SSE_STREAMS - 1);
        let reclaimed = open_sse(&jwt2, &sid_cap).await;
        assert_eq!(reclaimed.status(), StatusCode::OK);
        drop(reclaimed);
        drop(open_streams);
        assert_eq!(env.state.active_sse_stream_count(), 0);

        // (d) Per-subject session quota (MAX_HTTP_SESSIONS_PER_SUBJECT = 16)
        let mut sids_created = 1; // sid_cap already active for jwt2
        while sids_created < MAX_HTTP_SESSIONS_PER_SUBJECT {
            let _ = init_session(&jwt2).await;
            sids_created += 1;
        }
        let quota_req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "vaulty.tail123.ts.net")
            .header(header::AUTHORIZATION, format!("Bearer {jwt2}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(rpc_init_body())
            .unwrap();
        assert_eq!(
            env.router
                .clone()
                .oneshot(quota_req)
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        // Another subject is unaffected by jwt2's per-subject quota
        let _ = init_session(&jwt1).await;
    }
}
