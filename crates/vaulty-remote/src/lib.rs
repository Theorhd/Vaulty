pub mod error;
pub mod http;
pub mod jwt;
pub mod oauth;
pub mod pairing;
pub mod server;
pub mod state_store;
pub mod tunnel;

pub use error::RemoteError;
pub use http::{
    approval_url, build_remote_router, is_direct_loopback, RemoteHttpState,
    APPROVAL_CSRF_COOKIE_NAME, HTTP_SESSION_IDLE_TIMEOUT_SECS, MAX_APPROVE_BODY_BYTES,
    MAX_HTTP_SESSIONS, MAX_HTTP_SESSIONS_PER_SUBJECT, MAX_MCP_BODY_BYTES, MAX_SSE_STREAMS,
    SSE_KEEPALIVE_SECS,
};
pub use jwt::{
    issue_access_token, issue_access_token_with_epoch, validate_jwt_structure, verify_access_token,
    JwtClaims, ACCESS_TOKEN_TTL_SECS, MAX_JWT_LEN,
};
pub use oauth::{
    compute_pkce_s256, html_escape, is_allowed_redirect_uri, oauth_router, OAuthService, OAuthState,
};
pub use pairing::{LocalApprovalTokens, PairingManager};
pub use server::{RemoteServer, RemoteServerConfig, TunnelStatusEvent};
pub use state_store::{
    constant_time_eq_hex, generate_random_hex, sha256_hex, LocalBearerTokenRecord,
    OAuthClientRecord, PersistedState, RefreshTokenRecord, RotatedRefreshTokenRecord, StateStore,
    MAX_REGISTERED_CLIENTS, MAX_REVOKED_JTIS, MAX_ROTATED_REFRESH_TOKENS,
};
pub use tunnel::{
    build_tunnel_driver, extract_trycloudflare_url_from_line, parse_tailscale_dns_name,
    validate_cloudflared_token_ref, validate_https_public_url, validate_trycloudflare_url,
    CloudflaredDriver, ExternalByoDriver, TailscaleFunnelDriver, TunnelDriver, TunnelHandle,
};
