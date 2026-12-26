use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use vaulty_mcp::McpHub;
use vaulty_vault::SecretStore;

use crate::error::RemoteError;
use crate::http::{build_remote_router, RemoteHttpState};
use crate::oauth::OAuthService;
use crate::pairing::{LocalApprovalTokens, PairingManager};
use crate::state_store::StateStore;
use crate::tunnel::{validate_https_public_url, TunnelDriver, TunnelHandle};

const SESSION_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for starting a loopback-only [`RemoteServer`].
pub struct RemoteServerConfig {
    /// Local loopback TCP port on `127.0.0.1` (`0` picks an ephemeral port).
    pub listen_port: u16,
    /// Default profile assigned when a cloud client omits a profile.
    pub default_cloud_profile: String,
    /// Optional explicit public HTTPS origin URL when no tunnel driver subprocess is used.
    pub public_url: Option<String>,
    /// Optional pluggable tunnel driver started after binding `127.0.0.1:<listen_port>`.
    pub tunnel: Option<Arc<dyn TunnelDriver>>,
}

impl fmt::Debug for RemoteServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteServerConfig")
            .field("listen_port", &self.listen_port)
            .field("default_cloud_profile", &self.default_cloud_profile)
            .field("public_url", &self.public_url)
            .field("tunnel", &self.tunnel.as_ref().map(|t| t.name()))
            .finish()
    }
}

/// Running loopback Axum server hosting OAuth 2.1, Streamable HTTP MCP, and `/approve/{token}`.
pub struct RemoteServer {
    local_addr: SocketAddr,
    public_url: Option<String>,
    tunnel_driver_name: Option<&'static str>,
    http_state: RemoteHttpState,
    cancel_token: CancellationToken,
    server_task: Option<JoinHandle<()>>,
    cleanup_task: Option<JoinHandle<()>>,
    tunnel_handle: Option<TunnelHandle>,
}

impl fmt::Debug for RemoteServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteServer")
            .field("local_addr", &self.local_addr)
            .field("public_url", &self.public_url)
            .field("tunnel_driver_name", &self.tunnel_driver_name)
            .field("has_tunnel", &self.tunnel_handle.is_some())
            .finish()
    }
}

impl Drop for RemoteServer {
    fn drop(&mut self) {
        self.cancel_token.cancel();
        if let Some(task) = self.cleanup_task.take() {
            task.abort();
        }
    }
}

impl RemoteServer {
    /// Binds strictly to `127.0.0.1:<listen_port>`, optionally starts the configured tunnel,
    /// and serves the unified remote router with `ConnectInfo<SocketAddr>`.
    pub async fn start(
        config: RemoteServerConfig,
        vault: Arc<dyn SecretStore>,
        hub: Arc<McpHub>,
        state_store: Arc<StateStore>,
        pairing: Arc<PairingManager>,
        approval_tokens: Arc<LocalApprovalTokens>,
    ) -> Result<Self, RemoteError> {
        let configured_public_url = match config.public_url.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(validate_https_public_url(raw)?),
            _ => None,
        };

        let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, config.listen_port));
        let listener = TcpListener::bind(bind_addr).await.map_err(|err| {
            RemoteError::Internal(format!(
                "failed to bind 127.0.0.1:{}: {err} (check [daemon].port or run `vaulty doctor`)",
                config.listen_port
            ))
        })?;
        let local_addr = listener.local_addr().map_err(|err| {
            RemoteError::Internal(format!("failed to read bound local address: {err}"))
        })?;
        let local_port = local_addr.port();

        let (tunnel_handle, tunnel_driver_name, public_url) = match config.tunnel {
            Some(driver) => {
                let handle = driver.start(local_port).await?;
                let url = handle.public_url().to_string();
                let name = handle.driver();
                (Some(handle), Some(name), Some(url))
            }
            None => (None, None, configured_public_url),
        };

        let cancel_token = CancellationToken::new();
        let oauth = Arc::new(OAuthService::new(
            state_store,
            pairing,
            vault,
            hub,
            Arc::new(StdRwLock::new(public_url.clone())),
            local_port,
            Arc::new(StdRwLock::new(config.default_cloud_profile)),
        ));
        let http_state = RemoteHttpState::new(oauth, approval_tokens, cancel_token.clone());
        let router = build_remote_router(http_state.clone());

        let serve_cancel = cancel_token.clone();
        let server_task = tokio::spawn(async move {
            let service = router.into_make_service_with_connect_info::<SocketAddr>();
            let result = axum::serve(listener, service)
                .with_graceful_shutdown(serve_cancel.cancelled_owned())
                .await;
            if let Err(err) = result {
                tracing::error!(error = %err, "remote HTTP server exited with error");
            }
        });

        let cleanup_state = http_state.clone();
        let cleanup_cancel = cancel_token.clone();
        let cleanup_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(SESSION_CLEANUP_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    () = cleanup_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let _ = cleanup_state.cleanup_idle_sessions().await;
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            public_url,
            tunnel_driver_name,
            http_state,
            cancel_token,
            server_task: Some(server_task),
            cleanup_task: Some(cleanup_task),
            tunnel_handle,
        })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    #[must_use]
    pub fn local_base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.local_addr.port())
    }

    #[must_use]
    pub fn public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }

    #[must_use]
    pub fn tunnel_driver_name(&self) -> Option<&'static str> {
        self.tunnel_driver_name
    }

    #[must_use]
    pub fn state_store(&self) -> &Arc<StateStore> {
        &self.http_state.oauth.state_store
    }

    #[must_use]
    pub fn pairing(&self) -> &Arc<PairingManager> {
        &self.http_state.oauth.pairing
    }

    #[must_use]
    pub fn approval_tokens(&self) -> &Arc<LocalApprovalTokens> {
        &self.http_state.approval_tokens
    }

    #[must_use]
    pub fn oauth_service(&self) -> &Arc<OAuthService> {
        &self.http_state.oauth
    }

    #[must_use]
    pub fn http_state(&self) -> &RemoteHttpState {
        &self.http_state
    }

    #[must_use]
    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel_token
    }

    /// Gracefully stops the HTTP server, idle session sweeper, and optional tunnel handle.
    pub async fn shutdown(mut self) {
        self.cancel_token.cancel();
        if let Some(mut task) = self.server_task.take() {
            if tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        if let Some(task) = self.cleanup_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
        }
        if let Some(handle) = self.tunnel_handle.take() {
            handle.stop().await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use tempfile::tempdir;
    use vaulty_core::config::Config;
    use vaulty_mcp::secret_proxy::InMemoryAuditSink;
    use vaulty_mcp::transport::DefaultTransportFactory;
    use vaulty_mcp::McpHub;
    use vaulty_vault::InMemorySecretStore;

    use super::*;
    use crate::tunnel::ExternalByoDriver;

    #[tokio::test]
    async fn server_binds_strictly_loopback_ephemeral_and_serves_metadata_and_tunnel_host() {
        let dir = tempdir().unwrap();
        let store = Arc::new(StateStore::new(dir.path().join("state.json")).unwrap());
        let vault = Arc::new(InMemorySecretStore::unlocked());
        let hub = Arc::new(McpHub::new(
            Config::default(),
            vault.clone(),
            Arc::new(InMemoryAuditSink::new()),
            Arc::new(DefaultTransportFactory::new()),
        ));
        let pairing = Arc::new(PairingManager::new());
        let approvals = Arc::new(LocalApprovalTokens::new());

        let server = RemoteServer::start(
            RemoteServerConfig {
                listen_port: 0,
                default_cloud_profile: "default".into(),
                public_url: None,
                tunnel: Some(Arc::new(ExternalByoDriver::new(
                    "https://cloud.example.com",
                ))),
            },
            vault,
            hub,
            store,
            pairing,
            approvals,
        )
        .await
        .unwrap();

        assert_eq!(server.local_addr().ip(), Ipv4Addr::LOCALHOST);
        assert!(server.local_port() > 0);
        assert_eq!(server.public_url(), Some("https://cloud.example.com"));
        assert_eq!(server.tunnel_driver_name(), Some("external"));
        assert_eq!(
            server.oauth_service().base_url(),
            "https://cloud.example.com"
        );

        let client = reqwest::Client::new();
        let meta_url = format!(
            "{}/.well-known/oauth-protected-resource",
            server.local_base_url()
        );
        let resp = client.get(&meta_url).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["resource"], "https://cloud.example.com");

        // Spoofed Host must be rejected even over live loopback TCP.
        let evil = client
            .get(&meta_url)
            .header("Host", "evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(evil.status(), reqwest::StatusCode::FORBIDDEN);

        // Allowed tunnel Host works.
        let tunnel_host = client
            .get(&meta_url)
            .header("Host", "cloud.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(tunnel_host.status(), reqwest::StatusCode::OK);

        let local_addr = server.local_addr();
        server.shutdown().await;

        // After shutdown, port is no longer accepting connections.
        assert!(tokio::net::TcpStream::connect(local_addr).await.is_err());
    }

    #[tokio::test]
    async fn server_rejects_invalid_public_url_without_tunnel() {
        let dir = tempdir().unwrap();
        let store = Arc::new(StateStore::new(dir.path().join("state.json")).unwrap());
        let vault = Arc::new(InMemorySecretStore::unlocked());
        let hub = Arc::new(McpHub::new(
            Config::default(),
            vault.clone(),
            Arc::new(InMemoryAuditSink::new()),
            Arc::new(DefaultTransportFactory::new()),
        ));

        let err = RemoteServer::start(
            RemoteServerConfig {
                listen_port: 0,
                default_cloud_profile: "default".into(),
                public_url: Some("http://insecure.example.com".into()),
                tunnel: None,
            },
            vault,
            hub,
            store,
            Arc::new(PairingManager::new()),
            Arc::new(LocalApprovalTokens::new()),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RemoteError::Tunnel(_)));
    }
}
