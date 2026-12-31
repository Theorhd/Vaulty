use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio::sync::broadcast;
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
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(20);
const TUNNEL_EVENTS_CAPACITY: usize = 32;
const TUNNEL_STABLE_UPTIME: Duration = Duration::from_secs(30);
const TUNNEL_BACKOFF_SCHEDULE: &[Duration] = &[
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

/// Event emitted whenever a supervised tunnel transitions state or updates its public URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelStatusEvent {
    pub active: bool,
    pub driver: String,
    pub public_url: Option<String>,
    pub last_error: Option<String>,
}

fn read_unpoisoned<T>(lock: &StdRwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|p| p.into_inner())
}

fn write_unpoisoned<T>(lock: &StdRwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|p| p.into_inner())
}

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
    public_url: Arc<StdRwLock<Option<String>>>,
    tunnel_driver_name: Option<&'static str>,
    tunnel_active: Arc<AtomicBool>,
    tunnel_last_error: Arc<StdRwLock<Option<String>>>,
    tunnel_events_tx: broadcast::Sender<TunnelStatusEvent>,
    http_state: RemoteHttpState,
    cancel_token: CancellationToken,
    server_task: Option<JoinHandle<()>>,
    cleanup_task: Option<JoinHandle<()>>,
    tunnel_supervisor_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for RemoteServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteServer")
            .field("local_addr", &self.local_addr)
            .field("public_url", &read_unpoisoned(&self.public_url).as_deref())
            .field("tunnel_driver_name", &self.tunnel_driver_name)
            .field("tunnel_active", &self.tunnel_active.load(Ordering::Acquire))
            .field("has_supervisor", &self.tunnel_supervisor_task.is_some())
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

struct TunnelSupervisorContext {
    driver: Arc<dyn TunnelDriver>,
    driver_name: &'static str,
    local_port: u16,
    public_url: Arc<StdRwLock<Option<String>>>,
    tunnel_active: Arc<AtomicBool>,
    tunnel_last_error: Arc<StdRwLock<Option<String>>>,
    events_tx: broadcast::Sender<TunnelStatusEvent>,
    backoff_schedule: Vec<Duration>,
    cancel: CancellationToken,
}

fn spawn_tunnel_supervisor(
    mut handle: TunnelHandle,
    ctx: TunnelSupervisorContext,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut attempt: usize = 0;
        let mut connected_at = Instant::now();
        loop {
            let exit_reason = tokio::select! {
                biased;
                () = ctx.cancel.cancelled() => {
                    handle.stop().await;
                    return;
                }
                reason = handle.wait_exit() => reason,
            };

            if connected_at.elapsed() >= TUNNEL_STABLE_UPTIME {
                attempt = 0;
            }

            let err_msg = exit_reason
                .unwrap_or_else(|| format!("tunnel '{}' exited unexpectedly", ctx.driver_name));
            ctx.tunnel_active.store(false, Ordering::SeqCst);
            *write_unpoisoned(&ctx.public_url) = None;
            *write_unpoisoned(&ctx.tunnel_last_error) = Some(err_msg.clone());
            let _ = ctx.events_tx.send(TunnelStatusEvent {
                active: false,
                driver: ctx.driver_name.to_string(),
                public_url: None,
                last_error: Some(err_msg.clone()),
            });
            tracing::warn!(
                driver = %ctx.driver_name,
                error = %err_msg,
                "tunnel exited unexpectedly; scheduling reconnect"
            );

            let reconnected = loop {
                let delay = ctx
                    .backoff_schedule
                    .get(attempt)
                    .or_else(|| ctx.backoff_schedule.last())
                    .copied()
                    .unwrap_or(Duration::from_secs(60));
                attempt = attempt.saturating_add(1);

                tokio::select! {
                    biased;
                    () = ctx.cancel.cancelled() => return,
                    () = tokio::time::sleep(delay) => {}
                }

                if ctx.cancel.is_cancelled() {
                    return;
                }

                let start_res = tokio::select! {
                    biased;
                    () = ctx.cancel.cancelled() => return,
                    res = ctx.driver.start(ctx.local_port) => res,
                };

                match start_res {
                    Ok(new_handle) => break new_handle,
                    Err(err) => {
                        let msg = err.to_string();
                        *write_unpoisoned(&ctx.tunnel_last_error) = Some(msg.clone());
                        let _ = ctx.events_tx.send(TunnelStatusEvent {
                            active: false,
                            driver: ctx.driver_name.to_string(),
                            public_url: None,
                            last_error: Some(msg.clone()),
                        });
                        tracing::warn!(
                            driver = %ctx.driver_name,
                            attempt,
                            error = %msg,
                            "tunnel reconnect attempt failed"
                        );
                    }
                }
            };

            let new_url = reconnected.public_url().to_string();
            handle = reconnected;
            connected_at = Instant::now();
            *write_unpoisoned(&ctx.public_url) = Some(new_url.clone());
            *write_unpoisoned(&ctx.tunnel_last_error) = None;
            ctx.tunnel_active.store(true, Ordering::SeqCst);
            let _ = ctx.events_tx.send(TunnelStatusEvent {
                active: true,
                driver: ctx.driver_name.to_string(),
                public_url: Some(new_url.clone()),
                last_error: None,
            });
            tracing::info!(
                driver = %ctx.driver_name,
                public_url = %new_url,
                "tunnel reconnected"
            );
        }
    })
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
        Self::start_with_backoff(
            config,
            vault,
            hub,
            state_store,
            pairing,
            approval_tokens,
            TUNNEL_BACKOFF_SCHEDULE.to_vec(),
        )
        .await
    }

    async fn start_with_backoff(
        config: RemoteServerConfig,
        vault: Arc<dyn SecretStore>,
        hub: Arc<McpHub>,
        state_store: Arc<StateStore>,
        pairing: Arc<PairingManager>,
        approval_tokens: Arc<LocalApprovalTokens>,
        backoff_schedule: Vec<Duration>,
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

        let (tunnel_driver, tunnel_handle, tunnel_driver_name, initial_public_url) =
            match config.tunnel {
                Some(driver) => {
                    let handle = driver.start(local_port).await?;
                    let url = handle.public_url().to_string();
                    let name = handle.driver();
                    (Some(driver), Some(handle), Some(name), Some(url))
                }
                None => (None, None, None, configured_public_url),
            };

        let public_url = Arc::new(StdRwLock::new(initial_public_url));
        let tunnel_active = Arc::new(AtomicBool::new(tunnel_handle.is_some()));
        let tunnel_last_error = Arc::new(StdRwLock::new(None));
        let (tunnel_events_tx, _) = broadcast::channel(TUNNEL_EVENTS_CAPACITY);

        let cancel_token = CancellationToken::new();
        let oauth = Arc::new(OAuthService::new(
            state_store,
            pairing,
            vault,
            hub,
            Arc::clone(&public_url),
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

        let tunnel_supervisor_task = match (tunnel_driver, tunnel_handle, tunnel_driver_name) {
            (Some(driver), Some(handle), Some(driver_name)) => Some(spawn_tunnel_supervisor(
                handle,
                TunnelSupervisorContext {
                    driver,
                    driver_name,
                    local_port,
                    public_url: Arc::clone(&public_url),
                    tunnel_active: Arc::clone(&tunnel_active),
                    tunnel_last_error: Arc::clone(&tunnel_last_error),
                    events_tx: tunnel_events_tx.clone(),
                    backoff_schedule,
                    cancel: cancel_token.clone(),
                },
            )),
            _ => None,
        };

        Ok(Self {
            local_addr,
            public_url,
            tunnel_driver_name,
            tunnel_active,
            tunnel_last_error,
            tunnel_events_tx,
            http_state,
            cancel_token,
            server_task: Some(server_task),
            cleanup_task: Some(cleanup_task),
            tunnel_supervisor_task,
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

    /// Returns the live public HTTPS URL (updates dynamically after tunnel reconnects).
    #[must_use]
    pub fn public_url(&self) -> Option<String> {
        read_unpoisoned(&self.public_url).clone()
    }

    /// Returns the shared live public HTTPS URL slot.
    #[must_use]
    pub fn public_url_shared(&self) -> Arc<StdRwLock<Option<String>>> {
        Arc::clone(&self.public_url)
    }

    #[must_use]
    pub fn tunnel_driver_name(&self) -> Option<&'static str> {
        self.tunnel_driver_name
    }

    /// Returns whether the supervised tunnel is currently active.
    #[must_use]
    pub fn tunnel_active(&self) -> bool {
        self.tunnel_active.load(Ordering::Acquire)
    }

    /// Returns the shared atomic active flag for the supervised tunnel.
    #[must_use]
    pub fn tunnel_active_shared(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.tunnel_active)
    }

    /// Returns the most recent tunnel error, if any.
    #[must_use]
    pub fn tunnel_last_error(&self) -> Option<String> {
        read_unpoisoned(&self.tunnel_last_error).clone()
    }

    /// Returns the shared tunnel last-error slot.
    #[must_use]
    pub fn tunnel_last_error_shared(&self) -> Arc<StdRwLock<Option<String>>> {
        Arc::clone(&self.tunnel_last_error)
    }

    /// Subscribes to live [`TunnelStatusEvent`] transitions emitted by the tunnel supervisor.
    #[must_use]
    pub fn subscribe_tunnel_events(&self) -> broadcast::Receiver<TunnelStatusEvent> {
        self.tunnel_events_tx.subscribe()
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

    /// Gracefully stops the HTTP server, idle session sweeper, and supervised tunnel.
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
        if let Some(mut task) = self.tunnel_supervisor_task.take() {
            if tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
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
        assert_eq!(
            server.public_url().as_deref(),
            Some("https://cloud.example.com")
        );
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

    #[derive(Debug)]
    struct CrashingQuickTunnelDriver {
        attempt: std::sync::atomic::AtomicUsize,
        exit_txs: std::sync::Mutex<Vec<tokio::sync::oneshot::Sender<String>>>,
        started_tx: tokio::sync::mpsc::UnboundedSender<(usize, String)>,
    }

    #[async_trait::async_trait]
    impl TunnelDriver for CrashingQuickTunnelDriver {
        fn name(&self) -> &'static str {
            "cloudflared_quick"
        }

        async fn start(&self, _local_port: u16) -> Result<TunnelHandle, RemoteError> {
            let n = self.attempt.fetch_add(1, Ordering::SeqCst);
            let url = match n {
                0 => "https://first-quick.trycloudflare.com".to_string(),
                1 => {
                    let _ = self.started_tx.send((n, "fail".into()));
                    return Err(RemoteError::Tunnel("transient network error".into()));
                }
                _ => "https://second-quick.trycloudflare.com".to_string(),
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.exit_txs.lock().unwrap().push(tx);
            let _ = self.started_tx.send((n, url.clone()));
            Ok(TunnelHandle::synthetic("cloudflared_quick", url, rx))
        }
    }

    #[tokio::test]
    async fn supervisor_marks_inactive_emits_events_backs_off_and_updates_live_public_url() {
        let dir = tempdir().unwrap();
        let store = Arc::new(StateStore::new(dir.path().join("state.json")).unwrap());
        let vault = Arc::new(InMemorySecretStore::unlocked());
        let hub = Arc::new(McpHub::new(
            Config::default(),
            vault.clone(),
            Arc::new(InMemoryAuditSink::new()),
            Arc::new(DefaultTransportFactory::new()),
        ));

        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let driver = Arc::new(CrashingQuickTunnelDriver {
            attempt: std::sync::atomic::AtomicUsize::new(0),
            exit_txs: std::sync::Mutex::new(Vec::new()),
            started_tx,
        });

        let server = RemoteServer::start_with_backoff(
            RemoteServerConfig {
                listen_port: 0,
                default_cloud_profile: "default".into(),
                public_url: None,
                tunnel: Some(driver.clone()),
            },
            vault,
            hub,
            store,
            Arc::new(PairingManager::new()),
            Arc::new(LocalApprovalTokens::new()),
            vec![Duration::from_millis(25), Duration::from_millis(50)],
        )
        .await
        .unwrap();

        let mut events = server.subscribe_tunnel_events();
        assert_eq!(started_rx.recv().await.unwrap().0, 0);
        assert!(server.tunnel_active());
        assert_eq!(
            server.public_url().as_deref(),
            Some("https://first-quick.trycloudflare.com")
        );

        // Trigger unexpected crash of the first tunnel handle.
        let crash_tx = driver.exit_txs.lock().unwrap().remove(0);
        let crash_at = Instant::now();
        crash_tx.send("simulated crash (exit 1)".into()).unwrap();

        // First event: inactive + cleared public_url + error message.
        let ev1 = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!ev1.active);
        assert_eq!(ev1.public_url, None);
        assert_eq!(ev1.driver, "cloudflared_quick");
        assert!(ev1
            .last_error
            .as_deref()
            .is_some_and(|m| m.contains("simulated crash")));

        // Second attempt fails transiently (after >=25ms backoff).
        let (attempt_1, _) = tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(attempt_1, 1);
        let ev2 = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!ev2.active);
        assert!(ev2
            .last_error
            .as_deref()
            .is_some_and(|m| m.contains("transient network error")));

        // Third attempt succeeds with a new Quick Tunnel URL (after >=25ms + 50ms backoff).
        let (attempt_2, url_2) = tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(attempt_2, 2);
        assert_eq!(url_2, "https://second-quick.trycloudflare.com");
        assert!(crash_at.elapsed() >= Duration::from_millis(60));

        let ev3 = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(ev3.active);
        assert_eq!(
            ev3.public_url.as_deref(),
            Some("https://second-quick.trycloudflare.com")
        );
        assert_eq!(ev3.last_error, None);

        // Live public_url, OAuthService::base_url, and Host guard reflect the new URL.
        assert!(server.tunnel_active());
        assert_eq!(
            server.public_url().as_deref(),
            Some("https://second-quick.trycloudflare.com")
        );
        assert_eq!(
            server.oauth_service().base_url(),
            "https://second-quick.trycloudflare.com"
        );

        let client = reqwest::Client::new();
        let meta_url = format!(
            "{}/.well-known/oauth-protected-resource",
            server.local_base_url()
        );
        let old_host = client
            .get(&meta_url)
            .header("Host", "first-quick.trycloudflare.com")
            .send()
            .await
            .unwrap();
        assert_eq!(old_host.status(), reqwest::StatusCode::FORBIDDEN);

        let new_host = client
            .get(&meta_url)
            .header("Host", "second-quick.trycloudflare.com")
            .send()
            .await
            .unwrap();
        assert_eq!(new_host.status(), reqwest::StatusCode::OK);
        let meta_json: serde_json::Value = new_host.json().await.unwrap();
        assert_eq!(
            meta_json["resource"],
            "https://second-quick.trycloudflare.com"
        );

        server.shutdown().await;
    }
}
