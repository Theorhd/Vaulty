use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, BufReader};
use tokio::sync::{broadcast, mpsc, Mutex, RwLock, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use vaulty_assets::{AssetTargetStatus, DriftStatus};
use vaulty_core::config::{ApprovalMode, AssetKind, Config, TunnelDriverKind};
use vaulty_core::ipc::{
    is_valid_sha256_hex, CloudClientSummary, DaemonEvent, DaemonStatusSnapshot, IpcRequest,
    IpcResponse, LogEntryDto, PairingSessionDto, TunnelStatusSnapshot,
};
use vaulty_core::paths::VaultyPaths;
use vaulty_core::policy::is_valid_secret_key;
use vaulty_mcp::dlp::DlpRedactor;
use vaulty_mcp::protocol::{JsonRpcError, JsonRpcId, JsonRpcRequest, JsonRpcResponse};
use vaulty_mcp::secret_proxy::{AuditRecord, JsonlAuditSink};
use vaulty_mcp::transport::{DefaultTransportFactory, TransportFactory};
use vaulty_mcp::{ClientSessionContext, ExposureView, McpHub, RPC_ERR_INVALID_REQUEST};
use vaulty_remote::tunnel::build_tunnel_driver;
use vaulty_remote::{
    approval_url, LocalApprovalTokens, OAuthService, PairingManager, RemoteError, RemoteHttpState,
    RemoteServer, RemoteServerConfig, StateStore, TunnelStatusEvent,
};
use vaulty_vault::envelope::KdfMode;
use vaulty_vault::keyring_backend::OsKeyringMasterKey;
use vaulty_vault::{FileVaultStore, SecretNamespace, SecretStore, VaultError};
use zeroize::Zeroizing;

use crate::ipc_transport::{
    parse_ndjson_line, read_ndjson_line, write_ndjson_line, BridgeInit, IpcHello, IpcListener,
    IpcStream,
};
use crate::notify::{ApprovalNotification, ApprovalNotifier, OsNotifier};

const EVENT_CHANNEL_CAPACITY: usize = 256;
const MAX_LOG_ENTRIES: usize = 500;
const MAX_AUDIT_LIMIT: usize = 1000;
const MAX_BRIDGE_IN_FLIGHT: usize = 64;
const IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const SKILL_SCAN_DISABLED_POLL_INTERVAL: Duration = Duration::from_secs(60);
const IPC_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_ABORT_TIMEOUT: Duration = Duration::from_millis(500);

/// Optional remote-control hook plugged into the daemon by `vaulty-remote`.
pub trait RemoteController: Send + Sync + fmt::Debug {
    fn tunnel_status(&self) -> TunnelStatusSnapshot;
    fn start_pairing(&self, profile: &str, ttl_secs: u64) -> Result<PairingSessionDto, String>;
    fn list_cloud_clients(&self) -> Vec<CloudClientSummary>;
    fn revoke_cloud_client(&self, client_id: &str) -> Result<bool, String>;
    fn revoke_cloud_http_sessions(&self, _client_id: &str) -> Vec<String> {
        Vec::new()
    }
    fn register_local_token_hash(
        &self,
        _client_id: &str,
        _profile: &str,
        _token_hash: &str,
    ) -> Result<(), String> {
        Err("remote HTTP server is unavailable".to_string())
    }
    fn revoke_local_tokens(&self, _client_id: &str) -> Result<usize, String> {
        Err("remote HTTP server is unavailable".to_string())
    }
    fn revoke_local_token_hash(&self, _client_id: &str, _token_hash: &str) -> Result<bool, String> {
        Err("remote HTTP server is unavailable".to_string())
    }
    fn prune_local_tokens(
        &self,
        _client_id: &str,
        _keep_token_hash: &str,
    ) -> Result<usize, String> {
        Err("remote HTTP server is unavailable".to_string())
    }
    fn revoke_local_http_sessions(&self, _client_id: &str) -> Vec<String> {
        Vec::new()
    }
    fn revoke_local_http_sessions_for_token(
        &self,
        _client_id: &str,
        _token_hash: &str,
    ) -> Vec<String> {
        Vec::new()
    }
    fn issue_approval_url(&self, _request_id: &str, _ttl_secs: u64) -> Option<String> {
        None
    }
    fn revoke_approval_tokens(&self, _request_id: &str) {}
    fn update_default_cloud_profile(&self, _profile: &str) {}
    fn local_http_bind(&self) -> Option<String> {
        None
    }
}

/// Concrete [`RemoteController`] backed by a live [`RemoteServer`] and persistent [`StateStore`].
pub struct DaemonRemoteController {
    driver_name: String,
    tunnel_active: Arc<AtomicBool>,
    tunnel_profile: StdRwLock<String>,
    tunnel_last_error: Arc<StdRwLock<Option<String>>>,
    local_http_bind: String,
    local_base_url: String,
    public_url: Arc<StdRwLock<Option<String>>>,
    state_store: Arc<StateStore>,
    pairing: Arc<PairingManager>,
    approval_tokens: Arc<LocalApprovalTokens>,
    oauth: Arc<OAuthService>,
    http_state: RemoteHttpState,
    hub: Arc<McpHub>,
}

impl fmt::Debug for DaemonRemoteController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonRemoteController")
            .field("driver_name", &self.driver_name)
            .field("tunnel_active", &self.tunnel_active.load(Ordering::Acquire))
            .field(
                "tunnel_profile",
                &self
                    .tunnel_profile
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_str(),
            )
            .field(
                "tunnel_last_error",
                &self
                    .tunnel_last_error
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_deref(),
            )
            .field("local_http_bind", &self.local_http_bind)
            .field(
                "public_url",
                &self
                    .public_url
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_deref(),
            )
            .field("state_store", &self.state_store)
            .field("pairing", &self.pairing)
            .field("approval_tokens", &self.approval_tokens)
            .finish()
    }
}

impl RemoteController for DaemonRemoteController {
    fn tunnel_status(&self) -> TunnelStatusSnapshot {
        let profile = self
            .tunnel_profile
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let public_url = self
            .public_url
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let last_error = self
            .tunnel_last_error
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        TunnelStatusSnapshot {
            active: self.tunnel_active.load(Ordering::Acquire),
            driver: self.driver_name.clone(),
            public_url,
            profile,
            last_error,
        }
    }

    fn start_pairing(&self, profile: &str, ttl_secs: u64) -> Result<PairingSessionDto, String> {
        if !self.hub.has_profile(profile) {
            return Err(format!("unknown profile '{profile}'"));
        }
        if ttl_secs == 0 {
            return Err("pairing TTL must be greater than 0".to_string());
        }
        let public_mcp_url = self
            .public_url
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            .map(|base| {
                let trimmed = base.trim_end_matches('/');
                if profile == "default" {
                    format!("{trimmed}/mcp")
                } else {
                    format!("{trimmed}/p/{profile}/mcp")
                }
            });
        Ok(self
            .pairing
            .start_pairing(profile, public_mcp_url, ttl_secs))
    }

    fn list_cloud_clients(&self) -> Vec<CloudClientSummary> {
        self.state_store.list_clients()
    }

    fn revoke_cloud_client(&self, client_id: &str) -> Result<bool, String> {
        self.state_store
            .revoke_client(client_id)
            .map_err(|err| err.to_string())
    }

    fn revoke_cloud_http_sessions(&self, client_id: &str) -> Vec<String> {
        self.http_state
            .revoke_sessions_for_subject(&format!("oauth:{client_id}"))
    }

    fn register_local_token_hash(
        &self,
        client_id: &str,
        profile: &str,
        token_hash: &str,
    ) -> Result<(), String> {
        if !self.hub.has_profile(profile) {
            return Err(format!("unknown profile '{profile}'"));
        }
        self.state_store
            .register_local_token_hash(client_id, profile, token_hash)
            .map_err(|err| err.to_string())
    }

    fn revoke_local_tokens(&self, client_id: &str) -> Result<usize, String> {
        self.state_store
            .revoke_local_tokens_for_client(client_id)
            .map_err(|err| err.to_string())
    }

    fn revoke_local_token_hash(&self, client_id: &str, token_hash: &str) -> Result<bool, String> {
        self.state_store
            .revoke_local_token_hash(client_id, token_hash)
            .map_err(|err| err.to_string())
    }

    fn prune_local_tokens(&self, client_id: &str, keep_token_hash: &str) -> Result<usize, String> {
        self.state_store
            .revoke_local_tokens_except(client_id, keep_token_hash)
            .map_err(|err| err.to_string())
    }

    fn revoke_local_http_sessions(&self, client_id: &str) -> Vec<String> {
        self.http_state
            .revoke_sessions_for_subject(&format!("local:{client_id}"))
    }

    fn revoke_local_http_sessions_for_token(
        &self,
        client_id: &str,
        token_hash: &str,
    ) -> Vec<String> {
        self.http_state
            .revoke_sessions_for_local_token_hash(&format!("local:{client_id}"), token_hash)
    }

    fn issue_approval_url(&self, request_id: &str, ttl_secs: u64) -> Option<String> {
        let broker = self.hub.approval_broker();
        if !broker.is_pending(request_id) {
            return None;
        }
        let token = self.approval_tokens.issue(request_id, ttl_secs);
        if !broker.is_pending(request_id) {
            let _ = self.approval_tokens.remove_by_request_id(request_id);
            return None;
        }
        Some(approval_url(&self.local_base_url, &token))
    }

    fn revoke_approval_tokens(&self, request_id: &str) {
        let _ = self.approval_tokens.remove_by_request_id(request_id);
    }

    fn update_default_cloud_profile(&self, profile: &str) {
        {
            let mut guard = self
                .tunnel_profile
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = profile.to_string();
        }
        {
            let mut guard = self
                .oauth
                .default_cloud_profile
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = profile.to_string();
        }
    }

    fn local_http_bind(&self) -> Option<String> {
        Some(self.local_http_bind.clone())
    }
}

/// Metadata for a user secret returned by `IpcRequest::ListSecrets` (never contains secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSecretMetadata {
    pub key: String,
    pub description: String,
    pub tags: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub approval: ApprovalMode,
    pub block_images: bool,
    pub has_value: bool,
}

/// Response payload for `IpcRequest::ListSecrets` containing metadata only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretsListResponse {
    pub vault_unlocked: bool,
    pub infra_keys: Vec<String>,
    pub user_secrets: Vec<UserSecretMetadata>,
}

/// Shared runtime state owned by a running Vaulty daemon.
pub struct DaemonState {
    pub paths: VaultyPaths,
    pub store: Arc<FileVaultStore>,
    pub hub: Arc<McpHub>,
    pub config: RwLock<Config>,
    pub config_mutation_lock: Mutex<()>,
    pub logs: Arc<StdMutex<VecDeque<LogEntryDto>>>,
    pub log_redactor: Arc<StdRwLock<Arc<DlpRedactor>>>,
    pub remote_controller: Arc<StdRwLock<Option<Arc<dyn RemoteController>>>>,
    pub approval_notifier: Arc<StdRwLock<Option<Arc<dyn ApprovalNotifier>>>>,
    remote_server: Mutex<Option<RemoteServer>>,
    pub events_tx: broadcast::Sender<DaemonEvent>,
    pub cancel_token: CancellationToken,
    next_bridge_id: AtomicU64,
}

impl fmt::Debug for DaemonState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let log_count = self.logs.lock().map(|g| g.len()).unwrap_or(0);
        let has_remote = self
            .remote_controller
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        let has_notifier = self
            .approval_notifier
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        f.debug_struct("DaemonState")
            .field("paths", &self.paths)
            .field("store", &self.store)
            .field("hub", &self.hub)
            .field("log_count", &log_count)
            .field("has_remote", &has_remote)
            .field("has_notifier", &has_notifier)
            .field("cancel_token", &self.cancel_token)
            .finish_non_exhaustive()
    }
}

impl DaemonState {
    /// Records a daemon log entry in the bounded ring-buffer and broadcasts it to subscribers.
    pub fn emit_log(&self, level: &str, source: &str, message: impl Into<String>) {
        let entry = LogEntryDto {
            timestamp_unix: unix_now(),
            level: level.to_string(),
            source: source.to_string(),
            message: message.into(),
        };
        let scrubbed = push_log_entry(&self.logs, &self.log_redactor, entry);
        let _ = self.events_tx.send(DaemonEvent::Log(scrubbed));
    }

    fn set_log_redactor(&self, redactor: Arc<DlpRedactor>) {
        let mut guard = self.log_redactor.write().unwrap_or_else(|e| e.into_inner());
        *guard = redactor;
    }

    fn clear_log_redactor(&self) {
        self.set_log_redactor(Arc::new(DlpRedactor::from_secrets(&[])));
    }

    /// Installs or clears the optional remote controller hook.
    pub fn set_remote_controller(&self, remote: Option<Arc<dyn RemoteController>>) {
        let mut guard = self
            .remote_controller
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = remote;
    }

    /// Installs or clears the optional OS approval notifier.
    pub fn set_approval_notifier(&self, notifier: Option<Arc<dyn ApprovalNotifier>>) {
        let mut guard = self
            .approval_notifier
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = notifier;
    }

    fn current_remote(&self) -> Option<Arc<dyn RemoteController>> {
        self.remote_controller
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// Handle to a running in-process daemon allowing inspection and clean shutdown.
#[derive(Debug)]
pub struct DaemonHandle {
    state: Arc<DaemonState>,
    task: JoinHandle<anyhow::Result<()>>,
}

impl DaemonHandle {
    #[must_use]
    pub fn state(&self) -> &Arc<DaemonState> {
        &self.state
    }

    #[must_use]
    pub fn paths(&self) -> &VaultyPaths {
        &self.state.paths
    }

    #[must_use]
    pub fn store(&self) -> &Arc<FileVaultStore> {
        &self.state.store
    }

    #[must_use]
    pub fn hub(&self) -> &Arc<McpHub> {
        &self.state.hub
    }

    #[must_use]
    pub fn cancel_token(&self) -> &CancellationToken {
        &self.state.cancel_token
    }

    pub fn set_remote_controller(&self, remote: Option<Arc<dyn RemoteController>>) {
        self.state.set_remote_controller(remote);
    }

    /// Signals the daemon to begin shutting down cleanly.
    pub fn shutdown(&self) {
        self.state.cancel_token.cancel();
    }

    /// Consumes the handle and awaits the daemon task's completion.
    pub async fn wait(self) -> anyhow::Result<()> {
        self.task.await.context("daemon task panicked")?
    }

    /// Signals shutdown and awaits clean termination.
    pub async fn shutdown_and_wait(self) -> anyhow::Result<()> {
        self.state.cancel_token.cancel();
        self.wait().await
    }
}

/// Starts the Vaulty daemon on `paths`, returning once the IPC listener is bound and accepting connections.
pub async fn start_daemon(
    paths: VaultyPaths,
    transport_factory: Option<Arc<dyn TransportFactory>>,
    remote_hook: Option<Arc<dyn RemoteController>>,
    cancel_token: CancellationToken,
) -> anyhow::Result<DaemonHandle> {
    paths
        .ensure_dirs()
        .context("failed to create Vaulty dirs")?;

    let config_path = paths.config_file();
    let cfg = if config_path.exists() {
        Config::load_from(&config_path)
            .with_context(|| format!("failed to load config from {}", config_path.display()))?
    } else {
        let default_cfg = Config::default();
        default_cfg.save_to(&config_path).with_context(|| {
            format!(
                "failed to write default config to {}",
                config_path.display()
            )
        })?;
        default_cfg
    };

    let store = Arc::new(FileVaultStore::new(
        paths.vault_file(),
        Arc::new(OsKeyringMasterKey::default()),
    ));
    store.set_auto_lock(auto_lock_duration(cfg.daemon.auto_lock_secs));

    let mut startup_warning: Option<String> = None;
    if paths.vault_file().exists() && matches!(store.kdf_mode(), Ok(KdfMode::OsKeyringDek)) {
        if let Err(err) = store.unlock_keyring() {
            let msg = format!("failed to auto-unlock vault from OS keyring: {err}");
            tracing::warn!("{msg}");
            startup_warning = Some(msg);
        }
    }

    let factory = transport_factory.unwrap_or_else(|| Arc::new(DefaultTransportFactory::new()));
    let audit = Arc::new(JsonlAuditSink::new(paths.audit_file()));
    let hub = Arc::new(McpHub::new(
        cfg.clone(),
        Arc::clone(&store) as Arc<dyn SecretStore>,
        audit,
        factory,
    ));

    let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
    let logs = Arc::new(StdMutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)));
    let log_redactor = Arc::new(StdRwLock::new(build_log_redactor(store.as_ref())));

    let remote_controller = Arc::new(StdRwLock::new(remote_hook));
    let approval_notifier: Arc<StdRwLock<Option<Arc<dyn ApprovalNotifier>>>> =
        Arc::new(StdRwLock::new(None));
    let state = Arc::new(DaemonState {
        paths: paths.clone(),
        store,
        hub: Arc::clone(&hub),
        config: RwLock::new(cfg),
        config_mutation_lock: Mutex::new(()),
        logs: Arc::clone(&logs),
        log_redactor: Arc::clone(&log_redactor),
        remote_controller: Arc::clone(&remote_controller),
        approval_notifier: Arc::clone(&approval_notifier),
        remote_server: Mutex::new(None),
        events_tx: events_tx.clone(),
        cancel_token: cancel_token.clone(),
        next_bridge_id: AtomicU64::new(1),
    });

    if let Some(warning) = startup_warning {
        state.emit_log("warn", "daemon", warning);
    }

    let endpoint = paths.ipc_endpoint();
    let listener = IpcListener::bind(&endpoint)
        .await
        .with_context(|| format!("failed to bind IPC listener at {endpoint}"))?;

    let relay_task = spawn_event_relay(
        Arc::clone(&hub),
        logs,
        log_redactor,
        remote_controller,
        approval_notifier,
        events_tx,
        cancel_token.clone(),
    );
    let sweep_task = spawn_idle_sweeper(Arc::clone(&state), cancel_token.clone());
    let skill_scan_task = spawn_skill_drift_monitor(Arc::clone(&state), cancel_token.clone());

    state.emit_log("info", "daemon", format!("daemon listening on {endpoint}"));

    let accept_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        run_accept_loop(
            listener,
            accept_state,
            relay_task,
            sweep_task,
            skill_scan_task,
        )
        .await
    });

    Ok(DaemonHandle { state, task })
}

/// Starts the Vaulty daemon together with the loopback [`RemoteServer`], persistent OAuth
/// [`StateStore`], [`PairingManager`], [`LocalApprovalTokens`], and optional configured tunnel.
pub async fn start_daemon_with_remote(
    paths: VaultyPaths,
    transport_factory: Option<Arc<dyn TransportFactory>>,
    cancel_token: CancellationToken,
) -> anyhow::Result<DaemonHandle> {
    let handle = start_daemon(paths, transport_factory, None, cancel_token).await?;
    let cfg = handle.state.config.read().await.clone();

    match start_remote_subsystem(
        &handle.state.paths,
        &cfg,
        Arc::clone(&handle.state.store),
        Arc::clone(&handle.state.hub),
    )
    .await
    {
        Ok((server, controller)) => {
            if handle.state.cancel_token.is_cancelled() {
                server.shutdown().await;
                let _ = handle.shutdown_and_wait().await;
                return Err(anyhow::anyhow!("daemon startup cancelled"));
            }
            let status = controller.tunnel_status();
            let tunnel_events = server.subscribe_tunnel_events();
            handle.state.emit_log(
                "info",
                "remote",
                format!("remote HTTP server listening on {}", server.local_addr()),
            );
            if let Some(ref err_msg) = status.last_error {
                handle.state.emit_log(
                    "warn",
                    "tunnel",
                    format!("tunnel '{}' inactive: {err_msg}", status.driver),
                );
            } else if status.active {
                if let Some(ref url) = status.public_url {
                    handle.state.emit_log(
                        "info",
                        "tunnel",
                        format!("tunnel '{}' active at {url}", status.driver),
                    );
                }
            }
            {
                let mut srv_guard = handle.state.remote_server.lock().await;
                *srv_guard = Some(server);
            }
            handle
                .state
                .set_remote_controller(Some(Arc::clone(&controller) as Arc<dyn RemoteController>));
            let _ = handle
                .state
                .events_tx
                .send(DaemonEvent::TunnelStateChanged(status));
            let _relay =
                spawn_tunnel_event_relay(tunnel_events, controller, Arc::clone(&handle.state));
            Ok(handle)
        }
        Err(err) => {
            let _ = handle.shutdown_and_wait().await;
            Err(err)
        }
    }
}

async fn start_remote_subsystem(
    paths: &VaultyPaths,
    cfg: &Config,
    store: Arc<FileVaultStore>,
    hub: Arc<McpHub>,
) -> anyhow::Result<(RemoteServer, Arc<DaemonRemoteController>)> {
    let state_path = paths.state_file();
    let state_store = Arc::new(
        tokio::task::spawn_blocking(move || StateStore::new(state_path))
            .await
            .context("state store initialization task panicked")?
            .context("failed to load OAuth state store")?,
    );
    let pairing = Arc::new(PairingManager::new());
    let approval_tokens = Arc::new(LocalApprovalTokens::new());

    let driver_name = tunnel_driver_name(cfg.tunnel.driver).to_string();
    let mut tunnel_last_error: Option<String> = None;

    let tunnel_driver =
        match build_tunnel_driver(&cfg.tunnel, Arc::clone(&store) as Arc<dyn SecretStore>) {
            Ok(driver) => driver,
            Err(err) => {
                tunnel_last_error = Some(err.to_string());
                None
            }
        };

    let vault_dyn = Arc::clone(&store) as Arc<dyn SecretStore>;
    let server = match RemoteServer::start(
        RemoteServerConfig {
            listen_port: cfg.daemon.port,
            default_cloud_profile: cfg.tunnel.profile.clone(),
            public_url: None,
            tunnel: tunnel_driver,
        },
        Arc::clone(&vault_dyn),
        Arc::clone(&hub),
        Arc::clone(&state_store),
        Arc::clone(&pairing),
        Arc::clone(&approval_tokens),
    )
    .await
    {
        Ok(srv) => srv,
        Err(RemoteError::Tunnel(msg)) => {
            tunnel_last_error = Some(msg);
            RemoteServer::start(
                RemoteServerConfig {
                    listen_port: cfg.daemon.port,
                    default_cloud_profile: cfg.tunnel.profile.clone(),
                    public_url: None,
                    tunnel: None,
                },
                vault_dyn,
                Arc::clone(&hub),
                Arc::clone(&state_store),
                Arc::clone(&pairing),
                Arc::clone(&approval_tokens),
            )
            .await
            .context("failed to start loopback remote HTTP server")?
        }
        Err(RemoteError::Vault(err)) => {
            tunnel_last_error = Some(err.to_string());
            RemoteServer::start(
                RemoteServerConfig {
                    listen_port: cfg.daemon.port,
                    default_cloud_profile: cfg.tunnel.profile.clone(),
                    public_url: None,
                    tunnel: None,
                },
                vault_dyn,
                Arc::clone(&hub),
                Arc::clone(&state_store),
                Arc::clone(&pairing),
                Arc::clone(&approval_tokens),
            )
            .await
            .context("failed to start loopback remote HTTP server")?
        }
        Err(err) => {
            return Err(anyhow::anyhow!("failed to start remote HTTP server: {err}"));
        }
    };

    let tunnel_last_error_shared = server.tunnel_last_error_shared();
    if let Some(err_msg) = tunnel_last_error {
        let mut guard = tunnel_last_error_shared
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(err_msg);
    }
    let controller = Arc::new(DaemonRemoteController {
        driver_name,
        tunnel_active: server.tunnel_active_shared(),
        tunnel_profile: StdRwLock::new(cfg.tunnel.profile.clone()),
        tunnel_last_error: tunnel_last_error_shared,
        local_http_bind: server.local_addr().to_string(),
        local_base_url: server.local_base_url(),
        public_url: server.public_url_shared(),
        state_store,
        pairing,
        approval_tokens,
        oauth: Arc::clone(server.oauth_service()),
        http_state: server.http_state().clone(),
        hub,
    });

    Ok((server, controller))
}

fn spawn_tunnel_event_relay(
    mut tunnel_events: broadcast::Receiver<TunnelStatusEvent>,
    controller: Arc<DaemonRemoteController>,
    state: Arc<DaemonState>,
) -> JoinHandle<()> {
    let cancel = state.cancel_token.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                res = tunnel_events.recv() => match res {
                    Ok(ev) => {
                        let profile = controller
                            .tunnel_profile
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        if ev.active {
                            if let Some(ref url) = ev.public_url {
                                state.emit_log(
                                    "info",
                                    "tunnel",
                                    format!("tunnel '{}' active at {url}", ev.driver),
                                );
                            }
                        } else if let Some(ref err_msg) = ev.last_error {
                            state.emit_log(
                                "warn",
                                "tunnel",
                                format!("tunnel '{}' inactive: {err_msg}", ev.driver),
                            );
                        }
                        let _ = state.events_tx.send(DaemonEvent::TunnelStateChanged(
                            TunnelStatusSnapshot {
                                active: ev.active,
                                driver: ev.driver,
                                public_url: ev.public_url,
                                profile,
                                last_error: ev.last_error,
                            },
                        ));
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(skipped, "tunnel status event relay lagged");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    })
}

/// Runs the Vaulty daemon until Ctrl-C, SIGTERM, or an IPC `Shutdown` request.
pub async fn run_daemon_until_signal(paths: VaultyPaths) -> anyhow::Result<()> {
    let cancel_token = CancellationToken::new();
    let handle = start_daemon_with_remote(paths, None, cancel_token.clone()).await?;
    handle
        .state()
        .set_approval_notifier(Some(Arc::new(OsNotifier::default())));
    let mut task = handle.task;

    tokio::select! {
        res = &mut task => {
            res.context("daemon task panicked")?
        }
        _ = wait_for_shutdown_signal() => {
            cancel_token.cancel();
            task.await.context("daemon task panicked")?
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM handler; waiting for Ctrl-C only");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn spawn_event_relay(
    hub: Arc<McpHub>,
    logs: Arc<StdMutex<VecDeque<LogEntryDto>>>,
    log_redactor: Arc<StdRwLock<Arc<DlpRedactor>>>,
    remote_controller: Arc<StdRwLock<Option<Arc<dyn RemoteController>>>>,
    approval_notifier: Arc<StdRwLock<Option<Arc<dyn ApprovalNotifier>>>>,
    events_tx: broadcast::Sender<DaemonEvent>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    let mut hub_events = hub.subscribe_events();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = hub_events.recv() => {
                    match res {
                        Ok(DaemonEvent::Log(entry)) => {
                            let scrubbed = push_log_entry(&logs, &log_redactor, entry);
                            let _ = events_tx.send(DaemonEvent::Log(scrubbed));
                        }
                        Ok(DaemonEvent::ApprovalRequested(mut dto)) => {
                            let remote = remote_controller
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            if let Some(remote) = remote {
                                let ttl_secs = dto.expires_at_unix.saturating_sub(unix_now()).max(1);
                                dto.approval_url = remote.issue_approval_url(&dto.request_id, ttl_secs);
                            }
                            let notifier = approval_notifier
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            if let Some(notifier) = notifier {
                                let notif = ApprovalNotification::from_dto(&dto, unix_now());
                                notifier.send_approval_notification(&notif);
                            }
                            let _ = events_tx.send(DaemonEvent::ApprovalRequested(dto));
                        }
                        Ok(DaemonEvent::ApprovalResolved { request_id, decision }) => {
                            let remote = remote_controller
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            if let Some(remote) = remote {
                                remote.revoke_approval_tokens(&request_id);
                            }
                            let _ = events_tx.send(DaemonEvent::ApprovalResolved {
                                request_id,
                                decision,
                            });
                        }
                        Ok(DaemonEvent::ApprovalCancelled { request_id, reason }) => {
                            let remote = remote_controller
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            if let Some(remote) = remote {
                                remote.revoke_approval_tokens(&request_id);
                            }
                            let _ = events_tx.send(DaemonEvent::ApprovalCancelled {
                                request_id,
                                reason,
                            });
                        }
                        Ok(ev) => {
                            let _ = events_tx.send(ev);
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(skipped, "daemon event relay lagged");
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    })
}

fn spawn_idle_sweeper(state: Arc<DaemonState>, cancel: CancellationToken) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(IDLE_SWEEP_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        let mut was_unlocked = state.store.is_unlocked();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let is_unlocked = state.store.is_unlocked();
                    if was_unlocked && !is_unlocked {
                        // Vault auto-locked autonomously: purge plaintext log redactor
                        // and stop transports carrying resolved infra secrets.
                        state.clear_log_redactor();
                        state.hub.stop_servers_with_infra_secrets().await;
                    }
                    was_unlocked = is_unlocked;
                    state.hub.sweep_idle().await;
                }
            }
        }
    })
}

fn short_sha(sha: &str) -> &str {
    let end = sha.len().min(12);
    &sha[..end]
}

fn process_skill_drift_results(
    state: &DaemonState,
    rows: &[AssetTargetStatus],
    last_seen: &mut HashMap<(String, String), (DriftStatus, Option<String>)>,
) -> bool {
    let active_keys: HashSet<(String, String)> = rows
        .iter()
        .map(|r| (r.asset_id.clone(), r.target_key.clone()))
        .collect();
    last_seen.retain(|k, _| active_keys.contains(k));

    let mut changed = false;
    for row in rows {
        let key = (row.asset_id.clone(), row.target_key.clone());
        let current = (row.drift, row.disk_sha256.clone());
        let prev = last_seen.get(&key).cloned();
        if prev.as_ref() == Some(&current) {
            continue;
        }
        changed = true;
        let vault_short = short_sha(&row.vault_sha256);
        let disk_short = row
            .disk_sha256
            .as_deref()
            .map(short_sha)
            .unwrap_or("missing");

        match row.drift {
            DriftStatus::LocalModified => {
                state.emit_log(
                    "warn",
                    "skills",
                    format!(
                        "skill '{}' ({}) modified on disk at {} (vault_sha={}, disk_sha={})",
                        row.asset_id,
                        row.client_id,
                        row.path.display(),
                        vault_short,
                        disk_short
                    ),
                );
            }
            DriftStatus::Conflict => {
                state.emit_log(
                    "warn",
                    "skills",
                    format!(
                        "skill '{}' ({}) drift conflict at {} (vault_sha={}, disk_sha={})",
                        row.asset_id,
                        row.client_id,
                        row.path.display(),
                        vault_short,
                        disk_short
                    ),
                );
            }
            DriftStatus::NotInstalled => {
                let was_installed = prev
                    .as_ref()
                    .is_some_and(|(d, _)| *d != DriftStatus::NotInstalled);
                let level = if was_installed { "warn" } else { "info" };
                state.emit_log(
                    level,
                    "skills",
                    format!(
                        "skill '{}' ({}) not installed at {}",
                        row.asset_id,
                        row.client_id,
                        row.path.display()
                    ),
                );
            }
            DriftStatus::Outdated => {
                state.emit_log(
                    "info",
                    "skills",
                    format!(
                        "skill '{}' ({}) outdated on disk at {} (vault_sha={}, disk_sha={})",
                        row.asset_id,
                        row.client_id,
                        row.path.display(),
                        vault_short,
                        disk_short
                    ),
                );
            }
            DriftStatus::InSync => {
                if prev
                    .as_ref()
                    .is_some_and(|(d, _)| *d != DriftStatus::InSync)
                {
                    state.emit_log(
                        "info",
                        "skills",
                        format!(
                            "skill '{}' ({}) is back in sync at {}",
                            row.asset_id,
                            row.client_id,
                            row.path.display()
                        ),
                    );
                }
            }
        }
        last_seen.insert(key, current);
    }

    changed
}

async fn run_skill_drift_scan_once(
    state: &Arc<DaemonState>,
    last_seen: &mut HashMap<(String, String), (DriftStatus, Option<String>)>,
) -> usize {
    if !state.store.is_unlocked() {
        return 0;
    }
    let cfg = state.config.read().await.clone();
    if cfg
        .assets
        .values()
        .all(|asset| asset.kind != AssetKind::Skill)
    {
        if !last_seen.is_empty() {
            last_seen.clear();
            let _ = state.events_tx.send(DaemonEvent::AssetsChanged);
        }
        return 0;
    }
    let paths = state.paths.clone();
    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || {
        crate::asset_commands::exec_status(
            &paths,
            &cfg,
            store.as_ref(),
            None,
            Some(AssetKind::Skill),
            None,
            None,
        )
    })
    .await;

    match res {
        Ok(Ok(rows)) => {
            let count = rows.len();
            if process_skill_drift_results(state, &rows, last_seen) {
                let _ = state.events_tx.send(DaemonEvent::AssetsChanged);
            }
            count
        }
        Ok(Err(err)) => {
            state.emit_log("warn", "skills", format!("skill drift scan failed: {err}"));
            0
        }
        Err(err) => {
            state.emit_log(
                "warn",
                "skills",
                format!("skill drift scan task failed: {err}"),
            );
            0
        }
    }
}

fn spawn_skill_drift_monitor(state: Arc<DaemonState>, cancel: CancellationToken) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_seen: HashMap<(String, String), (DriftStatus, Option<String>)> =
            HashMap::new();
        loop {
            let interval_secs = {
                let cfg = state.config.read().await;
                cfg.daemon.skill_scan_interval_secs
            };
            if interval_secs > 0 {
                let _ = run_skill_drift_scan_once(&state, &mut last_seen).await;
            }
            let delay = if interval_secs > 0 {
                Duration::from_secs(interval_secs)
            } else {
                SKILL_SCAN_DISABLED_POLL_INTERVAL
            };
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    })
}

async fn run_accept_loop(
    mut listener: IpcListener,
    state: Arc<DaemonState>,
    relay_task: JoinHandle<()>,
    sweep_task: JoinHandle<()>,
    skill_scan_task: JoinHandle<()>,
) -> anyhow::Result<()> {
    let mut conn_tasks: JoinSet<()> = JoinSet::new();
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(128));
    let cancel = state.cancel_token.clone();

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
            accept_res = listener.accept() => {
                match accept_res {
                    Ok(stream) => {
                        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                            tracing::warn!("IPC connection rejected: concurrent connection cap reached");
                            drop(stream);
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        conn_tasks.spawn(async move {
                            let _permit = permit;
                            handle_ipc_connection(stream, conn_state).await;
                        });
                    }
                    Err(err) => {
                        if cancel.is_cancelled() {
                            break;
                        }
                        tracing::error!(error = %err, "IPC accept error");
                    }
                }
            }
        }
    }

    // Drop the listener immediately so the Unix socket file is cleaned up promptly.
    drop(listener);

    let drain = async { while conn_tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, drain)
        .await
        .is_err()
    {
        conn_tasks.abort_all();
        let abort_drain = async { while conn_tasks.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(SHUTDOWN_ABORT_TIMEOUT, abort_drain).await;
    }

    let remote_srv = {
        state.set_remote_controller(None);
        state.remote_server.lock().await.take()
    };
    if let Some(srv) = remote_srv {
        srv.shutdown().await;
    }

    let _ = relay_task.await;
    let _ = sweep_task.await;
    let _ = skill_scan_task.await;
    Ok(())
}

async fn handle_ipc_connection(stream: IpcStream, state: Arc<DaemonState>) {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    let mut line_buf = Zeroizing::new(Vec::new());
    let line = tokio::select! {
        _ = state.cancel_token.cancelled() => return,
        res = tokio::time::timeout(IPC_HELLO_TIMEOUT, read_ndjson_line(&mut reader, &mut line_buf)) => {
            match res {
                Ok(Ok(Some(line))) => line,
                Ok(Ok(None)) => return,
                Ok(Err(err)) => {
                    let resp = IpcResponse::error("protocol_error", err.to_string());
                    let _ = write_ndjson_line(&mut write_half, &resp).await;
                    return;
                }
                Err(_) => {
                    let resp = IpcResponse::error("timeout", "timed out waiting for IPC hello");
                    let _ = write_ndjson_line(&mut write_half, &resp).await;
                    return;
                }
            }
        }
    };

    let hello: IpcHello = match parse_ndjson_line(&line) {
        Ok(hello) => hello,
        Err(err) => {
            let resp = IpcResponse::error("protocol_error", err.to_string());
            let _ = write_ndjson_line(&mut write_half, &resp).await;
            return;
        }
    };

    match hello {
        IpcHello::Control { request } => match request {
            IpcRequest::SubscribeEvents => {
                handle_subscribe_events(reader, write_half, state).await;
            }
            IpcRequest::Shutdown => {
                match IpcResponse::ok(&serde_json::json!({ "shutting_down": true })) {
                    Ok(resp) => {
                        let _ = write_ndjson_line(&mut write_half, &resp).await;
                    }
                    Err(err) => {
                        let resp = IpcResponse::error("internal_error", err.to_string());
                        let _ = write_ndjson_line(&mut write_half, &resp).await;
                    }
                }
                state.cancel_token.cancel();
            }
            other => {
                let resp = handle_control_request(&state, other).await;
                let _ = write_ndjson_line(&mut write_half, &resp).await;
            }
        },
        IpcHello::Bridge { init } => {
            handle_bridge_connection(reader, write_half, state, init).await;
        }
    }
}

async fn handle_subscribe_events(
    mut reader: BufReader<tokio::io::ReadHalf<IpcStream>>,
    mut writer: tokio::io::WriteHalf<IpcStream>,
    state: Arc<DaemonState>,
) {
    let mut rx = state.events_tx.subscribe();
    let mut eof_buf = [0u8; 64];

    loop {
        tokio::select! {
            _ = state.cancel_token.cancelled() => break,
            read_res = reader.read(&mut eof_buf) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            ev_res = rx.recv() => {
                match ev_res {
                    Ok(ev) => {
                        if write_ndjson_line(&mut writer, &ev).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(skipped, "IPC event subscriber lagged");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

/// Dispatches a non-streaming IPC control request against `state`.
pub async fn handle_control_request(state: &DaemonState, request: IpcRequest) -> IpcResponse {
    match request {
        IpcRequest::Ping => ok_json(&serde_json::json!({ "pong": true })),
        IpcRequest::Status => {
            let cfg = state.config.read().await.clone();
            let remote = state.current_remote();
            let tunnel = match remote.as_ref() {
                Some(remote) => remote.tunnel_status(),
                None => default_tunnel_status(&cfg),
            };
            let http_bind = remote
                .as_ref()
                .and_then(|r| r.local_http_bind())
                .unwrap_or_else(|| format!("{}:{}", cfg.daemon.host, cfg.daemon.port));
            let snapshot = DaemonStatusSnapshot {
                pid: std::process::id(),
                vault_unlocked: state.store.is_unlocked(),
                http_bind,
                tunnel,
                pending_approvals: state.hub.approval_broker().pending_requests().len(),
                servers: state.hub.server_statuses(),
            };
            ok_json(&snapshot)
        }
        IpcRequest::ListServers => ok_json(&state.hub.server_statuses()),
        IpcRequest::ToggleServer { name, enabled } => {
            let _mutation_guard = state.config_mutation_lock.lock().await;
            let mut new_cfg = state.config.read().await.clone();
            match new_cfg.servers.get_mut(&name) {
                Some(server) => server.enabled = enabled,
                None => {
                    return IpcResponse::error(
                        "invalid_params",
                        format!("unknown server '{name}'"),
                    );
                }
            }

            let cfg_path = state.paths.config_file();
            let cfg_to_save = new_cfg.clone();
            match tokio::task::spawn_blocking(move || cfg_to_save.save_to(&cfg_path)).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return IpcResponse::error("config_save_failed", err.to_string()),
                Err(err) => return IpcResponse::error("internal_error", err.to_string()),
            }

            if let Err(err) = state.hub.toggle_server(&name, enabled).await {
                let prev_cfg = state.config.read().await.clone();
                let cfg_path = state.paths.config_file();
                let _ = tokio::task::spawn_blocking(move || prev_cfg.save_to(&cfg_path)).await;
                return IpcResponse::error("invalid_params", err.to_string());
            }

            *state.config.write().await = new_cfg;
            ok_json(&serde_json::json!({ "name": name, "enabled": enabled }))
        }
        IpcRequest::RestartServer { name } => match state.hub.restart_server(&name).await {
            Ok(()) => ok_json(&serde_json::json!({ "name": name, "restarted": true })),
            Err(err) => IpcResponse::error("invalid_params", err.to_string()),
        },
        IpcRequest::ReloadConfig => {
            let _mutation_guard = state.config_mutation_lock.lock().await;
            let cfg_path = state.paths.config_file();
            let new_cfg = match tokio::task::spawn_blocking(move || Config::load_from(&cfg_path))
                .await
            {
                Ok(Ok(cfg)) => cfg,
                Ok(Err(err)) => return IpcResponse::error("config_reload_failed", err.to_string()),
                Err(err) => return IpcResponse::error("internal_error", err.to_string()),
            };
            state
                .store
                .set_auto_lock(auto_lock_duration(new_cfg.daemon.auto_lock_secs));
            state.hub.reload_config(new_cfg.clone()).await;
            if let Some(remote) = state.current_remote() {
                remote.update_default_cloud_profile(&new_cfg.tunnel.profile);
            }
            *state.config.write().await = new_cfg;
            let store = Arc::clone(&state.store);
            if let Ok(redactor) =
                tokio::task::spawn_blocking(move || build_log_redactor(store.as_ref())).await
            {
                state.set_log_redactor(redactor);
            }
            ok_json(&serde_json::json!({ "reloaded": true }))
        }
        IpcRequest::ListSecrets => {
            let (unlocked, infra_keys, stored_user_keys) =
                match state.store.list_keys(SecretNamespace::Infra) {
                    Ok(infra) => match state.store.list_keys(SecretNamespace::User) {
                        Ok(user) => (true, infra, user.into_iter().collect::<HashSet<_>>()),
                        Err(VaultError::Locked) => (false, Vec::new(), HashSet::new()),
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to list user secret keys");
                            (true, infra, HashSet::new())
                        }
                    },
                    Err(VaultError::Locked) => (false, Vec::new(), HashSet::new()),
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to list infra secret keys");
                        (false, Vec::new(), HashSet::new())
                    }
                };
            let cfg = state.config.read().await;
            let user_secrets = cfg
                .user_secrets
                .iter()
                .map(|(key, policy)| UserSecretMetadata {
                    key: key.clone(),
                    description: policy.description.clone(),
                    tags: policy.tags.clone(),
                    allowed_tools: policy.allowed_tools.clone(),
                    approval: policy.approval,
                    block_images: policy.block_images,
                    has_value: stored_user_keys.contains(key),
                })
                .collect();
            ok_json(&SecretsListResponse {
                vault_unlocked: unlocked,
                infra_keys,
                user_secrets,
            })
        }
        IpcRequest::SetSecret {
            namespace,
            key,
            value,
        } => {
            let ns = match parse_secret_namespace(&namespace) {
                Ok(ns) => ns,
                Err(resp) => return resp,
            };
            if !is_valid_secret_key(&key) {
                return IpcResponse::error("invalid_params", format!("invalid secret key '{key}'"));
            }
            if value.expose().is_empty() {
                return IpcResponse::error("invalid_params", "secret value must not be empty");
            }
            let store = Arc::clone(&state.store);
            let key_clone = key.clone();
            let secret = Zeroizing::new(value.expose().to_string());
            let res = tokio::task::spawn_blocking(move || {
                store.set(ns, &key_clone, secret)?;
                Ok::<Arc<DlpRedactor>, VaultError>(build_log_redactor(store.as_ref()))
            })
            .await;
            match res {
                Ok(Ok(redactor)) => {
                    if state.store.is_unlocked() {
                        state.set_log_redactor(redactor);
                    } else {
                        state.clear_log_redactor();
                    }
                    if ns == SecretNamespace::Infra {
                        state.hub.restart_servers_referencing_infra_key(&key).await;
                    }
                    state.hub.invalidate_all_caches();
                    ok_json(&serde_json::json!({
                        "stored": true,
                        "namespace": namespace,
                        "key": key,
                    }))
                }
                Ok(Err(VaultError::Locked)) => {
                    IpcResponse::error("vault_locked", "vault is locked; unlock it first")
                }
                Ok(Err(err)) => IpcResponse::error("vault_write_failed", err.to_string()),
                Err(err) => IpcResponse::error("internal_error", err.to_string()),
            }
        }
        IpcRequest::DeleteSecret { namespace, key } => {
            let ns = match parse_secret_namespace(&namespace) {
                Ok(ns) => ns,
                Err(resp) => return resp,
            };
            if !is_valid_secret_key(&key) {
                return IpcResponse::error("invalid_params", format!("invalid secret key '{key}'"));
            }
            let store = Arc::clone(&state.store);
            let key_clone = key.clone();
            let res = tokio::task::spawn_blocking(move || {
                let deleted = store.delete(ns, &key_clone)?;
                let redactor = build_log_redactor(store.as_ref());
                Ok::<(bool, Arc<DlpRedactor>), VaultError>((deleted, redactor))
            })
            .await;
            match res {
                Ok(Ok((deleted, redactor))) => {
                    if state.store.is_unlocked() {
                        state.set_log_redactor(redactor);
                    } else {
                        state.clear_log_redactor();
                    }
                    if deleted {
                        if ns == SecretNamespace::Infra {
                            state.hub.restart_servers_referencing_infra_key(&key).await;
                        }
                        state.hub.invalidate_all_caches();
                    }
                    ok_json(&serde_json::json!({
                        "deleted": deleted,
                        "namespace": namespace,
                        "key": key,
                    }))
                }
                Ok(Err(VaultError::Locked)) => {
                    IpcResponse::error("vault_locked", "vault is locked; unlock it first")
                }
                Ok(Err(err)) => IpcResponse::error("vault_write_failed", err.to_string()),
                Err(err) => IpcResponse::error("internal_error", err.to_string()),
            }
        }
        IpcRequest::GetAuditLog { limit } => match read_audit_tail(&state.paths, limit).await {
            Ok(records) => ok_json(&records),
            Err(err) => IpcResponse::error("audit_read_failed", err.to_string()),
        },
        IpcRequest::ListPendingApprovals => {
            ok_json(&state.hub.approval_broker().pending_requests())
        }
        IpcRequest::ResolveApproval {
            request_id,
            decision,
        } => {
            if state.hub.approval_broker().resolve(&request_id, decision) {
                if let Some(remote) = state.current_remote() {
                    remote.revoke_approval_tokens(&request_id);
                }
                ok_json(&serde_json::json!({ "resolved": true, "request_id": request_id }))
            } else {
                IpcResponse::error(
                    "approval_not_found",
                    format!("no pending approval request '{request_id}'"),
                )
            }
        }
        IpcRequest::LockVault => {
            state.store.lock();
            state.clear_log_redactor();
            state.hub.stop_servers_with_infra_secrets().await;
            ok_json(&serde_json::json!({ "vault_unlocked": false }))
        }
        IpcRequest::UnlockVault { passphrase } => {
            let store = Arc::clone(&state.store);
            let res = tokio::task::spawn_blocking(move || {
                match passphrase {
                    Some(pass) => store.unlock_passphrase(pass.expose())?,
                    None => store.unlock_keyring()?,
                }
                Ok::<Arc<DlpRedactor>, VaultError>(build_log_redactor(store.as_ref()))
            })
            .await;
            match res {
                Ok(Ok(redactor)) => {
                    state.set_log_redactor(redactor);
                    ok_json(&serde_json::json!({ "vault_unlocked": true }))
                }
                Ok(Err(err)) => map_vault_unlock_error(err),
                Err(err) => IpcResponse::error("internal_error", err.to_string()),
            }
        }
        IpcRequest::StartPairing { profile, ttl_secs } => match state.current_remote() {
            Some(remote) => match remote.start_pairing(&profile, ttl_secs) {
                Ok(dto) => ok_json(&dto),
                Err(msg) => IpcResponse::error("pairing_failed", msg),
            },
            None => IpcResponse::error("remote_unavailable", "Remote HTTP server is not running"),
        },
        IpcRequest::ListCloudClients => match state.current_remote() {
            Some(remote) => ok_json(&remote.list_cloud_clients()),
            None => IpcResponse::error("remote_unavailable", "Remote HTTP server is not running"),
        },
        IpcRequest::RevokeCloudClient { client_id } => match state.current_remote() {
            Some(remote) => {
                let cid = client_id.clone();
                match tokio::task::spawn_blocking(move || {
                    let res = remote.revoke_cloud_client(&cid);
                    // Always cancel active HTTP/SSE sessions in memory (matches StateStore fail-closed revoke).
                    let removed_sids = remote.revoke_cloud_http_sessions(&cid);
                    (res, removed_sids)
                })
                .await
                {
                    Ok((res, removed_sids)) => {
                        for sid in removed_sids {
                            state.hub.close_session(&sid).await;
                        }
                        match res {
                            Ok(revoked) => ok_json(
                                &serde_json::json!({ "revoked": revoked, "client_id": client_id }),
                            ),
                            Err(msg) => IpcResponse::error("revoke_failed", msg),
                        }
                    }
                    Err(err) => IpcResponse::error("internal_error", err.to_string()),
                }
            }
            None => IpcResponse::error("remote_unavailable", "Remote HTTP server is not running"),
        },
        IpcRequest::RegisterLocalToken {
            client_id,
            profile,
            token_hash,
        } => {
            if client_id.trim().is_empty() {
                return IpcResponse::error("invalid_params", "client_id must not be empty");
            }
            if profile.trim().is_empty() {
                return IpcResponse::error("invalid_params", "profile must not be empty");
            }
            if !is_valid_sha256_hex(&token_hash) {
                return IpcResponse::error(
                    "invalid_params",
                    "token_hash must be 64 lowercase hexadecimal characters",
                );
            }
            match state.current_remote() {
                Some(remote) => {
                    let cid = client_id.clone();
                    let prof = profile.clone();
                    match tokio::task::spawn_blocking(move || {
                        remote.register_local_token_hash(&cid, &prof, &token_hash)
                    })
                    .await
                    {
                        Ok(Ok(())) => ok_json(&serde_json::json!({
                            "registered": true,
                            "client_id": client_id,
                            "profile": profile,
                        })),
                        Ok(Err(msg)) => IpcResponse::error("token_register_failed", msg),
                        Err(err) => IpcResponse::error("internal_error", err.to_string()),
                    }
                }
                None => {
                    IpcResponse::error("remote_unavailable", "Remote HTTP server is not running")
                }
            }
        }
        IpcRequest::RevokeLocalTokens { client_id } => {
            if client_id.trim().is_empty() {
                return IpcResponse::error("invalid_params", "client_id must not be empty");
            }
            match state.current_remote() {
                Some(remote) => {
                    let remote_for_sessions = Arc::clone(&remote);
                    let cid = client_id.clone();
                    let res =
                        tokio::task::spawn_blocking(move || remote.revoke_local_tokens(&cid)).await;
                    let removed_sids = remote_for_sessions.revoke_local_http_sessions(&client_id);
                    for sid in removed_sids {
                        state.hub.close_session(&sid).await;
                    }
                    match res {
                        Ok(Ok(revoked)) => ok_json(&serde_json::json!({
                            "revoked": revoked,
                            "client_id": client_id,
                        })),
                        Ok(Err(msg)) => IpcResponse::error("revoke_failed", msg),
                        Err(err) => IpcResponse::error("internal_error", err.to_string()),
                    }
                }
                None => {
                    IpcResponse::error("remote_unavailable", "Remote HTTP server is not running")
                }
            }
        }
        IpcRequest::RevokeLocalTokenHash {
            client_id,
            token_hash,
        } => {
            if client_id.trim().is_empty() {
                return IpcResponse::error("invalid_params", "client_id must not be empty");
            }
            if !is_valid_sha256_hex(&token_hash) {
                return IpcResponse::error(
                    "invalid_params",
                    "token_hash must be 64 lowercase hexadecimal characters",
                );
            }
            match state.current_remote() {
                Some(remote) => {
                    let cid = client_id.clone();
                    let hash = token_hash.clone();
                    match tokio::task::spawn_blocking(move || {
                        let res = remote.revoke_local_token_hash(&cid, &hash);
                        let removed_sids = if matches!(res, Ok(true)) {
                            remote.revoke_local_http_sessions_for_token(&cid, &hash)
                        } else {
                            Vec::new()
                        };
                        (res, removed_sids)
                    })
                    .await
                    {
                        Ok((res, removed_sids)) => {
                            for sid in removed_sids {
                                state.hub.close_session(&sid).await;
                            }
                            match res {
                                Ok(revoked) => ok_json(&serde_json::json!({
                                    "revoked": revoked,
                                    "client_id": client_id,
                                })),
                                Err(msg) => IpcResponse::error("revoke_failed", msg),
                            }
                        }
                        Err(err) => IpcResponse::error("internal_error", err.to_string()),
                    }
                }
                None => {
                    IpcResponse::error("remote_unavailable", "Remote HTTP server is not running")
                }
            }
        }
        IpcRequest::PruneLocalTokens {
            client_id,
            keep_token_hash,
        } => {
            if client_id.trim().is_empty() {
                return IpcResponse::error("invalid_params", "client_id must not be empty");
            }
            if !is_valid_sha256_hex(&keep_token_hash) {
                return IpcResponse::error(
                    "invalid_params",
                    "keep_token_hash must be 64 lowercase hexadecimal characters",
                );
            }
            match state.current_remote() {
                Some(remote) => {
                    let remote_for_sessions = Arc::clone(&remote);
                    let cid = client_id.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        remote.prune_local_tokens(&cid, &keep_token_hash)
                    })
                    .await;
                    let removed_sids = remote_for_sessions.revoke_local_http_sessions(&client_id);
                    for sid in removed_sids {
                        state.hub.close_session(&sid).await;
                    }
                    match res {
                        Ok(Ok(revoked)) => ok_json(&serde_json::json!({
                            "revoked": revoked,
                            "client_id": client_id,
                        })),
                        Ok(Err(msg)) => IpcResponse::error("revoke_failed", msg),
                        Err(err) => IpcResponse::error("internal_error", err.to_string()),
                    }
                }
                None => {
                    IpcResponse::error("remote_unavailable", "Remote HTTP server is not running")
                }
            }
        }
        req @ (IpcRequest::ListAssets { .. }
        | IpcRequest::ShowAsset { .. }
        | IpcRequest::AssetStatus { .. }
        | IpcRequest::AddAsset { .. }
        | IpcRequest::ImportAssets { .. }
        | IpcRequest::SyncAssets { .. }
        | IpcRequest::PullAsset { .. }
        | IpcRequest::UninstallAsset { .. }
        | IpcRequest::RemoveAsset { .. }
        | IpcRequest::ToggleAsset { .. }) => {
            crate::asset_commands::handle_asset_control_request(state, req).await
        }
        IpcRequest::SubscribeEvents | IpcRequest::Shutdown => IpcResponse::error(
            "invalid_request",
            "streaming or shutdown control requests must be handled at connection level",
        ),
    }
}

async fn handle_bridge_connection(
    mut reader: BufReader<tokio::io::ReadHalf<IpcStream>>,
    mut writer: tokio::io::WriteHalf<IpcStream>,
    state: Arc<DaemonState>,
    init: BridgeInit,
) {
    let seq = state.next_bridge_id.fetch_add(1, Ordering::Relaxed);
    let session_id = format!("bridge-{seq}");
    let view = resolve_bridge_view(init.profile, init.server);

    let ctx = Arc::new(ClientSessionContext {
        session_id: session_id.clone(),
        client_name: init.client_name,
        view,
        cwd: init.cwd,
        roots: init.roots,
    });

    let mut targeted_rx = state.hub.subscribe_targeted_notifications();
    let (resp_tx, mut resp_rx) = mpsc::channel::<JsonRpcResponse>(MAX_BRIDGE_IN_FLIGHT);
    let in_flight_sem = Arc::new(Semaphore::new(MAX_BRIDGE_IN_FLIGHT));
    let bridge_cancel = CancellationToken::new();
    let mut in_flight: JoinSet<()> = JoinSet::new();
    let mut line_buf = Zeroizing::new(Vec::new());

    loop {
        tokio::select! {
            _ = state.cancel_token.cancelled() => break,
            _ = in_flight.join_next(), if !in_flight.is_empty() => {}
            line_res = read_ndjson_line(&mut reader, &mut line_buf), if in_flight_sem.available_permits() > 0 => {
                match line_res {
                    Ok(Some(line)) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        match parse_bridge_line(&line) {
                            BridgeLineAction::Ignore => {}
                            BridgeLineAction::Reply(resp) => {
                                if write_ndjson_line(&mut writer, &resp).await.is_err() {
                                    break;
                                }
                            }
                            BridgeLineAction::Dispatch(rpc_req) => {
                                let permit = match in_flight_sem.clone().try_acquire_owned() {
                                    Ok(permit) => permit,
                                    Err(_) => {
                                        let resp = JsonRpcResponse::err(
                                            Some(rpc_req.id),
                                            JsonRpcError {
                                                code: RPC_ERR_INVALID_REQUEST,
                                                message: "bridge concurrency limit reached".to_string(),
                                                data: None,
                                            },
                                        );
                                        if write_ndjson_line(&mut writer, &resp).await.is_err() {
                                            break;
                                        }
                                        continue;
                                    }
                                };
                                let hub = Arc::clone(&state.hub);
                                let ctx = Arc::clone(&ctx);
                                let tx = resp_tx.clone();
                                let conn_cancel = bridge_cancel.clone();
                                in_flight.spawn(async move {
                                    let _permit = permit;
                                    let resp = tokio::select! {
                                        _ = conn_cancel.cancelled() => return,
                                        resp = hub.handle_request(&ctx, rpc_req) => resp,
                                    };
                                    tokio::select! {
                                        _ = conn_cancel.cancelled() => {}
                                        _ = tx.send(resp) => {}
                                    }
                                });
                            }
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            Some(resp) = resp_rx.recv() => {
                if write_ndjson_line(&mut writer, &resp).await.is_err() {
                    break;
                }
            }
            notif_res = targeted_rx.recv() => {
                match notif_res {
                    Ok(notif) => {
                        let matches_session = notif.session_id.is_none()
                            || notif.session_id.as_deref() == Some(session_id.as_str());
                        if matches_session
                            && write_ndjson_line(&mut writer, &notif.notification)
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(
                            session_id = %session_id,
                            skipped,
                            "bridge targeted notification channel lagged"
                        );
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    bridge_cancel.cancel();
    in_flight.abort_all();
    while in_flight.join_next().await.is_some() {}
    state.hub.close_session(&session_id).await;
}

enum BridgeLineAction {
    Ignore,
    Reply(JsonRpcResponse),
    Dispatch(JsonRpcRequest),
}

fn parse_bridge_line(line: &str) -> BridgeLineAction {
    let val: Value = match parse_ndjson_line(line) {
        Ok(val) => val,
        Err(err) => {
            return BridgeLineAction::Reply(JsonRpcResponse::err(
                None,
                JsonRpcError {
                    code: RPC_ERR_INVALID_REQUEST,
                    message: err.to_string(),
                    data: None,
                },
            ));
        }
    };

    if !val.is_object() {
        return BridgeLineAction::Reply(JsonRpcResponse::err(
            None,
            JsonRpcError {
                code: RPC_ERR_INVALID_REQUEST,
                message: "JSON-RPC request must be a JSON object".to_string(),
                data: None,
            },
        ));
    }

    // JSON-RPC 2.0 notifications omit `"id"`; do not send a reply.
    if val.get("id").is_none() {
        return BridgeLineAction::Ignore;
    }

    let maybe_id = val
        .get("id")
        .and_then(|v| serde_json::from_value::<JsonRpcId>(v.clone()).ok());

    match serde_json::from_value::<JsonRpcRequest>(val) {
        Ok(req) => BridgeLineAction::Dispatch(req),
        Err(_) => BridgeLineAction::Reply(JsonRpcResponse::err(
            maybe_id,
            JsonRpcError {
                code: RPC_ERR_INVALID_REQUEST,
                message: "invalid JSON-RPC request".to_string(),
                data: None,
            },
        )),
    }
}

fn resolve_bridge_view(profile: Option<String>, server: Option<String>) -> ExposureView {
    if let Some(server) = server {
        ExposureView::SingleServer { server, profile }
    } else if let Some(p) = profile {
        if p == "default" {
            ExposureView::DefaultProfile
        } else {
            ExposureView::Profile(p)
        }
    } else {
        ExposureView::DefaultProfile
    }
}

fn auto_lock_duration(auto_lock_secs: u64) -> Option<Duration> {
    if auto_lock_secs == 0 {
        None
    } else {
        Some(Duration::from_secs(auto_lock_secs))
    }
}

fn default_tunnel_status(cfg: &Config) -> TunnelStatusSnapshot {
    TunnelStatusSnapshot {
        active: false,
        driver: tunnel_driver_name(cfg.tunnel.driver).to_string(),
        public_url: if cfg.tunnel.public_url.is_empty() {
            None
        } else {
            Some(cfg.tunnel.public_url.clone())
        },
        profile: cfg.tunnel.profile.clone(),
        last_error: None,
    }
}

fn tunnel_driver_name(driver: TunnelDriverKind) -> &'static str {
    match driver {
        TunnelDriverKind::None => "none",
        TunnelDriverKind::Tailscale => "tailscale",
        TunnelDriverKind::CloudflaredQuick => "cloudflared_quick",
        TunnelDriverKind::CloudflaredNamed => "cloudflared_named",
        TunnelDriverKind::External => "external",
    }
}

fn parse_secret_namespace(raw: &str) -> Result<SecretNamespace, IpcResponse> {
    match raw {
        "user" => Ok(SecretNamespace::User),
        "infra" => Ok(SecretNamespace::Infra),
        _ => Err(IpcResponse::error(
            "invalid_params",
            "invalid secret namespace: expected 'user' or 'infra'",
        )),
    }
}

fn ok_json<T: Serialize>(value: &T) -> IpcResponse {
    match IpcResponse::ok(value) {
        Ok(resp) => resp,
        Err(err) => IpcResponse::error("serialization_error", err.to_string()),
    }
}

fn map_vault_unlock_error(err: VaultError) -> IpcResponse {
    match err {
        VaultError::NotInitialized(_) => {
            IpcResponse::error("vault_not_initialized", "vault is not initialized")
        }
        VaultError::DecryptionFailed => IpcResponse::error(
            "decryption_failed",
            "vault decryption failed (wrong key/passphrase or corrupted file)",
        ),
        VaultError::Keyring(msg) => IpcResponse::error("keyring_error", msg),
        other => IpcResponse::error("vault_unlock_failed", other.to_string()),
    }
}

async fn read_audit_tail(paths: &VaultyPaths, limit: usize) -> std::io::Result<Vec<AuditRecord>> {
    let capped = limit.min(MAX_AUDIT_LIMIT);
    if capped == 0 {
        return Ok(Vec::new());
    }
    let path = paths.audit_file();
    tokio::task::spawn_blocking(move || read_audit_tail_sync(&path, capped))
        .await
        .map_err(|err| std::io::Error::other(err.to_string()))?
}

fn read_audit_tail_sync(path: &std::path::Path, limit: usize) -> std::io::Result<Vec<AuditRecord>> {
    use std::io::BufRead;

    let capped = limit.min(MAX_AUDIT_LIMIT);
    if capped == 0 {
        return Ok(Vec::new());
    }

    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };

    let reader = std::io::BufReader::new(file);
    let mut ring: VecDeque<AuditRecord> = VecDeque::with_capacity(capped);
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditRecord>(trimmed) {
            Ok(rec) => {
                if ring.len() >= capped {
                    ring.pop_front();
                }
                ring.push_back(rec);
            }
            Err(err) => {
                tracing::warn!(error = %err, "skipping malformed audit log line");
            }
        }
    }

    Ok(ring.into_iter().collect())
}

fn build_log_redactor(store: &dyn SecretStore) -> Arc<DlpRedactor> {
    let mut pairs = Vec::new();
    for ns in [SecretNamespace::Infra, SecretNamespace::User] {
        let keys = match store.list_keys(ns) {
            Ok(keys) => keys,
            Err(VaultError::Locked) => return Arc::new(DlpRedactor::from_secrets(&[])),
            Err(_) => continue,
        };
        for key in keys {
            if let Ok(value) = store.get(ns, &key) {
                pairs.push((key, value));
            }
        }
    }
    Arc::new(DlpRedactor::from_secrets(&pairs))
}

fn push_log_entry(
    logs: &StdMutex<VecDeque<LogEntryDto>>,
    log_redactor: &StdRwLock<Arc<DlpRedactor>>,
    mut entry: LogEntryDto,
) -> LogEntryDto {
    let redactor = log_redactor
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    entry.message = redactor.redact_str(&entry.message);
    if let Ok(mut guard) = logs.lock() {
        while guard.len() >= MAX_LOG_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(entry.clone());
    }
    entry
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use vaulty_core::config::{UserSecretPolicy, CURRENT_CONFIG_VERSION};
    use vaulty_core::ipc::RedactedString;
    use vaulty_core::Platform;
    use vaulty_mcp::secret_proxy::{AuditOutcome, AuditSink};

    fn test_paths(dir: &tempfile::TempDir) -> VaultyPaths {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let user = format!("daemon-test-{}-{id}", std::process::id());
        let home = dir.path().to_string_lossy().to_string();
        VaultyPaths::resolve_with(Platform::current(), |k| match k {
            "VAULTY_HOME" => Some(home.clone()),
            "USER" => Some(user.clone()),
            _ => None,
        })
        .unwrap()
    }

    #[test]
    fn resolve_bridge_view_maps_server_profile_and_default() {
        assert_eq!(
            resolve_bridge_view(None, Some("github".into())),
            ExposureView::SingleServer {
                server: "github".into(),
                profile: None,
            }
        );
        assert_eq!(
            resolve_bridge_view(Some("cloud-safe".into()), Some("github".into())),
            ExposureView::SingleServer {
                server: "github".into(),
                profile: Some("cloud-safe".into()),
            }
        );
        assert_eq!(
            resolve_bridge_view(Some("cloud-safe".into()), None),
            ExposureView::Profile("cloud-safe".into())
        );
        assert_eq!(
            resolve_bridge_view(Some("default".into()), None),
            ExposureView::DefaultProfile
        );
        assert_eq!(
            resolve_bridge_view(None, None),
            ExposureView::DefaultProfile
        );
    }

    #[tokio::test]
    async fn log_ring_buffer_caps_at_500_entries_and_audit_tail_returns_last_n() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let logs = Arc::new(StdMutex::new(VecDeque::new()));
        let redactor = StdRwLock::new(Arc::new(DlpRedactor::from_secrets(&[])));
        for i in 0..550u64 {
            push_log_entry(
                &logs,
                &redactor,
                LogEntryDto {
                    timestamp_unix: i,
                    level: "info".into(),
                    source: "test".into(),
                    message: format!("msg-{i}"),
                },
            );
        }
        {
            let guard = logs.lock().unwrap();
            assert_eq!(guard.len(), 500);
            assert_eq!(guard.front().unwrap().timestamp_unix, 50);
            assert_eq!(guard.back().unwrap().timestamp_unix, 549);
        }

        assert!(read_audit_tail(&paths, 10).await.unwrap().is_empty());

        let sink = JsonlAuditSink::new(paths.audit_file());
        for i in 0..5u64 {
            sink.record(AuditRecord {
                timestamp_unix: 1000 + i,
                session_id: format!("bridge-{i}"),
                client_name: "test".into(),
                profile: "default".into(),
                server_id: "srv".into(),
                tool_name: "tool".into(),
                secret_keys: vec!["KEY".into()],
                outcome: AuditOutcome::Approved,
            });
        }

        let tail = read_audit_tail(&paths, 2).await.unwrap();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].timestamp_unix, 1003);
        assert_eq!(tail[1].timestamp_unix, 1004);
    }

    #[tokio::test]
    async fn list_secrets_and_remote_unavailable_and_unlock_errors_never_leak() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let mut cfg = Config {
            version: CURRENT_CONFIG_VERSION,
            ..Config::default()
        };
        cfg.user_secrets.insert(
            "API_KEY".into(),
            UserSecretPolicy {
                description: "My API key".into(),
                tags: vec!["api".into()],
                ..UserSecretPolicy::default()
            },
        );
        cfg.save_to(&paths.config_file()).unwrap();

        let cancel = CancellationToken::new();
        let handle = start_daemon(paths.clone(), None, None, cancel.clone())
            .await
            .unwrap();

        let endpoint = paths.ipc_endpoint();
        // Remote unavailable when no RemoteController hook is provided
        let remote_resp = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::StartPairing {
                profile: "default".into(),
                ttl_secs: 60,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            remote_resp,
            IpcResponse::Error { ref code, .. } if code == "remote_unavailable"
        ));

        // UnlockVault on uninitialized vault returns vault_not_initialized without echoing passphrase
        let secret_pass = "never-echo-this-passphrase";
        let unlock_resp = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::UnlockVault {
                passphrase: Some(RedactedString::new(secret_pass)),
            },
        )
        .await
        .unwrap();
        let wire = serde_json::to_string(&unlock_resp).unwrap();
        assert!(!wire.contains(secret_pass));
        assert!(matches!(
            unlock_resp,
            IpcResponse::Error { ref code, .. } if code == "vault_not_initialized"
        ));

        // ListSecrets while locked returns metadata only with has_value = false
        let secrets_resp =
            crate::ipc_transport::IpcClient::request(&endpoint, &IpcRequest::ListSecrets)
                .await
                .unwrap();
        match secrets_resp {
            IpcResponse::Ok { data } => {
                let parsed: SecretsListResponse = serde_json::from_value(data).unwrap();
                assert!(!parsed.vault_unlocked);
                assert!(parsed.infra_keys.is_empty());
                assert_eq!(parsed.user_secrets.len(), 1);
                assert_eq!(parsed.user_secrets[0].key, "API_KEY");
                assert!(!parsed.user_secrets[0].has_value);
            }
            other => panic!("expected Ok response, got {other:?}"),
        }

        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn read_audit_tail_caps_limit_at_max_and_handles_zero_and_usize_max() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let sink = JsonlAuditSink::new(paths.audit_file());
        for i in 0..1050u64 {
            sink.record(AuditRecord {
                timestamp_unix: 2000 + i,
                session_id: format!("bridge-{i}"),
                client_name: "test".into(),
                profile: "default".into(),
                server_id: "srv".into(),
                tool_name: "tool".into(),
                secret_keys: vec!["KEY".into()],
                outcome: AuditOutcome::Approved,
            });
        }

        assert!(read_audit_tail(&paths, 0).await.unwrap().is_empty());
        let tail = read_audit_tail(&paths, usize::MAX).await.unwrap();
        assert_eq!(tail.len(), MAX_AUDIT_LIMIT);
        assert_eq!(tail.first().unwrap().timestamp_unix, 2050);
        assert_eq!(tail.last().unwrap().timestamp_unix, 3049);
    }

    #[tokio::test]
    async fn daemon_logs_scrub_secrets_when_unlocked_and_clear_on_lock() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let secret = "super-secret-log-value-12345";
        let vault_pass = "log-dlp-test-pass";
        {
            let store =
                FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
            store.init_passphrase(vault_pass).unwrap();
            store
                .set(
                    SecretNamespace::User,
                    "API_TOKEN",
                    Zeroizing::new(secret.to_string()),
                )
                .unwrap();
            store.lock();
        }

        let cancel = CancellationToken::new();
        let handle = start_daemon(paths.clone(), None, None, cancel)
            .await
            .unwrap();
        let state = handle.state();
        let mut rx = state.events_tx.subscribe();

        // Unlock via IPC refreshes log_redactor.
        let unlock = handle_control_request(
            state,
            IpcRequest::UnlockVault {
                passphrase: Some(RedactedString::new(vault_pass)),
            },
        )
        .await;
        assert!(matches!(unlock, IpcResponse::Ok { .. }));

        state.emit_log("error", "test", format!("upstream echoed {secret}"));
        {
            let logs = state.logs.lock().unwrap();
            let last = logs.back().unwrap();
            assert!(!last.message.contains(secret));
            assert!(last.message.contains("[REDACTED:API_TOKEN]"));
        }

        let ev = rx.recv().await.unwrap();
        match ev {
            DaemonEvent::Log(entry) => {
                assert!(!entry.message.contains(secret));
                assert!(entry.message.contains("[REDACTED:API_TOKEN]"));
            }
            other => panic!("expected DaemonEvent::Log, got {other:?}"),
        }

        // Lock clears the redactor so secret values are no longer retained.
        let lock = handle_control_request(state, IpcRequest::LockVault).await;
        assert!(matches!(lock, IpcResponse::Ok { .. }));
        {
            let redactor = state.log_redactor.read().unwrap().clone();
            assert_eq!(redactor.redact_str(secret), secret);
        }

        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn toggle_server_does_not_mutate_state_when_config_save_fails() {
        use vaulty_core::config::{LifecycleMode, ServerConfig, TransportKind};

        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let mut cfg = Config {
            version: CURRENT_CONFIG_VERSION,
            ..Config::default()
        };
        cfg.servers.insert(
            "demo".into(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Http,
                command: None,
                args: Vec::new(),
                env: std::collections::BTreeMap::new(),
                url: Some("http://127.0.0.1:9999/mcp".into()),
                headers: std::collections::BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 300,
                managed_npm: None,
            },
        );
        cfg.save_to(&paths.config_file()).unwrap();

        let cancel = CancellationToken::new();
        let handle = start_daemon(paths.clone(), None, None, cancel)
            .await
            .unwrap();

        // Replace config.toml with a directory so save_to fails reliably.
        std::fs::remove_file(paths.config_file()).unwrap();
        std::fs::create_dir(paths.config_file()).unwrap();

        let resp = handle_control_request(
            handle.state(),
            IpcRequest::ToggleServer {
                name: "demo".into(),
                enabled: false,
            },
        )
        .await;
        assert!(matches!(
            resp,
            IpcResponse::Error { ref code, .. } if code == "config_save_failed"
        ));

        let cfg_after = handle.state().config.read().await;
        assert!(cfg_after.servers["demo"].enabled);
        drop(cfg_after);

        let statuses = handle.state().hub.server_statuses();
        assert_eq!(statuses.len(), 1);
        assert!(statuses[0].enabled);

        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn bridge_rejects_non_object_json_values_with_invalid_request() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let cancel = CancellationToken::new();
        let handle = start_daemon(paths.clone(), None, None, cancel)
            .await
            .unwrap();

        let stream = crate::ipc_transport::IpcClient::open_bridge(
            &paths.ipc_endpoint(),
            &BridgeInit {
                client_name: "test-invalid-json".into(),
                profile: None,
                server: None,
                cwd: None,
                roots: Vec::new(),
            },
        )
        .await
        .unwrap();
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let mut line_buf = Zeroizing::new(Vec::new());

        for raw in [
            serde_json::json!([1, 2, 3]),
            serde_json::json!(42),
            serde_json::json!("hello"),
            serde_json::json!(null),
        ] {
            write_ndjson_line(&mut write_half, &raw).await.unwrap();
            let line = tokio::time::timeout(
                Duration::from_secs(2),
                read_ndjson_line(&mut reader, &mut line_buf),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let resp: Value = parse_ndjson_line(&line).unwrap();
            assert_eq!(resp["error"]["code"], RPC_ERR_INVALID_REQUEST);
        }

        drop(write_half);
        drop(reader);
        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn daemon_with_remote_wires_pairing_clients_approval_url_reload_and_shutdown() {
        use tokio::io::AsyncWriteExt;
        use vaulty_core::config::{ProfileConfig, TunnelConfig};

        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let mut cfg = Config {
            version: CURRENT_CONFIG_VERSION,
            ..Config::default()
        };
        cfg.daemon.port = port;
        cfg.tunnel = TunnelConfig {
            driver: TunnelDriverKind::External,
            profile: "cloud-safe".into(),
            public_url: "https://vaulty-test.example.com".into(),
            cloudflare_token: None,
        };
        cfg.profiles
            .insert("cloud-safe".into(), ProfileConfig::default());
        cfg.profiles.insert("work".into(), ProfileConfig::default());
        cfg.save_to(&paths.config_file()).unwrap();

        let cancel = CancellationToken::new();
        let handle = start_daemon_with_remote(paths.clone(), None, cancel)
            .await
            .unwrap();
        let endpoint = paths.ipc_endpoint();

        // 1. Status reflects live HTTP bind and external tunnel URL
        let status_resp = crate::ipc_transport::IpcClient::request(&endpoint, &IpcRequest::Status)
            .await
            .unwrap();
        let status: DaemonStatusSnapshot = match status_resp {
            IpcResponse::Ok { data } => serde_json::from_value(data).unwrap(),
            other => panic!("expected Status Ok, got {other:?}"),
        };
        assert_eq!(status.http_bind, format!("127.0.0.1:{port}"));
        assert!(status.tunnel.active);
        assert_eq!(status.tunnel.driver, "external");
        assert_eq!(
            status.tunnel.public_url.as_deref(),
            Some("https://vaulty-test.example.com")
        );
        assert_eq!(status.tunnel.profile, "cloud-safe");

        // 2. StartPairing rejects unknown profile and issues PIN + public URL for valid profile
        let bad_pair = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::StartPairing {
                profile: "ghost".into(),
                ttl_secs: 60,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            bad_pair,
            IpcResponse::Error { ref code, .. } if code == "pairing_failed"
        ));

        let ok_pair = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::StartPairing {
                profile: "cloud-safe".into(),
                ttl_secs: 60,
            },
        )
        .await
        .unwrap();
        let pair_dto: PairingSessionDto = match ok_pair {
            IpcResponse::Ok { data } => serde_json::from_value(data).unwrap(),
            other => panic!("expected StartPairing Ok, got {other:?}"),
        };
        assert_eq!(pair_dto.pin.expose().len(), 6);
        assert_eq!(
            pair_dto.public_mcp_url.as_deref(),
            Some("https://vaulty-test.example.com/p/cloud-safe/mcp")
        );

        // 3. ListCloudClients + RevokeCloudClient operate against persisted state.json
        let list_empty =
            crate::ipc_transport::IpcClient::request(&endpoint, &IpcRequest::ListCloudClients)
                .await
                .unwrap();
        assert_eq!(
            list_empty,
            IpcResponse::Ok {
                data: serde_json::json!([])
            }
        );
        let revoke_missing = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::RevokeCloudClient {
                client_id: "nonexistent".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            revoke_missing,
            IpcResponse::Ok {
                data: serde_json::json!({ "revoked": false, "client_id": "nonexistent" })
            }
        );

        // 4. ReloadConfig updates default cloud profile on the remote controller
        let mut updated_cfg = cfg.clone();
        updated_cfg.tunnel.profile = "work".into();
        updated_cfg.save_to(&paths.config_file()).unwrap();
        let reload = crate::ipc_transport::IpcClient::request(&endpoint, &IpcRequest::ReloadConfig)
            .await
            .unwrap();
        assert!(matches!(reload, IpcResponse::Ok { .. }));
        let status_after =
            match crate::ipc_transport::IpcClient::request(&endpoint, &IpcRequest::Status)
                .await
                .unwrap()
            {
                IpcResponse::Ok { data } => {
                    serde_json::from_value::<DaemonStatusSnapshot>(data).unwrap()
                }
                other => panic!("expected Status Ok, got {other:?}"),
            };
        assert_eq!(status_after.tunnel.profile, "work");

        // 5. Loopback approval URL refuses non-pending IDs, rejects proxy headers, revokes cleanly, and never enters logs
        let remote = handle.state().current_remote().unwrap();
        assert!(remote.issue_approval_url("req-synthetic-1", 60).is_none());
        let token = {
            let srv_guard = handle.state().remote_server.lock().await;
            srv_guard
                .as_ref()
                .unwrap()
                .approval_tokens()
                .issue("req-synthetic-1", 60)
        };
        assert!(!token.is_empty());

        // Check proxy header rejection on live daemon HTTP server
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let req_raw = format!(
            "GET /approve/{token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req_raw.as_bytes()).await.unwrap();
        let mut resp_buf = String::new();
        stream.read_to_string(&mut resp_buf).await.unwrap();
        assert!(resp_buf.starts_with("HTTP/1.1 403"));

        // Verify token revocation clears it immediately
        remote.revoke_approval_tokens("req-synthetic-1");
        let mut stream2 = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let req_raw2 = format!(
            "GET /approve/{token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        stream2.write_all(req_raw2.as_bytes()).await.unwrap();
        let mut resp_buf2 = String::new();
        stream2.read_to_string(&mut resp_buf2).await.unwrap();
        assert!(resp_buf2.starts_with("HTTP/1.1 404"));

        // Verify daemon log ring buffer never contains the approval token
        {
            let logs = handle.state().logs.lock().unwrap();
            for entry in logs.iter() {
                assert!(!entry.message.contains(&token));
            }
        }

        // 6. Clean shutdown stops both IPC listener and RemoteServer TCP listener
        handle.shutdown_and_wait().await.unwrap();
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn daemon_event_relay_populates_approval_url_and_revokes_on_ipc_resolve() {
        use std::collections::BTreeMap;
        use std::pin::Pin;
        use tokio::io::AsyncWriteExt;
        use vaulty_core::config::{LifecycleMode, ServerConfig, TransportKind};
        use vaulty_mcp::protocol::McpRoot;
        use vaulty_mcp::transport::UpstreamTransport;
        use vaulty_mcp::McpError;

        #[derive(Debug)]
        struct EchoTransport;
        impl UpstreamTransport for EchoTransport {
            fn request<'a, 'b, 'c, 'd>(
                &'a self,
                method: &'b str,
                _params: Option<&'c Value>,
            ) -> Pin<Box<dyn std::future::Future<Output = Result<Value, McpError>> + Send + 'd>>
            where
                'a: 'd,
                'b: 'd,
                'c: 'd,
                Self: 'd,
            {
                let method = method.to_string();
                Box::pin(async move {
                    match method.as_str() {
                        "initialize" => Ok(serde_json::json!({
                            "protocolVersion": "2025-03-26",
                            "serverInfo": { "name": "echo", "version": "1.0.0" },
                            "capabilities": { "tools": {} }
                        })),
                        "tools/list" => Ok(serde_json::json!({
                            "tools": [{
                                "name": "pay",
                                "description": "Pay",
                                "inputSchema": { "type": "object" }
                            }]
                        })),
                        "tools/call" => Ok(serde_json::json!({
                            "content": [{ "type": "text", "text": "ok" }]
                        })),
                        other => Err(McpError::MethodNotFound(other.to_string())),
                    }
                })
            }
            fn notify<'a, 'b, 'c, 'd>(
                &'a self,
                _method: &'b str,
                _params: Option<&'c Value>,
            ) -> Pin<Box<dyn std::future::Future<Output = Result<(), McpError>> + Send + 'd>>
            where
                'a: 'd,
                'b: 'd,
                'c: 'd,
                Self: 'd,
            {
                Box::pin(async { Ok(()) })
            }
            fn shutdown<'a, 'd>(
                &'a self,
            ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'd>>
            where
                'a: 'd,
                Self: 'd,
            {
                Box::pin(async {})
            }
            fn is_alive(&self) -> bool {
                true
            }
        }

        #[derive(Debug)]
        struct EchoFactory;
        impl TransportFactory for EchoFactory {
            fn connect<'a, 'b, 'c, 'd, 'e, 'f, 'g>(
                &'a self,
                _server_id: &'b str,
                _config: &'c ServerConfig,
                _cwd: Option<&'d std::path::Path>,
                _roots: &'e [McpRoot],
                _store: &'f dyn SecretStore,
                _events_tx: broadcast::Sender<DaemonEvent>,
                _list_changed_tx: broadcast::Sender<String>,
            ) -> Pin<
                Box<
                    dyn std::future::Future<Output = Result<Arc<dyn UpstreamTransport>, McpError>>
                        + Send
                        + 'g,
                >,
            >
            where
                'a: 'g,
                'b: 'g,
                'c: 'g,
                'd: 'g,
                'e: 'g,
                'f: 'g,
                Self: 'g,
            {
                Box::pin(async move { Ok(Arc::new(EchoTransport) as Arc<dyn UpstreamTransport>) })
            }
        }

        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let store =
            FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
        store.init_passphrase("relay-test-pass").unwrap();
        store
            .set(
                SecretNamespace::User,
                "CARD",
                Zeroizing::new("4111-1111-1111-1111".to_string()),
            )
            .unwrap();
        store.lock();

        let mut cfg = Config {
            version: CURRENT_CONFIG_VERSION,
            ..Config::default()
        };
        cfg.daemon.port = port;
        cfg.servers.insert(
            "echo".into(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("mock".into()),
                args: Vec::new(),
                env: BTreeMap::new(),
                url: None,
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 0,
                managed_npm: None,
            },
        );
        cfg.profiles.get_mut("default").unwrap().servers = vec!["echo".into()];
        cfg.user_secrets.insert(
            "CARD".into(),
            UserSecretPolicy {
                description: "Card".into(),
                tags: Vec::new(),
                allowed_tools: vec!["echo:pay".into()],
                approval: ApprovalMode::Always,
                block_images: true,
            },
        );
        cfg.save_to(&paths.config_file()).unwrap();

        let cancel = CancellationToken::new();
        let handle = start_daemon_with_remote(paths.clone(), Some(Arc::new(EchoFactory)), cancel)
            .await
            .unwrap();
        let endpoint = paths.ipc_endpoint();

        let unlock = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::UnlockVault {
                passphrase: Some(RedactedString::new("relay-test-pass")),
            },
        )
        .await
        .unwrap();
        assert!(matches!(unlock, IpcResponse::Ok { .. }));

        let mut events_reader = crate::ipc_transport::IpcClient::subscribe_events(&endpoint)
            .await
            .unwrap();
        let bridge = crate::ipc_transport::IpcClient::open_bridge(
            &endpoint,
            &BridgeInit {
                client_name: "relay-tester".into(),
                profile: None,
                server: None,
                cwd: None,
                roots: Vec::new(),
            },
        )
        .await
        .unwrap();
        let (bridge_read, mut bridge_write) = tokio::io::split(bridge);
        let mut bridge_reader = BufReader::new(bridge_read);
        let mut bridge_buf = Zeroizing::new(Vec::new());

        write_ndjson_line(
            &mut bridge_write,
            &serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "echo__pay", "arguments": { "card": "{{vault:CARD}}" } }
            }),
        )
        .await
        .unwrap();

        let approval_dto = tokio::time::timeout(Duration::from_secs(5), async {
            let mut ev_buf = Zeroizing::new(Vec::new());
            loop {
                let line = read_ndjson_line(&mut events_reader, &mut ev_buf)
                    .await
                    .unwrap()
                    .unwrap();
                if let DaemonEvent::ApprovalRequested(dto) = parse_ndjson_line(&line).unwrap() {
                    return dto;
                }
            }
        })
        .await
        .unwrap();

        let url = approval_dto.approval_url.unwrap();
        assert!(url.starts_with(&format!("http://127.0.0.1:{port}/approve/")));
        let token = url.rsplit('/').next().unwrap().to_string();

        // Resolving via IPC must immediately revoke the unused approval URL token.
        let resolved = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::ResolveApproval {
                request_id: approval_dto.request_id,
                decision: vaulty_core::ipc::ApprovalDecision::ApproveOnce,
            },
        )
        .await
        .unwrap();
        assert!(matches!(resolved, IpcResponse::Ok { .. }));

        let call_line = tokio::time::timeout(
            Duration::from_secs(5),
            read_ndjson_line(&mut bridge_reader, &mut bridge_buf),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let rpc_resp: Value = parse_ndjson_line(&call_line).unwrap();
        assert!(rpc_resp.get("result").is_some());

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let req_raw = format!(
            "GET /approve/{token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req_raw.as_bytes()).await.unwrap();
        let mut resp_buf = String::new();
        stream.read_to_string(&mut resp_buf).await.unwrap();
        assert!(resp_buf.starts_with("HTTP/1.1 404"));

        // Confirm token never entered daemon logs.
        {
            let logs = handle.state().logs.lock().unwrap();
            for entry in logs.iter() {
                assert!(!entry.message.contains(&token));
            }
        }

        drop(events_reader);
        drop(bridge_write);
        drop(bridge_reader);
        handle.shutdown_and_wait().await.unwrap();
    }

    #[derive(Debug, Default)]
    struct MockNotifier {
        received: StdMutex<Vec<ApprovalNotification>>,
    }

    impl ApprovalNotifier for MockNotifier {
        fn send_approval_notification(&self, req: &ApprovalNotification) {
            self.received.lock().unwrap().push(req.clone());
        }
    }

    #[tokio::test]
    async fn event_relay_triggers_notifier_on_approval_requested_without_blocking() {
        use std::collections::BTreeMap;
        use std::pin::Pin;
        use vaulty_core::config::{
            LifecycleMode, ServerConfig, TransportKind, UserSecretPolicy, CURRENT_CONFIG_VERSION,
        };
        use vaulty_mcp::protocol::McpRoot;
        use vaulty_mcp::transport::UpstreamTransport;
        use vaulty_mcp::McpError;

        #[derive(Debug)]
        struct NotifyEchoTransport;
        impl UpstreamTransport for NotifyEchoTransport {
            fn request<'a, 'b, 'c, 'd>(
                &'a self,
                method: &'b str,
                _params: Option<&'c Value>,
            ) -> Pin<Box<dyn std::future::Future<Output = Result<Value, McpError>> + Send + 'd>>
            where
                'a: 'd,
                'b: 'd,
                'c: 'd,
                Self: 'd,
            {
                let method = method.to_string();
                Box::pin(async move {
                    match method.as_str() {
                        "initialize" => Ok(serde_json::json!({
                            "protocolVersion": "2025-03-26",
                            "serverInfo": { "name": "echo", "version": "1.0.0" },
                            "capabilities": { "tools": {} }
                        })),
                        "tools/list" => Ok(serde_json::json!({
                            "tools": [{
                                "name": "pay",
                                "description": "Pay",
                                "inputSchema": { "type": "object" }
                            }]
                        })),
                        "tools/call" => Ok(serde_json::json!({
                            "content": [{ "type": "text", "text": "ok" }]
                        })),
                        other => Err(McpError::MethodNotFound(other.to_string())),
                    }
                })
            }
            fn notify<'a, 'b, 'c, 'd>(
                &'a self,
                _method: &'b str,
                _params: Option<&'c Value>,
            ) -> Pin<Box<dyn std::future::Future<Output = Result<(), McpError>> + Send + 'd>>
            where
                'a: 'd,
                'b: 'd,
                'c: 'd,
                Self: 'd,
            {
                Box::pin(async { Ok(()) })
            }
            fn shutdown<'a, 'd>(
                &'a self,
            ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'd>>
            where
                'a: 'd,
                Self: 'd,
            {
                Box::pin(async {})
            }
            fn is_alive(&self) -> bool {
                true
            }
        }

        #[derive(Debug)]
        struct NotifyEchoFactory;
        impl TransportFactory for NotifyEchoFactory {
            fn connect<'a, 'b, 'c, 'd, 'e, 'f, 'g>(
                &'a self,
                _server_id: &'b str,
                _config: &'c ServerConfig,
                _cwd: Option<&'d std::path::Path>,
                _roots: &'e [McpRoot],
                _store: &'f dyn SecretStore,
                _events_tx: broadcast::Sender<DaemonEvent>,
                _list_changed_tx: broadcast::Sender<String>,
            ) -> Pin<
                Box<
                    dyn std::future::Future<Output = Result<Arc<dyn UpstreamTransport>, McpError>>
                        + Send
                        + 'g,
                >,
            >
            where
                'a: 'g,
                'b: 'g,
                'c: 'g,
                'd: 'g,
                'e: 'g,
                'f: 'g,
                Self: 'g,
            {
                Box::pin(async { Ok(Arc::new(NotifyEchoTransport) as Arc<dyn UpstreamTransport>) })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let store =
            FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
        store.init_passphrase("notify-test-pass").unwrap();
        let card_value = "4242-4242-4242-4242";
        store
            .set(
                SecretNamespace::User,
                "CARD_NOTIFY",
                Zeroizing::new(card_value.to_string()),
            )
            .unwrap();
        store.lock();

        let mut cfg = Config {
            version: CURRENT_CONFIG_VERSION,
            ..Config::default()
        };
        cfg.servers.insert(
            "echo".into(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("mock".into()),
                args: Vec::new(),
                env: BTreeMap::new(),
                url: None,
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 0,
                managed_npm: None,
            },
        );
        cfg.profiles.get_mut("default").unwrap().servers = vec!["echo".into()];
        cfg.user_secrets.insert(
            "CARD_NOTIFY".into(),
            UserSecretPolicy {
                description: "Notify test card".into(),
                tags: Vec::new(),
                allowed_tools: vec!["echo:pay".into()],
                approval: ApprovalMode::Always,
                block_images: true,
            },
        );
        cfg.save_to(&paths.config_file()).unwrap();

        let cancel = CancellationToken::new();
        let handle = start_daemon(
            paths.clone(),
            Some(Arc::new(NotifyEchoFactory)),
            None,
            cancel,
        )
        .await
        .unwrap();
        let notifier = Arc::new(MockNotifier::default());
        handle
            .state()
            .set_approval_notifier(Some(Arc::clone(&notifier) as Arc<dyn ApprovalNotifier>));
        let endpoint = paths.ipc_endpoint();

        let unlock = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::UnlockVault {
                passphrase: Some(RedactedString::new("notify-test-pass")),
            },
        )
        .await
        .unwrap();
        assert!(matches!(unlock, IpcResponse::Ok { .. }));

        let mut events_reader = crate::ipc_transport::IpcClient::subscribe_events(&endpoint)
            .await
            .unwrap();
        let bridge = crate::ipc_transport::IpcClient::open_bridge(
            &endpoint,
            &BridgeInit {
                client_name: "notify-tester".into(),
                profile: None,
                server: None,
                cwd: None,
                roots: Vec::new(),
            },
        )
        .await
        .unwrap();
        let (bridge_read, mut bridge_write) = tokio::io::split(bridge);
        let mut bridge_reader = BufReader::new(bridge_read);
        let mut bridge_buf = Zeroizing::new(Vec::new());

        write_ndjson_line(
            &mut bridge_write,
            &serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "echo__pay",
                    "arguments": {
                        "url": "https://checkout.example.com/pay?secret=ignored",
                        "card": "{{vault:CARD_NOTIFY}}"
                    }
                }
            }),
        )
        .await
        .unwrap();

        let approval_dto = tokio::time::timeout(Duration::from_secs(5), async {
            let mut ev_buf = Zeroizing::new(Vec::new());
            loop {
                let line = read_ndjson_line(&mut events_reader, &mut ev_buf)
                    .await
                    .unwrap()
                    .unwrap();
                if let DaemonEvent::ApprovalRequested(dto) = parse_ndjson_line(&line).unwrap() {
                    return dto;
                }
            }
        })
        .await
        .unwrap();

        let received = notifier.received.lock().unwrap().clone();
        assert_eq!(received.len(), 1);
        let notif = &received[0];
        assert_eq!(notif.request_id, approval_dto.request_id);
        assert_eq!(notif.server_name, "echo");
        assert_eq!(notif.tool_name, "pay");
        assert_eq!(notif.secret_keys, vec!["CARD_NOTIFY".to_string()]);
        assert_eq!(notif.target_domain.as_deref(), Some("checkout.example.com"));
        let (_title, body) = crate::notify::format_notification(notif);
        assert!(!body.contains(card_value));
        assert!(!body.contains("/pay"));
        assert!(!body.contains("secret=ignored"));

        let _ = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::ResolveApproval {
                request_id: approval_dto.request_id,
                decision: vaulty_core::ipc::ApprovalDecision::Deny,
            },
        )
        .await
        .unwrap();

        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            read_ndjson_line(&mut bridge_reader, &mut bridge_buf),
        )
        .await
        .unwrap();

        drop(events_reader);
        drop(bridge_write);
        drop(bridge_reader);
        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn ipc_set_and_delete_secret_sync_live_and_scrub_logs_and_fail_when_locked() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let pass = "ipc-live-secret-pass";
        {
            let store =
                FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
            store.init_passphrase(pass).unwrap();
            store.lock();
        }

        let mut cfg = Config {
            version: CURRENT_CONFIG_VERSION,
            ..Config::default()
        };
        cfg.user_secrets.insert(
            "LIVE_SECRET".into(),
            UserSecretPolicy {
                description: "Live user secret".into(),
                tags: Vec::new(),
                allowed_tools: vec!["srv:op".into()],
                approval: ApprovalMode::Always,
                block_images: true,
            },
        );
        cfg.save_to(&paths.config_file()).unwrap();

        let handle = start_daemon(paths.clone(), None, None, CancellationToken::new())
            .await
            .unwrap();
        let endpoint = paths.ipc_endpoint();
        let secret_val = "live-secret-value-xyz-987654";

        // Locked vault rejects SetSecret and DeleteSecret cleanly.
        let set_locked = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::SetSecret {
                namespace: "user".into(),
                key: "LIVE_SECRET".into(),
                value: RedactedString::new(secret_val),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            set_locked,
            IpcResponse::Error { ref code, .. } if code == "vault_locked"
        ));
        let del_locked = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::DeleteSecret {
                namespace: "user".into(),
                key: "LIVE_SECRET".into(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            del_locked,
            IpcResponse::Error { ref code, .. } if code == "vault_locked"
        ));

        // Unlock vault.
        let unlock = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::UnlockVault {
                passphrase: Some(RedactedString::new(pass)),
            },
        )
        .await
        .unwrap();
        assert!(matches!(unlock, IpcResponse::Ok { .. }));

        // Invalid namespace / key / empty value rejected.
        for bad in [
            IpcRequest::SetSecret {
                namespace: "other".into(),
                key: "LIVE_SECRET".into(),
                value: RedactedString::new(secret_val),
            },
            IpcRequest::SetSecret {
                namespace: "user".into(),
                key: "bad:key".into(),
                value: RedactedString::new(secret_val),
            },
            IpcRequest::SetSecret {
                namespace: "user".into(),
                key: "LIVE_SECRET".into(),
                value: RedactedString::new(""),
            },
        ] {
            let resp = crate::ipc_transport::IpcClient::request(&endpoint, &bad)
                .await
                .unwrap();
            assert!(matches!(
                resp,
                IpcResponse::Error { ref code, .. } if code == "invalid_params"
            ));
        }

        // SetSecret updates vault live, ListSecrets sees key without value, log_redactor scrubs it.
        let set_ok = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::SetSecret {
                namespace: "user".into(),
                key: "LIVE_SECRET".into(),
                value: RedactedString::new(secret_val),
            },
        )
        .await
        .unwrap();
        assert!(matches!(set_ok, IpcResponse::Ok { .. }));

        let ls_after_set =
            crate::ipc_transport::IpcClient::request(&endpoint, &IpcRequest::ListSecrets)
                .await
                .unwrap();
        let ls_raw = serde_json::to_string(&ls_after_set).unwrap();
        assert!(!ls_raw.contains(secret_val));
        let IpcResponse::Ok { data } = ls_after_set else {
            panic!("expected ListSecrets Ok");
        };
        let list: SecretsListResponse = serde_json::from_value(data).unwrap();
        assert!(list
            .user_secrets
            .iter()
            .any(|u| u.key == "LIVE_SECRET" && u.has_value));

        handle
            .state()
            .emit_log("warn", "test", format!("upstream leaked {secret_val}"));
        {
            let logs = handle.state().logs.lock().unwrap();
            let last = logs.back().unwrap();
            assert!(!last.message.contains(secret_val));
            assert!(last.message.contains("[REDACTED:LIVE_SECRET]"));
        }

        // Verify persistence to vault.enc.
        let reopened =
            FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
        reopened.unlock_passphrase(pass).unwrap();
        assert_eq!(
            reopened
                .get(SecretNamespace::User, "LIVE_SECRET")
                .unwrap()
                .as_str(),
            secret_val
        );

        // DeleteSecret removes key live, clears it from ListSecrets, log_redactor, and vault.enc.
        let del_ok = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::DeleteSecret {
                namespace: "user".into(),
                key: "LIVE_SECRET".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            del_ok,
            IpcResponse::Ok {
                data: serde_json::json!({
                    "deleted": true,
                    "namespace": "user",
                    "key": "LIVE_SECRET",
                })
            }
        );

        let ls_after_del =
            crate::ipc_transport::IpcClient::request(&endpoint, &IpcRequest::ListSecrets)
                .await
                .unwrap();
        let IpcResponse::Ok { data } = ls_after_del else {
            panic!("expected ListSecrets Ok");
        };
        let list_after: SecretsListResponse = serde_json::from_value(data).unwrap();
        assert!(list_after
            .user_secrets
            .iter()
            .any(|u| u.key == "LIVE_SECRET" && !u.has_value));
        let redactor = handle.state().log_redactor.read().unwrap().clone();
        assert_eq!(redactor.redact_str(secret_val), secret_val);

        let reopened2 =
            FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
        reopened2.unlock_passphrase(pass).unwrap();
        assert!(reopened2.get(SecretNamespace::User, "LIVE_SECRET").is_err());

        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn ipc_register_prune_and_revoke_local_token_updates_live_http_auth_and_sessions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use vaulty_remote::sha256_hex;

        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut cfg = Config {
            version: CURRENT_CONFIG_VERSION,
            ..Config::default()
        };
        cfg.daemon.port = port;
        cfg.save_to(&paths.config_file()).unwrap();

        let handle = start_daemon_with_remote(paths.clone(), None, CancellationToken::new())
            .await
            .unwrap();
        let endpoint = paths.ipc_endpoint();

        // Validation: bad hash and unknown profile rejected.
        let bad_hash = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::RegisterLocalToken {
                client_id: "cursor".into(),
                profile: "default".into(),
                token_hash: "not-hex".into(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            bad_hash,
            IpcResponse::Error { ref code, .. } if code == "invalid_params"
        ));

        let raw1 = "local-raw-token-alpha";
        let hash1 = sha256_hex(raw1);
        let bad_profile = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::RegisterLocalToken {
                client_id: "cursor".into(),
                profile: "ghost".into(),
                token_hash: hash1.clone(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            bad_profile,
            IpcResponse::Error { ref code, .. } if code == "token_register_failed"
        ));

        // Register hash1 live.
        let reg1 = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::RegisterLocalToken {
                client_id: "cursor".into(),
                profile: "default".into(),
                token_hash: hash1.clone(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(reg1, IpcResponse::Ok { .. }));

        // Authenticate via HTTP POST /mcp and capture session ID.
        let mut init_stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" }
            }
        })
        .to_string();
        let init_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {raw1}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        init_stream.write_all(init_req.as_bytes()).await.unwrap();
        let mut init_resp = Vec::new();
        init_stream.read_to_end(&mut init_resp).await.unwrap();
        let init_text = String::from_utf8_lossy(&init_resp);
        assert!(init_text.starts_with("HTTP/1.1 200 OK"), "{init_text}");
        let session_id = init_text
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("mcp-session-id")
                    .then(|| v.trim().to_string())
            })
            .unwrap();

        // Open an active SSE stream for that local session.
        let mut sse_stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let sse_req = format!(
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {raw1}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {session_id}\r\nConnection: close\r\n\r\n"
        );
        sse_stream.write_all(sse_req.as_bytes()).await.unwrap();
        let mut sse_head = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(2), sse_stream.read(&mut sse_head))
            .await
            .unwrap()
            .unwrap();
        let head_str = String::from_utf8_lossy(&sse_head[..n]);
        assert!(head_str.starts_with("HTTP/1.1 200 OK"), "{head_str}");

        // RevokeLocalTokens terminates the active SSE stream and rejects further HTTP requests with 401.
        let revoked = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::RevokeLocalTokens {
                client_id: "cursor".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            revoked,
            IpcResponse::Ok {
                data: serde_json::json!({ "revoked": 1, "client_id": "cursor" })
            }
        );

        let mut eof_buf = [0u8; 64];
        let sse_end = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let read = sse_stream.read(&mut eof_buf).await.unwrap();
                if read == 0 {
                    return true;
                }
            }
        })
        .await
        .unwrap();
        assert!(sse_end);

        let mut post_revoke = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        post_revoke.write_all(init_req.as_bytes()).await.unwrap();
        let mut post_revoke_resp = Vec::new();
        post_revoke
            .read_to_end(&mut post_revoke_resp)
            .await
            .unwrap();
        let post_revoke_text = String::from_utf8_lossy(&post_revoke_resp);
        assert!(
            post_revoke_text.starts_with("HTTP/1.1 401"),
            "{post_revoke_text}"
        );

        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn infra_secret_mutations_restart_and_lock_stops_infra_transports() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use vaulty_core::config::{LifecycleMode, ServerConfig, TransportKind};

        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        // Mock Streamable HTTP MCP server that counts initialize requests.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let init_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let init_hits_srv = Arc::clone(&init_hits);
        let mock_srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let init_hits_srv = Arc::clone(&init_hits_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("\"method\":\"initialize\"") {
                        init_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        r#"{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"mock","version":"1"}}}"#
                    } else if req.contains("\"method\":\"tools/list\"") {
                        r#"{"jsonrpc":"2.0","id":3,"result":{"tools":[]}}"#
                    } else if req.contains("\"method\":\"resources/list\"") {
                        r#"{"jsonrpc":"2.0","id":3,"result":{"resources":[]}}"#
                    } else if req.contains("\"method\":\"prompts/list\"") {
                        r#"{"jsonrpc":"2.0","id":3,"result":{"prompts":[]}}"#
                    } else if req.contains("\"method\":\"notifications/initialized\"") {
                        let resp = "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    } else {
                        r#"{"jsonrpc":"2.0","id":4,"result":{}}"#
                    };
                    // Echo the actual request id from JSON body if present.
                    let req_body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    let body_owned =
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(req_body) {
                            let mut reply: serde_json::Value = serde_json::from_str(body).unwrap();
                            if let Some(id) = v.get("id") {
                                reply["id"] = id.clone();
                            }
                            reply.to_string()
                        } else {
                            body.to_string()
                        };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_owned}",
                        body_owned.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let vault_pass = "infra-lifecycle-pass";
        {
            let store =
                FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
            store.init_passphrase(vault_pass).unwrap();
            store
                .set(
                    SecretNamespace::Infra,
                    "upstream_tok",
                    Zeroizing::new("tok-v1".into()),
                )
                .unwrap();
            store.lock();
        }

        let mut cfg = Config {
            version: CURRENT_CONFIG_VERSION,
            ..Config::default()
        };
        let mut headers = std::collections::BTreeMap::new();
        headers.insert(
            "Authorization".into(),
            "Bearer secret://infra/upstream_tok".into(),
        );
        cfg.servers.insert(
            "infra_srv".into(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Http,
                command: None,
                args: Vec::new(),
                env: std::collections::BTreeMap::new(),
                url: Some(format!("http://{upstream_addr}/mcp")),
                headers,
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 300,
                managed_npm: None,
            },
        );
        cfg.profiles.get_mut("default").unwrap().servers = vec!["infra_srv".into()];
        cfg.save_to(&paths.config_file()).unwrap();

        let handle = start_daemon(paths.clone(), None, None, CancellationToken::new())
            .await
            .unwrap();
        let state = handle.state();

        let unlock = handle_control_request(
            state,
            IpcRequest::UnlockVault {
                passphrase: Some(RedactedString::new(vault_pass)),
            },
        )
        .await;
        assert!(matches!(unlock, IpcResponse::Ok { .. }));

        // Trigger upstream connection via tools/list.
        let ctx = vaulty_mcp::ClientSessionContext {
            session_id: "sess-infra".into(),
            client_name: "test".into(),
            view: vaulty_mcp::ExposureView::DefaultProfile,
            cwd: None,
            roots: vec![],
        };
        let _ = state
            .hub
            .handle_request(
                &ctx,
                vaulty_mcp::protocol::JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: vaulty_mcp::protocol::JsonRpcId::Number(1),
                    method: "tools/list".into(),
                    params: None,
                },
            )
            .await;
        assert_eq!(init_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            state.hub.server_statuses()[0].state,
            vaulty_core::ipc::ServerRuntimeState::Ready
        );

        // Updating infra secret restarts/evicts infra_srv.
        let set_resp = handle_control_request(
            state,
            IpcRequest::SetSecret {
                namespace: "infra".into(),
                key: "upstream_tok".into(),
                value: RedactedString::new("tok-v2"),
            },
        )
        .await;
        assert!(matches!(set_resp, IpcResponse::Ok { .. }));
        assert_eq!(
            state.hub.server_statuses()[0].state,
            vaulty_core::ipc::ServerRuntimeState::Stopped
        );

        // Reconnect, then LockVault must stop the active infra transport.
        let _ = state
            .hub
            .handle_request(
                &ctx,
                vaulty_mcp::protocol::JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: vaulty_mcp::protocol::JsonRpcId::Number(2),
                    method: "tools/list".into(),
                    params: None,
                },
            )
            .await;
        assert_eq!(init_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(
            state.hub.server_statuses()[0].state,
            vaulty_core::ipc::ServerRuntimeState::Ready
        );

        let lock = handle_control_request(state, IpcRequest::LockVault).await;
        assert!(matches!(lock, IpcResponse::Ok { .. }));
        assert_eq!(
            state.hub.server_statuses()[0].state,
            vaulty_core::ipc::ServerRuntimeState::Stopped
        );

        mock_srv.abort();
        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn revoke_local_token_hash_closes_matching_sse_and_preserves_other_token_session() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use vaulty_remote::sha256_hex;

        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut cfg = Config {
            version: CURRENT_CONFIG_VERSION,
            ..Config::default()
        };
        cfg.daemon.port = port;
        cfg.save_to(&paths.config_file()).unwrap();

        let handle = start_daemon_with_remote(paths.clone(), None, CancellationToken::new())
            .await
            .unwrap();
        let endpoint = paths.ipc_endpoint();

        let raw1 = "local-token-one-alpha";
        let hash1 = sha256_hex(raw1);
        let raw2 = "local-token-two-beta";
        let hash2 = sha256_hex(raw2);

        for h in [&hash1, &hash2] {
            let reg = crate::ipc_transport::IpcClient::request(
                &endpoint,
                &IpcRequest::RegisterLocalToken {
                    client_id: "cursor".into(),
                    profile: "default".into(),
                    token_hash: h.clone(),
                },
            )
            .await
            .unwrap();
            assert!(matches!(reg, IpcResponse::Ok { .. }));
        }

        async fn open_sse(port: u16, raw_token: &str) -> (String, tokio::net::TcpStream) {
            let mut init_stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "1" }
                }
            })
            .to_string();
            let init_req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {raw_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            init_stream.write_all(init_req.as_bytes()).await.unwrap();
            let mut init_resp = Vec::new();
            init_stream.read_to_end(&mut init_resp).await.unwrap();
            let init_text = String::from_utf8_lossy(&init_resp);
            assert!(init_text.starts_with("HTTP/1.1 200 OK"), "{init_text}");
            let sid = init_text
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("mcp-session-id")
                        .then(|| v.trim().to_string())
                })
                .unwrap();

            let mut sse = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let sse_req = format!(
                "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {raw_token}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\nConnection: close\r\n\r\n"
            );
            sse.write_all(sse_req.as_bytes()).await.unwrap();
            let mut head = [0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut head))
                .await
                .unwrap()
                .unwrap();
            assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200 OK"));
            (sid, sse)
        }

        let (_sid1, mut sse1) = open_sse(port, raw1).await;
        let (_sid2, mut sse2) = open_sse(port, raw2).await;

        let revoked = crate::ipc_transport::IpcClient::request(
            &endpoint,
            &IpcRequest::RevokeLocalTokenHash {
                client_id: "cursor".into(),
                token_hash: hash1,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            revoked,
            IpcResponse::Ok {
                data: serde_json::json!({ "revoked": true, "client_id": "cursor" })
            }
        );

        // SSE stream for token1 ends immediately.
        let mut buf = [0u8; 64];
        let sse1_closed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if sse1.read(&mut buf).await.unwrap() == 0 {
                    return true;
                }
            }
        })
        .await
        .unwrap();
        assert!(sse1_closed);

        // SSE stream for token2 stays open.
        let sse2_poll = tokio::time::timeout(Duration::from_millis(120), sse2.read(&mut buf)).await;
        assert!(
            sse2_poll.is_err(),
            "token2 SSE stream must remain open when only token1 hash is revoked"
        );

        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn skill_drift_monitor_logs_transitions_and_deduplicates() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        let cancel = CancellationToken::new();
        let handle = start_daemon(paths, None, None, cancel).await.unwrap();
        let state = handle.state();

        let make_row = |drift: DriftStatus, disk_sha: Option<&str>| AssetTargetStatus {
            asset_id: "my-skill".into(),
            kind: AssetKind::Skill,
            target_key: "global::cursor".into(),
            client_id: "cursor".into(),
            display_name: "Cursor".into(),
            scope: vaulty_core::config::AssetScope::Global,
            project_root: None,
            path: std::path::PathBuf::from("/tmp/skills/my-skill"),
            strategy: vaulty_clients::InstallStrategy::DirectoryTree,
            drift,
            vault_sha256: "aaaaaaaaaaaaaaaa1111111111111111".into(),
            state_sha256: Some("aaaaaaaaaaaaaaaa1111111111111111".into()),
            disk_sha256: disk_sha.map(ToString::to_string),
        };

        let mut last_seen = HashMap::new();

        // Initial LocalModified triggers warn log and changed=true.
        let rows = vec![make_row(
            DriftStatus::LocalModified,
            Some("bbbbbbbbbbbbbbbb2222222222222222"),
        )];
        assert!(process_skill_drift_results(state, &rows, &mut last_seen));

        // Identical subsequent scan is deduplicated.
        assert!(!process_skill_drift_results(state, &rows, &mut last_seen));

        // Different disk SHA while still LocalModified triggers a fresh warn.
        let rows_v2 = vec![make_row(
            DriftStatus::LocalModified,
            Some("cccccccccccccccc3333333333333333"),
        )];
        assert!(process_skill_drift_results(state, &rows_v2, &mut last_seen));

        // Returning to InSync logs recovery.
        let rows_ok = vec![make_row(
            DriftStatus::InSync,
            Some("aaaaaaaaaaaaaaaa1111111111111111"),
        )];
        assert!(process_skill_drift_results(state, &rows_ok, &mut last_seen));

        // Removing the asset clears stale state cleanly.
        assert!(!process_skill_drift_results(state, &[], &mut last_seen));
        assert!(last_seen.is_empty());

        let logs: Vec<_> = state
            .logs
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.source == "skills")
            .cloned()
            .collect();
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0].level, "warn");
        assert!(logs[0].message.contains("modified on disk"));
        assert!(logs[0].message.contains("bbbbbbbbbbbb"));
        assert_eq!(logs[1].level, "warn");
        assert!(logs[1].message.contains("cccccccccccc"));
        assert_eq!(logs[2].level, "info");
        assert!(logs[2].message.contains("back in sync"));

        handle.shutdown_and_wait().await.unwrap();
    }
}
