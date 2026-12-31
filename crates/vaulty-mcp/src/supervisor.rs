use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{broadcast, Mutex as AsyncMutex};
use tokio::time::Instant;
use vaulty_core::config::{Config, LifecycleMode, ServerConfig};
use vaulty_core::ipc::{DaemonEvent, ServerRuntimeState, ServerStatusSnapshot};
use vaulty_vault::{SecretStore, VaultError};

use crate::error::RPC_ERR_METHOD_NOT_FOUND;
use crate::protocol::{
    McpRoot, PromptDefinition, ResourceDefinition, ToolDefinition, MCP_PROTOCOL_VERSION,
};
use crate::secret_proxy::ZeroizingJson;
use crate::transport::{TransportFactory, UpstreamTransport};
use crate::McpError;

const BACKOFF_SECS: [u64; 5] = [1, 2, 4, 8, 30];
const CIRCUIT_BREAKER_THRESHOLD: usize = 5;
const CIRCUIT_BREAKER_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerCapabilitiesCache {
    pub tools: Vec<ToolDefinition>,
    pub resources: Vec<ResourceDefinition>,
    pub prompts: Vec<PromptDefinition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum InstanceKey {
    Shared(String),
    PerSession {
        session_id: String,
        server_id: String,
    },
}

impl InstanceKey {
    #[must_use]
    pub fn server_id(&self) -> &str {
        match self {
            Self::Shared(server_id) | Self::PerSession { server_id, .. } => server_id,
        }
    }
}

fn instance_key_for(server_id: &str, config: &ServerConfig, session_id: &str) -> InstanceKey {
    match config.lifecycle {
        LifecycleMode::Shared => InstanceKey::Shared(server_id.to_string()),
        LifecycleMode::PerSession => InstanceKey::PerSession {
            session_id: session_id.to_string(),
            server_id: server_id.to_string(),
        },
    }
}

#[derive(Debug, Default)]
struct EpochTracker {
    server_epochs: HashMap<String, u64>,
    session_epochs: HashMap<String, u64>,
}

pub struct UpstreamSupervisor {
    store: Arc<dyn SecretStore>,
    factory: Arc<dyn TransportFactory>,
    events_tx: broadcast::Sender<DaemonEvent>,
    list_changed_tx: broadcast::Sender<String>,
    cwd: Option<PathBuf>,
    roots: Vec<McpRoot>,
    backoff_override: Option<Duration>,
    startup_locks: StdMutex<HashMap<InstanceKey, Arc<AsyncMutex<()>>>>,
    instances: StdMutex<HashMap<InstanceKey, ActiveInstance>>,
    health: StdMutex<HashMap<String, ServerHealthState>>,
    epochs: StdMutex<EpochTracker>,
}

impl fmt::Debug for UpstreamSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamSupervisor")
            .field("factory", &self.factory)
            .field("cwd", &self.cwd)
            .field("roots_count", &self.roots.len())
            .field("backoff_override", &self.backoff_override)
            .finish_non_exhaustive()
    }
}

struct ActiveInstance {
    transport: Arc<dyn UpstreamTransport>,
    capabilities: ServerCapabilitiesCache,
    capabilities_stale: bool,
    last_used: Instant,
}

#[derive(Debug)]
struct ServerHealthState {
    enabled: bool,
    state: ServerRuntimeState,
    last_error: Option<String>,
    tool_count: usize,
    crash_timestamps: VecDeque<Instant>,
    consecutive_failures: u32,
    next_retry_at: Option<Instant>,
    total_latency_ms: u64,
    call_count: u64,
}

impl Default for ServerHealthState {
    fn default() -> Self {
        Self {
            enabled: true,
            state: ServerRuntimeState::Stopped,
            last_error: None,
            tool_count: 0,
            crash_timestamps: VecDeque::new(),
            consecutive_failures: 0,
            next_retry_at: None,
            total_latency_ms: 0,
            call_count: 0,
        }
    }
}

impl ServerHealthState {
    fn avg_latency_ms(&self) -> Option<u64> {
        self.total_latency_ms.checked_div(self.call_count)
    }

    fn snapshot(&self, server_id: &str, enabled_override: Option<bool>) -> ServerStatusSnapshot {
        ServerStatusSnapshot {
            name: server_id.to_string(),
            enabled: enabled_override.unwrap_or(self.enabled),
            state: self.state,
            tool_count: self.tool_count,
            avg_latency_ms: self.avg_latency_ms(),
            last_error: self.last_error.clone(),
        }
    }
}

#[derive(Serialize)]
struct CallToolRequestParams<'a> {
    name: &'a str,
    arguments: &'a Value,
}

#[derive(Serialize)]
struct GetPromptRequestParams<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments: Option<&'a Value>,
}

fn lock_unpoisoned<T>(mutex: &StdMutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn is_method_not_found(err: &McpError) -> bool {
    matches!(
        err,
        McpError::MethodNotFound(_)
            | McpError::UpstreamRpc {
                code: RPC_ERR_METHOD_NOT_FOUND,
                ..
            }
    )
}

fn is_transport_failure(err: &McpError) -> bool {
    matches!(
        err,
        McpError::UpstreamUnavailable { .. } | McpError::Transport(_)
    )
}

async fn fetch_paginated<T: DeserializeOwned>(
    transport: &dyn UpstreamTransport,
    method: &str,
    field_name: &str,
    tolerate_method_not_found: bool,
) -> Result<Vec<T>, McpError> {
    const MAX_PAGES: usize = 100;
    const MAX_ITEMS: usize = 10_000;
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut pages = 0usize;
    loop {
        pages += 1;
        if pages > MAX_PAGES {
            return Err(McpError::Protocol(format!(
                "{method} pagination exceeded {MAX_PAGES} pages"
            )));
        }
        let params = cursor.as_ref().map(|c| serde_json::json!({ "cursor": c }));
        let res = match transport.request(method, params.as_ref()).await {
            Ok(val) => val,
            Err(err) if tolerate_method_not_found && is_method_not_found(&err) => {
                return Ok(Vec::new());
            }
            Err(err) => return Err(err),
        };
        let mut res = res;
        let items_val = res.get_mut(field_name).map(std::mem::take).ok_or_else(|| {
            McpError::Protocol(format!("{method} response missing '{field_name}'"))
        })?;
        let page: Vec<T> = serde_json::from_value(items_val)
            .map_err(|e| McpError::Protocol(format!("invalid entry in {method}: {e}")))?;
        items.extend(page);
        if items.len() > MAX_ITEMS {
            return Err(McpError::Protocol(format!(
                "{method} returned more than {MAX_ITEMS} entries"
            )));
        }
        match res
            .get("nextCursor")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            Some(next) => {
                if !seen_cursors.insert(next.to_string()) {
                    return Err(McpError::Protocol(format!(
                        "{method} pagination cursor cycle detected"
                    )));
                }
                cursor = Some(next.to_string());
            }
            None => break,
        }
    }
    Ok(items)
}

async fn fetch_capabilities(
    transport: &dyn UpstreamTransport,
) -> Result<ServerCapabilitiesCache, McpError> {
    let tools = fetch_paginated(transport, "tools/list", "tools", false).await?;
    let resources = fetch_paginated(transport, "resources/list", "resources", true).await?;
    let prompts = fetch_paginated(transport, "prompts/list", "prompts", true).await?;
    Ok(ServerCapabilitiesCache {
        tools,
        resources,
        prompts,
    })
}

async fn perform_handshake(
    transport: &dyn UpstreamTransport,
    roots_count: usize,
) -> Result<ServerCapabilitiesCache, McpError> {
    if roots_count > 0 {
        tracing::debug!(
            roots_count,
            "initializing upstream MCP transport with configured roots"
        );
    }

    let init_params = serde_json::json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {
            "roots": {
                "listChanged": false
            }
        },
        "clientInfo": {
            "name": "vaulty",
            "version": env!("CARGO_PKG_VERSION")
        }
    });

    let _ = transport.request("initialize", Some(&init_params)).await?;
    transport.notify("notifications/initialized", None).await?;
    fetch_capabilities(transport).await
}

impl UpstreamSupervisor {
    #[must_use]
    pub fn new(
        store: Arc<dyn SecretStore>,
        factory: Arc<dyn TransportFactory>,
        events_tx: broadcast::Sender<DaemonEvent>,
        list_changed_tx: broadcast::Sender<String>,
    ) -> Self {
        Self {
            store,
            factory,
            events_tx,
            list_changed_tx,
            cwd: None,
            roots: Vec::new(),
            backoff_override: None,
            startup_locks: StdMutex::new(HashMap::new()),
            instances: StdMutex::new(HashMap::new()),
            health: StdMutex::new(HashMap::new()),
            epochs: StdMutex::new(EpochTracker::default()),
        }
    }

    #[must_use]
    pub fn with_backoff_override(mut self, duration: Duration) -> Self {
        self.backoff_override = Some(duration);
        self
    }

    #[must_use]
    pub fn with_cwd(mut self, cwd: Option<PathBuf>) -> Self {
        self.cwd = cwd;
        self
    }

    #[must_use]
    pub fn with_roots(mut self, roots: Vec<McpRoot>) -> Self {
        self.roots = roots;
        self
    }

    fn startup_lock_for(&self, key: &InstanceKey) -> Arc<AsyncMutex<()>> {
        let mut locks = lock_unpoisoned(&self.startup_locks);
        Arc::clone(
            locks
                .entry(key.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    fn emit_snapshot(&self, snapshot: ServerStatusSnapshot) {
        let _ = self
            .events_tx
            .send(DaemonEvent::ServerStateChanged(snapshot));
    }

    fn check_circuit_breaker(&self, server_id: &str) -> Result<(), McpError> {
        let health = lock_unpoisoned(&self.health);
        if let Some(entry) = health.get(server_id) {
            if entry.state == ServerRuntimeState::Failed {
                return Err(McpError::UpstreamUnavailable {
                    server: server_id.to_string(),
                    message: entry.last_error.clone().unwrap_or_else(|| {
                        "circuit breaker open: server failed repeatedly; restart required"
                            .to_string()
                    }),
                });
            }
        }
        Ok(())
    }

    fn next_retry_at(&self, server_id: &str) -> Option<Instant> {
        let health = lock_unpoisoned(&self.health);
        health.get(server_id).and_then(|entry| entry.next_retry_at)
    }

    fn current_epochs(&self, server_id: &str, session_id: &str) -> (u64, u64) {
        let epochs = lock_unpoisoned(&self.epochs);
        (
            epochs.server_epochs.get(server_id).copied().unwrap_or(0),
            epochs.session_epochs.get(session_id).copied().unwrap_or(0),
        )
    }

    fn bump_server_epoch(&self, server_id: &str) {
        let mut epochs = lock_unpoisoned(&self.epochs);
        let entry = epochs
            .server_epochs
            .entry(server_id.to_string())
            .or_insert(0);
        *entry = entry.saturating_add(1);
    }

    fn bump_session_epoch(&self, session_id: &str) {
        let mut epochs = lock_unpoisoned(&self.epochs);
        let entry = epochs
            .session_epochs
            .entry(session_id.to_string())
            .or_insert(0);
        *entry = entry.saturating_add(1);
    }

    /// Returns the remaining backoff cooldown if `server_id` is currently waiting to retry,
    /// or `Some(Duration::MAX)` if its circuit breaker is open.
    #[must_use]
    pub fn retry_delay_remaining(&self, server_id: &str) -> Option<Duration> {
        let health = lock_unpoisoned(&self.health);
        let entry = health.get(server_id)?;
        if entry.state == ServerRuntimeState::Failed {
            return Some(Duration::MAX);
        }
        let retry_at = entry.next_retry_at?;
        let now = Instant::now();
        (retry_at > now).then(|| retry_at.duration_since(now))
    }

    fn check_backoff_fast_fail(&self, server_id: &str) -> Result<(), McpError> {
        if let Some(remaining) = self.retry_delay_remaining(server_id) {
            return Err(McpError::UpstreamUnavailable {
                server: server_id.to_string(),
                message: format!(
                    "server is in backoff cooldown ({}ms remaining)",
                    remaining.as_millis()
                ),
            });
        }
        Ok(())
    }

    fn mark_starting(&self, server_id: &str, enabled: bool) -> Option<ServerRuntimeState> {
        let (prev_state, snapshot) = {
            let mut health = lock_unpoisoned(&self.health);
            let entry = health.entry(server_id.to_string()).or_default();
            entry.enabled = enabled;
            if entry.state == ServerRuntimeState::Starting {
                return None;
            }
            let prev = entry.state;
            entry.state = ServerRuntimeState::Starting;
            (prev, entry.snapshot(server_id, None))
        };
        self.emit_snapshot(snapshot);
        Some(prev_state)
    }

    fn restore_state_from_starting(&self, server_id: &str, prev_state: Option<ServerRuntimeState>) {
        let Some(prev) = prev_state else {
            return;
        };
        let snapshot = {
            let mut health = lock_unpoisoned(&self.health);
            let Some(entry) = health.get_mut(server_id) else {
                return;
            };
            if entry.state != ServerRuntimeState::Starting {
                return;
            }
            entry.state = prev;
            entry.snapshot(server_id, None)
        };
        self.emit_snapshot(snapshot);
    }

    fn mark_ready_if_epoch_matches(
        &self,
        server_id: &str,
        session_id: &str,
        expected_epochs: (u64, u64),
        enabled: bool,
        tool_count: usize,
    ) {
        let snapshot = {
            let mut health = lock_unpoisoned(&self.health);
            if self.current_epochs(server_id, session_id) != expected_epochs {
                return;
            }
            let entry = health.entry(server_id.to_string()).or_default();
            entry.enabled = enabled;
            entry.state = ServerRuntimeState::Ready;
            entry.tool_count = tool_count;
            entry.last_error = None;
            entry.consecutive_failures = 0;
            entry.next_retry_at = None;
            entry.snapshot(server_id, None)
        };
        self.emit_snapshot(snapshot);
    }

    fn record_crash(&self, server_id: &str, enabled: bool, reason: String) {
        let snapshot = {
            let mut health = lock_unpoisoned(&self.health);
            let entry = health.entry(server_id.to_string()).or_default();
            entry.enabled = enabled;
            let now = Instant::now();
            while let Some(&front) = entry.crash_timestamps.front() {
                if now.duration_since(front) >= CIRCUIT_BREAKER_WINDOW {
                    entry.crash_timestamps.pop_front();
                } else {
                    break;
                }
            }
            entry.crash_timestamps.push_back(now);
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            entry.last_error = Some(reason);
            entry.tool_count = 0;

            if entry.crash_timestamps.len() >= CIRCUIT_BREAKER_THRESHOLD {
                entry.state = ServerRuntimeState::Failed;
                entry.next_retry_at = None;
            } else {
                entry.state = ServerRuntimeState::Degraded;
                let idx = usize::try_from(entry.consecutive_failures.saturating_sub(1))
                    .unwrap_or(usize::MAX)
                    .min(BACKOFF_SECS.len() - 1);
                let delay = self
                    .backoff_override
                    .unwrap_or(Duration::from_secs(BACKOFF_SECS[idx]));
                entry.next_retry_at = Some(now + delay);
            }
            entry.snapshot(server_id, None)
        };
        self.emit_snapshot(snapshot);
    }

    fn set_stopping_if_running(&self, server_id: &str) {
        let snapshot = {
            let mut health = lock_unpoisoned(&self.health);
            let Some(entry) = health.get_mut(server_id) else {
                return;
            };
            if matches!(
                entry.state,
                ServerRuntimeState::Stopped | ServerRuntimeState::Stopping
            ) {
                return;
            }
            entry.state = ServerRuntimeState::Stopping;
            entry.snapshot(server_id, None)
        };
        self.emit_snapshot(snapshot);
    }

    fn mark_stopped_if_not_failed(&self, server_id: &str) {
        let snapshot = {
            let mut health = lock_unpoisoned(&self.health);
            let Some(entry) = health.get_mut(server_id) else {
                return;
            };
            if entry.state == ServerRuntimeState::Failed
                || entry.state == ServerRuntimeState::Stopped
            {
                return;
            }
            entry.state = ServerRuntimeState::Stopped;
            entry.tool_count = 0;
            entry.snapshot(server_id, None)
        };
        self.emit_snapshot(snapshot);
    }

    fn touch_instance(&self, key: &InstanceKey) {
        let mut instances = lock_unpoisoned(&self.instances);
        if let Some(inst) = instances.get_mut(key) {
            inst.last_used = Instant::now();
        }
    }

    fn record_latency(&self, server_id: &str, enabled: bool, elapsed_ms: u64) {
        let mut health = lock_unpoisoned(&self.health);
        let entry = health.entry(server_id.to_string()).or_default();
        entry.enabled = enabled;
        entry.total_latency_ms = entry.total_latency_ms.saturating_add(elapsed_ms);
        entry.call_count = entry.call_count.saturating_add(1);
    }

    async fn evict_and_record_crash(
        &self,
        key: &InstanceKey,
        server_id: &str,
        enabled: bool,
        transport: &Arc<dyn UpstreamTransport>,
        reason: String,
    ) {
        let removed = {
            let mut map = lock_unpoisoned(&self.instances);
            match map.get(key) {
                Some(inst) if Arc::ptr_eq(&inst.transport, transport) => map.remove(key),
                _ => None,
            }
        };
        if let Some(inst) = removed {
            self.record_crash(server_id, enabled, reason);
            inst.transport.shutdown().await;
        }
    }

    fn drain_instances_for_server(&self, server_id: &str) -> Vec<(InstanceKey, ActiveInstance)> {
        let mut instances = lock_unpoisoned(&self.instances);
        self.bump_server_epoch(server_id);
        let keys: Vec<InstanceKey> = instances
            .keys()
            .filter(|k| k.server_id() == server_id)
            .cloned()
            .collect();
        keys.into_iter()
            .filter_map(|k| instances.remove(&k).map(|inst| (k, inst)))
            .collect()
    }

    async fn shutdown_drained_instances(&self, drained: Vec<(InstanceKey, ActiveInstance)>) {
        if drained.is_empty() {
            return;
        }

        let mut affected_servers = HashSet::new();
        let mut removed_keys = Vec::with_capacity(drained.len());
        for (key, inst) in drained {
            affected_servers.insert(key.server_id().to_string());
            removed_keys.push(key);
            inst.transport.shutdown().await;
        }

        let active_servers: HashSet<String> = {
            let instances = lock_unpoisoned(&self.instances);
            instances
                .keys()
                .map(|k| k.server_id().to_string())
                .collect()
        };

        for server_id in affected_servers {
            if !active_servers.contains(&server_id) {
                self.mark_stopped_if_not_failed(&server_id);
            }
        }

        let mut locks = lock_unpoisoned(&self.startup_locks);
        for key in removed_keys {
            if locks
                .get(&key)
                .is_some_and(|lock| Arc::strong_count(lock) == 1)
            {
                locks.remove(&key);
            }
        }
    }

    fn server_config<'a>(
        &self,
        config: &'a Config,
        server_id: &str,
    ) -> Result<&'a ServerConfig, McpError> {
        let server_cfg =
            config
                .servers
                .get(server_id)
                .ok_or_else(|| McpError::UpstreamUnavailable {
                    server: server_id.to_string(),
                    message: "server is not configured".to_string(),
                })?;
        if !server_cfg.enabled {
            let mut health = lock_unpoisoned(&self.health);
            if let Some(entry) = health.get_mut(server_id) {
                entry.enabled = false;
            }
            return Err(McpError::UpstreamUnavailable {
                server: server_id.to_string(),
                message: "server is disabled".to_string(),
            });
        }
        Ok(server_cfg)
    }

    pub async fn ensure_ready(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
    ) -> Result<Arc<dyn UpstreamTransport>, McpError> {
        self.ensure_ready_inner(
            config,
            server_id,
            session_id,
            self.cwd.as_deref(),
            &self.roots,
            false,
        )
        .await
    }

    async fn ensure_ready_inner(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
        cwd: Option<&Path>,
        roots: &[McpRoot],
        fast_fail: bool,
    ) -> Result<Arc<dyn UpstreamTransport>, McpError> {
        let server_cfg = self.server_config(config, server_id)?;
        let key = instance_key_for(server_id, server_cfg, session_id);

        self.check_circuit_breaker(server_id)?;
        if fast_fail {
            self.check_backoff_fast_fail(server_id)?;
        }

        {
            let mut instances = lock_unpoisoned(&self.instances);
            if let Some(inst) = instances.get_mut(&key) {
                if inst.transport.is_alive() {
                    inst.last_used = Instant::now();
                    return Ok(Arc::clone(&inst.transport));
                }
            }
        }

        let startup_lock = self.startup_lock_for(&key);
        let _startup_guard = startup_lock.lock().await;

        self.check_circuit_breaker(server_id)?;

        let dead_instance = {
            let mut instances = lock_unpoisoned(&self.instances);
            match instances.get_mut(&key) {
                Some(inst) if inst.transport.is_alive() => {
                    inst.last_used = Instant::now();
                    return Ok(Arc::clone(&inst.transport));
                }
                Some(_) => instances.remove(&key),
                None => None,
            }
        };

        if let Some(dead) = dead_instance {
            self.record_crash(
                server_id,
                server_cfg.enabled,
                "upstream transport exited unexpectedly".to_string(),
            );
            dead.transport.shutdown().await;
            self.check_circuit_breaker(server_id)?;
        }

        if fast_fail {
            self.check_backoff_fast_fail(server_id)?;
        }

        let (srv_epoch, sess_epoch) = self.current_epochs(server_id, session_id);

        if let Some(retry_at) = self.next_retry_at(server_id) {
            if retry_at > Instant::now() {
                tokio::time::sleep_until(retry_at).await;
            }
        }
        self.check_circuit_breaker(server_id)?;

        if self.current_epochs(server_id, session_id) != (srv_epoch, sess_epoch) {
            return Err(McpError::UpstreamUnavailable {
                server: server_id.to_string(),
                message: "server stopped or session closed during startup".into(),
            });
        }

        let prev_state = self.mark_starting(server_id, server_cfg.enabled);

        let transport = match self
            .factory
            .connect(
                server_id,
                server_cfg,
                cwd,
                roots,
                self.store.as_ref(),
                self.events_tx.clone(),
                self.list_changed_tx.clone(),
            )
            .await
        {
            Ok(t) => t,
            Err(err @ McpError::Vault(VaultError::Locked)) => {
                self.restore_state_from_starting(server_id, prev_state);
                return Err(err);
            }
            Err(err) => {
                self.record_crash(server_id, server_cfg.enabled, err.to_string());
                return Err(McpError::UpstreamUnavailable {
                    server: server_id.to_string(),
                    message: err.to_string(),
                });
            }
        };

        let capabilities = match perform_handshake(transport.as_ref(), roots.len()).await {
            Ok(caps) => caps,
            Err(err @ McpError::Vault(VaultError::Locked)) => {
                transport.shutdown().await;
                self.restore_state_from_starting(server_id, prev_state);
                return Err(err);
            }
            Err(err) => {
                transport.shutdown().await;
                self.record_crash(server_id, server_cfg.enabled, err.to_string());
                return Err(McpError::UpstreamUnavailable {
                    server: server_id.to_string(),
                    message: err.to_string(),
                });
            }
        };

        let tool_count = capabilities.tools.len();
        let stale_startup = {
            let mut instances = lock_unpoisoned(&self.instances);
            if self.current_epochs(server_id, session_id) != (srv_epoch, sess_epoch) {
                true
            } else {
                instances.insert(
                    key,
                    ActiveInstance {
                        transport: Arc::clone(&transport),
                        capabilities,
                        capabilities_stale: false,
                        last_used: Instant::now(),
                    },
                );
                false
            }
        };

        if stale_startup {
            transport.shutdown().await;
            let has_active = lock_unpoisoned(&self.instances)
                .keys()
                .any(|k| k.server_id() == server_id);
            if !has_active {
                self.restore_state_from_starting(server_id, prev_state);
            }
            return Err(McpError::UpstreamUnavailable {
                server: server_id.to_string(),
                message: "server stopped or session closed during startup".into(),
            });
        }

        self.mark_ready_if_epoch_matches(
            server_id,
            session_id,
            (srv_epoch, sess_epoch),
            server_cfg.enabled,
            tool_count,
        );

        Ok(transport)
    }

    pub async fn list_capabilities(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
    ) -> Result<ServerCapabilitiesCache, McpError> {
        self.list_capabilities_inner(
            config,
            server_id,
            session_id,
            self.cwd.as_deref(),
            &self.roots,
            false,
        )
        .await
    }

    /// Lists capabilities for `server_id`, failing immediately if the server is in backoff
    /// cooldown or its circuit breaker is open so callers aggregating across servers never stall.
    pub async fn list_capabilities_fast_fail(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
        cwd: Option<&Path>,
        roots: &[McpRoot],
    ) -> Result<ServerCapabilitiesCache, McpError> {
        self.list_capabilities_inner(config, server_id, session_id, cwd, roots, true)
            .await
    }

    async fn list_capabilities_inner(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
        cwd: Option<&Path>,
        roots: &[McpRoot],
        fast_fail: bool,
    ) -> Result<ServerCapabilitiesCache, McpError> {
        let server_cfg = self.server_config(config, server_id)?;
        let key = instance_key_for(server_id, server_cfg, session_id);

        loop {
            let _ = self
                .ensure_ready_inner(config, server_id, session_id, cwd, roots, fast_fail)
                .await?;
            {
                let mut instances = lock_unpoisoned(&self.instances);
                if let Some(inst) = instances.get_mut(&key) {
                    if !inst.capabilities_stale {
                        inst.last_used = Instant::now();
                        return Ok(inst.capabilities.clone());
                    }
                }
            }

            let startup_lock = self.startup_lock_for(&key);
            let _guard = startup_lock.lock().await;

            let maybe_transport = {
                let mut instances = lock_unpoisoned(&self.instances);
                match instances.get_mut(&key) {
                    Some(inst) if !inst.capabilities_stale => {
                        inst.last_used = Instant::now();
                        return Ok(inst.capabilities.clone());
                    }
                    Some(inst) if inst.transport.is_alive() => Some(Arc::clone(&inst.transport)),
                    _ => None,
                }
            };

            let Some(transport) = maybe_transport else {
                continue;
            };

            match fetch_capabilities(transport.as_ref()).await {
                Ok(caps) => {
                    let tool_count = caps.tools.len();
                    {
                        let mut instances = lock_unpoisoned(&self.instances);
                        if let Some(inst) = instances.get_mut(&key) {
                            if Arc::ptr_eq(&inst.transport, &transport) {
                                inst.capabilities = caps.clone();
                                inst.capabilities_stale = false;
                                inst.last_used = Instant::now();
                            }
                        }
                    }
                    {
                        let mut health = lock_unpoisoned(&self.health);
                        if let Some(entry) = health.get_mut(server_id) {
                            entry.tool_count = tool_count;
                        }
                    }
                    return Ok(caps);
                }
                Err(err) => {
                    let dead = is_transport_failure(&err) || !transport.is_alive();
                    if dead {
                        self.evict_and_record_crash(
                            &key,
                            server_id,
                            server_cfg.enabled,
                            &transport,
                            err.to_string(),
                        )
                        .await;
                    }
                    return Err(err);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_rpc(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
        cwd: Option<&Path>,
        roots: &[McpRoot],
        method: &str,
        params: Option<&Value>,
    ) -> Result<Value, McpError> {
        let transport = self
            .ensure_ready_inner(config, server_id, session_id, cwd, roots, false)
            .await?;
        let server_cfg = self.server_config(config, server_id)?;
        let key = instance_key_for(server_id, server_cfg, session_id);

        let started = Instant::now();
        let result = transport.request(method, params).await;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        match result {
            Ok(val) => {
                self.touch_instance(&key);
                self.record_latency(server_id, server_cfg.enabled, elapsed_ms);
                Ok(val)
            }
            Err(err) => {
                let dead = is_transport_failure(&err) || !transport.is_alive();
                if dead {
                    self.evict_and_record_crash(
                        &key,
                        server_id,
                        server_cfg.enabled,
                        &transport,
                        err.to_string(),
                    )
                    .await;
                } else {
                    self.touch_instance(&key);
                }
                Err(err)
            }
        }
    }

    pub async fn call_tool(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
        tool_name: &str,
        arguments: &Value,
    ) -> Result<Value, McpError> {
        self.call_tool_with_context(
            config,
            server_id,
            session_id,
            tool_name,
            arguments,
            self.cwd.as_deref(),
            &self.roots,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn call_tool_with_context(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
        tool_name: &str,
        arguments: &Value,
        cwd: Option<&Path>,
        roots: &[McpRoot],
    ) -> Result<Value, McpError> {
        let params_val = serde_json::to_value(CallToolRequestParams {
            name: tool_name,
            arguments,
        })
        .map_err(|e| McpError::Protocol(format!("failed to serialize tools/call params: {e}")))?;
        let params = ZeroizingJson::new(params_val);
        self.execute_rpc(
            config,
            server_id,
            session_id,
            cwd,
            roots,
            "tools/call",
            Some(params.as_value()),
        )
        .await
    }

    pub async fn read_resource(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
        uri: &str,
    ) -> Result<Value, McpError> {
        self.read_resource_with_context(
            config,
            server_id,
            session_id,
            uri,
            self.cwd.as_deref(),
            &self.roots,
        )
        .await
    }

    pub async fn read_resource_with_context(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
        uri: &str,
        cwd: Option<&Path>,
        roots: &[McpRoot],
    ) -> Result<Value, McpError> {
        let params = serde_json::json!({ "uri": uri });
        self.execute_rpc(
            config,
            server_id,
            session_id,
            cwd,
            roots,
            "resources/read",
            Some(&params),
        )
        .await
    }

    pub async fn get_prompt(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
        name: &str,
        arguments: Option<&Value>,
    ) -> Result<Value, McpError> {
        self.get_prompt_with_context(
            config,
            server_id,
            session_id,
            name,
            arguments,
            self.cwd.as_deref(),
            &self.roots,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn get_prompt_with_context(
        &self,
        config: &Config,
        server_id: &str,
        session_id: &str,
        name: &str,
        arguments: Option<&Value>,
        cwd: Option<&Path>,
        roots: &[McpRoot],
    ) -> Result<Value, McpError> {
        let params_val =
            serde_json::to_value(GetPromptRequestParams { name, arguments }).map_err(|e| {
                McpError::Protocol(format!("failed to serialize prompts/get params: {e}"))
            })?;
        let params = ZeroizingJson::new(params_val);
        self.execute_rpc(
            config,
            server_id,
            session_id,
            cwd,
            roots,
            "prompts/get",
            Some(params.as_value()),
        )
        .await
    }

    pub async fn stop_server(&self, server_id: &str) {
        let drained = self.drain_instances_for_server(server_id);
        if !drained.is_empty() {
            self.set_stopping_if_running(server_id);
        }
        self.shutdown_drained_instances(drained).await;
    }

    pub async fn restart_server(&self, server_id: &str) {
        let drained = self.drain_instances_for_server(server_id);
        if !drained.is_empty() {
            self.set_stopping_if_running(server_id);
        }
        self.shutdown_drained_instances(drained).await;

        let snapshot = {
            let mut health = lock_unpoisoned(&self.health);
            let entry = health.entry(server_id.to_string()).or_default();
            entry.crash_timestamps.clear();
            entry.consecutive_failures = 0;
            entry.next_retry_at = None;
            entry.last_error = None;
            entry.tool_count = 0;
            entry.state = ServerRuntimeState::Stopped;
            entry.snapshot(server_id, None)
        };
        self.emit_snapshot(snapshot);
    }

    pub async fn close_session(&self, session_id: &str) {
        let drained: Vec<(InstanceKey, ActiveInstance)> = {
            let mut instances = lock_unpoisoned(&self.instances);
            self.bump_session_epoch(session_id);
            let keys: Vec<InstanceKey> = instances
                .keys()
                .filter(|k| {
                    matches!(
                        k,
                        InstanceKey::PerSession { session_id: sid, .. } if sid == session_id
                    )
                })
                .cloned()
                .collect();
            keys.into_iter()
                .filter_map(|k| instances.remove(&k).map(|inst| (k, inst)))
                .collect()
        };

        self.shutdown_drained_instances(drained).await;
    }

    pub async fn sweep_idle(&self, config: &Config) {
        let drained: Vec<(InstanceKey, ActiveInstance)> = {
            let mut instances = lock_unpoisoned(&self.instances);
            let now = Instant::now();
            let expired_keys: Vec<InstanceKey> = instances
                .iter()
                .filter_map(|(key, inst)| {
                    let timeout_secs = config
                        .servers
                        .get(key.server_id())
                        .map_or(0, |cfg| cfg.idle_timeout_secs);
                    if timeout_secs > 0
                        && now.duration_since(inst.last_used) >= Duration::from_secs(timeout_secs)
                    {
                        Some(key.clone())
                    } else {
                        None
                    }
                })
                .collect();
            expired_keys
                .into_iter()
                .filter_map(|k| instances.remove(&k).map(|inst| (k, inst)))
                .collect()
        };

        self.shutdown_drained_instances(drained).await;
    }

    pub fn invalidate_cache(&self, server_id: &str) {
        let mut instances = lock_unpoisoned(&self.instances);
        for (key, inst) in instances.iter_mut() {
            if key.server_id() == server_id {
                inst.capabilities = ServerCapabilitiesCache::default();
                inst.capabilities_stale = true;
            }
        }
    }

    pub fn invalidate_all_caches(&self) {
        let mut instances = lock_unpoisoned(&self.instances);
        for inst in instances.values_mut() {
            inst.capabilities = ServerCapabilitiesCache::default();
            inst.capabilities_stale = true;
        }
    }

    #[must_use]
    pub fn status_snapshots(&self, config: &Config) -> Vec<ServerStatusSnapshot> {
        let health = lock_unpoisoned(&self.health);
        config
            .servers
            .iter()
            .map(|(server_id, server_cfg)| match health.get(server_id) {
                Some(entry) => entry.snapshot(server_id, Some(server_cfg.enabled)),
                None => ServerStatusSnapshot {
                    name: server_id.clone(),
                    enabled: server_cfg.enabled,
                    state: ServerRuntimeState::Stopped,
                    tool_count: 0,
                    avg_latency_ms: None,
                    last_error: None,
                },
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use serde_json::json;
    use tokio::sync::Notify;
    use vaulty_core::config::TransportKind;
    use vaulty_vault::{InMemorySecretStore, VaultError};

    use super::*;

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        #[allow(dead_code)]
        params: Option<Value>,
    }

    #[derive(Debug)]
    struct FakeTransportBehavior {
        tools: Vec<ToolDefinition>,
        resources: Result<Vec<ResourceDefinition>, McpError>,
        prompts: Result<Vec<PromptDefinition>, McpError>,
        call_delay: Duration,
        call_fail_with: Option<String>,
        fail_initialize: Option<String>,
        shutdown_started: Option<Arc<Notify>>,
        shutdown_release: Option<Arc<Notify>>,
    }

    impl Default for FakeTransportBehavior {
        fn default() -> Self {
            Self {
                tools: vec![ToolDefinition {
                    name: "ping_tool".to_string(),
                    description: Some("Ping".to_string()),
                    input_schema: json!({ "type": "object" }),
                }],
                resources: Ok(Vec::new()),
                prompts: Ok(Vec::new()),
                call_delay: Duration::ZERO,
                call_fail_with: None,
                fail_initialize: None,
                shutdown_started: None,
                shutdown_release: None,
            }
        }
    }

    #[derive(Debug)]
    struct FakeTransport {
        server_id: String,
        instance_num: usize,
        alive: AtomicBool,
        shutdown_called: AtomicBool,
        requests: StdMutex<Vec<RecordedRequest>>,
        notifications: StdMutex<Vec<String>>,
        tools: Vec<ToolDefinition>,
        resources: Result<Vec<ResourceDefinition>, String>,
        resources_is_rpc_code: bool,
        prompts: Result<Vec<PromptDefinition>, String>,
        prompts_is_rpc_code: bool,
        call_delay: Duration,
        call_fail_with: Option<String>,
        fail_initialize: Option<String>,
        shutdown_started: Option<Arc<Notify>>,
        shutdown_release: Option<Arc<Notify>>,
    }

    impl FakeTransport {
        fn from_behavior(
            server_id: &str,
            instance_num: usize,
            behavior: FakeTransportBehavior,
        ) -> Self {
            let (resources, resources_is_rpc_code) = match behavior.resources {
                Ok(v) => (Ok(v), false),
                Err(McpError::UpstreamRpc { message, .. }) => (Err(message), true),
                Err(e) => (Err(e.to_string()), false),
            };
            let (prompts, prompts_is_rpc_code) = match behavior.prompts {
                Ok(v) => (Ok(v), false),
                Err(McpError::UpstreamRpc { message, .. }) => (Err(message), true),
                Err(e) => (Err(e.to_string()), false),
            };
            Self {
                server_id: server_id.to_string(),
                instance_num,
                alive: AtomicBool::new(true),
                shutdown_called: AtomicBool::new(false),
                requests: StdMutex::new(Vec::new()),
                notifications: StdMutex::new(Vec::new()),
                tools: behavior.tools,
                resources,
                resources_is_rpc_code,
                prompts,
                prompts_is_rpc_code,
                call_delay: behavior.call_delay,
                call_fail_with: behavior.call_fail_with,
                fail_initialize: behavior.fail_initialize,
                shutdown_started: behavior.shutdown_started,
                shutdown_release: behavior.shutdown_release,
            }
        }

        fn request_methods(&self) -> Vec<String> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .map(|r| r.method.clone())
                .collect()
        }
    }

    #[async_trait]
    impl UpstreamTransport for FakeTransport {
        async fn request(&self, method: &str, params: Option<&Value>) -> Result<Value, McpError> {
            self.requests.lock().unwrap().push(RecordedRequest {
                method: method.to_string(),
                params: params.cloned(),
            });

            if !self.is_alive() {
                return Err(McpError::UpstreamUnavailable {
                    server: self.server_id.clone(),
                    message: "fake transport dead".to_string(),
                });
            }

            match method {
                "initialize" => {
                    if let Some(msg) = &self.fail_initialize {
                        return Err(McpError::Transport(msg.clone()));
                    }
                    Ok(json!({
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {},
                        "serverInfo": { "name": self.server_id, "version": "1.0.0" }
                    }))
                }
                "tools/list" => Ok(json!({ "tools": self.tools })),
                "resources/list" => match &self.resources {
                    Ok(list) => Ok(json!({ "resources": list })),
                    Err(msg) if self.resources_is_rpc_code => Err(McpError::UpstreamRpc {
                        code: RPC_ERR_METHOD_NOT_FOUND,
                        message: msg.clone(),
                    }),
                    Err(msg) => Err(McpError::MethodNotFound(msg.clone())),
                },
                "prompts/list" => match &self.prompts {
                    Ok(list) => Ok(json!({ "prompts": list })),
                    Err(msg) if self.prompts_is_rpc_code => Err(McpError::UpstreamRpc {
                        code: RPC_ERR_METHOD_NOT_FOUND,
                        message: msg.clone(),
                    }),
                    Err(msg) => Err(McpError::MethodNotFound(msg.clone())),
                },
                "tools/call" => {
                    if !self.call_delay.is_zero() {
                        tokio::time::sleep(self.call_delay).await;
                    }
                    if let Some(msg) = &self.call_fail_with {
                        self.alive.store(false, Ordering::SeqCst);
                        return Err(McpError::UpstreamUnavailable {
                            server: self.server_id.clone(),
                            message: msg.clone(),
                        });
                    }
                    Ok(json!({
                        "content": [{
                            "type": "text",
                            "text": format!("instance:{}", self.instance_num)
                        }]
                    }))
                }
                "resources/read" => Ok(json!({ "contents": [] })),
                "prompts/get" => Ok(json!({ "messages": [] })),
                other => Err(McpError::MethodNotFound(other.to_string())),
            }
        }

        async fn notify(&self, method: &str, _params: Option<&Value>) -> Result<(), McpError> {
            self.notifications.lock().unwrap().push(method.to_string());
            Ok(())
        }

        async fn shutdown(&self) {
            self.alive.store(false, Ordering::SeqCst);
            self.shutdown_called.store(true, Ordering::SeqCst);
            if let Some(started) = &self.shutdown_started {
                started.notify_one();
            }
            if let Some(release) = &self.shutdown_release {
                release.notified().await;
            }
        }

        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }
    }

    enum ConnectOutcome {
        Ok(Box<FakeTransportBehavior>),
        Err(String),
        Locked,
    }

    #[derive(Debug, Default)]
    struct ServerMockPlan {
        connect_count: AtomicUsize,
        connect_delay: StdMutex<Duration>,
        connect_started: StdMutex<Option<Arc<Notify>>>,
        connect_release: StdMutex<Option<Arc<Notify>>>,
        outcomes: StdMutex<VecDeque<ConnectOutcome>>,
        default_behavior: StdMutex<Option<FakeTransportBehavior>>,
        spawned: StdMutex<Vec<Arc<FakeTransport>>>,
    }

    impl fmt::Debug for ConnectOutcome {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Ok(_) => f.write_str("ConnectOutcome::Ok(..)"),
                Self::Err(msg) => f.debug_tuple("ConnectOutcome::Err").field(msg).finish(),
                Self::Locked => f.write_str("ConnectOutcome::Locked"),
            }
        }
    }

    #[derive(Debug, Default)]
    struct FakeTransportFactory {
        plans: StdMutex<HashMap<String, Arc<ServerMockPlan>>>,
    }

    impl FakeTransportFactory {
        fn new() -> Self {
            Self::default()
        }

        fn plan_for(&self, server_id: &str) -> Arc<ServerMockPlan> {
            let mut plans = self.plans.lock().unwrap();
            Arc::clone(
                plans
                    .entry(server_id.to_string())
                    .or_insert_with(|| Arc::new(ServerMockPlan::default())),
            )
        }

        fn set_default_behavior(&self, server_id: &str, behavior: FakeTransportBehavior) {
            let plan = self.plan_for(server_id);
            *plan.default_behavior.lock().unwrap() = Some(behavior);
        }

        fn set_connect_delay(&self, server_id: &str, delay: Duration) {
            let plan = self.plan_for(server_id);
            *plan.connect_delay.lock().unwrap() = delay;
        }

        fn set_connect_gate(&self, server_id: &str, started: Arc<Notify>, release: Arc<Notify>) {
            let plan = self.plan_for(server_id);
            *plan.connect_started.lock().unwrap() = Some(started);
            *plan.connect_release.lock().unwrap() = Some(release);
        }

        fn push_outcome(&self, server_id: &str, outcome: ConnectOutcome) {
            let plan = self.plan_for(server_id);
            plan.outcomes.lock().unwrap().push_back(outcome);
        }

        fn connect_count(&self, server_id: &str) -> usize {
            self.plan_for(server_id)
                .connect_count
                .load(Ordering::SeqCst)
        }

        fn spawned(&self, server_id: &str) -> Vec<Arc<FakeTransport>> {
            self.plan_for(server_id).spawned.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl TransportFactory for FakeTransportFactory {
        async fn connect(
            &self,
            server_id: &str,
            _config: &ServerConfig,
            _cwd: Option<&Path>,
            _roots: &[McpRoot],
            _store: &dyn SecretStore,
            _events_tx: broadcast::Sender<DaemonEvent>,
            _list_changed_tx: broadcast::Sender<String>,
        ) -> Result<Arc<dyn UpstreamTransport>, McpError> {
            let plan = self.plan_for(server_id);
            let idx = plan.connect_count.fetch_add(1, Ordering::SeqCst) + 1;
            let delay = *plan.connect_delay.lock().unwrap();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let started = plan.connect_started.lock().unwrap().clone();
            let release = plan.connect_release.lock().unwrap().clone();
            if let Some(started) = started {
                started.notify_one();
            }
            if let Some(release) = release {
                release.notified().await;
            }

            let next = plan.outcomes.lock().unwrap().pop_front();
            let behavior = match next {
                Some(ConnectOutcome::Locked) => return Err(McpError::Vault(VaultError::Locked)),
                Some(ConnectOutcome::Err(msg)) => {
                    return Err(McpError::UpstreamUnavailable {
                        server: server_id.to_string(),
                        message: msg,
                    });
                }
                Some(ConnectOutcome::Ok(b)) => *b,
                None => plan
                    .default_behavior
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or_default(),
            };

            let transport = Arc::new(FakeTransport::from_behavior(server_id, idx, behavior));
            plan.spawned.lock().unwrap().push(Arc::clone(&transport));
            Ok(transport)
        }
    }

    fn server_config(lifecycle: LifecycleMode, idle_timeout_secs: u64) -> ServerConfig {
        ServerConfig {
            enabled: true,
            transport: TransportKind::Stdio,
            command: Some("mock-mcp".to_string()),
            args: Vec::new(),
            env: BTreeMap::new(),
            url: None,
            headers: BTreeMap::new(),
            lifecycle,
            idle_timeout_secs,
            managed_npm: None,
        }
    }

    fn config_with_servers(servers: Vec<(&str, ServerConfig)>) -> Config {
        let mut cfg = Config::default();
        for (id, sc) in servers {
            cfg.servers.insert(id.to_string(), sc);
        }
        cfg
    }

    fn make_supervisor(
        factory: Arc<FakeTransportFactory>,
    ) -> (
        UpstreamSupervisor,
        broadcast::Receiver<DaemonEvent>,
        broadcast::Receiver<String>,
    ) {
        let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::unlocked());
        let (events_tx, events_rx) = broadcast::channel(64);
        let (list_changed_tx, list_changed_rx) = broadcast::channel(64);
        let supervisor = UpstreamSupervisor::new(store, factory, events_tx, list_changed_tx);
        (supervisor, events_rx, list_changed_rx)
    }

    #[tokio::test]
    async fn lazy_start_initializes_once_and_caches_capabilities() {
        let factory = Arc::new(FakeTransportFactory::new());
        factory.set_default_behavior(
            "github",
            FakeTransportBehavior {
                tools: vec![ToolDefinition {
                    name: "create_issue".to_string(),
                    description: Some("Create issue".to_string()),
                    input_schema: json!({ "type": "object" }),
                }],
                resources: Ok(vec![ResourceDefinition {
                    uri: "repo://readme".to_string(),
                    name: "readme".to_string(),
                    description: None,
                    mime_type: Some("text/plain".to_string()),
                }]),
                prompts: Ok(vec![PromptDefinition {
                    name: "triage".to_string(),
                    description: None,
                    arguments: Vec::new(),
                }]),
                ..Default::default()
            },
        );
        let (supervisor, mut events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let config =
            config_with_servers(vec![("github", server_config(LifecycleMode::Shared, 300))]);

        assert_eq!(factory.connect_count("github"), 0);
        let initial_snap = supervisor.status_snapshots(&config);
        assert_eq!(initial_snap.len(), 1);
        assert_eq!(initial_snap[0].state, ServerRuntimeState::Stopped);

        let caps_1 = supervisor
            .list_capabilities(&config, "github", "sess-1")
            .await
            .unwrap();
        assert_eq!(caps_1.tools.len(), 1);
        assert_eq!(caps_1.resources.len(), 1);
        assert_eq!(caps_1.prompts.len(), 1);
        assert_eq!(factory.connect_count("github"), 1);

        let spawned = factory.spawned("github");
        assert_eq!(
            spawned[0].request_methods(),
            vec!["initialize", "tools/list", "resources/list", "prompts/list"]
        );
        assert_eq!(
            *spawned[0].notifications.lock().unwrap(),
            vec!["notifications/initialized".to_string()]
        );

        let caps_2 = supervisor
            .list_capabilities(&config, "github", "sess-2")
            .await
            .unwrap();
        assert_eq!(caps_1, caps_2);
        assert_eq!(factory.connect_count("github"), 1);
        assert_eq!(spawned[0].request_methods().len(), 4);

        let call_res = supervisor
            .call_tool(&config, "github", "sess-2", "create_issue", &json!({}))
            .await
            .unwrap();
        assert_eq!(call_res["content"][0]["text"], "instance:1");
        assert_eq!(factory.connect_count("github"), 1);

        supervisor.invalidate_cache("github");
        let _caps_3 = supervisor
            .list_capabilities(&config, "github", "sess-1")
            .await
            .unwrap();
        assert_eq!(factory.connect_count("github"), 1);
        assert!(spawned[0].request_methods().len() > 5);

        let snap = supervisor.status_snapshots(&config);
        assert_eq!(snap[0].state, ServerRuntimeState::Ready);
        assert_eq!(snap[0].tool_count, 1);
        assert!(snap[0].avg_latency_ms.is_some());

        let mut seen_states = Vec::new();
        while let Ok(ev) = events_rx.try_recv() {
            if let DaemonEvent::ServerStateChanged(s) = ev {
                seen_states.push(s.state);
            }
        }
        assert!(seen_states.contains(&ServerRuntimeState::Starting));
        assert!(seen_states.contains(&ServerRuntimeState::Ready));
    }

    #[tokio::test]
    async fn per_session_mode_isolates_instances_by_session_and_closes_cleanly() {
        let factory = Arc::new(FakeTransportFactory::new());
        let (supervisor, _events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let config = config_with_servers(vec![(
            "browser",
            server_config(LifecycleMode::PerSession, 300),
        )]);

        let res_a1 = supervisor
            .call_tool(&config, "browser", "sess-a", "ping_tool", &json!({}))
            .await
            .unwrap();
        let res_b1 = supervisor
            .call_tool(&config, "browser", "sess-b", "ping_tool", &json!({}))
            .await
            .unwrap();

        assert_eq!(factory.connect_count("browser"), 2);
        assert_eq!(res_a1["content"][0]["text"], "instance:1");
        assert_eq!(res_b1["content"][0]["text"], "instance:2");

        let res_a2 = supervisor
            .call_tool(&config, "browser", "sess-a", "ping_tool", &json!({}))
            .await
            .unwrap();
        assert_eq!(res_a2["content"][0]["text"], "instance:1");
        assert_eq!(factory.connect_count("browser"), 2);

        supervisor.close_session("sess-a").await;
        let spawned = factory.spawned("browser");
        assert!(spawned[0].shutdown_called.load(Ordering::SeqCst));
        assert!(!spawned[0].is_alive());
        assert!(!spawned[1].shutdown_called.load(Ordering::SeqCst));
        assert!(spawned[1].is_alive());

        let res_b2 = supervisor
            .call_tool(&config, "browser", "sess-b", "ping_tool", &json!({}))
            .await
            .unwrap();
        assert_eq!(res_b2["content"][0]["text"], "instance:2");
        assert_eq!(factory.connect_count("browser"), 2);

        let res_a3 = supervisor
            .call_tool(&config, "browser", "sess-a", "ping_tool", &json!({}))
            .await
            .unwrap();
        assert_eq!(res_a3["content"][0]["text"], "instance:3");
        assert_eq!(factory.connect_count("browser"), 3);
    }

    #[tokio::test]
    async fn idle_sweep_stops_expired_servers_and_respects_zero_timeout() {
        let factory = Arc::new(FakeTransportFactory::new());
        let (supervisor, _events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let config = config_with_servers(vec![
            ("ephemeral", server_config(LifecycleMode::Shared, 1)),
            ("persistent", server_config(LifecycleMode::Shared, 0)),
        ]);

        supervisor
            .ensure_ready(&config, "ephemeral", "s1")
            .await
            .unwrap();
        supervisor
            .ensure_ready(&config, "persistent", "s1")
            .await
            .unwrap();
        assert_eq!(factory.connect_count("ephemeral"), 1);
        assert_eq!(factory.connect_count("persistent"), 1);

        supervisor.sweep_idle(&config).await;
        assert!(factory.spawned("ephemeral")[0].is_alive());
        assert!(factory.spawned("persistent")[0].is_alive());

        tokio::time::sleep(Duration::from_millis(1050)).await;
        supervisor.sweep_idle(&config).await;

        let eph = &factory.spawned("ephemeral")[0];
        let per = &factory.spawned("persistent")[0];
        assert!(eph.shutdown_called.load(Ordering::SeqCst));
        assert!(!eph.is_alive());
        assert!(!per.shutdown_called.load(Ordering::SeqCst));
        assert!(per.is_alive());

        let snaps = supervisor.status_snapshots(&config);
        let eph_snap = snaps.iter().find(|s| s.name == "ephemeral").unwrap();
        let per_snap = snaps.iter().find(|s| s.name == "persistent").unwrap();
        assert_eq!(eph_snap.state, ServerRuntimeState::Stopped);
        assert_eq!(per_snap.state, ServerRuntimeState::Ready);

        supervisor
            .ensure_ready(&config, "ephemeral", "s1")
            .await
            .unwrap();
        assert_eq!(factory.connect_count("ephemeral"), 2);
    }

    #[tokio::test]
    async fn circuit_breaker_trips_after_five_crashes_and_resets_on_restart() {
        let factory = Arc::new(FakeTransportFactory::new());
        for i in 1..=5 {
            factory.push_outcome("flaky", ConnectOutcome::Err(format!("boom {i}")));
        }
        factory.push_outcome("flaky", ConnectOutcome::Ok(Box::default()));

        let (supervisor, mut events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let supervisor = supervisor.with_backoff_override(Duration::from_millis(1));
        let config =
            config_with_servers(vec![("flaky", server_config(LifecycleMode::Shared, 300))]);

        for attempt in 1..=4 {
            let err = supervisor
                .ensure_ready(&config, "flaky", "s1")
                .await
                .unwrap_err();
            assert!(matches!(err, McpError::UpstreamUnavailable { .. }));
            assert_eq!(factory.connect_count("flaky"), attempt);
            let snap = supervisor.status_snapshots(&config);
            assert_eq!(snap[0].state, ServerRuntimeState::Degraded);
        }

        let err5 = supervisor
            .ensure_ready(&config, "flaky", "s1")
            .await
            .unwrap_err();
        assert!(matches!(err5, McpError::UpstreamUnavailable { .. }));
        assert_eq!(factory.connect_count("flaky"), 5);
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Failed
        );

        let err6 = supervisor
            .ensure_ready(&config, "flaky", "s1")
            .await
            .unwrap_err();
        assert!(matches!(err6, McpError::UpstreamUnavailable { .. }));
        assert_eq!(factory.connect_count("flaky"), 5);

        let mut saw_failed_event = false;
        while let Ok(ev) = events_rx.try_recv() {
            if let DaemonEvent::ServerStateChanged(s) = ev {
                if s.name == "flaky" && s.state == ServerRuntimeState::Failed {
                    saw_failed_event = true;
                }
            }
        }
        assert!(saw_failed_event);

        supervisor.restart_server("flaky").await;
        let reset_snap = supervisor.status_snapshots(&config);
        assert_eq!(reset_snap[0].state, ServerRuntimeState::Stopped);
        assert!(reset_snap[0].last_error.is_none());

        supervisor
            .ensure_ready(&config, "flaky", "s1")
            .await
            .unwrap();
        assert_eq!(factory.connect_count("flaky"), 6);
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Ready
        );
    }

    #[tokio::test]
    async fn tolerates_method_not_found_for_optional_resources_and_prompts() {
        let factory = Arc::new(FakeTransportFactory::new());
        factory.set_default_behavior(
            "tools-only",
            FakeTransportBehavior {
                tools: vec![ToolDefinition {
                    name: "echo".to_string(),
                    description: None,
                    input_schema: json!({ "type": "object" }),
                }],
                resources: Err(McpError::UpstreamRpc {
                    code: RPC_ERR_METHOD_NOT_FOUND,
                    message: "resources/list not implemented".to_string(),
                }),
                prompts: Err(McpError::MethodNotFound("prompts/list".to_string())),
                ..Default::default()
            },
        );

        let (supervisor, _events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let config = config_with_servers(vec![(
            "tools-only",
            server_config(LifecycleMode::Shared, 300),
        )]);

        let caps = supervisor
            .list_capabilities(&config, "tools-only", "s1")
            .await
            .unwrap();
        assert_eq!(caps.tools.len(), 1);
        assert_eq!(caps.tools[0].name, "echo");
        assert!(caps.resources.is_empty());
        assert!(caps.prompts.is_empty());
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Ready
        );
    }

    #[tokio::test]
    async fn slow_server_startup_does_not_block_other_servers() {
        let factory = Arc::new(FakeTransportFactory::new());
        factory.set_connect_delay("slow", Duration::from_millis(300));
        factory.set_connect_delay("fast", Duration::ZERO);

        let (supervisor, _events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let supervisor = Arc::new(supervisor);
        let config = Arc::new(config_with_servers(vec![
            ("slow", server_config(LifecycleMode::Shared, 300)),
            ("fast", server_config(LifecycleMode::Shared, 300)),
        ]));

        let sup_slow = Arc::clone(&supervisor);
        let cfg_slow = Arc::clone(&config);
        let slow_task =
            tokio::spawn(async move { sup_slow.ensure_ready(&cfg_slow, "slow", "s1").await });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let fast_started = Instant::now();
        supervisor
            .ensure_ready(&config, "fast", "s1")
            .await
            .unwrap();
        assert!(fast_started.elapsed() < Duration::from_millis(150));

        slow_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn debug_impl_omits_store_contents() {
        let factory = Arc::new(FakeTransportFactory::new());
        let (supervisor, _events_rx, _lc_rx) = make_supervisor(factory);
        let formatted = format!("{supervisor:?}");
        assert!(formatted.contains("UpstreamSupervisor"));
        assert!(!formatted.contains("store"));
    }

    #[tokio::test]
    async fn stop_server_read_resource_get_prompt_and_mid_call_crash_work() {
        let factory = Arc::new(FakeTransportFactory::new());
        factory.push_outcome(
            "svc",
            ConnectOutcome::Ok(Box::new(FakeTransportBehavior {
                call_fail_with: Some("pipe broken".to_string()),
                ..Default::default()
            })),
        );
        factory.push_outcome("svc", ConnectOutcome::Ok(Box::default()));

        let (supervisor, _events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let supervisor = supervisor.with_backoff_override(Duration::from_millis(1));
        let config = config_with_servers(vec![("svc", server_config(LifecycleMode::Shared, 300))]);

        let res = supervisor
            .read_resource(&config, "svc", "s1", "file:///a.txt")
            .await
            .unwrap();
        assert_eq!(res, json!({ "contents": [] }));

        let prompt = supervisor
            .get_prompt(&config, "svc", "s1", "hello", Some(&json!({"x": "1"})))
            .await
            .unwrap();
        assert_eq!(prompt, json!({ "messages": [] }));

        let err = supervisor
            .call_tool(&config, "svc", "s1", "ping_tool", &json!({}))
            .await
            .unwrap_err();
        assert!(matches!(err, McpError::UpstreamUnavailable { .. }));
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Degraded
        );

        let ok = supervisor
            .call_tool(&config, "svc", "s1", "ping_tool", &json!({}))
            .await
            .unwrap();
        assert_eq!(ok["content"][0]["text"], "instance:2");
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Ready
        );

        supervisor.stop_server("svc").await;
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Stopped
        );
        assert!(factory.spawned("svc")[1]
            .shutdown_called
            .load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn evict_records_crash_and_circuit_breaker_before_awaiting_shutdown() {
        let factory = Arc::new(FakeTransportFactory::new());
        let first_shutdown_started = Arc::new(Notify::new());
        let first_shutdown_release = Arc::new(Notify::new());
        factory.push_outcome(
            "svc",
            ConnectOutcome::Ok(Box::new(FakeTransportBehavior {
                call_fail_with: Some("crash 1".to_string()),
                shutdown_started: Some(Arc::clone(&first_shutdown_started)),
                shutdown_release: Some(Arc::clone(&first_shutdown_release)),
                ..Default::default()
            })),
        );
        factory.push_outcome("svc", ConnectOutcome::Err("crash 2".to_string()));
        factory.push_outcome("svc", ConnectOutcome::Err("crash 3".to_string()));
        factory.push_outcome("svc", ConnectOutcome::Err("crash 4".to_string()));

        let fifth_shutdown_started = Arc::new(Notify::new());
        let fifth_shutdown_release = Arc::new(Notify::new());
        factory.push_outcome(
            "svc",
            ConnectOutcome::Ok(Box::new(FakeTransportBehavior {
                call_fail_with: Some("crash 5".to_string()),
                shutdown_started: Some(Arc::clone(&fifth_shutdown_started)),
                shutdown_release: Some(Arc::clone(&fifth_shutdown_release)),
                ..Default::default()
            })),
        );
        factory.push_outcome("svc", ConnectOutcome::Ok(Box::default()));

        let (supervisor, _events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let supervisor = Arc::new(supervisor.with_backoff_override(Duration::from_millis(60)));
        let config = Arc::new(config_with_servers(vec![(
            "svc",
            server_config(LifecycleMode::Shared, 300),
        )]));

        supervisor.ensure_ready(&config, "svc", "s1").await.unwrap();

        let sup_call1 = Arc::clone(&supervisor);
        let cfg_call1 = Arc::clone(&config);
        let call1_task = tokio::spawn(async move {
            sup_call1
                .call_tool(&cfg_call1, "svc", "s1", "ping_tool", &json!({}))
                .await
        });

        first_shutdown_started.notified().await;
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Degraded
        );

        let backoff_check_start = Instant::now();
        let err2 = supervisor
            .ensure_ready(&config, "svc", "s2")
            .await
            .unwrap_err();
        assert!(matches!(err2, McpError::UpstreamUnavailable { .. }));
        assert!(backoff_check_start.elapsed() >= Duration::from_millis(45));

        first_shutdown_release.notify_one();
        assert!(call1_task.await.unwrap().is_err());

        for _ in 0..2 {
            assert!(supervisor.ensure_ready(&config, "svc", "s1").await.is_err());
        }
        assert_eq!(factory.connect_count("svc"), 4);

        supervisor.ensure_ready(&config, "svc", "s1").await.unwrap();
        assert_eq!(factory.connect_count("svc"), 5);

        let sup_call5 = Arc::clone(&supervisor);
        let cfg_call5 = Arc::clone(&config);
        let call5_task = tokio::spawn(async move {
            sup_call5
                .call_tool(&cfg_call5, "svc", "s1", "ping_tool", &json!({}))
                .await
        });

        fifth_shutdown_started.notified().await;
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Failed
        );

        let concurrent_err = supervisor
            .ensure_ready(&config, "svc", "s2")
            .await
            .unwrap_err();
        assert!(matches!(
            concurrent_err,
            McpError::UpstreamUnavailable { .. }
        ));
        assert_eq!(factory.connect_count("svc"), 5);
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Failed
        );

        fifth_shutdown_release.notify_one();
        assert!(call5_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn locked_vault_propagates_without_tripping_circuit_breaker() {
        let factory = Arc::new(FakeTransportFactory::new());
        for _ in 0..6 {
            factory.push_outcome("svc", ConnectOutcome::Locked);
        }
        factory.push_outcome("svc", ConnectOutcome::Ok(Box::default()));

        let (supervisor, _events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let supervisor = supervisor.with_backoff_override(Duration::from_secs(5));
        let config = config_with_servers(vec![("svc", server_config(LifecycleMode::Shared, 300))]);

        for _ in 0..6 {
            let err = supervisor
                .ensure_ready(&config, "svc", "s1")
                .await
                .unwrap_err();
            assert!(
                matches!(err, McpError::Vault(VaultError::Locked)),
                "expected VaultError::Locked (-32003), got {err:?}"
            );
            assert_eq!(err.json_rpc_code(), -32003);
            assert_ne!(
                supervisor.status_snapshots(&config)[0].state,
                ServerRuntimeState::Failed
            );
        }

        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Stopped
        );
        supervisor.ensure_ready(&config, "svc", "s1").await.unwrap();
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Ready
        );
    }

    #[tokio::test]
    async fn stop_server_and_close_session_during_connect_do_not_retain_zombie_instance() {
        // Case 1: stop_server while factory.connect is paused
        let factory = Arc::new(FakeTransportFactory::new());
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        factory.set_connect_gate("svc", Arc::clone(&started), Arc::clone(&release));

        let (supervisor, _events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let supervisor = Arc::new(supervisor);
        let config = Arc::new(config_with_servers(vec![(
            "svc",
            server_config(LifecycleMode::Shared, 300),
        )]));

        let sup_task = Arc::clone(&supervisor);
        let cfg_task = Arc::clone(&config);
        let connect_task =
            tokio::spawn(async move { sup_task.ensure_ready(&cfg_task, "svc", "s1").await });

        started.notified().await;
        supervisor.stop_server("svc").await;
        release.notify_one();

        let err = connect_task.await.unwrap().unwrap_err();
        assert!(matches!(err, McpError::UpstreamUnavailable { .. }));
        assert!(factory.spawned("svc")[0]
            .shutdown_called
            .load(Ordering::SeqCst));
        assert!(lock_unpoisoned(&supervisor.instances).is_empty());
        assert_eq!(
            supervisor.status_snapshots(&config)[0].state,
            ServerRuntimeState::Stopped
        );

        // Case 2: close_session while factory.connect is paused
        let started2 = Arc::new(Notify::new());
        let release2 = Arc::new(Notify::new());
        factory.set_connect_gate("per", Arc::clone(&started2), Arc::clone(&release2));
        let config2 = Arc::new(config_with_servers(vec![(
            "per",
            server_config(LifecycleMode::PerSession, 300),
        )]));

        let sup_task2 = Arc::clone(&supervisor);
        let cfg_task2 = Arc::clone(&config2);
        let connect_task2 =
            tokio::spawn(async move { sup_task2.ensure_ready(&cfg_task2, "per", "sess-z").await });

        started2.notified().await;
        supervisor.close_session("sess-z").await;
        release2.notify_one();

        let err2 = connect_task2.await.unwrap().unwrap_err();
        assert!(matches!(err2, McpError::UpstreamUnavailable { .. }));
        assert!(factory.spawned("per")[0]
            .shutdown_called
            .load(Ordering::SeqCst));
        assert!(lock_unpoisoned(&supervisor.instances).is_empty());
        assert_eq!(
            supervisor.status_snapshots(&config2)[0].state,
            ServerRuntimeState::Stopped
        );
    }

    #[tokio::test]
    async fn retry_delay_remaining_reports_cooldown_and_circuit_open() {
        let factory = Arc::new(FakeTransportFactory::new());
        for _ in 0..CIRCUIT_BREAKER_THRESHOLD {
            factory.push_outcome("svc", ConnectOutcome::Err("boom".to_string()));
        }

        let (supervisor, _events_rx, _lc_rx) = make_supervisor(Arc::clone(&factory));
        let supervisor = supervisor.with_backoff_override(Duration::from_millis(200));
        let config = config_with_servers(vec![("svc", server_config(LifecycleMode::Shared, 300))]);

        assert_eq!(supervisor.retry_delay_remaining("svc"), None);

        // First failure puts server into backoff cooldown
        assert!(supervisor.ensure_ready(&config, "svc", "s1").await.is_err());
        let rem = supervisor.retry_delay_remaining("svc").unwrap();
        assert!(rem > Duration::ZERO && rem <= Duration::from_millis(200));

        // Exhaust circuit breaker threshold -> reports Duration::MAX
        for _ in 1..CIRCUIT_BREAKER_THRESHOLD {
            assert!(supervisor.ensure_ready(&config, "svc", "s1").await.is_err());
        }
        assert_eq!(supervisor.retry_delay_remaining("svc"), Some(Duration::MAX));
    }
}
