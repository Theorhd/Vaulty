use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use vaulty_core::config::{Config, ProfileConfig, ServerConfig};
use vaulty_core::ipc::{DaemonEvent, ServerStatusSnapshot};
use vaulty_vault::resolver::collect_infra_references;
use vaulty_vault::SecretStore;

use crate::protocol::{
    namespaced_name, split_namespaced_name, CallToolParams, JsonRpcNotification, JsonRpcRequest,
    JsonRpcResponse, McpRoot, PromptDefinition, ResourceDefinition, ToolDefinition,
    JSONRPC_VERSION, LIST_SECRETS_TOOL, MCP_PROTOCOL_VERSION,
};
use crate::secret_proxy::{
    ApprovalBroker, AuditSink, SecretProxyMiddleware, ToolCallContext, ZeroizingJson,
};
use crate::supervisor::{ServerCapabilitiesCache, UpstreamSupervisor};
use crate::transport::TransportFactory;
use crate::McpError;

const EVENT_CHANNEL_CAPACITY: usize = 256;
const NOTIFICATION_CHANNEL_CAPACITY: usize = 256;
const LIST_CHANGED_CHANNEL_CAPACITY: usize = 64;

/// Determines which upstream servers and naming conventions are exposed to an MCP client.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ExposureView {
    /// Exposes the `"default"` profile with `<server>__<item>` namespacing.
    DefaultProfile,
    /// Exposes a named profile with `<server>__<item>` namespacing.
    Profile(String),
    /// Exposes a single configured server with bare tool/prompt names under the given profile policy.
    /// When `profile` is `None`, falls back to the `"default"` profile policy without requiring
    /// server membership (used by local single-server bridge sessions). When `profile` is `Some`,
    /// both profile existence and server membership are enforced fail-closed.
    SingleServer {
        server: String,
        profile: Option<String>,
    },
}

/// Notification emitted by [`McpHub`], optionally scoped to a specific client session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetedNotification {
    pub session_id: Option<String>,
    pub notification: JsonRpcNotification,
}

/// Per-client session metadata passed to [`McpHub::handle_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSessionContext {
    pub session_id: String,
    pub client_name: String,
    pub view: ExposureView,
    pub cwd: Option<PathBuf>,
    pub roots: Vec<McpRoot>,
}

type ViewResourceRoutes = HashMap<String, (String, String)>;
type ResourceRouteTable = HashMap<(ExposureView, String), ViewResourceRoutes>;

struct ResolvedView {
    profile_name: String,
    profile: ProfileConfig,
    servers: Vec<String>,
    namespaced: bool,
}

#[derive(Deserialize)]
struct ReadResourceParams {
    uri: String,
}

#[derive(Deserialize)]
struct GetPromptParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

fn read_unpoisoned<T>(lock: &StdRwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

fn write_unpoisoned<T>(lock: &StdRwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

fn clear_resource_routes(routes: &StdRwLock<ResourceRouteTable>, epoch: &AtomicU64) {
    let mut guard = write_unpoisoned(routes);
    guard.clear();
    epoch.fetch_add(1, Ordering::SeqCst);
}

fn dedup_preserve_order(servers: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    servers
        .into_iter()
        .filter(|s| seen.insert(s.clone()))
        .collect()
}

fn server_infra_fields(server: &ServerConfig) -> impl Iterator<Item = &str> {
    server
        .env
        .values()
        .map(String::as_str)
        .chain(server.headers.values().map(String::as_str))
        .chain(server.url.as_deref())
        .chain(server.args.iter().map(String::as_str))
}

fn server_references_infra_key(server: &ServerConfig, key: &str) -> bool {
    server_infra_fields(server)
        .any(|raw| collect_infra_references(raw).is_ok_and(|keys| keys.iter().any(|k| k == key)))
}

fn server_has_infra_refs(server: &ServerConfig) -> bool {
    server_infra_fields(server)
        .any(|raw| collect_infra_references(raw).is_ok_and(|keys| !keys.is_empty()))
}

fn make_notification(method: &str, params: Option<Value>) -> JsonRpcNotification {
    JsonRpcNotification {
        jsonrpc: JSONRPC_VERSION.to_string(),
        method: method.to_string(),
        params,
    }
}

fn emit_list_changed_notifications(
    tx: &broadcast::Sender<JsonRpcNotification>,
    targeted_tx: &broadcast::Sender<TargetedNotification>,
) {
    for method in [
        "notifications/tools/list_changed",
        "notifications/resources/list_changed",
        "notifications/prompts/list_changed",
    ] {
        let notif = make_notification(method, None);
        let _ = tx.send(notif.clone());
        let _ = targeted_tx.send(TargetedNotification {
            session_id: None,
            notification: notif,
        });
    }
}

/// Central MCP multiplexer routing client JSON-RPC requests across supervised upstream servers,
/// enforcing profile policies, blind secret injection, DLP redaction, and hot-reload.
pub struct McpHub {
    config: StdRwLock<Config>,
    supervisor: Arc<UpstreamSupervisor>,
    approvals: Arc<ApprovalBroker>,
    secret_proxy: SecretProxyMiddleware,
    events_tx: broadcast::Sender<DaemonEvent>,
    notifications_tx: broadcast::Sender<JsonRpcNotification>,
    targeted_notifications_tx: broadcast::Sender<TargetedNotification>,
    resource_routes: Arc<StdRwLock<ResourceRouteTable>>,
    route_epoch: Arc<AtomicU64>,
    cancel_token: CancellationToken,
}

impl fmt::Debug for McpHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let server_count = read_unpoisoned(&self.config).servers.len();
        f.debug_struct("McpHub")
            .field("server_count", &server_count)
            .field("supervisor", &self.supervisor)
            .field("approvals", &self.approvals)
            .field("secret_proxy", &self.secret_proxy)
            .finish_non_exhaustive()
    }
}

impl Drop for McpHub {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

impl McpHub {
    /// Creates a new [`McpHub`] and spawns its background `list_changed` relay task.
    #[must_use]
    pub fn new(
        config: Config,
        store: Arc<dyn SecretStore>,
        audit: Arc<dyn AuditSink>,
        factory: Arc<dyn TransportFactory>,
    ) -> Self {
        Self::build(config, store, audit, factory, None, None, None)
    }

    fn build(
        config: Config,
        store: Arc<dyn SecretStore>,
        audit: Arc<dyn AuditSink>,
        factory: Arc<dyn TransportFactory>,
        timeout_override: Option<Duration>,
        keepalive_interval: Option<Duration>,
        backoff_override: Option<Duration>,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let (notifications_tx, _) = broadcast::channel(NOTIFICATION_CHANNEL_CAPACITY);
        let (targeted_notifications_tx, _) = broadcast::channel(NOTIFICATION_CHANNEL_CAPACITY);
        let (list_changed_tx, mut list_changed_rx) =
            broadcast::channel(LIST_CHANGED_CHANNEL_CAPACITY);

        let approvals = Arc::new(ApprovalBroker::new().with_event_sender(events_tx.clone()));
        let mut secret_proxy =
            SecretProxyMiddleware::new(Arc::clone(&store), Arc::clone(&approvals), audit);
        if let Some(timeout) = timeout_override {
            secret_proxy = secret_proxy.with_timeout_override(timeout);
        }
        if let Some(interval) = keepalive_interval {
            secret_proxy = secret_proxy.with_keepalive_interval(interval);
        }
        let mut supervisor = UpstreamSupervisor::new(
            Arc::clone(&store),
            factory,
            events_tx.clone(),
            list_changed_tx,
        );
        if let Some(backoff) = backoff_override {
            supervisor = supervisor.with_backoff_override(backoff);
        }
        let supervisor = Arc::new(supervisor);
        let resource_routes = Arc::new(StdRwLock::new(HashMap::new()));
        let route_epoch = Arc::new(AtomicU64::new(0));
        let cancel_token = CancellationToken::new();

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let cancel = cancel_token.clone();
            let sup = Arc::clone(&supervisor);
            let notif_tx = notifications_tx.clone();
            let targeted_tx = targeted_notifications_tx.clone();
            let routes = Arc::clone(&resource_routes);
            let epoch = Arc::clone(&route_epoch);
            handle.spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = list_changed_rx.recv() => {
                            match res {
                                Ok(server_id) => {
                                    sup.invalidate_cache(&server_id);
                                    clear_resource_routes(&routes, &epoch);
                                    emit_list_changed_notifications(&notif_tx, &targeted_tx);
                                }
                                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                    tracing::warn!(skipped, "list_changed listener lagged");
                                    sup.invalidate_all_caches();
                                    clear_resource_routes(&routes, &epoch);
                                    emit_list_changed_notifications(&notif_tx, &targeted_tx);
                                }
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            });
        }

        Self {
            config: StdRwLock::new(config),
            supervisor,
            approvals,
            secret_proxy,
            events_tx,
            notifications_tx,
            targeted_notifications_tx,
            resource_routes,
            route_epoch,
            cancel_token,
        }
    }

    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<DaemonEvent> {
        self.events_tx.subscribe()
    }

    /// Subscribes to broadcast `list_changed` notifications only (never receives session-scoped
    /// `notifications/progress` messages).
    #[must_use]
    pub fn subscribe_notifications(&self) -> broadcast::Receiver<JsonRpcNotification> {
        self.notifications_tx.subscribe()
    }

    /// Subscribes to targeted notifications carrying an optional destination `session_id`.
    #[must_use]
    pub fn subscribe_targeted_notifications(&self) -> broadcast::Receiver<TargetedNotification> {
        self.targeted_notifications_tx.subscribe()
    }

    #[must_use]
    pub fn approval_broker(&self) -> Arc<ApprovalBroker> {
        Arc::clone(&self.approvals)
    }

    /// Handles a single MCP JSON-RPC request for the given client session.
    pub async fn handle_request(
        &self,
        ctx: &ClientSessionContext,
        request: JsonRpcRequest,
    ) -> JsonRpcResponse {
        let id = request.id;
        match self.dispatch(ctx, &request.method, request.params).await {
            Ok(result) => JsonRpcResponse::ok(id, result),
            Err(err) => JsonRpcResponse::err(Some(id), err.to_json_rpc_error()),
        }
    }

    /// Atomically replaces the active configuration, stops removed/disabled servers,
    /// restarts modified enabled servers (resetting any tripped circuit breaker),
    /// clears cached resource routes, and emits `list_changed` notifications.
    pub async fn reload_config(&self, new_config: Config) {
        let old_config = {
            let mut guard = write_unpoisoned(&self.config);
            std::mem::replace(&mut *guard, new_config.clone())
        };

        for (server_id, old_srv) in &old_config.servers {
            match new_config.servers.get(server_id) {
                None => self.supervisor.stop_server(server_id).await,
                Some(new_srv) if !new_srv.enabled => {
                    self.supervisor.stop_server(server_id).await;
                }
                Some(new_srv) if new_srv != old_srv => {
                    self.supervisor.restart_server(server_id).await;
                }
                Some(_) => {}
            }
        }

        clear_resource_routes(&self.resource_routes, &self.route_epoch);
        emit_list_changed_notifications(&self.notifications_tx, &self.targeted_notifications_tx);
    }

    /// Enables or disables a configured server and notifies connected clients.
    pub async fn toggle_server(&self, server_id: &str, enabled: bool) -> Result<(), McpError> {
        {
            let mut guard = write_unpoisoned(&self.config);
            let server = guard
                .servers
                .get_mut(server_id)
                .ok_or_else(|| McpError::InvalidParams(format!("unknown server '{server_id}'")))?;
            server.enabled = enabled;
        }

        if !enabled {
            self.supervisor.stop_server(server_id).await;
        }

        clear_resource_routes(&self.resource_routes, &self.route_epoch);
        emit_list_changed_notifications(&self.notifications_tx, &self.targeted_notifications_tx);
        Ok(())
    }

    /// Restarts a configured server, clearing its circuit-breaker state and refreshing routes.
    pub async fn restart_server(&self, server_id: &str) -> Result<(), McpError> {
        {
            let guard = read_unpoisoned(&self.config);
            if !guard.servers.contains_key(server_id) {
                return Err(McpError::InvalidParams(format!(
                    "unknown server '{server_id}'"
                )));
            }
        }

        self.supervisor.restart_server(server_id).await;
        clear_resource_routes(&self.resource_routes, &self.route_epoch);
        emit_list_changed_notifications(&self.notifications_tx, &self.targeted_notifications_tx);
        Ok(())
    }

    /// Closes all per-session upstream instances, clears session-scoped approval grants,
    /// and prunes per-session resource route cache entries.
    pub async fn close_session(&self, session_id: &str) {
        self.supervisor.close_session(session_id).await;
        self.secret_proxy.clear_session(session_id);
        let mut routes = write_unpoisoned(&self.resource_routes);
        routes.retain(|(_, sid), _| sid != session_id);
        self.route_epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Sweeps idle upstream server instances according to each server's `idle_timeout_secs`.
    pub async fn sweep_idle(&self) {
        let cfg = read_unpoisoned(&self.config).clone();
        self.supervisor.sweep_idle(&cfg).await;
    }

    /// Invalidates cached server capabilities and resource routes across all active upstreams.
    pub fn invalidate_all_caches(&self) {
        self.supervisor.invalidate_all_caches();
        clear_resource_routes(&self.resource_routes, &self.route_epoch);
    }

    /// Restarts enabled upstream servers whose `env`, `headers`, `url`, or `args`
    /// reference `secret://infra/<key>`. Idle/stopped servers are a clean no-op.
    pub async fn restart_servers_referencing_infra_key(&self, key: &str) -> Vec<String> {
        let server_ids: Vec<String> = {
            let cfg = read_unpoisoned(&self.config);
            cfg.servers
                .iter()
                .filter(|(_, srv)| srv.enabled && server_references_infra_key(srv, key))
                .map(|(id, _)| id.clone())
                .collect()
        };
        if server_ids.is_empty() {
            return Vec::new();
        }
        for server_id in &server_ids {
            self.supervisor.restart_server(server_id).await;
        }
        clear_resource_routes(&self.resource_routes, &self.route_epoch);
        emit_list_changed_notifications(&self.notifications_tx, &self.targeted_notifications_tx);
        server_ids
    }

    /// Stops active upstream transports whose `env`, `headers`, `url`, or `args`
    /// reference any `secret://infra/<key>` secret (called when locking the vault).
    pub async fn stop_servers_with_infra_secrets(&self) -> Vec<String> {
        let server_ids: Vec<String> = {
            let cfg = read_unpoisoned(&self.config);
            cfg.servers
                .iter()
                .filter(|(_, srv)| server_has_infra_refs(srv))
                .map(|(id, _)| id.clone())
                .collect()
        };
        if server_ids.is_empty() {
            return Vec::new();
        }
        for server_id in &server_ids {
            self.supervisor.stop_server(server_id).await;
        }
        clear_resource_routes(&self.resource_routes, &self.route_epoch);
        emit_list_changed_notifications(&self.notifications_tx, &self.targeted_notifications_tx);
        server_ids
    }

    /// Returns a status snapshot for every configured upstream server.
    #[must_use]
    pub fn server_statuses(&self) -> Vec<ServerStatusSnapshot> {
        let cfg = read_unpoisoned(&self.config).clone();
        self.supervisor.status_snapshots(&cfg)
    }

    /// Returns the deduplicated list of enabled server names exposed by `profile`.
    #[must_use]
    pub fn profile_servers(&self, profile: &str) -> Vec<String> {
        let cfg = read_unpoisoned(&self.config);
        let Some(prof) = cfg.profiles.get(profile) else {
            return Vec::new();
        };
        dedup_preserve_order(prof.servers.clone())
            .into_iter()
            .filter(|id| cfg.servers.get(id).is_some_and(|srv| srv.enabled))
            .collect()
    }

    /// Returns whether `profile` exists in the current configuration.
    #[must_use]
    pub fn has_profile(&self, profile: &str) -> bool {
        read_unpoisoned(&self.config).profiles.contains_key(profile)
    }

    /// Returns whether `profile` enables blind injection of user-namespace secrets.
    #[must_use]
    pub fn profile_expose_user_secrets(&self, profile: &str) -> bool {
        let cfg = read_unpoisoned(&self.config);
        cfg.profiles
            .get(profile)
            .is_some_and(|prof| prof.expose_user_secrets)
    }

    async fn dispatch(
        &self,
        ctx: &ClientSessionContext,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, McpError> {
        match method {
            "initialize" => Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "serverInfo": {
                    "name": "vaulty",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "capabilities": {
                    "tools": { "listChanged": true },
                    "resources": { "listChanged": true },
                    "prompts": { "listChanged": true }
                }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => self.handle_tools_list(ctx).await,
            "tools/call" => self.handle_tools_call(ctx, params).await,
            "resources/list" => self.handle_resources_list(ctx).await,
            "resources/read" => self.handle_resources_read(ctx, params).await,
            "prompts/list" => self.handle_prompts_list(ctx).await,
            "prompts/get" => self.handle_prompts_get(ctx, params).await,
            other => Err(McpError::MethodNotFound(other.to_string())),
        }
    }

    fn resolve_view(&self, cfg: &Config, view: &ExposureView) -> Result<ResolvedView, McpError> {
        match view {
            ExposureView::DefaultProfile => {
                let profile = cfg
                    .profiles
                    .get("default")
                    .ok_or_else(|| McpError::InvalidParams("unknown profile 'default'".into()))?
                    .clone();
                let servers = dedup_preserve_order(profile.servers.clone());
                Ok(ResolvedView {
                    profile_name: "default".to_string(),
                    profile,
                    servers,
                    namespaced: true,
                })
            }
            ExposureView::Profile(name) => {
                let profile = cfg
                    .profiles
                    .get(name)
                    .ok_or_else(|| McpError::InvalidParams(format!("unknown profile '{name}'")))?
                    .clone();
                let servers = dedup_preserve_order(profile.servers.clone());
                Ok(ResolvedView {
                    profile_name: name.clone(),
                    profile,
                    servers,
                    namespaced: true,
                })
            }
            ExposureView::SingleServer { server, profile } => {
                if !cfg.servers.contains_key(server) {
                    return Err(McpError::InvalidParams(format!(
                        "unknown server '{server}'"
                    )));
                }
                match profile {
                    Some(profile_name) => {
                        let profile_cfg = cfg
                            .profiles
                            .get(profile_name)
                            .ok_or_else(|| {
                                McpError::InvalidParams(format!("unknown profile '{profile_name}'"))
                            })?
                            .clone();
                        if !profile_cfg.servers.iter().any(|s| s == server) {
                            return Err(McpError::PolicyDenied(format!(
                                "server '{server}' is not exposed in profile '{profile_name}'"
                            )));
                        }
                        Ok(ResolvedView {
                            profile_name: profile_name.clone(),
                            profile: profile_cfg,
                            servers: vec![server.clone()],
                            namespaced: false,
                        })
                    }
                    None => {
                        let profile_cfg = cfg.profiles.get("default").cloned().unwrap_or_default();
                        Ok(ResolvedView {
                            profile_name: "default".to_string(),
                            profile: profile_cfg,
                            servers: vec![server.clone()],
                            namespaced: false,
                        })
                    }
                }
            }
        }
    }

    async fn fetch_capabilities_for_view(
        &self,
        cfg: &Config,
        view: &ResolvedView,
        ctx: &ClientSessionContext,
    ) -> Vec<(String, ServerCapabilitiesCache)> {
        let mut set: JoinSet<(usize, String, Result<ServerCapabilitiesCache, McpError>)> =
            JoinSet::new();

        for (idx, server_id) in view.servers.iter().enumerate() {
            let Some(server_cfg) = cfg.servers.get(server_id) else {
                continue;
            };
            if !server_cfg.enabled {
                continue;
            }
            let sup = Arc::clone(&self.supervisor);
            let cfg_clone = cfg.clone();
            let srv = server_id.clone();
            let sid = ctx.session_id.clone();
            let cwd = ctx.cwd.clone();
            let roots = ctx.roots.clone();
            set.spawn(async move {
                let res = sup
                    .list_capabilities_fast_fail(&cfg_clone, &srv, &sid, cwd.as_deref(), &roots)
                    .await;
                (idx, srv, res)
            });
        }

        let mut ordered: BTreeMap<usize, (String, ServerCapabilitiesCache)> = BTreeMap::new();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((idx, server_id, Ok(caps))) => {
                    ordered.insert(idx, (server_id, caps));
                }
                Ok((_, server_id, Err(err))) => {
                    tracing::warn!(
                        server = %server_id,
                        error = %err,
                        "skipping failing upstream server during capability aggregation"
                    );
                }
                Err(err) => {
                    tracing::warn!(error = %err, "capability listing task panicked or cancelled");
                }
            }
        }

        ordered.into_values().collect()
    }

    async fn handle_tools_list(&self, ctx: &ClientSessionContext) -> Result<Value, McpError> {
        let cfg = read_unpoisoned(&self.config).clone();
        let view = self.resolve_view(&cfg, &ctx.view)?;
        let caps_by_server = self.fetch_capabilities_for_view(&cfg, &view, ctx).await;

        let mut tools: Vec<ToolDefinition> = Vec::new();
        for (server_id, caps) in caps_by_server {
            let filter = view.profile.tools.get(&server_id);
            for mut tool in caps.tools {
                if filter.is_some_and(|f| !f.is_allowed(&tool.name)) {
                    continue;
                }
                if view.namespaced {
                    tool.name = namespaced_name(&server_id, &tool.name);
                }
                tools.push(tool);
            }
        }

        if view.profile.expose_user_secrets {
            tools.push(ToolDefinition {
                name: LIST_SECRETS_TOOL.to_string(),
                description: Some(
                    "List available Vaulty secret metadata and {{vault:<KEY>}} placeholders without exposing secret values."
                        .to_string(),
                ),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "tag": {
                            "type": "string",
                            "description": "Optional tag filter"
                        }
                    },
                    "additionalProperties": false
                }),
            });
        }

        Ok(json!({ "tools": tools }))
    }

    async fn handle_tools_call(
        &self,
        ctx: &ClientSessionContext,
        params: Option<Value>,
    ) -> Result<Value, McpError> {
        let params_val =
            params.ok_or_else(|| McpError::InvalidParams("missing tools/call params".into()))?;
        let progress_token = params_val
            .get("_meta")
            .and_then(|meta| meta.get("progressToken"))
            .filter(|token| !token.is_null())
            .cloned();
        let call_params: CallToolParams = serde_json::from_value(params_val)
            .map_err(|e| McpError::InvalidParams(format!("invalid tools/call params: {e}")))?;

        let cfg = read_unpoisoned(&self.config).clone();
        let view = self.resolve_view(&cfg, &ctx.view)?;

        if call_params.name == LIST_SECRETS_TOOL {
            return Self::handle_virtual_list_secrets(
                &cfg,
                &view.profile,
                &view.servers,
                call_params.arguments.as_ref(),
            );
        }

        let (server_id, upstream_tool) = if view.namespaced {
            let (srv, tool) = split_namespaced_name(&call_params.name).ok_or_else(|| {
                McpError::InvalidParams(format!(
                    "tool '{}' must use '<server>__<tool>' format",
                    call_params.name
                ))
            })?;
            if !view.servers.iter().any(|s| s == srv) {
                return Err(McpError::PolicyDenied(format!(
                    "server '{srv}' is not exposed in profile '{}'",
                    view.profile_name
                )));
            }
            (srv.to_string(), tool.to_string())
        } else {
            (view.servers[0].clone(), call_params.name)
        };

        let server_cfg =
            cfg.servers
                .get(&server_id)
                .ok_or_else(|| McpError::UpstreamUnavailable {
                    server: server_id.clone(),
                    message: "server is not configured".to_string(),
                })?;
        if !server_cfg.enabled {
            return Err(McpError::UpstreamUnavailable {
                server: server_id.clone(),
                message: "server is disabled".to_string(),
            });
        }

        // Double ToolFilter enforcement on execution path.
        if view
            .profile
            .tools
            .get(&server_id)
            .is_some_and(|filter| !filter.is_allowed(&upstream_tool))
        {
            return Err(McpError::PolicyDenied(format!(
                "tool '{server_id}:{upstream_tool}' is denied by profile policy"
            )));
        }

        let arguments = call_params.arguments.unwrap_or_else(|| json!({}));
        let tool_ctx = ToolCallContext {
            session_id: ctx.session_id.clone(),
            client_name: ctx.client_name.clone(),
            profile_name: view.profile_name,
            server_id: server_id.clone(),
            upstream_tool: upstream_tool.clone(),
        };

        let tick_counter = AtomicU64::new(0);
        let targeted_tx = self.targeted_notifications_tx.clone();
        let target_session_id = ctx.session_id.clone();
        let on_wait_tick = || {
            let notif_tx = targeted_tx.clone();
            let session_id = target_session_id.clone();
            let token = progress_token.clone();
            let tick = tick_counter.fetch_add(1, Ordering::Relaxed) + 1;
            async move {
                if let Some(progress_token) = token {
                    let notif = make_notification(
                        "notifications/progress",
                        Some(json!({
                            "progressToken": progress_token,
                            "progress": tick,
                            "message": "Waiting for Vaulty user approval"
                        })),
                    );
                    let _ = notif_tx.send(TargetedNotification {
                        session_id: Some(session_id),
                        notification: notif,
                    });
                }
            }
        };

        let cfg_for_invoke = &cfg;
        let supervisor = &self.supervisor;
        let session_id = &ctx.session_id;
        let cwd = ctx.cwd.as_deref();
        let roots = &ctx.roots;
        let server_id_for_recheck = server_id.clone();
        let upstream_tool_for_recheck = upstream_tool.clone();
        self.secret_proxy
            .execute_with_blind_injection_live(
                &tool_ctx,
                &cfg,
                &view.profile,
                &arguments,
                || {
                    let live_cfg = read_unpoisoned(&self.config).clone();
                    let live_view = self.resolve_view(&live_cfg, &ctx.view)?;
                    if !live_view.servers.iter().any(|s| s == &server_id_for_recheck) {
                        return Err(McpError::PolicyDenied(format!(
                            "server '{server_id_for_recheck}' is not exposed in profile '{}'",
                            live_view.profile_name
                        )));
                    }
                    if !live_cfg
                        .servers
                        .get(&server_id_for_recheck)
                        .is_some_and(|s| s.enabled)
                    {
                        return Err(McpError::PolicyDenied(format!(
                            "server '{server_id_for_recheck}' is disabled"
                        )));
                    }
                    if live_view
                        .profile
                        .tools
                        .get(&server_id_for_recheck)
                        .is_some_and(|filter| !filter.is_allowed(&upstream_tool_for_recheck))
                    {
                        return Err(McpError::PolicyDenied(format!(
                            "tool '{server_id_for_recheck}:{upstream_tool_for_recheck}' is denied by profile policy"
                        )));
                    }
                    Ok(Some((live_cfg, live_view.profile)))
                },
                on_wait_tick,
                |live_cfg: Option<Config>, injected: ZeroizingJson| async move {
                    let effective_cfg = live_cfg.as_ref().unwrap_or(cfg_for_invoke);
                    supervisor
                        .call_tool_with_context(
                            effective_cfg,
                            &server_id,
                            session_id,
                            &upstream_tool,
                            injected.as_value(),
                            cwd,
                            roots,
                        )
                        .await
                },
            )
            .await
    }

    fn handle_virtual_list_secrets(
        cfg: &Config,
        profile: &ProfileConfig,
        exposed_servers: &[String],
        arguments: Option<&Value>,
    ) -> Result<Value, McpError> {
        if !profile.expose_user_secrets {
            return Err(McpError::PolicyDenied(
                "user secrets are not exposed in this profile".into(),
            ));
        }

        let tag_filter: Option<&str> = match arguments {
            None | Some(Value::Null) => None,
            Some(Value::Object(map)) => match map.get("tag") {
                None | Some(Value::Null) => None,
                Some(Value::String(tag)) => Some(tag.as_str()),
                Some(_) => {
                    return Err(McpError::InvalidParams(
                        "vaulty__list_secrets 'tag' argument must be a string".into(),
                    ))
                }
            },
            Some(_) => {
                return Err(McpError::InvalidParams(
                    "vaulty__list_secrets arguments must be an object".into(),
                ))
            }
        };

        let entries: Vec<Value> = cfg
            .user_secrets
            .iter()
            .filter(|(_, policy)| {
                let server_visible = policy.allowed_tools.iter().any(|rule| {
                    let Some((srv_pat, _)) = rule.split_once(':') else {
                        return false;
                    };
                    exposed_servers
                        .iter()
                        .any(|srv| vaulty_core::policy::glob_match(srv_pat, srv))
                });
                server_visible && tag_filter.is_none_or(|tag| policy.tags.iter().any(|t| t == tag))
            })
            .map(|(key, policy)| {
                json!({
                    "key": key,
                    "description": policy.description,
                    "tags": policy.tags,
                    "allowed_tools": policy.allowed_tools,
                    "approval": policy.approval,
                    "block_images": policy.block_images,
                    "placeholder": format!("{{{{vault:{key}}}}}"),
                })
            })
            .collect();

        let rendered = serde_json::to_string_pretty(&entries).map_err(|e| {
            McpError::Protocol(format!(
                "failed to serialize vaulty__list_secrets output: {e}"
            ))
        })?;

        Ok(json!({
            "content": [
                {
                    "type": "text",
                    "text": rendered
                }
            ],
            "isError": false
        }))
    }

    async fn list_resources_for_view(
        &self,
        cfg: &Config,
        view: &ResolvedView,
        ctx: &ClientSessionContext,
    ) -> (Vec<ResourceDefinition>, ViewResourceRoutes) {
        let epoch = self.route_epoch.load(Ordering::SeqCst);
        let caps_by_server = self.fetch_capabilities_for_view(cfg, view, ctx).await;

        let mut collected: Vec<(String, ResourceDefinition)> = Vec::new();
        let mut uri_servers: HashMap<String, HashSet<String>> = HashMap::new();
        for (server_id, caps) in caps_by_server {
            for res in caps.resources {
                uri_servers
                    .entry(res.uri.clone())
                    .or_default()
                    .insert(server_id.clone());
                collected.push((server_id.clone(), res));
            }
        }

        let mut exposed = Vec::with_capacity(collected.len());
        let mut routing: ViewResourceRoutes = HashMap::with_capacity(collected.len());
        for (server_id, mut res) in collected {
            let upstream_uri = res.uri.clone();
            let collides = uri_servers
                .get(&upstream_uri)
                .is_some_and(|servers| servers.len() > 1);
            let exposed_uri = if collides {
                format!("vaulty://{server_id}/{upstream_uri}")
            } else {
                upstream_uri.clone()
            };
            routing.insert(exposed_uri.clone(), (server_id, upstream_uri));
            res.uri = exposed_uri;
            exposed.push(res);
        }

        {
            let mut routes = write_unpoisoned(&self.resource_routes);
            if self.route_epoch.load(Ordering::SeqCst) == epoch {
                routes.insert((ctx.view.clone(), ctx.session_id.clone()), routing.clone());
            }
        }
        (exposed, routing)
    }

    async fn handle_resources_list(&self, ctx: &ClientSessionContext) -> Result<Value, McpError> {
        let cfg = read_unpoisoned(&self.config).clone();
        let view = self.resolve_view(&cfg, &ctx.view)?;
        let (resources, _) = self.list_resources_for_view(&cfg, &view, ctx).await;
        Ok(json!({ "resources": resources }))
    }

    async fn handle_resources_read(
        &self,
        ctx: &ClientSessionContext,
        params: Option<Value>,
    ) -> Result<Value, McpError> {
        let params_val = params
            .ok_or_else(|| McpError::InvalidParams("missing resources/read params".into()))?;
        let read_params: ReadResourceParams = serde_json::from_value(params_val)
            .map_err(|e| McpError::InvalidParams(format!("invalid resources/read params: {e}")))?;
        if read_params.uri.trim().is_empty() {
            return Err(McpError::InvalidParams(
                "resources/read 'uri' must be non-empty".into(),
            ));
        }

        let cfg = read_unpoisoned(&self.config).clone();
        let view = self.resolve_view(&cfg, &ctx.view)?;
        let route_key = (ctx.view.clone(), ctx.session_id.clone());

        let cached_route = read_unpoisoned(&self.resource_routes)
            .get(&route_key)
            .and_then(|map| map.get(&read_params.uri).cloned());

        let (server_id, upstream_uri) = match cached_route {
            Some(route) => route,
            None => {
                let (_, fresh_routes) = self.list_resources_for_view(&cfg, &view, ctx).await;
                fresh_routes.get(&read_params.uri).cloned().ok_or_else(|| {
                    McpError::InvalidParams(format!("unknown resource URI '{}'", read_params.uri))
                })?
            }
        };

        if !view.servers.iter().any(|s| s == &server_id) {
            return Err(McpError::PolicyDenied(format!(
                "server '{server_id}' is not exposed in profile '{}'",
                view.profile_name
            )));
        }

        let server_cfg =
            cfg.servers
                .get(&server_id)
                .ok_or_else(|| McpError::UpstreamUnavailable {
                    server: server_id.clone(),
                    message: "server is not configured".to_string(),
                })?;
        if !server_cfg.enabled {
            return Err(McpError::UpstreamUnavailable {
                server: server_id.clone(),
                message: "server is disabled".to_string(),
            });
        }

        self.supervisor
            .read_resource_with_context(
                &cfg,
                &server_id,
                &ctx.session_id,
                &upstream_uri,
                ctx.cwd.as_deref(),
                &ctx.roots,
            )
            .await
    }

    async fn handle_prompts_list(&self, ctx: &ClientSessionContext) -> Result<Value, McpError> {
        let cfg = read_unpoisoned(&self.config).clone();
        let view = self.resolve_view(&cfg, &ctx.view)?;
        let caps_by_server = self.fetch_capabilities_for_view(&cfg, &view, ctx).await;

        let mut prompts: Vec<PromptDefinition> = Vec::new();
        for (server_id, caps) in caps_by_server {
            for mut prompt in caps.prompts {
                if view.namespaced {
                    prompt.name = namespaced_name(&server_id, &prompt.name);
                }
                prompts.push(prompt);
            }
        }

        Ok(json!({ "prompts": prompts }))
    }

    async fn handle_prompts_get(
        &self,
        ctx: &ClientSessionContext,
        params: Option<Value>,
    ) -> Result<Value, McpError> {
        let params_val =
            params.ok_or_else(|| McpError::InvalidParams("missing prompts/get params".into()))?;
        let prompt_params: GetPromptParams = serde_json::from_value(params_val)
            .map_err(|e| McpError::InvalidParams(format!("invalid prompts/get params: {e}")))?;
        if prompt_params.name.trim().is_empty() {
            return Err(McpError::InvalidParams(
                "prompts/get 'name' must be non-empty".into(),
            ));
        }

        let cfg = read_unpoisoned(&self.config).clone();
        let view = self.resolve_view(&cfg, &ctx.view)?;

        let (server_id, upstream_prompt) = if view.namespaced {
            let (srv, prompt) = split_namespaced_name(&prompt_params.name).ok_or_else(|| {
                McpError::InvalidParams(format!(
                    "prompt '{}' must use '<server>__<prompt>' format",
                    prompt_params.name
                ))
            })?;
            if !view.servers.iter().any(|s| s == srv) {
                return Err(McpError::PolicyDenied(format!(
                    "server '{srv}' is not exposed in profile '{}'",
                    view.profile_name
                )));
            }
            (srv.to_string(), prompt.to_string())
        } else {
            (view.servers[0].clone(), prompt_params.name)
        };

        let server_cfg =
            cfg.servers
                .get(&server_id)
                .ok_or_else(|| McpError::UpstreamUnavailable {
                    server: server_id.clone(),
                    message: "server is not configured".to_string(),
                })?;
        if !server_cfg.enabled {
            return Err(McpError::UpstreamUnavailable {
                server: server_id.clone(),
                message: "server is disabled".to_string(),
            });
        }

        self.supervisor
            .get_prompt_with_context(
                &cfg,
                &server_id,
                &ctx.session_id,
                &upstream_prompt,
                prompt_params.arguments.as_ref(),
                ctx.cwd.as_deref(),
                &ctx.roots,
            )
            .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::Mutex as StdMutex;

    use async_trait::async_trait;
    use vaulty_core::config::{
        ApprovalMode, LifecycleMode, ServerConfig, TransportKind, UserSecretPolicy,
    };
    use vaulty_core::ipc::{ApprovalDecision, ServerRuntimeState};
    use vaulty_vault::{InMemorySecretStore, SecretNamespace};
    use zeroize::Zeroizing;

    use super::*;
    use crate::protocol::JsonRpcId;
    use crate::secret_proxy::InMemoryAuditSink;
    use crate::transport::UpstreamTransport;
    use crate::{
        RPC_ERR_INVALID_PARAMS, RPC_ERR_METHOD_NOT_FOUND, RPC_ERR_POLICY_DENIED,
        RPC_ERR_UPSTREAM_UNAVAILABLE,
    };

    #[derive(Debug, Clone)]
    struct StubServerBehavior {
        tools: Vec<ToolDefinition>,
        prompts: Vec<PromptDefinition>,
        resources: Vec<(ResourceDefinition, String)>,
        fail_connect: bool,
    }

    impl Default for StubServerBehavior {
        fn default() -> Self {
            Self {
                tools: vec![ToolDefinition {
                    name: "echo".to_string(),
                    description: None,
                    input_schema: json!({ "type": "object" }),
                }],
                prompts: vec![PromptDefinition {
                    name: "summarize".to_string(),
                    description: Some("Summarize".to_string()),
                    arguments: vec![],
                }],
                resources: vec![],
                fail_connect: false,
            }
        }
    }

    #[derive(Debug)]
    struct StubTransport {
        server_id: String,
        alive: AtomicBool,
        behaviors: Arc<StdMutex<HashMap<String, StubServerBehavior>>>,
    }

    impl StubTransport {
        fn new(
            server_id: String,
            behaviors: Arc<StdMutex<HashMap<String, StubServerBehavior>>>,
        ) -> Self {
            Self {
                server_id,
                alive: AtomicBool::new(true),
                behaviors,
            }
        }

        fn behavior(&self) -> StubServerBehavior {
            self.behaviors
                .lock()
                .unwrap()
                .get(&self.server_id)
                .cloned()
                .unwrap_or_default()
        }
    }

    #[async_trait]
    impl UpstreamTransport for StubTransport {
        async fn request(&self, method: &str, params: Option<&Value>) -> Result<Value, McpError> {
            let behavior = self.behavior();
            match method {
                "initialize" => Ok(json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": { "name": "stub", "version": "1.0" },
                    "capabilities": {}
                })),
                "tools/list" => Ok(json!({ "tools": behavior.tools })),
                "resources/list" => {
                    let defs: Vec<ResourceDefinition> = behavior
                        .resources
                        .iter()
                        .map(|(def, _)| def.clone())
                        .collect();
                    Ok(json!({ "resources": defs }))
                }
                "resources/read" => {
                    let uri = params
                        .and_then(|p| p.get("uri"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let content = behavior
                        .resources
                        .iter()
                        .find(|(def, _)| def.uri == uri)
                        .map(|(_, text)| text.clone())
                        .unwrap_or_default();
                    Ok(json!({
                        "contents": [{ "uri": uri, "mimeType": "text/plain", "text": content }]
                    }))
                }
                "prompts/list" => Ok(json!({ "prompts": behavior.prompts })),
                "prompts/get" => Ok(json!({
                    "description": "ok",
                    "messages": [{ "role": "user", "content": { "type": "text", "text": params.and_then(|p| p.get("name")).and_then(Value::as_str).unwrap_or("") } }]
                })),
                "tools/call" => Ok(json!({
                    "content": [{ "type": "text", "text": "ok" }],
                    "isError": false
                })),
                other => Err(McpError::MethodNotFound(other.to_string())),
            }
        }

        async fn notify(&self, _method: &str, _params: Option<&Value>) -> Result<(), McpError> {
            Ok(())
        }

        async fn shutdown(&self) {
            self.alive.store(false, Ordering::SeqCst);
        }

        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }
    }

    #[derive(Debug)]
    struct StubFactory {
        behaviors: Arc<StdMutex<HashMap<String, StubServerBehavior>>>,
        connect_counts: StdMutex<HashMap<String, usize>>,
        recorded_cwds: StdMutex<Vec<(String, Option<PathBuf>)>>,
        list_changed_tx: StdMutex<Option<broadcast::Sender<String>>>,
        total_connects: AtomicUsize,
    }

    impl StubFactory {
        fn new() -> Self {
            Self {
                behaviors: Arc::new(StdMutex::new(HashMap::new())),
                connect_counts: StdMutex::new(HashMap::new()),
                recorded_cwds: StdMutex::new(Vec::new()),
                list_changed_tx: StdMutex::new(None),
                total_connects: AtomicUsize::new(0),
            }
        }

        fn recorded_cwds(&self) -> Vec<(String, Option<PathBuf>)> {
            self.recorded_cwds.lock().unwrap().clone()
        }

        fn set_behavior(&self, server_id: &str, behavior: StubServerBehavior) {
            self.behaviors
                .lock()
                .unwrap()
                .insert(server_id.to_string(), behavior);
        }

        fn connect_count(&self, server_id: &str) -> usize {
            self.connect_counts
                .lock()
                .unwrap()
                .get(server_id)
                .copied()
                .unwrap_or(0)
        }

        fn emit_list_changed(&self, server_id: &str) {
            if let Some(tx) = self.list_changed_tx.lock().unwrap().as_ref() {
                let _ = tx.send(server_id.to_string());
            }
        }

        fn burst_list_changed(&self, server_id: &str, count: usize) {
            if let Some(tx) = self.list_changed_tx.lock().unwrap().as_ref() {
                for _ in 0..count {
                    let _ = tx.send(server_id.to_string());
                }
            }
        }
    }

    #[async_trait]
    impl TransportFactory for StubFactory {
        async fn connect(
            &self,
            server_id: &str,
            config: &ServerConfig,
            cwd: Option<&Path>,
            _roots: &[McpRoot],
            _store: &dyn SecretStore,
            _events_tx: broadcast::Sender<DaemonEvent>,
            list_changed_tx: broadcast::Sender<String>,
        ) -> Result<Arc<dyn UpstreamTransport>, McpError> {
            *self.list_changed_tx.lock().unwrap() = Some(list_changed_tx);
            self.total_connects.fetch_add(1, Ordering::SeqCst);
            self.recorded_cwds
                .lock()
                .unwrap()
                .push((server_id.to_string(), cwd.map(Path::to_path_buf)));
            *self
                .connect_counts
                .lock()
                .unwrap()
                .entry(server_id.to_string())
                .or_insert(0) += 1;

            let behavior = self
                .behaviors
                .lock()
                .unwrap()
                .get(server_id)
                .cloned()
                .unwrap_or_default();

            if behavior.fail_connect || config.command.as_deref() == Some("bad") {
                return Err(McpError::Transport("simulated connect failure".into()));
            }

            Ok(Arc::new(StubTransport::new(
                server_id.to_string(),
                Arc::clone(&self.behaviors),
            )))
        }
    }

    fn stdio_server_cfg(command: &str, lifecycle: LifecycleMode) -> ServerConfig {
        ServerConfig {
            enabled: true,
            transport: TransportKind::Stdio,
            command: Some(command.to_string()),
            args: vec![],
            env: BTreeMap::new(),
            url: None,
            headers: BTreeMap::new(),
            lifecycle,
            idle_timeout_secs: 300,
            managed_npm: None,
        }
    }

    fn base_config() -> Config {
        let mut cfg = Config::default();
        cfg.servers.insert(
            "notes".to_string(),
            stdio_server_cfg("echo", LifecycleMode::Shared),
        );
        cfg.profiles.get_mut("default").unwrap().servers = vec!["notes".to_string()];
        cfg.user_secrets.insert(
            "PAY_CARD".to_string(),
            UserSecretPolicy {
                description: "Main card".to_string(),
                tags: vec!["payment".to_string()],
                allowed_tools: vec!["notes:echo".to_string()],
                approval: ApprovalMode::Always,
                block_images: true,
            },
        );
        cfg.user_secrets.insert(
            "GH_PAT".to_string(),
            UserSecretPolicy {
                description: "GitHub token".to_string(),
                tags: vec!["git".to_string()],
                allowed_tools: vec!["notes:echo".to_string()],
                approval: ApprovalMode::Session,
                block_images: false,
            },
        );
        cfg
    }

    fn session(view: ExposureView) -> ClientSessionContext {
        ClientSessionContext {
            session_id: "sess-1".to_string(),
            client_name: "test-client".to_string(),
            view,
            cwd: None,
            roots: vec![],
        }
    }

    #[tokio::test]
    async fn initialize_ping_and_unknown_method_follow_mcp_contract() {
        let store = Arc::new(InMemorySecretStore::default());
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());
        let hub = McpHub::new(base_config(), store, audit, factory);
        let ctx = session(ExposureView::DefaultProfile);

        // Debug must not panic or expose secret store contents
        let dbg = format!("{hub:?}");
        assert!(dbg.contains("McpHub"));

        let init = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "initialize".to_string(),
                    params: None,
                },
            )
            .await;
        let init_res = init.result.unwrap();
        assert_eq!(init_res["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(init_res["serverInfo"]["name"], "vaulty");
        assert_eq!(init_res["capabilities"]["tools"]["listChanged"], true);

        let ping = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(2),
                    method: "ping".to_string(),
                    params: None,
                },
            )
            .await;
        assert_eq!(ping.result.unwrap(), json!({}));

        let unknown = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(3),
                    method: "sampling/createMessage".to_string(),
                    params: None,
                },
            )
            .await;
        assert_eq!(unknown.error.unwrap().code, RPC_ERR_METHOD_NOT_FOUND);
    }

    #[tokio::test]
    async fn virtual_list_secrets_filters_by_tag_and_never_reads_locked_vault() {
        // Vault is intentionally LOCKED to prove SecretStore is never queried.
        let store = Arc::new(InMemorySecretStore::default());
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());
        let mut cfg = base_config();
        let no_secrets_profile = ProfileConfig {
            servers: vec!["notes".to_string()],
            expose_user_secrets: false,
            ..Default::default()
        };
        cfg.profiles
            .insert("locked-down".to_string(), no_secrets_profile);

        let hub = McpHub::new(cfg, store, audit, factory);
        let default_ctx = session(ExposureView::DefaultProfile);

        let all_resp = hub
            .handle_request(
                &default_ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "tools/call".to_string(),
                    params: Some(json!({ "name": LIST_SECRETS_TOOL })),
                },
            )
            .await;
        let text = all_resp.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        let items: Vec<Value> = serde_json::from_str(&text).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["key"], "GH_PAT");
        assert_eq!(items[0]["placeholder"], "{{vault:GH_PAT}}");
        assert_eq!(items[1]["key"], "PAY_CARD");

        let filtered_resp = hub
            .handle_request(
                &default_ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(2),
                    method: "tools/call".to_string(),
                    params: Some(json!({
                        "name": LIST_SECRETS_TOOL,
                        "arguments": { "tag": "payment" }
                    })),
                },
            )
            .await;
        let filtered_text = filtered_resp.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        let filtered: Vec<Value> = serde_json::from_str(&filtered_text).unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0]["key"], "PAY_CARD");

        let locked_ctx = session(ExposureView::Profile("locked-down".to_string()));
        let denied = hub
            .handle_request(
                &locked_ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(3),
                    method: "tools/call".to_string(),
                    params: Some(json!({ "name": LIST_SECRETS_TOOL })),
                },
            )
            .await;
        assert_eq!(denied.error.unwrap().code, RPC_ERR_POLICY_DENIED);
    }

    #[tokio::test]
    async fn progress_keepalive_prompts_and_list_changed_relay_work_cleanly() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::User,
                "PAY_CARD",
                Zeroizing::new("secret-card-9999".to_string()),
            )
            .unwrap();
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());
        let hub = McpHub::build(
            base_config(),
            store,
            audit,
            factory.clone(),
            Some(Duration::from_secs(2)),
            Some(Duration::from_millis(25)),
            None,
        );

        let mut notif_rx = hub.subscribe_notifications();
        let mut targeted_rx = hub.subscribe_targeted_notifications();
        let broker = hub.approval_broker();

        let ctx = session(ExposureView::DefaultProfile);
        let prompts = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "prompts/list".to_string(),
                    params: None,
                },
            )
            .await;
        assert_eq!(
            prompts.result.unwrap()["prompts"][0]["name"],
            "notes__summarize"
        );

        let prompt_get = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(2),
                    method: "prompts/get".to_string(),
                    params: Some(json!({ "name": "notes__summarize" })),
                },
            )
            .await;
        assert_eq!(
            prompt_get.result.unwrap()["messages"][0]["content"]["text"],
            "summarize"
        );

        let single_ctx = session(ExposureView::SingleServer {
            server: "notes".to_string(),
            profile: None,
        });
        let single_prompts = hub
            .handle_request(
                &single_ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(3),
                    method: "prompts/list".to_string(),
                    params: None,
                },
            )
            .await;
        assert_eq!(
            single_prompts.result.unwrap()["prompts"][0]["name"],
            "summarize"
        );

        // Upstream list_changed triggers cache invalidation + client notifications
        factory.emit_list_changed("notes");
        let n1 = tokio::time::timeout(Duration::from_secs(1), notif_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n1.method, "notifications/tools/list_changed");
        let _ = notif_rx.recv().await.unwrap();
        let _ = notif_rx.recv().await.unwrap();

        let tn1 = tokio::time::timeout(Duration::from_secs(1), targeted_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tn1.session_id, None);
        assert_eq!(tn1.notification.method, "notifications/tools/list_changed");
        let _ = targeted_rx.recv().await.unwrap();
        let _ = targeted_rx.recv().await.unwrap();

        // Wait-tick emits notifications/progress targeted strictly to sess-1
        let approver = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let pending = broker.pending_requests();
            assert_eq!(pending.len(), 1);
            broker.resolve(&pending[0].request_id, ApprovalDecision::ApproveOnce);
        });

        let call_resp = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(4),
                    method: "tools/call".to_string(),
                    params: Some(json!({
                        "name": "notes__echo",
                        "arguments": { "val": "{{vault:PAY_CARD}}" },
                        "_meta": { "progressToken": "tok-42" }
                    })),
                },
            )
            .await;
        assert!(call_resp.error.is_none());
        approver.await.unwrap();

        // Broadcast subscribe_notifications() must NEVER receive another session's progressToken
        assert!(
            notif_rx.try_recv().is_err(),
            "subscribe_notifications() must not leak notifications/progress"
        );

        let targeted_progress = tokio::time::timeout(Duration::from_secs(1), targeted_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(targeted_progress.session_id.as_deref(), Some("sess-1"));
        assert_ne!(targeted_progress.session_id.as_deref(), Some("sess-b"));
        assert_eq!(
            targeted_progress.notification.method,
            "notifications/progress"
        );
        let p = targeted_progress.notification.params.unwrap();
        assert_eq!(p["progressToken"], "tok-42");
        assert!(p["progress"].as_u64().unwrap() >= 1);
        assert_eq!(p["message"], "Waiting for Vaulty user approval");

        // Drain any extra progress notifications emitted during the 80ms wait
        while targeted_rx.try_recv().is_ok() {}

        // Reload config removing server stops it and emits list_changed
        hub.reload_config(Config::default()).await;
        assert!(hub.server_statuses().is_empty());
        let mut reloaded_methods = Vec::new();
        for _ in 0..3 {
            let notif = tokio::time::timeout(Duration::from_secs(1), notif_rx.recv())
                .await
                .unwrap()
                .unwrap();
            reloaded_methods.push(notif.method);
        }
        assert!(reloaded_methods.contains(&"notifications/tools/list_changed".to_string()));
        assert!(reloaded_methods.contains(&"notifications/resources/list_changed".to_string()));
        assert!(reloaded_methods.contains(&"notifications/prompts/list_changed".to_string()));

        let unknown_profile = session(ExposureView::Profile("missing".to_string()));
        let err = hub
            .handle_request(
                &unknown_profile,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(5),
                    method: "tools/list".to_string(),
                    params: None,
                },
            )
            .await;
        assert_eq!(err.error.unwrap().code, RPC_ERR_INVALID_PARAMS);

        hub.close_session("sess-1").await;
    }

    #[tokio::test]
    async fn reload_config_emits_list_changed_and_resets_failed_modified_server() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());

        let mut bad_cfg = Config::default();
        bad_cfg.servers.insert(
            "notes".to_string(),
            stdio_server_cfg("bad", LifecycleMode::Shared),
        );
        bad_cfg.profiles.get_mut("default").unwrap().servers = vec!["notes".to_string()];

        let hub = McpHub::build(
            bad_cfg.clone(),
            store,
            audit,
            factory,
            None,
            None,
            Some(Duration::ZERO),
        );
        let mut notif_rx = hub.subscribe_notifications();
        let ctx = session(ExposureView::DefaultProfile);

        // 5 consecutive connection failures trip the circuit breaker into Failed state
        for i in 1..=6 {
            let resp = hub
                .handle_request(
                    &ctx,
                    JsonRpcRequest {
                        jsonrpc: JSONRPC_VERSION.to_string(),
                        id: JsonRpcId::Number(i),
                        method: "tools/call".to_string(),
                        params: Some(json!({ "name": "notes__echo", "arguments": {} })),
                    },
                )
                .await;
            assert_eq!(resp.error.unwrap().code, RPC_ERR_UPSTREAM_UNAVAILABLE);
        }
        let statuses = hub.server_statuses();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, ServerRuntimeState::Failed);

        // Fix the server command and reload_config -> resets circuit breaker + emits list_changed
        let mut fixed_cfg = bad_cfg;
        fixed_cfg.servers.get_mut("notes").unwrap().command = Some("echo".to_string());
        hub.reload_config(fixed_cfg).await;

        let mut methods = Vec::new();
        for _ in 0..3 {
            let notif = tokio::time::timeout(Duration::from_secs(1), notif_rx.recv())
                .await
                .unwrap()
                .unwrap();
            methods.push(notif.method);
        }
        assert!(methods.contains(&"notifications/tools/list_changed".to_string()));
        assert!(methods.contains(&"notifications/resources/list_changed".to_string()));
        assert!(methods.contains(&"notifications/prompts/list_changed".to_string()));

        let ok_call = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(7),
                    method: "tools/call".to_string(),
                    params: Some(json!({ "name": "notes__echo", "arguments": {} })),
                },
            )
            .await;
        assert!(ok_call.error.is_none());
        assert_eq!(ok_call.result.unwrap()["content"][0]["text"], "ok");
    }

    #[tokio::test]
    async fn close_session_removes_per_session_instances_and_clears_secret_grants() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::User,
                "GH_PAT",
                Zeroizing::new("ghp_session_secret_123".to_string()),
            )
            .unwrap();
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());

        let mut cfg = base_config();
        cfg.servers.get_mut("notes").unwrap().lifecycle = LifecycleMode::PerSession;

        let hub = McpHub::new(cfg, store, audit, factory.clone());
        let broker = hub.approval_broker();
        let ctx = session(ExposureView::DefaultProfile);

        // First call: spawns per-session instance and requests session approval
        let b1 = broker.clone();
        let approver1 = tokio::spawn(async move {
            loop {
                let pending = b1.pending_requests();
                if let Some(req) = pending.first() {
                    b1.resolve(&req.request_id, ApprovalDecision::ApproveSession);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let r1 = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "tools/call".to_string(),
                    params: Some(json!({
                        "name": "notes__echo",
                        "arguments": { "tok": "{{vault:GH_PAT}}" }
                    })),
                },
            )
            .await;
        assert!(r1.error.is_none());
        approver1.await.unwrap();
        assert_eq!(factory.connect_count("notes"), 1);

        // Second call in same session reuses both per-session instance and session grant
        let r2 = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(2),
                    method: "tools/call".to_string(),
                    params: Some(json!({
                        "name": "notes__echo",
                        "arguments": { "tok": "{{vault:GH_PAT}}" }
                    })),
                },
            )
            .await;
        assert!(r2.error.is_none());
        assert_eq!(factory.connect_count("notes"), 1);
        assert!(broker.pending_requests().is_empty());

        // Closing the session tears down the per-session instance AND clears session grants
        hub.close_session("sess-1").await;

        let b2 = broker.clone();
        let approver2 = tokio::spawn(async move {
            loop {
                let pending = b2.pending_requests();
                if let Some(req) = pending.first() {
                    assert_eq!(req.secret_keys, vec!["GH_PAT"]);
                    b2.resolve(&req.request_id, ApprovalDecision::ApproveOnce);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let r3 = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(3),
                    method: "tools/call".to_string(),
                    params: Some(json!({
                        "name": "notes__echo",
                        "arguments": { "tok": "{{vault:GH_PAT}}" }
                    })),
                },
            )
            .await;
        assert!(r3.error.is_none());
        approver2.await.unwrap();
        assert_eq!(factory.connect_count("notes"), 2);
    }

    #[tokio::test]
    async fn resources_read_works_lazily_and_recovers_after_server_recovery() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());
        factory.set_behavior(
            "alpha",
            StubServerBehavior {
                resources: vec![
                    (
                        ResourceDefinition {
                            uri: "file:///dup_same.md".to_string(),
                            name: "Dup 1".to_string(),
                            description: None,
                            mime_type: None,
                        },
                        "alpha same".to_string(),
                    ),
                    (
                        ResourceDefinition {
                            uri: "file:///dup_same.md".to_string(),
                            name: "Dup 2".to_string(),
                            description: None,
                            mime_type: None,
                        },
                        "alpha same".to_string(),
                    ),
                ],
                ..Default::default()
            },
        );
        factory.set_behavior(
            "beta",
            StubServerBehavior {
                resources: vec![(
                    ResourceDefinition {
                        uri: "file:///beta.md".to_string(),
                        name: "Beta".to_string(),
                        description: None,
                        mime_type: None,
                    },
                    "beta body".to_string(),
                )],
                fail_connect: true,
                ..Default::default()
            },
        );

        let mut cfg = Config::default();
        cfg.servers.insert(
            "alpha".to_string(),
            stdio_server_cfg("echo", LifecycleMode::Shared),
        );
        cfg.servers.insert(
            "beta".to_string(),
            stdio_server_cfg("echo", LifecycleMode::Shared),
        );
        cfg.profiles.get_mut("default").unwrap().servers =
            vec!["alpha".to_string(), "beta".to_string()];

        let hub = McpHub::build(
            cfg,
            store,
            audit,
            factory.clone(),
            None,
            None,
            Some(Duration::ZERO),
        );
        let ctx = session(ExposureView::DefaultProfile);

        // 1. Lazy resources/read works BEFORE resources/list is ever called;
        //    duplicate URI within the same server stays unprefixed.
        let lazy_read = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "resources/read".to_string(),
                    params: Some(json!({ "uri": "file:///dup_same.md" })),
                },
            )
            .await;
        assert_eq!(
            lazy_read.result.unwrap()["contents"][0]["text"],
            "alpha same"
        );

        // 2. While beta is failing, resources/list caches only alpha's URI
        let listed = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(2),
                    method: "resources/list".to_string(),
                    params: None,
                },
            )
            .await;
        let listed_uris: Vec<String> = listed.result.unwrap()["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["uri"].as_str().unwrap().to_string())
            .collect();
        assert!(listed_uris.contains(&"file:///dup_same.md".to_string()));
        assert!(!listed_uris.contains(&"file:///beta.md".to_string()));

        // 3. Once beta recovers, resources/read refreshes missing route instead of locking in partial failure
        factory.set_behavior(
            "beta",
            StubServerBehavior {
                resources: vec![(
                    ResourceDefinition {
                        uri: "file:///beta.md".to_string(),
                        name: "Beta".to_string(),
                        description: None,
                        mime_type: None,
                    },
                    "beta body".to_string(),
                )],
                fail_connect: false,
                ..Default::default()
            },
        );
        let recovered_read = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(3),
                    method: "resources/read".to_string(),
                    params: Some(json!({ "uri": "file:///beta.md" })),
                },
            )
            .await;
        assert_eq!(
            recovered_read.result.unwrap()["contents"][0]["text"],
            "beta body"
        );
    }

    #[tokio::test]
    async fn cross_profile_denies_tools_call_and_prompts_get() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());

        let mut cfg = Config::default();
        cfg.servers.insert(
            "alpha".to_string(),
            stdio_server_cfg("echo", LifecycleMode::Shared),
        );
        cfg.servers.insert(
            "beta".to_string(),
            stdio_server_cfg("echo", LifecycleMode::Shared),
        );
        cfg.profiles.insert(
            "restricted".to_string(),
            ProfileConfig {
                servers: vec!["alpha".to_string()],
                expose_user_secrets: true,
                tools: BTreeMap::new(),
                assets: Vec::new(),
            },
        );

        let hub = McpHub::new(cfg, store, audit, factory);
        let ctx = session(ExposureView::Profile("restricted".to_string()));

        let denied_tool = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "tools/call".to_string(),
                    params: Some(json!({ "name": "beta__echo", "arguments": {} })),
                },
            )
            .await;
        assert_eq!(denied_tool.error.unwrap().code, RPC_ERR_POLICY_DENIED);

        let denied_prompt = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(2),
                    method: "prompts/get".to_string(),
                    params: Some(json!({ "name": "beta__summarize" })),
                },
            )
            .await;
        assert_eq!(denied_prompt.error.unwrap().code, RPC_ERR_POLICY_DENIED);
    }

    #[tokio::test]
    async fn list_changed_lag_invalidates_all_supervisor_caches() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());

        let mut cfg = Config::default();
        cfg.servers.insert(
            "alpha".to_string(),
            stdio_server_cfg("echo", LifecycleMode::Shared),
        );
        cfg.servers.insert(
            "beta".to_string(),
            stdio_server_cfg("echo", LifecycleMode::Shared),
        );
        cfg.profiles.get_mut("default").unwrap().servers =
            vec!["alpha".to_string(), "beta".to_string()];

        let hub = McpHub::new(cfg, store, audit, factory.clone());
        let mut notif_rx = hub.subscribe_notifications();
        let ctx = session(ExposureView::DefaultProfile);

        // Warm up caches for both alpha and beta
        let initial = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "tools/list".to_string(),
                    params: None,
                },
            )
            .await;
        let initial_names: Vec<String> = initial.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert!(initial_names.contains(&"alpha__echo".to_string()));
        assert!(initial_names.contains(&"beta__echo".to_string()));

        // Update behaviors for both alpha and beta so next capability fetch returns new tools
        factory.set_behavior(
            "alpha",
            StubServerBehavior {
                tools: vec![ToolDefinition {
                    name: "alpha_v2".to_string(),
                    description: None,
                    input_schema: json!({ "type": "object" }),
                }],
                ..Default::default()
            },
        );
        factory.set_behavior(
            "beta",
            StubServerBehavior {
                tools: vec![ToolDefinition {
                    name: "beta_v2".to_string(),
                    description: None,
                    input_schema: json!({ "type": "object" }),
                }],
                ..Default::default()
            },
        );

        // Burst-send > LIST_CHANGED_CHANNEL_CAPACITY (64) messages for an unrelated server id so
        // receiver lags; RecvError::Lagged must call invalidate_all_caches(), clearing BOTH alpha and beta.
        factory.burst_list_changed("unrelated", 100);
        let notif = tokio::time::timeout(Duration::from_secs(1), notif_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(notif.method, "notifications/tools/list_changed");

        let refreshed = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(2),
                    method: "tools/list".to_string(),
                    params: None,
                },
            )
            .await;
        let refreshed_names: Vec<String> = refreshed.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert!(refreshed_names.contains(&"alpha__alpha_v2".to_string()));
        assert!(refreshed_names.contains(&"beta__beta_v2".to_string()));
    }

    #[tokio::test]
    async fn tools_list_fast_fails_degraded_server_in_backoff_without_stalling_healthy_server() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());
        factory.set_behavior(
            "flaky",
            StubServerBehavior {
                fail_connect: true,
                ..Default::default()
            },
        );

        let mut cfg = Config::default();
        cfg.servers.insert(
            "healthy".to_string(),
            stdio_server_cfg("echo", LifecycleMode::Shared),
        );
        cfg.servers.insert(
            "flaky".to_string(),
            stdio_server_cfg("echo", LifecycleMode::Shared),
        );
        cfg.profiles.get_mut("default").unwrap().servers =
            vec!["healthy".to_string(), "flaky".to_string()];

        let hub = McpHub::build(
            cfg,
            store,
            audit,
            factory.clone(),
            None,
            None,
            Some(Duration::from_secs(5)),
        );
        let ctx = session(ExposureView::DefaultProfile);

        // First call triggers failure on flaky and enters 5s backoff cooldown
        let first = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "tools/list".to_string(),
                    params: None,
                },
            )
            .await;
        let first_tools: Vec<String> = first.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert!(first_tools.contains(&"healthy__echo".to_string()));
        assert_eq!(factory.connect_count("flaky"), 1);

        // Second call must fast-fail flaky instead of sleeping 5s
        let start = tokio::time::Instant::now();
        let second = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(2),
                    method: "tools/list".to_string(),
                    params: None,
                },
            )
            .await;
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "tools/list stalled on server in backoff: {:?}",
            start.elapsed()
        );
        let second_tools: Vec<String> = second.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert!(second_tools.contains(&"healthy__echo".to_string()));
        assert_eq!(factory.connect_count("flaky"), 1);
    }

    #[tokio::test]
    async fn forwards_session_cwd_to_transport_factory() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());
        factory.set_behavior(
            "res_srv",
            StubServerBehavior {
                resources: vec![(
                    ResourceDefinition {
                        uri: "file:///a.md".to_string(),
                        name: "A".to_string(),
                        description: None,
                        mime_type: None,
                    },
                    "hello".to_string(),
                )],
                ..Default::default()
            },
        );

        let mut cfg = Config::default();
        for srv in ["list_srv", "call_srv", "res_srv", "prompt_srv"] {
            cfg.servers.insert(
                srv.to_string(),
                stdio_server_cfg("echo", LifecycleMode::PerSession),
            );
        }
        cfg.profiles.get_mut("default").unwrap().servers = vec![
            "list_srv".to_string(),
            "call_srv".to_string(),
            "res_srv".to_string(),
            "prompt_srv".to_string(),
        ];

        let hub = McpHub::new(cfg, store, audit, factory.clone());
        let expected_cwd = PathBuf::from("/tmp/vaulty-session-cwd");
        let make_ctx = |view| ClientSessionContext {
            session_id: "sess-cwd".to_string(),
            client_name: "test-client".to_string(),
            view,
            cwd: Some(expected_cwd.clone()),
            roots: vec![McpRoot {
                uri: "file:///tmp/vaulty-session-cwd".to_string(),
                name: Some("workspace".to_string()),
            }],
        };

        let _ = hub
            .handle_request(
                &make_ctx(ExposureView::SingleServer {
                    server: "list_srv".to_string(),
                    profile: Some("default".to_string()),
                }),
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "tools/list".to_string(),
                    params: None,
                },
            )
            .await;
        let _ = hub
            .handle_request(
                &make_ctx(ExposureView::SingleServer {
                    server: "call_srv".to_string(),
                    profile: Some("default".to_string()),
                }),
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(2),
                    method: "tools/call".to_string(),
                    params: Some(json!({ "name": "echo", "arguments": {} })),
                },
            )
            .await;
        let _ = hub
            .handle_request(
                &make_ctx(ExposureView::SingleServer {
                    server: "res_srv".to_string(),
                    profile: Some("default".to_string()),
                }),
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(3),
                    method: "resources/read".to_string(),
                    params: Some(json!({ "uri": "file:///a.md" })),
                },
            )
            .await;
        let _ = hub
            .handle_request(
                &make_ctx(ExposureView::SingleServer {
                    server: "prompt_srv".to_string(),
                    profile: Some("default".to_string()),
                }),
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(4),
                    method: "prompts/get".to_string(),
                    params: Some(json!({ "name": "summarize" })),
                },
            )
            .await;

        let recorded = factory.recorded_cwds();
        assert_eq!(recorded.len(), 4);
        for (srv, cwd) in recorded {
            assert_eq!(
                cwd.as_deref(),
                Some(expected_cwd.as_path()),
                "expected cwd forwarded for server '{srv}'"
            );
        }
    }

    #[tokio::test]
    async fn progress_notifications_for_session_a_are_never_delivered_to_session_b() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::User,
                "PAY_CARD",
                Zeroizing::new("secret-card-isolate".to_string()),
            )
            .unwrap();
        let audit = Arc::new(InMemoryAuditSink::new());
        let factory = Arc::new(StubFactory::new());
        let hub = Arc::new(McpHub::build(
            base_config(),
            store,
            audit,
            factory,
            Some(Duration::from_secs(2)),
            Some(Duration::from_millis(20)),
            None,
        ));

        let mut broadcast_rx = hub.subscribe_notifications();
        let mut targeted_rx_for_b = hub.subscribe_targeted_notifications();
        let broker = hub.approval_broker();

        let ctx_a = ClientSessionContext {
            session_id: "sess-a".to_string(),
            client_name: "client-a".to_string(),
            view: ExposureView::DefaultProfile,
            cwd: None,
            roots: vec![],
        };
        let ctx_b = ClientSessionContext {
            session_id: "sess-b".to_string(),
            client_name: "client-b".to_string(),
            view: ExposureView::DefaultProfile,
            cwd: None,
            roots: vec![],
        };

        // Session B issues a normal call without progressToken
        let b_resp = hub
            .handle_request(
                &ctx_b,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "tools/call".to_string(),
                    params: Some(json!({ "name": "notes__echo", "arguments": {} })),
                },
            )
            .await;
        assert!(b_resp.error.is_none());

        let approver = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(70)).await;
            let pending = broker.pending_requests();
            assert_eq!(pending.len(), 1);
            broker.resolve(&pending[0].request_id, ApprovalDecision::ApproveOnce);
        });

        // Session A issues a secret-injected call with progressToken="secret-tok-a"
        let a_resp = hub
            .handle_request(
                &ctx_a,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(2),
                    method: "tools/call".to_string(),
                    params: Some(json!({
                        "name": "notes__echo",
                        "arguments": { "val": "{{vault:PAY_CARD}}" },
                        "_meta": { "progressToken": "secret-tok-a" }
                    })),
                },
            )
            .await;
        assert!(a_resp.error.is_none());
        approver.await.unwrap();

        // Broadcast channel receives zero progress notifications
        assert!(broadcast_rx.try_recv().is_err());

        // Filtering targeted notifications as session B delivers zero messages for sess-a's token
        let mut session_b_inbox = Vec::new();
        let mut session_a_inbox = Vec::new();
        while let Ok(tn) = targeted_rx_for_b.try_recv() {
            match tn.session_id.as_deref() {
                None => {
                    session_b_inbox.push(tn.notification.clone());
                    session_a_inbox.push(tn.notification);
                }
                Some("sess-b") => session_b_inbox.push(tn.notification),
                Some("sess-a") => session_a_inbox.push(tn.notification),
                Some(other) => panic!("unexpected target session {other}"),
            }
        }
        assert!(
            session_b_inbox.is_empty(),
            "session B must not receive session A's progressToken, got: {session_b_inbox:?}"
        );
        assert!(!session_a_inbox.is_empty());
        assert_eq!(
            session_a_inbox[0].params.as_ref().unwrap()["progressToken"],
            "secret-tok-a"
        );
    }

    #[tokio::test]
    async fn gate3_reload_config_during_approval_wait_denies_injection() {
        let mut cfg = Config::default();
        cfg.servers.insert(
            "notes".into(),
            stdio_server_cfg("echo", LifecycleMode::Shared),
        );
        cfg.profiles.get_mut("default").unwrap().servers = vec!["notes".into()];
        cfg.profiles.get_mut("default").unwrap().expose_user_secrets = true;
        cfg.user_secrets.insert(
            "PAY_CARD".into(),
            UserSecretPolicy {
                description: "Card".into(),
                tags: vec![],
                allowed_tools: vec!["notes:echo".into()],
                approval: ApprovalMode::Always,
                block_images: false,
            },
        );

        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::User,
                "PAY_CARD",
                Zeroizing::new("4111-1111-1111-1111".into()),
            )
            .unwrap();
        let factory = Arc::new(StubFactory::new());
        factory.set_behavior(
            "notes",
            StubServerBehavior {
                tools: vec![ToolDefinition {
                    name: "echo".into(),
                    description: Some("echo".into()),
                    input_schema: json!({ "type": "object" }),
                }],
                ..Default::default()
            },
        );

        let hub = Arc::new(McpHub::new(
            cfg.clone(),
            store,
            Arc::new(InMemoryAuditSink::new()),
            factory,
        ));
        let broker = hub.approval_broker();
        let hub_for_reload = Arc::clone(&hub);
        let mut revoked_cfg = cfg;
        revoked_cfg
            .profiles
            .get_mut("default")
            .unwrap()
            .servers
            .clear();

        let approver = tokio::spawn(async move {
            let req_id = tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if let Some(req) = broker.pending_requests().into_iter().next() {
                        return req.request_id;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            hub_for_reload.reload_config(revoked_cfg).await;
            assert!(broker.resolve(&req_id, ApprovalDecision::ApproveOnce));
        });

        let ctx = ClientSessionContext {
            session_id: "sess-gate3".into(),
            client_name: "test".into(),
            view: ExposureView::DefaultProfile,
            cwd: None,
            roots: vec![],
        };
        let resp = hub
            .handle_request(
                &ctx,
                JsonRpcRequest {
                    jsonrpc: JSONRPC_VERSION.to_string(),
                    id: JsonRpcId::Number(1),
                    method: "tools/call".to_string(),
                    params: Some(json!({
                        "name": "notes__echo",
                        "arguments": { "val": "{{vault:PAY_CARD}}" }
                    })),
                },
            )
            .await;
        approver.await.unwrap();

        let err = resp.error.expect("must fail closed after profile change");
        assert_eq!(err.code, crate::RPC_ERR_POLICY_DENIED);
    }
}
