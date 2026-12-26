use std::collections::{BTreeMap, HashMap};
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
use vaulty_core::config::{Config, ProfileConfig};
use vaulty_core::ipc::{DaemonEvent, ServerStatusSnapshot};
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
    /// Exposes a single configured server with bare tool/prompt names.
    SingleServer(String),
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
type ResourceRouteTable = HashMap<ExposureView, ViewResourceRoutes>;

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

fn make_notification(method: &str, params: Option<Value>) -> JsonRpcNotification {
    JsonRpcNotification {
        jsonrpc: JSONRPC_VERSION.to_string(),
        method: method.to_string(),
        params,
    }
}

fn emit_list_changed_notifications(tx: &broadcast::Sender<JsonRpcNotification>) {
    for method in [
        "notifications/tools/list_changed",
        "notifications/resources/list_changed",
        "notifications/prompts/list_changed",
    ] {
        let _ = tx.send(make_notification(method, None));
    }
}

/// Central MCP multiplexer routing client JSON-RPC requests across supervised upstream servers,
/// enforcing profile policies, blind secret injection, DLP redaction, and hot-reload.
pub struct McpHub {
    config: StdRwLock<Config>,
    #[allow(dead_code)]
    store: Arc<dyn SecretStore>,
    supervisor: Arc<UpstreamSupervisor>,
    approvals: Arc<ApprovalBroker>,
    secret_proxy: SecretProxyMiddleware,
    events_tx: broadcast::Sender<DaemonEvent>,
    notifications_tx: broadcast::Sender<JsonRpcNotification>,
    resource_routes: Arc<StdRwLock<ResourceRouteTable>>,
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
        Self::build(config, store, audit, factory, None, None)
    }

    fn build(
        config: Config,
        store: Arc<dyn SecretStore>,
        audit: Arc<dyn AuditSink>,
        factory: Arc<dyn TransportFactory>,
        timeout_override: Option<Duration>,
        keepalive_interval: Option<Duration>,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let (notifications_tx, _) = broadcast::channel(NOTIFICATION_CHANNEL_CAPACITY);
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
        let supervisor = Arc::new(UpstreamSupervisor::new(
            Arc::clone(&store),
            factory,
            events_tx.clone(),
            list_changed_tx,
        ));
        let resource_routes = Arc::new(StdRwLock::new(HashMap::new()));
        let cancel_token = CancellationToken::new();

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let cancel = cancel_token.clone();
            let sup = Arc::clone(&supervisor);
            let notif_tx = notifications_tx.clone();
            let routes = Arc::clone(&resource_routes);
            handle.spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = list_changed_rx.recv() => {
                            match res {
                                Ok(server_id) => {
                                    sup.invalidate_cache(&server_id);
                                    write_unpoisoned(&routes).clear();
                                    emit_list_changed_notifications(&notif_tx);
                                }
                                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                    tracing::warn!(skipped, "list_changed listener lagged");
                                    write_unpoisoned(&routes).clear();
                                    emit_list_changed_notifications(&notif_tx);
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
            store,
            supervisor,
            approvals,
            secret_proxy,
            events_tx,
            notifications_tx,
            resource_routes,
            cancel_token,
        }
    }

    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<DaemonEvent> {
        self.events_tx.subscribe()
    }

    #[must_use]
    pub fn subscribe_notifications(&self) -> broadcast::Receiver<JsonRpcNotification> {
        self.notifications_tx.subscribe()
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

    /// Atomically replaces the active configuration, stops removed/disabled/changed servers,
    /// clears cached resource routes, and emits `list_changed` notifications.
    pub async fn reload_config(&self, new_config: Config) {
        let old_config = {
            let mut guard = write_unpoisoned(&self.config);
            std::mem::replace(&mut *guard, new_config.clone())
        };

        for (server_id, old_srv) in &old_config.servers {
            let should_stop = match new_config.servers.get(server_id) {
                None => true,
                Some(new_srv) => !new_srv.enabled || new_srv != old_srv,
            };
            if should_stop {
                self.supervisor.stop_server(server_id).await;
            }
        }

        write_unpoisoned(&self.resource_routes).clear();
        emit_list_changed_notifications(&self.notifications_tx);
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

        write_unpoisoned(&self.resource_routes).clear();
        emit_list_changed_notifications(&self.notifications_tx);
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
        write_unpoisoned(&self.resource_routes).clear();
        emit_list_changed_notifications(&self.notifications_tx);
        Ok(())
    }

    /// Closes all per-session upstream instances and clears session-scoped approval grants.
    pub async fn close_session(&self, session_id: &str) {
        self.supervisor.close_session(session_id).await;
        self.secret_proxy.clear_session(session_id);
    }

    /// Sweeps idle upstream server instances according to each server's `idle_timeout_secs`.
    pub async fn sweep_idle(&self) {
        let cfg = read_unpoisoned(&self.config).clone();
        self.supervisor.sweep_idle(&cfg).await;
    }

    /// Returns a status snapshot for every configured upstream server.
    #[must_use]
    pub fn server_statuses(&self) -> Vec<ServerStatusSnapshot> {
        let cfg = read_unpoisoned(&self.config).clone();
        self.supervisor.status_snapshots(&cfg)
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
                let servers = profile.servers.clone();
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
                let servers = profile.servers.clone();
                Ok(ResolvedView {
                    profile_name: name.clone(),
                    profile,
                    servers,
                    namespaced: true,
                })
            }
            ExposureView::SingleServer(server_id) => {
                if !cfg.servers.contains_key(server_id) {
                    return Err(McpError::InvalidParams(format!(
                        "unknown server '{server_id}'"
                    )));
                }
                let profile = cfg.profiles.get("default").cloned().unwrap_or_default();
                Ok(ResolvedView {
                    profile_name: "default".to_string(),
                    profile,
                    servers: vec![server_id.clone()],
                    namespaced: false,
                })
            }
        }
    }

    async fn fetch_capabilities_for_view(
        &self,
        cfg: &Config,
        view: &ResolvedView,
        session_id: &str,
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
            let sid = session_id.to_string();
            set.spawn(async move {
                let res = sup.list_capabilities(&cfg_clone, &srv, &sid).await;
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
        let caps_by_server = self
            .fetch_capabilities_for_view(&cfg, &view, &ctx.session_id)
            .await;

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
        let notifications_tx = self.notifications_tx.clone();
        let on_wait_tick = || {
            let notif_tx = notifications_tx.clone();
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
                    let _ = notif_tx.send(notif);
                }
            }
        };

        let cfg_for_invoke = &cfg;
        let supervisor = &self.supervisor;
        let session_id = &ctx.session_id;
        self.secret_proxy
            .execute_with_blind_injection(
                &tool_ctx,
                &cfg,
                &view.profile,
                &arguments,
                on_wait_tick,
                |injected: ZeroizingJson| async move {
                    supervisor
                        .call_tool(
                            cfg_for_invoke,
                            &server_id,
                            session_id,
                            &upstream_tool,
                            injected.as_value(),
                        )
                        .await
                },
            )
            .await
    }

    fn handle_virtual_list_secrets(
        cfg: &Config,
        profile: &ProfileConfig,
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
            .filter(|(_, policy)| tag_filter.is_none_or(|tag| policy.tags.iter().any(|t| t == tag)))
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
        exposure_view: &ExposureView,
        session_id: &str,
    ) -> Vec<ResourceDefinition> {
        let caps_by_server = self
            .fetch_capabilities_for_view(cfg, view, session_id)
            .await;

        let mut collected: Vec<(String, ResourceDefinition)> = Vec::new();
        let mut uri_counts: HashMap<String, usize> = HashMap::new();
        for (server_id, caps) in caps_by_server {
            for res in caps.resources {
                *uri_counts.entry(res.uri.clone()).or_insert(0) += 1;
                collected.push((server_id.clone(), res));
            }
        }

        let mut exposed = Vec::with_capacity(collected.len());
        let mut routing: ViewResourceRoutes = HashMap::with_capacity(collected.len());
        for (server_id, mut res) in collected {
            let upstream_uri = res.uri.clone();
            let exposed_uri = if uri_counts.get(&upstream_uri).copied().unwrap_or(0) > 1 {
                format!("vaulty://{server_id}/{upstream_uri}")
            } else {
                upstream_uri.clone()
            };
            routing.insert(exposed_uri.clone(), (server_id, upstream_uri));
            res.uri = exposed_uri;
            exposed.push(res);
        }

        write_unpoisoned(&self.resource_routes).insert(exposure_view.clone(), routing);
        exposed
    }

    async fn handle_resources_list(&self, ctx: &ClientSessionContext) -> Result<Value, McpError> {
        let cfg = read_unpoisoned(&self.config).clone();
        let view = self.resolve_view(&cfg, &ctx.view)?;
        let resources = self
            .list_resources_for_view(&cfg, &view, &ctx.view, &ctx.session_id)
            .await;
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

        let cached_route = read_unpoisoned(&self.resource_routes)
            .get(&ctx.view)
            .and_then(|map| map.get(&read_params.uri).cloned());

        let (server_id, upstream_uri) = match cached_route {
            Some(route) => route,
            None => {
                let has_view_cache = read_unpoisoned(&self.resource_routes).contains_key(&ctx.view);
                if !has_view_cache {
                    let _ = self
                        .list_resources_for_view(&cfg, &view, &ctx.view, &ctx.session_id)
                        .await;
                    read_unpoisoned(&self.resource_routes)
                        .get(&ctx.view)
                        .and_then(|map| map.get(&read_params.uri).cloned())
                        .ok_or_else(|| {
                            McpError::InvalidParams(format!(
                                "unknown resource URI '{}'",
                                read_params.uri
                            ))
                        })?
                } else {
                    return Err(McpError::InvalidParams(format!(
                        "unknown resource URI '{}'",
                        read_params.uri
                    )));
                }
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
            .read_resource(&cfg, &server_id, &ctx.session_id, &upstream_uri)
            .await
    }

    async fn handle_prompts_list(&self, ctx: &ClientSessionContext) -> Result<Value, McpError> {
        let cfg = read_unpoisoned(&self.config).clone();
        let view = self.resolve_view(&cfg, &ctx.view)?;
        let caps_by_server = self
            .fetch_capabilities_for_view(&cfg, &view, &ctx.session_id)
            .await;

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
            .get_prompt(
                &cfg,
                &server_id,
                &ctx.session_id,
                &upstream_prompt,
                prompt_params.arguments.as_ref(),
            )
            .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex as StdMutex;

    use async_trait::async_trait;
    use vaulty_core::config::{
        ApprovalMode, LifecycleMode, ServerConfig, TransportKind, UserSecretPolicy,
    };
    use vaulty_core::ipc::ApprovalDecision;
    use vaulty_vault::{InMemorySecretStore, SecretNamespace};
    use zeroize::Zeroizing;

    use super::*;
    use crate::protocol::JsonRpcId;
    use crate::secret_proxy::InMemoryAuditSink;
    use crate::transport::UpstreamTransport;
    use crate::{RPC_ERR_INVALID_PARAMS, RPC_ERR_METHOD_NOT_FOUND, RPC_ERR_POLICY_DENIED};

    #[derive(Debug)]
    struct StubTransport {
        alive: AtomicBool,
        tools: Vec<ToolDefinition>,
        prompts: Vec<PromptDefinition>,
        resources: Vec<ResourceDefinition>,
    }

    impl StubTransport {
        fn new(
            tools: Vec<ToolDefinition>,
            prompts: Vec<PromptDefinition>,
            resources: Vec<ResourceDefinition>,
        ) -> Self {
            Self {
                alive: AtomicBool::new(true),
                tools,
                prompts,
                resources,
            }
        }
    }

    #[async_trait]
    impl UpstreamTransport for StubTransport {
        async fn request(&self, method: &str, params: Option<&Value>) -> Result<Value, McpError> {
            match method {
                "initialize" => Ok(json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": { "name": "stub", "version": "1.0" },
                    "capabilities": {}
                })),
                "tools/list" => Ok(json!({ "tools": self.tools })),
                "resources/list" => Ok(json!({ "resources": self.resources })),
                "prompts/list" => Ok(json!({ "prompts": self.prompts })),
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
        prompts: StdMutex<Vec<PromptDefinition>>,
        list_changed_tx: StdMutex<Option<broadcast::Sender<String>>>,
    }

    impl StubFactory {
        fn new() -> Self {
            Self {
                prompts: StdMutex::new(vec![PromptDefinition {
                    name: "summarize".to_string(),
                    description: Some("Summarize".to_string()),
                    arguments: vec![],
                }]),
                list_changed_tx: StdMutex::new(None),
            }
        }

        fn emit_list_changed(&self, server_id: &str) {
            if let Some(tx) = self.list_changed_tx.lock().unwrap().as_ref() {
                let _ = tx.send(server_id.to_string());
            }
        }
    }

    #[async_trait]
    impl TransportFactory for StubFactory {
        async fn connect(
            &self,
            _server_id: &str,
            _config: &ServerConfig,
            _cwd: Option<&Path>,
            _store: &dyn SecretStore,
            _events_tx: broadcast::Sender<DaemonEvent>,
            list_changed_tx: broadcast::Sender<String>,
        ) -> Result<Arc<dyn UpstreamTransport>, McpError> {
            *self.list_changed_tx.lock().unwrap() = Some(list_changed_tx);
            let prompts = self.prompts.lock().unwrap().clone();
            Ok(Arc::new(StubTransport::new(
                vec![ToolDefinition {
                    name: "echo".to_string(),
                    description: None,
                    input_schema: json!({ "type": "object" }),
                }],
                prompts,
                vec![],
            )))
        }
    }

    fn base_config() -> Config {
        let mut cfg = Config::default();
        cfg.servers.insert(
            "notes".to_string(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("echo".to_string()),
                args: vec![],
                env: BTreeMap::new(),
                url: None,
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 300,
            },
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
        );

        let mut notif_rx = hub.subscribe_notifications();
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

        let single_ctx = session(ExposureView::SingleServer("notes".to_string()));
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

        // Wait-tick emits notifications/progress when _meta.progressToken is set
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

        let progress_notif = tokio::time::timeout(Duration::from_secs(1), notif_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(progress_notif.method, "notifications/progress");
        let p = progress_notif.params.unwrap();
        assert_eq!(p["progressToken"], "tok-42");
        assert!(p["progress"].as_u64().unwrap() >= 1);
        assert_eq!(p["message"], "Waiting for Vaulty user approval");

        // Reload config removing server stops it and emits list_changed
        hub.reload_config(Config::default()).await;
        assert!(hub.server_statuses().is_empty());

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
}
