use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::Write;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{broadcast, oneshot};
use tokio::time::{Instant, MissedTickBehavior};
use vaulty_core::config::{ApprovalMode, Config, ProfileConfig, UserSecretPolicy};
use vaulty_core::ipc::{ApprovalDecision, ApprovalRequestDto, DaemonEvent};
use vaulty_core::paths::create_dir_secure;
use vaulty_core::policy::matches_canonical_tool;
use vaulty_vault::{SecretNamespace, SecretStore};
use zeroize::{Zeroize, Zeroizing};

use crate::dlp::{strip_image_blocks, DlpRedactor};
use crate::McpError;

const PLACEHOLDER_PREFIX: &str = "{{vault:";
const PLACEHOLDER_SUFFIX: &str = "}}";
const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Extracts deduplicated `{{vault:<KEY>}}` placeholder keys from a JSON value
/// in order of first appearance.
#[must_use]
pub fn extract_placeholders(value: &Value) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut ordered = Vec::new();
    collect_placeholders(value, &mut seen, &mut ordered);
    ordered
}

fn collect_placeholders(value: &Value, seen: &mut HashSet<String>, ordered: &mut Vec<String>) {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
        Value::String(s) => scan_placeholders_in_str(s, seen, ordered),
        Value::Array(items) => {
            for item in items {
                collect_placeholders(item, seen, ordered);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                scan_placeholders_in_str(k, seen, ordered);
                collect_placeholders(v, seen, ordered);
            }
        }
    }
}

fn scan_placeholders_in_str(input: &str, seen: &mut HashSet<String>, ordered: &mut Vec<String>) {
    let mut rest = input;
    while let Some(start) = rest.find(PLACEHOLDER_PREFIX) {
        let after_prefix = &rest[start + PLACEHOLDER_PREFIX.len()..];
        let Some(end) = after_prefix.find(PLACEHOLDER_SUFFIX) else {
            break;
        };
        let key = &after_prefix[..end];
        if key.contains('{') {
            rest = after_prefix;
            continue;
        }
        if !key.is_empty() && seen.insert(key.to_string()) {
            ordered.push(key.to_string());
        }
        rest = &after_prefix[end + PLACEHOLDER_SUFFIX.len()..];
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditOutcome {
    Approved,
    DeniedPolicy,
    DeniedUser,
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub timestamp_unix: u64,
    pub session_id: String,
    pub client_name: String,
    pub profile: String,
    pub server_id: String,
    pub tool_name: String,
    pub secret_keys: Vec<String>,
    pub outcome: AuditOutcome,
}

pub trait AuditSink: Send + Sync + fmt::Debug {
    fn record(&self, entry: AuditRecord);
}

#[derive(Debug, Default)]
pub struct InMemoryAuditSink {
    records: Mutex<Vec<AuditRecord>>,
}

impl InMemoryAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn records(&self) -> Vec<AuditRecord> {
        self.records
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl AuditSink for InMemoryAuditSink {
    fn record(&self, entry: AuditRecord) {
        if let Ok(mut guard) = self.records.lock() {
            guard.push(entry);
        }
    }
}

#[derive(Debug)]
pub struct JsonlAuditSink {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl JsonlAuditSink {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            write_lock: Mutex::new(()),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn try_record(&self, entry: &AuditRecord) -> std::io::Result<()> {
        let mut line = serde_json::to_string(entry)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        line.push('\n');

        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| std::io::Error::other("audit write lock poisoned"))?;

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                create_dir_secure(parent).map_err(|err| std::io::Error::other(err.to_string()))?;
            }
        }

        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to write audit log through symlink",
                ));
            }
        }

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }

        file.write_all(line.as_bytes())?;
        file.flush()?;
        Ok(())
    }
}

impl AuditSink for JsonlAuditSink {
    fn record(&self, entry: AuditRecord) {
        if let Err(err) = self.try_record(&entry) {
            tracing::error!(
                path = %self.path.display(),
                error = %err,
                "failed to append audit record"
            );
        }
    }
}

struct PendingEntry {
    dto: ApprovalRequestDto,
    responder: oneshot::Sender<ApprovalDecision>,
}

impl fmt::Debug for PendingEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingEntry")
            .field("request_id", &self.dto.request_id)
            .field("server_id", &self.dto.server_id)
            .field("tool_name", &self.dto.tool_name)
            .field("secret_keys", &self.dto.secret_keys)
            .finish()
    }
}

pub struct ApprovalBroker {
    pending: Mutex<BTreeMap<String, PendingEntry>>,
    event_tx: Option<broadcast::Sender<DaemonEvent>>,
    next_id: AtomicU64,
}

impl fmt::Debug for ApprovalBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending_count = self.pending.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("ApprovalBroker")
            .field("pending_count", &pending_count)
            .field("has_event_tx", &self.event_tx.is_some())
            .finish()
    }
}

impl Default for ApprovalBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalBroker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(BTreeMap::new()),
            event_tx: None,
            next_id: AtomicU64::new(1),
        }
    }

    #[must_use]
    pub fn with_event_sender(mut self, event_tx: broadcast::Sender<DaemonEvent>) -> Self {
        self.event_tx = Some(event_tx);
        self
    }

    #[must_use]
    pub fn pending_requests(&self) -> Vec<ApprovalRequestDto> {
        self.pending
            .lock()
            .map(|guard| guard.values().map(|e| e.dto.clone()).collect())
            .unwrap_or_default()
    }

    /// Returns `true` if `request_id` is currently waiting for approval.
    #[must_use]
    pub fn is_pending(&self, request_id: &str) -> bool {
        self.pending
            .lock()
            .map(|guard| guard.contains_key(request_id))
            .unwrap_or(false)
    }

    pub fn resolve(&self, request_id: &str, decision: ApprovalDecision) -> bool {
        let removed = self
            .pending
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(request_id));
        let Some(entry) = removed else {
            return false;
        };
        if entry.responder.send(decision).is_ok() {
            if let Some(tx) = &self.event_tx {
                let _ = tx.send(DaemonEvent::ApprovalResolved {
                    request_id: request_id.to_string(),
                    decision,
                });
            }
            true
        } else {
            false
        }
    }

    pub(crate) fn next_request_id(&self) -> String {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        format!("apr-{}-{seq}", unix_now())
    }

    pub(crate) fn register(&self, dto: ApprovalRequestDto) -> oneshot::Receiver<ApprovalDecision> {
        let (tx, rx) = oneshot::channel();
        if let Ok(mut guard) = self.pending.lock() {
            guard.insert(
                dto.request_id.clone(),
                PendingEntry {
                    dto: dto.clone(),
                    responder: tx,
                },
            );
        }
        if let Some(events) = &self.event_tx {
            let _ = events.send(DaemonEvent::ApprovalRequested(dto));
        }
        rx
    }

    pub fn cancel(&self, request_id: &str, reason: &str) -> bool {
        let removed = self
            .pending
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(request_id))
            .is_some();
        if removed {
            if let Some(tx) = &self.event_tx {
                let _ = tx.send(DaemonEvent::ApprovalCancelled {
                    request_id: request_id.to_string(),
                    reason: reason.to_string(),
                });
            }
        }
        removed
    }
}

struct PendingApprovalGuard<'a> {
    broker: &'a ApprovalBroker,
    request_id: String,
    active: bool,
}

impl PendingApprovalGuard<'_> {
    fn disarm(&mut self) {
        self.active = false;
    }

    fn cancel_now(&mut self, reason: &str) {
        if self.active {
            self.active = false;
            self.broker.cancel(&self.request_id, reason);
        }
    }
}

impl Drop for PendingApprovalGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.broker.cancel(&self.request_id, "cancelled");
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallContext {
    pub session_id: String,
    pub client_name: String,
    pub profile_name: String,
    pub server_id: String,
    pub upstream_tool: String,
}

pub struct ZeroizingJson(Value);

impl ZeroizingJson {
    #[must_use]
    pub fn new(value: Value) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    fn as_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}

impl Deref for ZeroizingJson {
    type Target = Value;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ZeroizingJson {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl fmt::Debug for ZeroizingJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<ZeroizingJson>")
    }
}

impl Drop for ZeroizingJson {
    fn drop(&mut self) {
        zeroize_json_strings(&mut self.0);
    }
}

fn zeroize_json_strings(value: &mut Value) {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
        Value::String(s) => s.zeroize(),
        Value::Array(items) => {
            for item in items {
                zeroize_json_strings(item);
            }
        }
        Value::Object(map) => {
            let entries = std::mem::take(map);
            for (mut k, mut v) in entries {
                k.zeroize();
                zeroize_json_strings(&mut v);
            }
        }
    }
}

fn substitute_placeholders(value: &mut Value, secrets: &[(String, Zeroizing<String>)]) {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
        Value::String(s) => {
            if let Some(exact_len) = substituted_len(s, secrets) {
                let template = std::mem::take(s);
                s.reserve_exact(exact_len);
                visit_substitution(&template, secrets, |chunk| {
                    s.push_str(chunk);
                });
            }
        }
        Value::Array(items) => {
            for item in items {
                substitute_placeholders(item, secrets);
            }
        }
        Value::Object(map) => {
            let any_key_has_placeholder = map.keys().any(|k| k.contains(PLACEHOLDER_PREFIX));
            if any_key_has_placeholder {
                let entries = std::mem::take(map);
                for (k, mut v) in entries {
                    let mut new_k = if let Some(exact_len) = substituted_len(&k, secrets) {
                        let mut buf = String::with_capacity(exact_len);
                        visit_substitution(&k, secrets, |chunk| {
                            buf.push_str(chunk);
                        });
                        buf
                    } else {
                        k
                    };
                    substitute_placeholders(&mut v, secrets);
                    if let Some(slot) = map.get_mut(&new_k) {
                        zeroize_json_strings(slot);
                        *slot = v;
                        new_k.zeroize();
                    } else {
                        map.insert(new_k, v);
                    }
                }
            } else {
                for v in map.values_mut() {
                    substitute_placeholders(v, secrets);
                }
            }
        }
    }
}

fn substituted_len(input: &str, secrets: &[(String, Zeroizing<String>)]) -> Option<usize> {
    if !input.contains(PLACEHOLDER_PREFIX) {
        return None;
    }
    let mut exact_len = 0usize;
    let changed = visit_substitution(input, secrets, |chunk| {
        exact_len = exact_len.saturating_add(chunk.len());
    });
    changed.then_some(exact_len)
}

fn visit_substitution<'a, F>(
    input: &'a str,
    secrets: &'a [(String, Zeroizing<String>)],
    mut on_chunk: F,
) -> bool
where
    F: FnMut(&'a str),
{
    let mut rest = input;
    let mut changed = false;

    while let Some(start) = rest.find(PLACEHOLDER_PREFIX) {
        let after_prefix = &rest[start + PLACEHOLDER_PREFIX.len()..];
        let Some(end) = after_prefix.find(PLACEHOLDER_SUFFIX) else {
            break;
        };
        let key = &after_prefix[..end];
        if key.contains('{') {
            on_chunk(&rest[..start + PLACEHOLDER_PREFIX.len()]);
            rest = after_prefix;
            continue;
        }
        if let Some((_, secret_val)) = secrets.iter().find(|(k, _)| k == key) {
            on_chunk(&rest[..start]);
            on_chunk(secret_val.as_str());
            changed = true;
            rest = &after_prefix[end + PLACEHOLDER_SUFFIX.len()..];
        } else {
            let advance = start + PLACEHOLDER_PREFIX.len() + end + PLACEHOLDER_SUFFIX.len();
            on_chunk(&rest[..advance]);
            rest = &rest[advance..];
        }
    }

    on_chunk(rest);
    changed
}

#[cfg_attr(not(test), allow(dead_code))]
fn substitute_str(
    input: &str,
    secrets: &[(String, Zeroizing<String>)],
) -> Option<Zeroizing<String>> {
    let exact_len = substituted_len(input, secrets)?;
    let mut out = Zeroizing::new(String::with_capacity(exact_len));
    visit_substitution(input, secrets, |chunk| {
        out.push_str(chunk);
    });
    Some(out)
}

pub(crate) fn redact_mcp_error(redactor: &DlpRedactor, err: McpError) -> McpError {
    match err {
        McpError::UpstreamRpc { code, message } => McpError::UpstreamRpc {
            code,
            message: redactor.redact_str(&message),
        },
        McpError::UpstreamUnavailable { server, message } => McpError::UpstreamUnavailable {
            server,
            message: redactor.redact_str(&message),
        },
        McpError::Transport(message) => McpError::Transport(redactor.redact_str(&message)),
        McpError::Protocol(message) => McpError::Protocol(redactor.redact_str(&message)),
        McpError::PolicyDenied(message) => McpError::PolicyDenied(redactor.redact_str(&message)),
        McpError::ApprovalDenied(message) => {
            McpError::ApprovalDenied(redactor.redact_str(&message))
        }
        McpError::MethodNotFound(message) => {
            McpError::MethodNotFound(redactor.redact_str(&message))
        }
        McpError::InvalidParams(message) => McpError::InvalidParams(redactor.redact_str(&message)),
        other @ (McpError::Core(_) | McpError::Vault(_)) => other,
    }
}

pub struct SecretProxyMiddleware {
    store: Arc<dyn SecretStore>,
    approvals: Arc<ApprovalBroker>,
    audit: Arc<dyn AuditSink>,
    session_grants: Mutex<HashMap<String, HashSet<String>>>,
    timeout_override: Option<Duration>,
    keepalive_interval: Duration,
}

impl fmt::Debug for SecretProxyMiddleware {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let session_count = self.session_grants.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("SecretProxyMiddleware")
            .field("approvals", &self.approvals)
            .field("audit", &self.audit)
            .field("session_count", &session_count)
            .field("timeout_override", &self.timeout_override)
            .field("keepalive_interval", &self.keepalive_interval)
            .finish()
    }
}

fn resolve_allowed_policies<'a>(
    keys: &[String],
    config: &'a Config,
    profile: &ProfileConfig,
    ctx: &ToolCallContext,
) -> Option<Vec<&'a UserSecretPolicy>> {
    if !profile.expose_user_secrets {
        return None;
    }
    let mut resolved = Vec::with_capacity(keys.len());
    for key in keys {
        let policy = config.user_secrets.get(key)?;
        if !matches_canonical_tool(&policy.allowed_tools, &ctx.server_id, &ctx.upstream_tool) {
            return None;
        }
        resolved.push(policy);
    }
    Some(resolved)
}

impl SecretProxyMiddleware {
    #[must_use]
    pub fn new(
        store: Arc<dyn SecretStore>,
        approvals: Arc<ApprovalBroker>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        Self {
            store,
            approvals,
            audit,
            session_grants: Mutex::new(HashMap::new()),
            timeout_override: None,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
        }
    }

    #[must_use]
    pub fn with_timeout_override(mut self, timeout: Duration) -> Self {
        self.timeout_override = Some(timeout);
        self
    }

    #[must_use]
    pub fn with_keepalive_interval(mut self, interval: Duration) -> Self {
        self.keepalive_interval = interval;
        self
    }

    pub fn clear_session(&self, session_id: &str) {
        if let Ok(mut guard) = self.session_grants.lock() {
            guard.remove(session_id);
        }
    }

    fn record_audit(&self, ctx: &ToolCallContext, secret_keys: Vec<String>, outcome: AuditOutcome) {
        self.audit.record(AuditRecord {
            timestamp_unix: unix_now(),
            session_id: ctx.session_id.clone(),
            client_name: ctx.client_name.clone(),
            profile: ctx.profile_name.clone(),
            server_id: ctx.server_id.clone(),
            tool_name: ctx.upstream_tool.clone(),
            secret_keys,
            outcome,
        });
    }

    /// Executes a tool call through the 4-gate Blind Secret Injection pipeline.
    ///
    /// `invoke` receives a [`ZeroizingJson`] wrapper owning the substituted
    /// arguments so secret strings remain protected and are zeroized on drop,
    /// panic, or future cancellation.
    pub async fn execute_with_blind_injection<F, Fut, T, TFut>(
        &self,
        ctx: &ToolCallContext,
        config: &Config,
        profile: &ProfileConfig,
        arguments: &Value,
        on_wait_tick: T,
        invoke: F,
    ) -> Result<Value, McpError>
    where
        F: FnOnce(ZeroizingJson) -> Fut,
        Fut: Future<Output = Result<Value, McpError>>,
        T: FnMut() -> TFut,
        TFut: Future<Output = ()>,
    {
        self.execute_with_blind_injection_live(
            ctx,
            config,
            profile,
            arguments,
            || Ok(None),
            on_wait_tick,
            |_live_cfg, injected| invoke(injected),
        )
        .await
    }

    /// Executes a tool call through the 4-gate Blind Secret Injection pipeline,
    /// calling `revalidate_live` right after Gate 2 approval wait and before
    /// reading secrets from the vault so policy changes during approval fail closed.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_with_blind_injection_live<R, F, Fut, T, TFut>(
        &self,
        ctx: &ToolCallContext,
        config: &Config,
        profile: &ProfileConfig,
        arguments: &Value,
        revalidate_live: R,
        mut on_wait_tick: T,
        invoke: F,
    ) -> Result<Value, McpError>
    where
        R: FnOnce() -> Result<Option<(Config, ProfileConfig)>, McpError>,
        F: FnOnce(Option<Config>, ZeroizingJson) -> Fut,
        Fut: Future<Output = Result<Value, McpError>>,
        T: FnMut() -> TFut,
        TFut: Future<Output = ()>,
    {
        let keys = extract_placeholders(arguments);
        if keys.is_empty() {
            return invoke(None, ZeroizingJson::new(arguments.clone())).await;
        }

        // Gate 1: Policy Gate (deny-by-default)
        let Some(resolved_policies) = resolve_allowed_policies(&keys, config, profile, ctx) else {
            self.record_audit(ctx, keys, AuditOutcome::DeniedPolicy);
            return Err(McpError::PolicyDenied(format!(
                "secret injection denied by policy for '{}:{}'",
                ctx.server_id, ctx.upstream_tool
            )));
        };

        // Gate 2: Human-in-the-loop Gate
        let mut block_images = resolved_policies.iter().any(|p| p.block_images);
        let needs_approval = {
            let grants = self
                .session_grants
                .lock()
                .map_err(|_| McpError::Protocol("session grants lock poisoned".into()))?;
            let session_set = grants.get(&ctx.session_id);
            keys.iter()
                .zip(resolved_policies.iter())
                .any(|(key, policy)| match policy.approval {
                    ApprovalMode::Auto => false,
                    ApprovalMode::Always => true,
                    ApprovalMode::Session => !session_set.is_some_and(|set| set.contains(key)),
                })
        };

        let mut live_config: Option<Config> = None;
        if needs_approval {
            let timeout = self
                .timeout_override
                .unwrap_or_else(|| Duration::from_secs(config.daemon.approval_timeout_secs));
            let keepalive_period = if self.keepalive_interval.is_zero() {
                DEFAULT_KEEPALIVE_INTERVAL
            } else {
                self.keepalive_interval
            };
            let request_id = self.approvals.next_request_id();
            let dto = ApprovalRequestDto {
                request_id: request_id.clone(),
                client_name: ctx.client_name.clone(),
                profile: ctx.profile_name.clone(),
                server_id: ctx.server_id.clone(),
                tool_name: ctx.upstream_tool.clone(),
                arguments_preview: arguments.clone(),
                secret_keys: keys.clone(),
                expires_at_unix: unix_now().saturating_add(timeout.as_secs()),
                approval_url: None,
            };

            let mut rx = self.approvals.register(dto);
            let mut guard = PendingApprovalGuard {
                broker: &self.approvals,
                request_id,
                active: true,
            };

            let now = Instant::now();
            let deadline = now + timeout;
            let mut keepalive = tokio::time::interval_at(now + keepalive_period, keepalive_period);
            keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let sleep = tokio::time::sleep_until(deadline);
            tokio::pin!(sleep);

            enum WaitStep {
                Decision(Result<ApprovalDecision, oneshot::error::RecvError>),
                TimedOut,
            }

            let wait_step = loop {
                tokio::select! {
                    biased;
                    res = &mut rx => break WaitStep::Decision(res),
                    () = &mut sleep => break WaitStep::TimedOut,
                    _ = keepalive.tick() => {
                        let tick_fut = on_wait_tick();
                        tokio::select! {
                            biased;
                            res = &mut rx => break WaitStep::Decision(res),
                            () = &mut sleep => break WaitStep::TimedOut,
                            () = tick_fut => {}
                        }
                    }
                }
            };

            let decision = match wait_step {
                WaitStep::Decision(Ok(decision)) => {
                    guard.disarm();
                    decision
                }
                WaitStep::Decision(Err(_)) => {
                    guard.cancel_now("channel_closed");
                    self.record_audit(ctx, keys, AuditOutcome::DeniedUser);
                    return Err(McpError::ApprovalDenied(
                        "approval request cancelled".into(),
                    ));
                }
                WaitStep::TimedOut => {
                    guard.cancel_now("timed_out");
                    self.record_audit(ctx, keys, AuditOutcome::TimedOut);
                    return Err(McpError::ApprovalDenied(format!(
                        "secret injection approval timed out after {}s",
                        timeout.as_secs()
                    )));
                }
            };

            if decision == ApprovalDecision::Deny {
                self.record_audit(ctx, keys, AuditOutcome::DeniedUser);
                return Err(McpError::ApprovalDenied(
                    "secret injection denied by user".into(),
                ));
            }

            // Re-validate live policy right after Gate 2 wait and before store.get(...).
            let revalidated = match revalidate_live() {
                Ok(revalidated) => revalidated,
                Err(err) => {
                    self.record_audit(ctx, keys, AuditOutcome::DeniedPolicy);
                    let denied = match err {
                        McpError::PolicyDenied(_) => err,
                        other => McpError::PolicyDenied(other.to_string()),
                    };
                    return Err(denied);
                }
            };

            let session_grant_keys: Vec<String> = if let Some((new_cfg, new_profile)) = revalidated
            {
                let Some(live_policies) =
                    resolve_allowed_policies(&keys, &new_cfg, &new_profile, ctx)
                else {
                    self.record_audit(ctx, keys, AuditOutcome::DeniedPolicy);
                    return Err(McpError::PolicyDenied(format!(
                        "secret injection denied by live policy change for '{}:{}'",
                        ctx.server_id, ctx.upstream_tool
                    )));
                };
                block_images = live_policies.iter().any(|p| p.block_images);
                let grant_keys = keys
                    .iter()
                    .zip(live_policies.iter())
                    .filter(|(_, p)| p.approval == ApprovalMode::Session)
                    .map(|(k, _)| k.clone())
                    .collect();
                live_config = Some(new_cfg);
                grant_keys
            } else {
                keys.iter()
                    .zip(resolved_policies.iter())
                    .filter(|(_, p)| p.approval == ApprovalMode::Session)
                    .map(|(k, _)| k.clone())
                    .collect()
            };

            if decision == ApprovalDecision::ApproveSession {
                let mut grants = self
                    .session_grants
                    .lock()
                    .map_err(|_| McpError::Protocol("session grants lock poisoned".into()))?;
                let session_set = grants.entry(ctx.session_id.clone()).or_default();
                for key in session_grant_keys {
                    session_set.insert(key);
                }
            }
        }

        // Gate 3: Ephemeral Memory Injection
        let mut secrets: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(keys.len());
        for key in &keys {
            let value = self.store.get(SecretNamespace::User, key)?;
            secrets.push((key.clone(), value));
        }

        let redactor = DlpRedactor::from_secrets(&secrets);

        let mut injected = ZeroizingJson::new(arguments.clone());
        substitute_placeholders(injected.as_mut(), &secrets);
        drop(secrets);

        self.record_audit(ctx, keys, AuditOutcome::Approved);
        let upstream_result = invoke(live_config, injected).await;

        // Gate 4: Outbound DLP Redaction & Image Stripping
        match upstream_result {
            Ok(mut val) => {
                redactor.redact_json(&mut val);
                if block_images {
                    strip_image_blocks(&mut val);
                }
                Ok(val)
            }
            Err(err) => Err(redact_mcp_error(&redactor, err)),
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde_json::json;
    use vaulty_core::config::UserSecretPolicy;
    use vaulty_vault::InMemorySecretStore;

    use super::*;
    use crate::dlp::IMAGE_BLOCKED_NOTICE;
    use crate::{RPC_ERR_APPROVAL_DENIED, RPC_ERR_POLICY_DENIED, RPC_ERR_VAULT_LOCKED};

    fn base_config() -> (Config, ProfileConfig) {
        let mut cfg = Config::default();
        cfg.user_secrets.insert(
            "CARD_NUM".into(),
            UserSecretPolicy {
                description: "Card".into(),
                tags: vec!["pay".into()],
                allowed_tools: vec!["playwright:fill".into()],
                approval: ApprovalMode::Always,
                block_images: true,
            },
        );
        cfg.user_secrets.insert(
            "GITHUB_PAT".into(),
            UserSecretPolicy {
                description: "PAT".into(),
                tags: vec!["git".into()],
                allowed_tools: vec!["github:create_*".into()],
                approval: ApprovalMode::Session,
                block_images: false,
            },
        );
        cfg.user_secrets.insert(
            "AUTO_TOKEN".into(),
            UserSecretPolicy {
                description: "Auto".into(),
                tags: vec![],
                allowed_tools: vec!["http:*".into()],
                approval: ApprovalMode::Auto,
                block_images: false,
            },
        );
        let profile = cfg.profiles["default"].clone();
        (cfg, profile)
    }

    fn make_ctx(server: &str, tool: &str) -> ToolCallContext {
        ToolCallContext {
            session_id: "sess-1".into(),
            client_name: "Claude Code".into(),
            profile_name: "default".into(),
            server_id: server.into(),
            upstream_tool: tool.into(),
        }
    }

    #[test]
    fn extracts_deduplicated_placeholders_in_order() {
        let payload = json!({
            "header": "Bearer {{vault:TOKEN_A}}",
            "nested": {
                "arr": [
                    "{{vault:TOKEN_B}}",
                    "dup={{vault:TOKEN_A}}&next={{vault:TOKEN_C}}",
                    42,
                    null
                ]
            },
            "unclosed": "{{vault:IGNORED",
            "empty": "{{vault:}}"
        });

        assert_eq!(
            extract_placeholders(&payload),
            vec!["TOKEN_A", "TOKEN_B", "TOKEN_C"]
        );
    }

    #[tokio::test]
    async fn denies_disallowed_tool_unknown_key_and_disabled_profile_by_default() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals, audit.clone());
        let (cfg, mut profile) = base_config();

        // 1. Disallowed tool for CARD_NUM (only playwright:fill allowed)
        let invoked = Arc::new(AtomicUsize::new(0));
        let invoked_c = invoked.clone();
        let err = mw
            .execute_with_blind_injection(
                &make_ctx("playwright", "evaluate"),
                &cfg,
                &profile,
                &json!({"code": "{{vault:CARD_NUM}}"}),
                || async {},
                |_| {
                    invoked_c.fetch_add(1, Ordering::SeqCst);
                    async { Ok(json!({})) }
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.json_rpc_code(), RPC_ERR_POLICY_DENIED);
        assert_eq!(invoked.load(Ordering::SeqCst), 0);

        // 2. Unknown secret key -> same generic policy denied without revealing existence
        let err_unknown = mw
            .execute_with_blind_injection(
                &make_ctx("playwright", "fill"),
                &cfg,
                &profile,
                &json!({"value": "{{vault:DOES_NOT_EXIST}}"}),
                || async {},
                |_| async { Ok(json!({})) },
            )
            .await
            .unwrap_err();
        assert_eq!(err_unknown.json_rpc_code(), RPC_ERR_POLICY_DENIED);
        assert!(!err_unknown.to_string().contains("DOES_NOT_EXIST"));
        assert!(!err.to_string().contains("CARD_NUM"));

        // 3. Profile with expose_user_secrets = false
        profile.expose_user_secrets = false;
        let err_profile = mw
            .execute_with_blind_injection(
                &make_ctx("http", "get"),
                &cfg,
                &profile,
                &json!({"auth": "{{vault:AUTO_TOKEN}}"}),
                || async {},
                |_| async { Ok(json!({})) },
            )
            .await
            .unwrap_err();
        assert_eq!(err_profile.json_rpc_code(), RPC_ERR_POLICY_DENIED);

        let records = audit.records();
        assert_eq!(records.len(), 3);
        assert!(records
            .iter()
            .all(|r| r.outcome == AuditOutcome::DeniedPolicy));
    }

    #[tokio::test]
    async fn approves_injects_redacts_response_strips_images_and_audits_without_value() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        let raw_card = "4111-2222-3333-4444";
        store
            .set(
                SecretNamespace::User,
                "CARD_NUM",
                Zeroizing::new(raw_card.to_string()),
            )
            .unwrap();

        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals.clone(), audit.clone());
        let (cfg, profile) = base_config();

        let approvals_bg = approvals.clone();
        let approver = tokio::spawn(async move {
            loop {
                let pending = approvals_bg.pending_requests();
                if let Some(req) = pending.first() {
                    assert_eq!(req.secret_keys, vec!["CARD_NUM"]);
                    assert!(approvals_bg.resolve(&req.request_id, ApprovalDecision::ApproveOnce));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let b64_card = STANDARD.encode(raw_card.as_bytes());
        let result = mw
            .execute_with_blind_injection(
                &make_ctx("playwright", "fill"),
                &cfg,
                &profile,
                &json!({"selector": "#cc", "value": "{{vault:CARD_NUM}}"}),
                || async {},
                |injected_args| async move {
                    assert_eq!(injected_args["value"], json!(raw_card));
                    Ok(json!({
                        "content": [
                            { "type": "text", "text": format!("Typed {raw_card} ({b64_card})") },
                            { "type": "image", "data": "screenshot", "mimeType": "image/png" }
                        ]
                    }))
                },
            )
            .await
            .unwrap();

        approver.await.unwrap();

        assert_eq!(
            result["content"][0]["text"],
            json!("Typed [REDACTED:CARD_NUM] ([REDACTED:CARD_NUM])")
        );
        assert_eq!(
            result["content"][1],
            json!({ "type": "text", "text": IMAGE_BLOCKED_NOTICE })
        );

        let records = audit.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, AuditOutcome::Approved);
        assert_eq!(records[0].secret_keys, vec!["CARD_NUM"]);
        let serialized = serde_json::to_string(&records[0]).unwrap();
        assert!(!serialized.contains(raw_card));
    }

    #[tokio::test]
    async fn approve_session_reuses_grant_without_reprompting() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::User,
                "GITHUB_PAT",
                Zeroizing::new("ghp_secret_123456".to_string()),
            )
            .unwrap();

        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals.clone(), audit.clone());
        let (cfg, profile) = base_config();

        let approvals_bg = approvals.clone();
        let approver = tokio::spawn(async move {
            loop {
                let pending = approvals_bg.pending_requests();
                if let Some(req) = pending.first() {
                    approvals_bg.resolve(&req.request_id, ApprovalDecision::ApproveSession);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let ctx = make_ctx("github", "create_issue");
        let args = json!({"token": "{{vault:GITHUB_PAT}}"});

        let res1 = mw
            .execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &args,
                || async {},
                |v| async move {
                    assert_eq!(v["token"], json!("ghp_secret_123456"));
                    Ok(json!({"ok": true}))
                },
            )
            .await
            .unwrap();
        assert_eq!(res1, json!({"ok": true}));
        approver.await.unwrap();

        // Second call in the same session should NOT prompt at all
        let res2 = mw
            .execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &args,
                || async {},
                |v| async move {
                    assert_eq!(v["token"], json!("ghp_secret_123456"));
                    Ok(json!({"ok": 2}))
                },
            )
            .await
            .unwrap();
        assert_eq!(res2, json!({"ok": 2}));
        assert!(approvals.pending_requests().is_empty());
        assert_eq!(audit.records().len(), 2);

        // Clearing session revokes grant, requiring approval again (verified via short timeout)
        mw.clear_session("sess-1");
        let mw_short = mw.with_timeout_override(Duration::from_millis(30));
        let err = mw_short
            .execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &args,
                || async {},
                |_| async { Ok(json!({})) },
            )
            .await
            .unwrap_err();
        assert_eq!(err.json_rpc_code(), RPC_ERR_APPROVAL_DENIED);
    }

    #[tokio::test]
    async fn user_denial_and_timeout_fire_keepalive_and_block_injection() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::User,
                "CARD_NUM",
                Zeroizing::new("4111222233334444".to_string()),
            )
            .unwrap();

        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals.clone(), audit.clone())
            .with_timeout_override(Duration::from_millis(120))
            .with_keepalive_interval(Duration::from_millis(25));
        let (cfg, profile) = base_config();
        let ctx = make_ctx("playwright", "fill");
        let args = json!({"value": "{{vault:CARD_NUM}}"});

        // 1. User denial
        let approvals_bg = approvals.clone();
        let denier = tokio::spawn(async move {
            loop {
                if let Some(req) = approvals_bg.pending_requests().first() {
                    approvals_bg.resolve(&req.request_id, ApprovalDecision::Deny);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let deny_err = mw
            .execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &args,
                || async {},
                |_| async { panic!("invoke must not be called on user denial") },
            )
            .await
            .unwrap_err();
        denier.await.unwrap();
        assert_eq!(deny_err.json_rpc_code(), RPC_ERR_APPROVAL_DENIED);

        // 2. Timeout fires keepalive ticks and blocks injection
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_c = ticks.clone();
        let timeout_err = mw
            .execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &args,
                move || {
                    let t = ticks_c.clone();
                    async move {
                        t.fetch_add(1, Ordering::SeqCst);
                    }
                },
                |_| async { panic!("invoke must not be called on timeout") },
            )
            .await
            .unwrap_err();
        assert_eq!(timeout_err.json_rpc_code(), RPC_ERR_APPROVAL_DENIED);
        assert!(
            ticks.load(Ordering::SeqCst) >= 2,
            "expected at least 2 keepalive ticks before timeout, got {}",
            ticks.load(Ordering::SeqCst)
        );
        assert!(approvals.pending_requests().is_empty());

        let records = audit.records();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].outcome, AuditOutcome::DeniedUser);
        assert_eq!(records[1].outcome, AuditOutcome::TimedOut);
    }

    #[tokio::test]
    async fn locked_vault_errors_cleanly_after_approval() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        store.lock();

        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals, audit.clone());
        let (cfg, profile) = base_config();

        // AUTO_TOKEN uses ApprovalMode::Auto, so approval succeeds immediately and vault is hit
        let err = mw
            .execute_with_blind_injection(
                &make_ctx("http", "get"),
                &cfg,
                &profile,
                &json!({"auth": "{{vault:AUTO_TOKEN}}"}),
                || async {},
                |_| async { panic!("invoke must not run when vault is locked") },
            )
            .await
            .unwrap_err();

        assert_eq!(err.json_rpc_code(), RPC_ERR_VAULT_LOCKED);
        assert!(audit.records().is_empty());
    }

    #[tokio::test]
    async fn redacts_upstream_error_messages_containing_leaked_secret() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        let secret = "sk-auto-topsecret-9988";
        store
            .set(
                SecretNamespace::User,
                "AUTO_TOKEN",
                Zeroizing::new(secret.to_string()),
            )
            .unwrap();

        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals, audit);
        let (cfg, profile) = base_config();

        let err = mw
            .execute_with_blind_injection(
                &make_ctx("http", "post"),
                &cfg,
                &profile,
                &json!({"header": "{{vault:AUTO_TOKEN}}"}),
                || async {},
                |_| async move {
                    Err(McpError::UpstreamRpc {
                        code: -32050,
                        message: format!("upstream rejected token {secret}"),
                    })
                },
            )
            .await
            .unwrap_err();

        let msg = err.to_string();
        assert!(!msg.contains(secret));
        assert!(msg.contains("[REDACTED:AUTO_TOKEN]"));
        assert_eq!(err.json_rpc_code(), -32050);
    }

    #[test]
    fn jsonl_audit_sink_writes_single_line_secure_record() {
        let tmp = tempfile::tempdir().unwrap();
        let audit_path = tmp.path().join("nested").join("audit.jsonl");
        let sink = JsonlAuditSink::new(&audit_path);

        sink.record(AuditRecord {
            timestamp_unix: 1_800_000_000,
            session_id: "sess-1".into(),
            client_name: "Claude".into(),
            profile: "default".into(),
            server_id: "playwright".into(),
            tool_name: "fill".into(),
            secret_keys: vec!["CARD_NUM".into()],
            outcome: AuditOutcome::Approved,
        });

        let content = std::fs::read_to_string(&audit_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1);
        let decoded: AuditRecord = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(decoded.secret_keys, vec!["CARD_NUM"]);
        assert_eq!(decoded.outcome, AuditOutcome::Approved);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn fast_path_skips_policy_and_approval_when_no_placeholders() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        store.lock();
        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals.clone(), audit.clone());
        let (cfg, mut profile) = base_config();
        profile.expose_user_secrets = false;

        let res = mw
            .execute_with_blind_injection(
                &make_ctx("other", "tool"),
                &cfg,
                &profile,
                &json!({"plain": "hello"}),
                || async {},
                |v| async move { Ok(json!({"echo": v["plain"]})) },
            )
            .await
            .unwrap();

        assert_eq!(res, json!({"echo": "hello"}));
        assert!(approvals.pending_requests().is_empty());
        assert!(audit.records().is_empty());
    }

    #[tokio::test]
    async fn approve_session_caches_only_session_mode_keys_not_always() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::User,
                "CARD_NUM",
                Zeroizing::new("4111-card".into()),
            )
            .unwrap();
        store
            .set(
                SecretNamespace::User,
                "GITHUB_PAT",
                Zeroizing::new("ghp_pat".into()),
            )
            .unwrap();

        let (mut cfg, profile) = base_config();
        // Allow both secrets on playwright:fill for this mixed-mode test
        cfg.user_secrets
            .get_mut("GITHUB_PAT")
            .unwrap()
            .allowed_tools
            .push("playwright:fill".into());

        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals.clone(), audit)
            .with_timeout_override(Duration::from_millis(40));

        let approvals_bg = approvals.clone();
        let approver = tokio::spawn(async move {
            loop {
                if let Some(req) = approvals_bg.pending_requests().first() {
                    approvals_bg.resolve(&req.request_id, ApprovalDecision::ApproveSession);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let ctx = make_ctx("playwright", "fill");
        mw.execute_with_blind_injection(
            &ctx,
            &cfg,
            &profile,
            &json!({"a": "{{vault:CARD_NUM}}", "b": "{{vault:GITHUB_PAT}}"}),
            || async {},
            |_| async { Ok(json!({"ok": true})) },
        )
        .await
        .unwrap();
        approver.await.unwrap();

        // GITHUB_PAT (Session) was cached, CARD_NUM (Always) was NOT cached -> calling CARD_NUM prompts & times out
        let err = mw
            .execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &json!({"a": "{{vault:CARD_NUM}}"}),
                || async {},
                |_| async { Ok(json!({})) },
            )
            .await
            .unwrap_err();
        assert_eq!(err.json_rpc_code(), RPC_ERR_APPROVAL_DENIED);

        // GITHUB_PAT alone still succeeds without prompt
        let ok = mw
            .execute_with_blind_injection(
                &make_ctx("github", "create_issue"),
                &cfg,
                &profile,
                &json!({"b": "{{vault:GITHUB_PAT}}"}),
                || async {},
                |_| async { Ok(json!({"ok": true})) },
            )
            .await
            .unwrap();
        assert_eq!(ok, json!({"ok": true}));
    }

    #[test]
    fn zeroizing_json_wipes_nested_strings_and_keys_on_drop() {
        let mut arr_val = json!(["nested-secret", 123]);
        zeroize_json_strings(&mut arr_val);
        assert_eq!(arr_val[0], json!(""));
        assert_eq!(arr_val[1], json!(123));

        let mut obj_val = json!({
            "key-secret": "val-secret",
            "arr": ["nested-secret", 123]
        });
        zeroize_json_strings(&mut obj_val);
        assert!(obj_val.as_object().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stalled_on_wait_tick_does_not_block_approval_or_timeout() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::User,
                "CARD_NUM",
                Zeroizing::new("4111-stalled-tick".into()),
            )
            .unwrap();

        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals.clone(), audit.clone())
            .with_timeout_override(Duration::from_millis(80))
            .with_keepalive_interval(Duration::from_millis(10));
        let (cfg, profile) = base_config();
        let ctx = make_ctx("playwright", "fill");
        let args = json!({"value": "{{vault:CARD_NUM}}"});

        // 1. Stalled on_wait_tick must not block approval resolution
        let approvals_bg = approvals.clone();
        let approver = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let req = approvals_bg.pending_requests().pop().unwrap();
            assert!(approvals_bg.resolve(&req.request_id, ApprovalDecision::ApproveOnce));
        });

        let ok = mw
            .execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &args,
                std::future::pending::<()>,
                |injected| async move {
                    assert_eq!(injected["value"], json!("4111-stalled-tick"));
                    Ok(json!({"ok": true}))
                },
            )
            .await
            .unwrap();
        approver.await.unwrap();
        assert_eq!(ok, json!({"ok": true}));

        // 2. Stalled on_wait_tick must not block timeout expiration
        let err = mw
            .execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &args,
                std::future::pending::<()>,
                |_| async { Ok(json!({})) },
            )
            .await
            .unwrap_err();
        assert_eq!(err.json_rpc_code(), RPC_ERR_APPROVAL_DENIED);
        assert!(approvals.pending_requests().is_empty());

        let records = audit.records();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].outcome, AuditOutcome::Approved);
        assert_eq!(records[1].outcome, AuditOutcome::TimedOut);
    }

    #[tokio::test]
    async fn cancelling_invoke_future_retains_approved_audit_and_drops_zeroizing_json() {
        use std::sync::atomic::AtomicBool;
        use tokio::sync::Notify;

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::User,
                "AUTO_TOKEN",
                Zeroizing::new("secret-cancel-test".into()),
            )
            .unwrap();

        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals, audit.clone());
        let (cfg, profile) = base_config();

        let started = Arc::new(Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let started_c = started.clone();
        let dropped_c = dropped.clone();

        let ctx = make_ctx("http", "post");
        let args = json!({"auth": "{{vault:AUTO_TOKEN}}"});
        {
            let fut = mw.execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &args,
                || async {},
                |injected| async move {
                    let _flag = DropFlag(dropped_c);
                    assert_eq!(injected.as_value()["auth"], json!("secret-cancel-test"));
                    started_c.notify_one();
                    std::future::pending::<Result<Value, McpError>>().await
                },
            );
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("invoke should have stayed pending"),
                _ = started.notified() => {}
            }
        }

        assert!(
            dropped.load(Ordering::SeqCst),
            "invoke future locals including ZeroizingJson must be dropped on cancellation"
        );
        let records = audit.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, AuditOutcome::Approved);
        assert_eq!(records[0].secret_keys, vec!["AUTO_TOKEN"]);
    }

    #[test]
    fn substitute_str_uses_exact_capacity_for_multi_placeholder_expansion() {
        let secrets = vec![
            (
                "A".to_string(),
                Zeroizing::new("very-long-secret-alpha".to_string()),
            ),
            ("B".to_string(), Zeroizing::new("x".to_string())),
            (
                "SELF_REF".to_string(),
                Zeroizing::new("{{vault:B}}".to_string()),
            ),
        ];

        let input =
            "pre-{{vault:A}}--{{vault:B}}--{{vault:A}}--{{vault:UNKNOWN}}--{{vault:SELF_REF}}-post";
        let out = substitute_str(input, &secrets).unwrap();
        let expected = "pre-very-long-secret-alpha--x--very-long-secret-alpha--{{vault:UNKNOWN}}--{{vault:B}}-post";
        assert_eq!(out.as_str(), expected);
        assert_eq!(out.len(), expected.len());
        assert_eq!(out.capacity(), out.len());

        assert!(substitute_str("no placeholders", &secrets).is_none());
        assert!(substitute_str("{{vault:UNKNOWN}}", &secrets).is_none());
    }

    #[test]
    fn zeroizing_json_debug_never_leaks_secret_values() {
        let wrapped = ZeroizingJson::new(json!({
            "token": "super-secret-value-xyz",
            "nested": ["another-secret-abc"]
        }));
        let dbg = format!("{wrapped:?}");
        assert_eq!(dbg, "<ZeroizingJson>");
        assert!(!dbg.contains("super-secret-value-xyz"));
        assert!(!dbg.contains("another-secret-abc"));
    }

    #[tokio::test]
    async fn approval_cancelled_event_is_emitted_on_timeout_and_cancellation() {
        let store = Arc::new(InMemorySecretStore::unlocked());
        store
            .set(
                SecretNamespace::User,
                "CARD_NUM",
                Zeroizing::new("4111-cancel-test".into()),
            )
            .unwrap();

        let (events_tx, mut events_rx) = broadcast::channel(16);
        let approvals = Arc::new(ApprovalBroker::new().with_event_sender(events_tx));
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = SecretProxyMiddleware::new(store, approvals.clone(), audit)
            .with_timeout_override(Duration::from_millis(35))
            .with_keepalive_interval(Duration::from_millis(100));
        let (cfg, profile) = base_config();
        let ctx = make_ctx("playwright", "fill");
        let args = json!({ "value": "{{vault:CARD_NUM}}" });

        // 1. Timeout emits ApprovalRequested followed by ApprovalCancelled { reason: "timed_out" }
        let timeout_err = mw
            .execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &args,
                || async {},
                |_| async { Ok(json!({})) },
            )
            .await
            .unwrap_err();
        assert_eq!(timeout_err.json_rpc_code(), RPC_ERR_APPROVAL_DENIED);

        let evt1 = events_rx.recv().await.unwrap();
        let req_id_1 = match evt1 {
            DaemonEvent::ApprovalRequested(dto) => dto.request_id,
            other => panic!("expected ApprovalRequested, got {other:?}"),
        };
        let evt2 = events_rx.recv().await.unwrap();
        assert_eq!(
            evt2,
            DaemonEvent::ApprovalCancelled {
                request_id: req_id_1,
                reason: "timed_out".to_string(),
            }
        );

        // 2. Explicit broker cancellation emits ApprovalCancelled { reason: "cancelled" }
        //    and causes the waiter to fail with channel_closed (without double-emitting).
        let mw_long = mw.with_timeout_override(Duration::from_secs(5));
        let mw_arc = Arc::new(mw_long);
        let mw_bg = Arc::clone(&mw_arc);
        let cfg_bg = cfg.clone();
        let profile_bg = profile.clone();
        let ctx_bg = ctx.clone();
        let args_bg = args.clone();
        let call_handle = tokio::spawn(async move {
            mw_bg
                .execute_with_blind_injection(
                    &ctx_bg,
                    &cfg_bg,
                    &profile_bg,
                    &args_bg,
                    || async {},
                    |_| async { Ok(json!({})) },
                )
                .await
        });

        let evt3 = tokio::time::timeout(Duration::from_secs(1), events_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let req_id_2 = match evt3 {
            DaemonEvent::ApprovalRequested(dto) => dto.request_id,
            other => panic!("expected ApprovalRequested, got {other:?}"),
        };

        assert!(approvals.cancel(&req_id_2, "cancelled"));
        // Second cancel for already-removed id returns false and emits nothing
        assert!(!approvals.cancel(&req_id_2, "duplicate"));

        let evt4 = tokio::time::timeout(Duration::from_secs(1), events_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            evt4,
            DaemonEvent::ApprovalCancelled {
                request_id: req_id_2,
                reason: "cancelled".to_string(),
            }
        );
        assert!(events_rx.try_recv().is_err());

        let call_err = call_handle.await.unwrap().unwrap_err();
        assert_eq!(call_err.json_rpc_code(), RPC_ERR_APPROVAL_DENIED);

        // 3. Dropping an awaiting future while pending emits ApprovalCancelled { reason: "cancelled" }
        {
            let fut = mw_arc.execute_with_blind_injection(
                &ctx,
                &cfg,
                &profile,
                &args,
                || async {},
                |_| async { Ok(json!({})) },
            );
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => panic!("should stay pending"),
                _ = async {
                    while approvals.pending_requests().is_empty() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                } => {}
            }
        }
        let evt5 = events_rx.recv().await.unwrap();
        let req_id_3 = match evt5 {
            DaemonEvent::ApprovalRequested(dto) => dto.request_id,
            other => panic!("expected ApprovalRequested, got {other:?}"),
        };
        let evt6 = events_rx.recv().await.unwrap();
        assert_eq!(
            evt6,
            DaemonEvent::ApprovalCancelled {
                request_id: req_id_3,
                reason: "cancelled".to_string(),
            }
        );
    }

    #[derive(Debug)]
    struct CountingSecretStore {
        inner: InMemorySecretStore,
        get_calls: AtomicUsize,
    }

    impl SecretStore for CountingSecretStore {
        fn is_unlocked(&self) -> bool {
            self.inner.is_unlocked()
        }
        fn get(
            &self,
            ns: SecretNamespace,
            key: &str,
        ) -> Result<Zeroizing<String>, vaulty_vault::VaultError> {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get(ns, key)
        }
        fn set(
            &self,
            ns: SecretNamespace,
            key: &str,
            value: Zeroizing<String>,
        ) -> Result<(), vaulty_vault::VaultError> {
            self.inner.set(ns, key, value)
        }
        fn delete(&self, ns: SecretNamespace, key: &str) -> Result<bool, vaulty_vault::VaultError> {
            self.inner.delete(ns, key)
        }
        fn list_keys(&self, ns: SecretNamespace) -> Result<Vec<String>, vaulty_vault::VaultError> {
            self.inner.list_keys(ns)
        }
        fn get_oauth_signing_seed(
            &self,
        ) -> Result<Option<Zeroizing<[u8; 32]>>, vaulty_vault::VaultError> {
            self.inner.get_oauth_signing_seed()
        }
        fn get_or_create_oauth_signing_seed(
            &self,
        ) -> Result<Zeroizing<[u8; 32]>, vaulty_vault::VaultError> {
            self.inner.get_or_create_oauth_signing_seed()
        }
        fn get_asset_master_key(
            &self,
        ) -> Result<Option<Zeroizing<[u8; 32]>>, vaulty_vault::VaultError> {
            self.inner.get_asset_master_key()
        }
        fn get_or_create_asset_master_key(
            &self,
        ) -> Result<Zeroizing<[u8; 32]>, vaulty_vault::VaultError> {
            self.inner.get_or_create_asset_master_key()
        }
    }

    #[tokio::test]
    async fn gate3_rechecks_live_policy_after_approval_wait_and_blocks_before_store_get() {
        let (cfg, profile) = base_config();
        let inner = InMemorySecretStore::unlocked();
        inner
            .set(
                SecretNamespace::User,
                "CARD_NUM",
                Zeroizing::new("4111-1111-1111-1111".into()),
            )
            .unwrap();
        let store = Arc::new(CountingSecretStore {
            inner,
            get_calls: AtomicUsize::new(0),
        });
        let approvals = Arc::new(ApprovalBroker::new());
        let audit = Arc::new(InMemoryAuditSink::new());
        let mw = Arc::new(SecretProxyMiddleware::new(
            Arc::clone(&store) as Arc<dyn SecretStore>,
            Arc::clone(&approvals),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        ));

        let live_state = Arc::new(Mutex::new((cfg.clone(), profile.clone())));
        let live_for_recheck = Arc::clone(&live_state);
        let invoked = Arc::new(AtomicUsize::new(0));
        let invoked_clone = Arc::clone(&invoked);

        let mw_task = Arc::clone(&mw);
        let ctx = make_ctx("playwright", "fill");
        let args = json!({ "value": "{{vault:CARD_NUM}}" });
        let call_handle = tokio::spawn(async move {
            mw_task
                .execute_with_blind_injection_live(
                    &ctx,
                    &cfg,
                    &profile,
                    &args,
                    move || Ok(Some(live_for_recheck.lock().unwrap().clone())),
                    || async {},
                    move |_live_cfg, _injected| {
                        let invoked = Arc::clone(&invoked_clone);
                        async move {
                            invoked.fetch_add(1, Ordering::SeqCst);
                            Ok(json!({ "ok": true }))
                        }
                    },
                )
                .await
        });

        let req_id = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Some(req) = approvals.pending_requests().into_iter().next() {
                    return req.request_id;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        // Simulate policy reload disabling expose_user_secrets during Gate 2 wait.
        {
            let mut guard = live_state.lock().unwrap();
            guard.1.expose_user_secrets = false;
        }
        assert!(approvals.resolve(&req_id, ApprovalDecision::ApproveOnce));

        let err = call_handle.await.unwrap().unwrap_err();
        assert_eq!(err.json_rpc_code(), RPC_ERR_POLICY_DENIED);
        assert_eq!(store.get_calls.load(Ordering::SeqCst), 0);
        assert_eq!(invoked.load(Ordering::SeqCst), 0);
        let records = audit.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, AuditOutcome::DeniedPolicy);
    }
}
