use std::collections::{HashMap, HashSet};
#[cfg(any(target_os = "windows", test))]
use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE};
use reqwest::StatusCode;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin};
use tokio::sync::{broadcast, oneshot, Mutex as AsyncMutex, RwLock};
use tokio::task::JoinHandle;
use vaulty_core::config::{ServerConfig, TransportKind};
use vaulty_core::ipc::{DaemonEvent, LogEntryDto};
use vaulty_vault::resolver::{collect_infra_references, resolve_infra_map, resolve_infra_string};
use vaulty_vault::{SecretNamespace, SecretStore};
use zeroize::Zeroizing;

use crate::dlp::DlpRedactor;
use crate::error::RPC_ERR_METHOD_NOT_FOUND;
use crate::protocol::{
    JsonRpcError, JsonRpcId, JsonRpcResponse, McpRoot, JSONRPC_VERSION, MCP_PROTOCOL_VERSION,
};
use crate::secret_proxy::redact_mcp_error;
use crate::McpError;

const STDIO_SHUTDOWN_GRACE: Duration = Duration::from_secs(3);
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SSE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SAME_ORIGIN_REDIRECTS: usize = 5;

type PendingMap = Arc<StdMutex<HashMap<i64, oneshot::Sender<Result<Value, McpError>>>>>;

#[async_trait]
pub trait UpstreamTransport: Send + Sync + fmt::Debug {
    async fn request(&self, method: &str, params: Option<&Value>) -> Result<Value, McpError>;
    async fn notify(&self, method: &str, params: Option<&Value>) -> Result<(), McpError>;
    async fn shutdown(&self);
    fn is_alive(&self) -> bool;
}

#[async_trait]
pub trait TransportFactory: Send + Sync + fmt::Debug {
    #[allow(clippy::too_many_arguments)]
    async fn connect(
        &self,
        server_id: &str,
        config: &ServerConfig,
        cwd: Option<&Path>,
        roots: &[McpRoot],
        store: &dyn SecretStore,
        events_tx: broadcast::Sender<DaemonEvent>,
        list_changed_tx: broadcast::Sender<String>,
    ) -> Result<Arc<dyn UpstreamTransport>, McpError>;
}

/// Builds an enriched `PATH` string by preserving existing entries and appending
/// standard platform tool directories without duplicating entries.
pub fn build_enriched_path(current: Option<&str>) -> String {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    build_enriched_path_with_home(current, home.as_deref())
}

fn build_enriched_path_with_home(current: Option<&str>, home: Option<&Path>) -> String {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut entries: Vec<PathBuf> = Vec::new();

    if let Some(raw) = current {
        for dir in std::env::split_paths(raw) {
            if !dir.as_os_str().is_empty() && seen.insert(dir.clone()) {
                entries.push(dir);
            }
        }
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if cfg!(target_os = "macos") {
        candidates.push(PathBuf::from("/opt/homebrew/bin"));
        candidates.push(PathBuf::from("/usr/local/bin"));
    }

    if let Some(home_dir) = home {
        candidates.push(home_dir.join(".local/bin"));
        candidates.push(home_dir.join(".cargo/bin"));
    }

    for candidate in candidates {
        if seen.insert(candidate.clone()) {
            entries.push(candidate);
        }
    }

    match std::env::join_paths(&entries) {
        Ok(joined) => joined.to_string_lossy().into_owned(),
        Err(_) => {
            let sep = if cfg!(windows) { ";" } else { ":" };
            entries
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(sep)
        }
    }
}

fn resolve_command(command: &str, enriched_path: &str) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        resolve_windows_command(
            command,
            enriched_path,
            std::env::var_os("PATHEXT").as_deref(),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = enriched_path;
        PathBuf::from(command)
    }
}

#[cfg(any(target_os = "windows", test))]
fn resolve_windows_command(command: &str, path_env: &str, pathext: Option<&OsStr>) -> PathBuf {
    let cmd_path = Path::new(command);
    if command.contains('/') || command.contains('\\') || cmd_path.extension().is_some() {
        return PathBuf::from(command);
    }

    let raw_exts = pathext
        .and_then(|v| v.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(".COM;.EXE;.BAT;.CMD");
    let exts: Vec<&str> = raw_exts
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    for dir in std::env::split_paths(path_env) {
        for ext in &exts {
            let lower_ext = ext.to_ascii_lowercase();
            let lower = dir.join(format!("{command}{lower_ext}"));
            if lower.is_file() {
                return lower;
            }
            if lower_ext != *ext {
                let candidate = dir.join(format!("{command}{ext}"));
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }

    PathBuf::from(command)
}

#[derive(Serialize)]
struct OutboundJsonRpcRequest<'a> {
    jsonrpc: &'static str,
    id: &'a JsonRpcId,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<&'a Value>,
}

#[derive(Serialize)]
struct OutboundJsonRpcNotification<'a> {
    jsonrpc: &'static str,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<&'a Value>,
}

fn serialize_request(
    id: &JsonRpcId,
    method: &str,
    params: Option<&Value>,
) -> Result<Zeroizing<Vec<u8>>, McpError> {
    let payload = OutboundJsonRpcRequest {
        jsonrpc: JSONRPC_VERSION,
        id,
        method,
        params,
    };
    serde_json::to_vec(&payload)
        .map(Zeroizing::new)
        .map_err(|e| McpError::Protocol(format!("failed to serialize JSON-RPC request: {e}")))
}

fn serialize_notification(
    method: &str,
    params: Option<&Value>,
) -> Result<Zeroizing<Vec<u8>>, McpError> {
    let payload = OutboundJsonRpcNotification {
        jsonrpc: JSONRPC_VERSION,
        method,
        params,
    };
    serde_json::to_vec(&payload)
        .map(Zeroizing::new)
        .map_err(|e| McpError::Protocol(format!("failed to serialize JSON-RPC notification: {e}")))
}

fn lock_unpoisoned<T>(mutex: &StdMutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn fail_all_pending(pending: &PendingMap, server_id: &str, reason: &str) {
    let drained: Vec<oneshot::Sender<Result<Value, McpError>>> = {
        let mut map = lock_unpoisoned(pending);
        map.drain().map(|(_, tx)| tx).collect()
    };
    for tx in drained {
        let _ = tx.send(Err(McpError::UpstreamUnavailable {
            server: server_id.to_string(),
            message: reason.to_string(),
        }));
    }
}

fn is_list_changed_notification(method: &str) -> bool {
    matches!(
        method,
        "notifications/tools/list_changed"
            | "notifications/resources/list_changed"
            | "notifications/prompts/list_changed"
    )
}

enum ParsedFrame {
    Response {
        id: i64,
        result: Result<Value, McpError>,
    },
    Request {
        id: JsonRpcId,
        method: String,
    },
    ListChangedNotification,
    Ignored,
}

fn parse_jsonrpc_frame(raw: &str) -> Result<ParsedFrame, serde_json::Error> {
    let val: Value = serde_json::from_str(raw)?;

    if let (Some(id_val), Some(method)) = (val.get("id"), val.get("method").and_then(Value::as_str))
    {
        if let Ok(id) = serde_json::from_value::<JsonRpcId>(id_val.clone()) {
            return Ok(ParsedFrame::Request {
                id,
                method: method.to_string(),
            });
        }
        return Ok(ParsedFrame::Ignored);
    }

    if val.get("id").is_some() && val.get("method").is_none() {
        let resp: JsonRpcResponse = serde_json::from_value(val)?;
        if let Some(JsonRpcId::Number(id)) = resp.id {
            let result = match resp.error {
                Some(err) => Err(McpError::UpstreamRpc {
                    code: err.code,
                    message: err.message,
                }),
                None => Ok(resp.result.unwrap_or(Value::Null)),
            };
            return Ok(ParsedFrame::Response { id, result });
        }
        return Ok(ParsedFrame::Ignored);
    }

    if val.get("id").is_none() {
        if let Some(method) = val.get("method").and_then(Value::as_str) {
            if is_list_changed_notification(method) {
                return Ok(ParsedFrame::ListChangedNotification);
            }
        }
    }

    Ok(ParsedFrame::Ignored)
}

fn dispatch_jsonrpc_frame(
    server_id: &str,
    raw: &str,
    pending: &PendingMap,
    list_changed_tx: &broadcast::Sender<String>,
) {
    match parse_jsonrpc_frame(raw) {
        Ok(ParsedFrame::Response { id, result }) => {
            let sender = lock_unpoisoned(pending).remove(&id);
            if let Some(tx) = sender {
                let _ = tx.send(result);
            }
        }
        Ok(ParsedFrame::ListChangedNotification) => {
            let _ = list_changed_tx.send(server_id.to_string());
        }
        Ok(ParsedFrame::Request { .. } | ParsedFrame::Ignored) => {}
        Err(err) => {
            tracing::debug!(
                server = %server_id,
                error = %err,
                bytes = raw.len(),
                "ignoring non-JSON-RPC line from upstream"
            );
        }
    }
}

fn build_upstream_request_reply(
    id: JsonRpcId,
    method: &str,
    roots: &[McpRoot],
) -> Result<Zeroizing<Vec<u8>>, McpError> {
    let response = if method == "roots/list" {
        JsonRpcResponse::ok(id, serde_json::json!({ "roots": roots }))
    } else {
        JsonRpcResponse::err(
            Some(id),
            JsonRpcError {
                code: RPC_ERR_METHOD_NOT_FOUND,
                message: format!("method not found: {method}"),
                data: None,
            },
        )
    };
    serde_json::to_vec(&response)
        .map(Zeroizing::new)
        .map_err(|e| McpError::Protocol(format!("failed to serialize JSON-RPC response: {e}")))
}

async fn write_stdin_bytes(
    stdin: &AsyncMutex<Option<ChildStdin>>,
    server_id: &str,
    mut payload: Zeroizing<Vec<u8>>,
) -> Result<(), McpError> {
    payload.push(b'\n');
    let mut stdin_guard = stdin.lock().await;
    let write_res = match stdin_guard.as_mut() {
        Some(stdin) => {
            let res = stdin.write_all(&payload).await;
            if res.is_ok() {
                stdin.flush().await
            } else {
                res
            }
        }
        None => Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "stdin closed",
        )),
    };
    drop(payload);
    write_res.map_err(|err| McpError::UpstreamUnavailable {
        server: server_id.to_string(),
        message: format!("failed to write to upstream stdin: {err}"),
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn build_sensitive_headers(
    server_id: &str,
    config: &ServerConfig,
    store: &dyn SecretStore,
) -> Result<HeaderMap, McpError> {
    let resolved = resolve_infra_map(store, &config.headers)?;
    let mut headers = HeaderMap::with_capacity(resolved.len());
    for (k, v) in &resolved {
        let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
            McpError::Transport(format!(
                "invalid header name '{k}' for server '{server_id}': {e}"
            ))
        })?;
        let mut value = HeaderValue::from_str(v.as_str()).map_err(|e| {
            McpError::Transport(format!(
                "invalid header value for '{k}' on server '{server_id}': {e}"
            ))
        })?;
        value.set_sensitive(true);
        headers.insert(name, value);
    }
    Ok(headers)
}

fn build_infra_redactor<'a>(
    store: &dyn SecretStore,
    inputs: impl IntoIterator<Item = &'a str>,
) -> Result<DlpRedactor, McpError> {
    let mut seen_keys = HashSet::new();
    let mut secret_pairs: Vec<(String, Zeroizing<String>)> = Vec::new();
    for raw_val in inputs {
        for key in collect_infra_references(raw_val)? {
            if seen_keys.insert(key.clone()) {
                let value = store.get(SecretNamespace::Infra, &key)?;
                secret_pairs.push((key, value));
            }
        }
    }
    let redactor = DlpRedactor::from_secrets(&secret_pairs);
    drop(secret_pairs);
    Ok(redactor)
}

fn parse_server_url(
    server_id: &str,
    config: &ServerConfig,
    store: &dyn SecretStore,
) -> Result<reqwest::Url, McpError> {
    let raw = config
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| McpError::Transport(format!("server '{server_id}' missing url")))?;
    let resolved = resolve_infra_string(store, raw)?;
    let url = reqwest::Url::parse(resolved.as_str())
        .map_err(|e| McpError::Transport(format!("invalid url for server '{server_id}': {e}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(McpError::Transport(format!(
            "invalid url for server '{server_id}': scheme must be http or https"
        )));
    }
    let blocked = match url
        .host_str()
        .and_then(|h| h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
    {
        Some(std::net::IpAddr::V4(ip)) => ip.is_link_local() || ip.is_unspecified(),
        Some(std::net::IpAddr::V6(ip)) => {
            (ip.segments()[0] & 0xffc0) == 0xfe80 || ip.is_unspecified()
        }
        None => false,
    };
    if blocked {
        return Err(McpError::Transport(format!(
            "invalid url for server '{server_id}': link-local / metadata addresses are not allowed"
        )));
    }
    Ok(url)
}

fn validate_redirect(
    origin_url: &reqwest::Url,
    next_url: &reqwest::Url,
    previous_hops: usize,
) -> Result<(), &'static str> {
    if previous_hops > MAX_SAME_ORIGIN_REDIRECTS {
        return Err("too many redirects");
    }
    if !matches!(next_url.scheme(), "http" | "https") {
        return Err("redirect to unsupported URL scheme blocked");
    }
    if origin_url.scheme() == "https" && next_url.scheme() == "http" {
        return Err("HTTPS to HTTP redirect downgrade blocked");
    }
    if next_url.origin() != origin_url.origin() {
        return Err("cross-origin redirect blocked");
    }
    Ok(())
}

fn build_http_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let next = attempt.url();
        let previous = attempt.previous();
        let result = match previous.first() {
            Some(origin) => validate_redirect(origin, next, previous.len()),
            None if !matches!(next.scheme(), "http" | "https") => {
                Err("redirect to unsupported URL scheme blocked")
            }
            None => Ok(()),
        };
        match result {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        }
    })
}

fn build_http_client(server_id: &str) -> Result<reqwest::Client, McpError> {
    reqwest::Client::builder()
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .read_timeout(HTTP_READ_TIMEOUT)
        .redirect(build_http_redirect_policy())
        .build()
        .map_err(|e| {
            McpError::Transport(format!(
                "failed to build HTTP client for '{server_id}': {e}"
            ))
        })
}

#[derive(Debug, Clone)]
struct SseEvent {
    event: Option<String>,
    data: String,
}

struct SseDecoder {
    buf: Vec<u8>,
    event_type: Option<String>,
    data_lines: Vec<String>,
    data_bytes: usize,
}

/// Maximum time to wait for an upstream reply before failing the request.
const UPSTREAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
/// Maximum idle time on an HTTP/SSE body read.
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(300);

/// Removes a pending request entry when the awaiting future completes or is cancelled.
struct PendingGuard<'a> {
    pending: &'a PendingMap,
    id: i64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        lock_unpoisoned(self.pending).remove(&self.id);
    }
}

/// Returns `true` for environment variables that are safe and necessary to pass to stdio upstreams.
fn is_inherited_env_var(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "LANG",
        "TZ",
        "TMPDIR",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "HOMEDRIVE",
        "HOMEPATH",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "ALL_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
    ];
    let upper = name.to_ascii_uppercase();
    EXACT.contains(&upper.as_str())
        || upper.starts_with("LC_")
        || upper.starts_with("XDG_")
        || upper.starts_with("VAULTY_HOME")
}

/// Maximum size of a single stdout JSON-RPC line from a stdio upstream.
const MAX_STDIO_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of a single stderr line kept for logging.
const MAX_STDERR_LINE_BYTES: usize = 64 * 1024;
/// Maximum size of a successful HTTP/SSE response body.
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum size of an error body echoed in diagnostics.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// Maximum number of SSE events buffered before the `endpoint` event.
const MAX_PRE_ENDPOINT_EVENTS: usize = 256;

/// Reads one `\n`-terminated line into `buf`, keeping at most `max` bytes.
///
/// Returns `Ok(None)` on EOF, `Ok(Some(truncated))` otherwise. When a line is
/// longer than `max`, the remainder is discarded and `truncated` is `true`.
async fn read_line_capped<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<Option<bool>> {
    let mut truncated = false;
    loop {
        let (consumed, done) = {
            let avail = reader.fill_buf().await?;
            if avail.is_empty() {
                return Ok(if buf.is_empty() && !truncated {
                    None
                } else {
                    Some(truncated)
                });
            }
            let (take, found) = match avail.iter().position(|&b| b == b'\n') {
                Some(pos) => (pos + 1, true),
                None => (avail.len(), false),
            };
            let room = max.saturating_sub(buf.len());
            if take > room {
                truncated = true;
            }
            buf.extend_from_slice(&avail[..take.min(room)]);
            (take, found)
        };
        reader.consume(consumed);
        if done {
            return Ok(Some(truncated));
        }
    }
}

/// Reads a response body, failing if it exceeds `max` bytes.
async fn read_body_capped(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if out.len().saturating_add(chunk.len()) > max {
            return Err(format!("response body exceeds {max} bytes"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Reads (at most `MAX_ERROR_BODY_BYTES` of) an error body for diagnostics.
async fn read_error_body(mut resp: reqwest::Response) -> String {
    let mut out: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = MAX_ERROR_BODY_BYTES.saturating_sub(out.len());
        out.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if out.len() >= MAX_ERROR_BODY_BYTES {
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Maximum size of a single buffered SSE line / accumulated event payload.
const MAX_SSE_BUFFER_BYTES: usize = 16 * 1024 * 1024;

impl SseDecoder {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            event_type: None,
            data_lines: Vec::new(),
            data_bytes: 0,
        }
    }

    fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, McpError> {
        if self.buf.len().saturating_add(chunk.len()) > MAX_SSE_BUFFER_BYTES {
            return Err(McpError::Protocol(
                "SSE line exceeds maximum buffered size".into(),
            ));
        }
        self.buf.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
            let trimmed = line_bytes.strip_suffix(b"\n").unwrap_or(&line_bytes);
            let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
            let line = std::str::from_utf8(trimmed)
                .map_err(|e| McpError::Protocol(format!("invalid UTF-8 in SSE stream: {e}")))?;
            if let Some(ev) = self.process_line(line) {
                events.push(ev);
            }
            if self.data_bytes > MAX_SSE_BUFFER_BYTES {
                return Err(McpError::Protocol("SSE event exceeds maximum size".into()));
            }
        }
        Ok(events)
    }

    fn finish(&mut self) -> Result<Option<SseEvent>, McpError> {
        if !self.buf.is_empty() {
            let remaining = std::mem::take(&mut self.buf);
            let trimmed = remaining.strip_suffix(b"\r").unwrap_or(&remaining);
            let line = std::str::from_utf8(trimmed)
                .map_err(|e| McpError::Protocol(format!("invalid UTF-8 at SSE EOF: {e}")))?;
            if let Some(ev) = self.process_line(line) {
                return Ok(Some(ev));
            }
        }
        Ok(self.flush_event())
    }

    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.flush_event();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => {
                self.event_type = Some(value.to_string());
            }
            "data" => {
                self.data_bytes = self.data_bytes.saturating_add(value.len());
                self.data_lines.push(value.to_string());
            }
            _ => {}
        }
        None
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        let event = self.event_type.take();
        if self.data_lines.is_empty() {
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        self.data_bytes = 0;
        Some(SseEvent { event, data })
    }
}

pub struct StdioTransport {
    server_id: String,
    stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    child: Arc<AsyncMutex<Option<Child>>>,
    pending: PendingMap,
    alive: Arc<AtomicBool>,
    next_id: AtomicI64,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
    redactor: Arc<DlpRedactor>,
}

impl fmt::Debug for StdioTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StdioTransport")
            .field("server_id", &self.server_id)
            .field("alive", &self.alive.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl StdioTransport {
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        server_id: &str,
        config: &ServerConfig,
        cwd: Option<&Path>,
        roots: &[McpRoot],
        store: &dyn SecretStore,
        events_tx: broadcast::Sender<DaemonEvent>,
        list_changed_tx: broadcast::Sender<String>,
    ) -> Result<Self, McpError> {
        let command = config
            .command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                McpError::Transport(format!("stdio server '{server_id}' missing command"))
            })?;

        let resolved_env = resolve_infra_map(store, &config.env)?;
        let resolved_args: Vec<Zeroizing<String>> = config
            .args
            .iter()
            .map(|arg| resolve_infra_string(store, arg))
            .collect::<Result<Vec<_>, _>>()?;
        let redactor = Arc::new(build_infra_redactor(
            store,
            config
                .env
                .values()
                .map(String::as_str)
                .chain(config.args.iter().map(String::as_str)),
        )?);

        let current_path = resolved_env
            .get("PATH")
            .map(|v| v.as_str().to_string())
            .or_else(|| std::env::var("PATH").ok());
        let enriched_path = build_enriched_path(current_path.as_deref());
        let program = resolve_command(command, &enriched_path);

        let mut cmd = tokio::process::Command::new(&program);
        cmd.args(resolved_args.iter().map(|s| s.as_str()));
        if std::env::var_os("VAULTY_STDIO_INHERIT_ENV").is_none() {
            // Do not leak the daemon's environment (tokens, cloud credentials, ...)
            // to third-party MCP servers: pass an explicit allowlist only.
            cmd.env_clear();
            for (key, value) in std::env::vars_os() {
                let Some(name) = key.to_str() else { continue };
                if is_inherited_env_var(name) {
                    cmd.env(&key, value);
                }
            }
        }
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        for (k, v) in &resolved_env {
            cmd.env(k, v.as_str());
        }
        cmd.env("PATH", &enriched_path);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|err| {
            McpError::Transport(redactor.redact_str(&format!(
                "failed to spawn stdio server '{server_id}' ({}): {err}",
                program.display()
            )))
        })?;
        drop(resolved_args);
        drop(resolved_env);

        let struct_redactor = Arc::clone(&redactor);
        let stdin = child.stdin.take().ok_or_else(|| {
            McpError::Transport(format!("stdio server '{server_id}' did not expose stdin"))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            McpError::Transport(format!("stdio server '{server_id}' did not expose stdout"))
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            McpError::Transport(format!("stdio server '{server_id}' did not expose stderr"))
        })?;

        let alive = Arc::new(AtomicBool::new(true));
        let pending: PendingMap = Arc::new(StdMutex::new(HashMap::new()));
        let stdin_arc = Arc::new(AsyncMutex::new(Some(stdin)));
        let roots_arc = Arc::new(roots.to_vec());

        let stdout_task = {
            let server_id = server_id.to_string();
            let pending = Arc::clone(&pending);
            let alive = Arc::clone(&alive);
            let stdin_reply = Arc::clone(&stdin_arc);
            let roots_reply = Arc::clone(&roots_arc);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout);
                let mut line_buf: Vec<u8> = Vec::new();
                let reply_slots = Arc::new(tokio::sync::Semaphore::new(32));
                let reason = loop {
                    line_buf.clear();
                    match read_line_capped(&mut reader, &mut line_buf, MAX_STDIO_LINE_BYTES).await {
                        Ok(Some(true)) => {
                            break "upstream stdout line exceeds maximum size".to_string();
                        }
                        Ok(Some(false)) => {
                            let line = String::from_utf8_lossy(&line_buf)
                                .trim_end_matches(['\r', '\n'])
                                .to_string();
                            if line.trim().is_empty() {
                                continue;
                            }
                            match parse_jsonrpc_frame(&line) {
                                Ok(ParsedFrame::Response { id, result }) => {
                                    let sender = lock_unpoisoned(&pending).remove(&id);
                                    if let Some(tx) = sender {
                                        let _ = tx.send(result);
                                    }
                                }
                                Ok(ParsedFrame::ListChangedNotification) => {
                                    let _ = list_changed_tx.send(server_id.clone());
                                }
                                Ok(ParsedFrame::Request { id, method }) => {
                                    match build_upstream_request_reply(id, &method, &roots_reply) {
                                        Ok(payload) => {
                                            let stdin_tx = Arc::clone(&stdin_reply);
                                            let srv = server_id.clone();
                                            let Ok(permit) =
                                                Arc::clone(&reply_slots).try_acquire_owned()
                                            else {
                                                tracing::warn!(
                                                    server = %server_id,
                                                    "dropping upstream request: too many pending replies"
                                                );
                                                continue;
                                            };
                                            tokio::spawn(async move {
                                                let _permit = permit;
                                                if let Err(err) =
                                                    write_stdin_bytes(&stdin_tx, &srv, payload)
                                                        .await
                                                {
                                                    tracing::debug!(
                                                        server = %srv,
                                                        error = %err,
                                                        "failed replying to upstream request"
                                                    );
                                                }
                                            });
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                server = %server_id,
                                                error = %err,
                                                "failed building reply to upstream request"
                                            );
                                        }
                                    }
                                }
                                Ok(ParsedFrame::Ignored) => {}
                                Err(err) => {
                                    tracing::debug!(
                                        server = %server_id,
                                        error = %err,
                                        bytes = line.len(),
                                        "ignoring non-JSON-RPC line from upstream"
                                    );
                                }
                            }
                        }
                        Ok(None) => break "upstream stdout reached EOF".to_string(),
                        Err(err) => break format!("upstream stdout read error: {err}"),
                    }
                };
                alive.store(false, Ordering::SeqCst);
                fail_all_pending(&pending, &server_id, &reason);
            })
        };

        let stderr_task = {
            let server_id = server_id.to_string();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr);
                let mut buf = Vec::new();
                loop {
                    buf.clear();
                    match read_line_capped(&mut reader, &mut buf, MAX_STDERR_LINE_BYTES).await {
                        Ok(None) => break,
                        Ok(Some(_)) => {
                            let trimmed = buf.strip_suffix(b"\n").unwrap_or(&buf);
                            let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
                            let raw_line = String::from_utf8_lossy(trimmed);
                            let message = redactor.redact_str(&raw_line);
                            let _ = events_tx.send(DaemonEvent::Log(LogEntryDto {
                                timestamp_unix: now_unix_secs(),
                                level: "stderr".to_string(),
                                source: server_id.clone(),
                                message,
                            }));
                        }
                        Err(err) => {
                            tracing::debug!(
                                server = %server_id,
                                error = %err,
                                "upstream stderr reader stopped"
                            );
                            break;
                        }
                    }
                }
            })
        };

        Ok(Self {
            server_id: server_id.to_string(),
            stdin: stdin_arc,
            child: Arc::new(AsyncMutex::new(Some(child))),
            pending,
            alive,
            next_id: AtomicI64::new(1),
            tasks: StdMutex::new(vec![stdout_task, stderr_task]),
            redactor: struct_redactor,
        })
    }

    async fn write_stdin_line(&self, payload: Zeroizing<Vec<u8>>) -> Result<(), McpError> {
        write_stdin_bytes(&self.stdin, &self.server_id, payload).await
    }
}

#[async_trait]
impl UpstreamTransport for StdioTransport {
    async fn request(&self, method: &str, params: Option<&Value>) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = lock_unpoisoned(&self.pending);
            if !self.alive.load(Ordering::SeqCst) {
                return Err(McpError::UpstreamUnavailable {
                    server: self.server_id.clone(),
                    message: "upstream stdio process is not running".to_string(),
                });
            }
            pending.insert(id, tx);
        }

        let payload = match serialize_request(&JsonRpcId::Number(id), method, params) {
            Ok(bytes) => bytes,
            Err(err) => {
                lock_unpoisoned(&self.pending).remove(&id);
                return Err(err);
            }
        };

        if let Err(err) = self.write_stdin_line(payload).await {
            lock_unpoisoned(&self.pending).remove(&id);
            return Err(err);
        }

        let _guard = PendingGuard {
            pending: &self.pending,
            id,
        };
        match tokio::time::timeout(UPSTREAM_REQUEST_TIMEOUT, rx).await {
            Ok(Ok(res)) => {
                res.map_err(|e| crate::secret_proxy::redact_mcp_error(&self.redactor, e))
            }
            Ok(Err(_)) => Err(McpError::UpstreamUnavailable {
                server: self.server_id.clone(),
                message: "upstream stdio closed before replying".to_string(),
            }),
            Err(_) => Err(McpError::UpstreamUnavailable {
                server: self.server_id.clone(),
                message: "upstream request timed out".to_string(),
            }),
        }
    }

    async fn notify(&self, method: &str, params: Option<&Value>) -> Result<(), McpError> {
        if !self.is_alive() {
            return Err(McpError::UpstreamUnavailable {
                server: self.server_id.clone(),
                message: "upstream stdio process is not running".to_string(),
            });
        }
        let payload = serialize_notification(method, params)?;
        self.write_stdin_line(payload).await
    }

    async fn shutdown(&self) {
        self.alive.store(false, Ordering::SeqCst);
        if let Ok(mut stdin_guard) =
            tokio::time::timeout(Duration::from_secs(2), self.stdin.lock()).await
        {
            stdin_guard.take();
        }
        if let Some(mut child) = self.child.lock().await.take() {
            if tokio::time::timeout(STDIO_SHUTDOWN_GRACE, child.wait())
                .await
                .is_err()
            {
                #[cfg(unix)]
                if let Some(pid) = child.id() {
                    // The child leads its own process group: kill grandchildren too.
                    let _ = std::process::Command::new("kill")
                        .args(["-KILL", "--", &format!("-{pid}")])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
        {
            let mut tasks = lock_unpoisoned(&self.tasks);
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
        fail_all_pending(&self.pending, &self.server_id, "transport shut down");
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }
}

pub struct StreamableHttpTransport {
    server_id: String,
    url: reqwest::Url,
    client: reqwest::Client,
    headers: HeaderMap,
    redactor: DlpRedactor,
    session_id: Arc<RwLock<Option<String>>>,
    list_changed_tx: broadcast::Sender<String>,
    alive: Arc<AtomicBool>,
    next_id: AtomicI64,
}

impl fmt::Debug for StreamableHttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamableHttpTransport")
            .field("server_id", &self.server_id)
            .field("url", &self.redactor.redact_str(self.url.as_str()))
            .field("alive", &self.alive.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl StreamableHttpTransport {
    pub fn connect(
        server_id: &str,
        config: &ServerConfig,
        _roots: &[McpRoot],
        store: &dyn SecretStore,
        list_changed_tx: broadcast::Sender<String>,
    ) -> Result<Self, McpError> {
        let url = parse_server_url(server_id, config, store)?;
        let headers = build_sensitive_headers(server_id, config, store)?;
        let redactor = build_infra_redactor(
            store,
            config
                .url
                .as_deref()
                .into_iter()
                .chain(config.headers.values().map(String::as_str)),
        )?;
        let client = build_http_client(server_id)?;

        Ok(Self {
            server_id: server_id.to_string(),
            url,
            client,
            headers,
            redactor,
            session_id: Arc::new(RwLock::new(None)),
            list_changed_tx,
            alive: Arc::new(AtomicBool::new(true)),
            next_id: AtomicI64::new(1),
        })
    }

    async fn build_post(&self, payload: Zeroizing<Vec<u8>>) -> reqwest::RequestBuilder {
        let mut req = self
            .client
            .post(self.url.clone())
            .headers(self.headers.clone())
            .header(ACCEPT, "application/json, text/event-stream")
            .header(CONTENT_TYPE, "application/json")
            .header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION);

        if let Some(sid) = self.session_id.read().await.as_deref() {
            req = req.header("Mcp-Session-Id", sid);
        }

        let body_bytes = payload.to_vec();
        drop(payload);
        req.body(body_bytes)
    }

    async fn capture_session_id(&self, resp: &reqwest::Response) {
        if let Some(sid) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *self.session_id.write().await = Some(sid.to_string());
        }
    }

    fn process_sse_event(
        &self,
        expected_id: i64,
        ev: &SseEvent,
    ) -> Result<Option<Result<Value, McpError>>, McpError> {
        if ev.data.trim().is_empty() {
            return Ok(None);
        }
        match parse_jsonrpc_frame(&ev.data) {
            Ok(ParsedFrame::Response { id, result }) if id == expected_id => Ok(Some(result)),
            Ok(ParsedFrame::ListChangedNotification) => {
                let _ = self.list_changed_tx.send(self.server_id.clone());
                Ok(None)
            }
            Ok(_) => Ok(None),
            Err(err) => Err(McpError::Protocol(self.redactor.redact_str(&format!(
                "invalid JSON-RPC SSE payload from '{}': {err}",
                self.server_id
            )))),
        }
    }
}

#[async_trait]
impl UpstreamTransport for StreamableHttpTransport {
    async fn request(&self, method: &str, params: Option<&Value>) -> Result<Value, McpError> {
        if !self.is_alive() {
            return Err(McpError::UpstreamUnavailable {
                server: self.server_id.clone(),
                message: "Streamable HTTP transport is shut down".to_string(),
            });
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = serialize_request(&JsonRpcId::Number(id), method, params)?;
        let req = self.build_post(payload).await;
        let mut resp = req.send().await.map_err(|e| {
            McpError::Transport(
                self.redactor
                    .redact_str(&format!("HTTP request to '{}' failed: {e}", self.server_id)),
            )
        })?;

        self.capture_session_id(&resp).await;

        let status = resp.status();
        if !status.is_success() {
            let body = read_error_body(resp).await;
            let redacted = self.redactor.redact_str(&body);
            return Err(McpError::Transport(format!(
                "HTTP {status} from '{}': {redacted}",
                self.server_id
            )));
        }

        let is_sse = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
            .unwrap_or(false);

        if is_sse {
            let mut decoder = SseDecoder::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                McpError::Transport(self.redactor.redact_str(&format!(
                    "HTTP SSE read error from '{}': {e}",
                    self.server_id
                )))
            })? {
                for ev in decoder.push_chunk(&chunk)? {
                    if let Some(reply) = self.process_sse_event(id, &ev)? {
                        return reply;
                    }
                }
            }
            if let Some(ev) = decoder.finish()? {
                if let Some(reply) = self.process_sse_event(id, &ev)? {
                    return reply;
                }
            }
            return Err(McpError::Protocol(format!(
                "SSE response stream from '{}' ended without reply for id {id}",
                self.server_id
            )));
        }

        let bytes = read_body_capped(resp, MAX_HTTP_BODY_BYTES)
            .await
            .map_err(|e| {
                McpError::Transport(self.redactor.redact_str(&format!(
                    "failed reading HTTP body from '{}': {e}",
                    self.server_id
                )))
            })?;
        let rpc: JsonRpcResponse = serde_json::from_slice(&bytes).map_err(|e| {
            McpError::Protocol(self.redactor.redact_str(&format!(
                "invalid JSON-RPC response from '{}': {e}",
                self.server_id
            )))
        })?;

        match rpc.id {
            Some(JsonRpcId::Number(resp_id)) if resp_id == id => {}
            None if rpc.error.is_some() => {}
            other => {
                return Err(McpError::Protocol(format!(
                    "mismatched JSON-RPC response id from '{}': expected {id}, got {other:?}",
                    self.server_id
                )));
            }
        }

        if let Some(err) = rpc.error {
            return Err(McpError::UpstreamRpc {
                code: err.code,
                message: self.redactor.redact_str(&err.message),
            });
        }
        Ok(rpc.result.unwrap_or(Value::Null))
    }

    async fn notify(&self, method: &str, params: Option<&Value>) -> Result<(), McpError> {
        if !self.is_alive() {
            return Err(McpError::UpstreamUnavailable {
                server: self.server_id.clone(),
                message: "Streamable HTTP transport is shut down".to_string(),
            });
        }

        let payload = serialize_notification(method, params)?;
        let req = self.build_post(payload).await;
        let resp = req.send().await.map_err(|e| {
            McpError::Transport(self.redactor.redact_str(&format!(
                "HTTP notification to '{}' failed: {e}",
                self.server_id
            )))
        })?;

        self.capture_session_id(&resp).await;

        let status = resp.status();
        if matches!(
            status,
            StatusCode::OK | StatusCode::ACCEPTED | StatusCode::NO_CONTENT
        ) {
            Ok(())
        } else {
            let body = read_error_body(resp).await;
            let redacted = self.redactor.redact_str(&body);
            Err(McpError::Transport(format!(
                "HTTP notification to '{}' returned {status}: {redacted}",
                self.server_id
            )))
        }
    }

    async fn shutdown(&self) {
        self.alive.store(false, Ordering::SeqCst);
        *self.session_id.write().await = None;
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }
}

pub struct LegacySseTransport {
    server_id: String,
    post_url: reqwest::Url,
    client: reqwest::Client,
    headers: HeaderMap,
    redactor: DlpRedactor,
    pending: PendingMap,
    alive: Arc<AtomicBool>,
    next_id: AtomicI64,
    reader_task: StdMutex<Option<JoinHandle<()>>>,
}

impl Drop for LegacySseTransport {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
        if let Some(handle) = lock_unpoisoned(&self.reader_task).take() {
            handle.abort();
        }
    }
}

impl fmt::Debug for LegacySseTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacySseTransport")
            .field("server_id", &self.server_id)
            .field(
                "post_url",
                &self.redactor.redact_str(self.post_url.as_str()),
            )
            .field("alive", &self.alive.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl LegacySseTransport {
    pub async fn connect(
        server_id: &str,
        config: &ServerConfig,
        _roots: &[McpRoot],
        store: &dyn SecretStore,
        list_changed_tx: broadcast::Sender<String>,
    ) -> Result<Self, McpError> {
        Self::connect_with_timeout(
            server_id,
            config,
            store,
            list_changed_tx,
            SSE_HANDSHAKE_TIMEOUT,
        )
        .await
    }

    async fn connect_with_timeout(
        server_id: &str,
        config: &ServerConfig,
        store: &dyn SecretStore,
        list_changed_tx: broadcast::Sender<String>,
        handshake_timeout: Duration,
    ) -> Result<Self, McpError> {
        let base_url = parse_server_url(server_id, config, store)?;
        let headers = build_sensitive_headers(server_id, config, store)?;
        let redactor = build_infra_redactor(
            store,
            config
                .url
                .as_deref()
                .into_iter()
                .chain(config.headers.values().map(String::as_str)),
        )?;
        let client = build_http_client(server_id)?;
        let deadline = tokio::time::Instant::now() + handshake_timeout;

        let mut resp = tokio::time::timeout_at(
            deadline,
            client
                .get(base_url.clone())
                .headers(headers.clone())
                .header(ACCEPT, "text/event-stream")
                .send(),
        )
        .await
        .map_err(|_| {
            McpError::Transport(format!(
                "timed out waiting for SSE connect headers from '{server_id}'"
            ))
        })?
        .map_err(|e| {
            McpError::Transport(
                redactor.redact_str(&format!("SSE connect GET to '{server_id}' failed: {e}")),
            )
        })?;

        let status = resp.status();
        if !status.is_success() {
            let body = tokio::time::timeout_at(deadline, read_error_body(resp))
                .await
                .unwrap_or_default();
            let redacted = redactor.redact_str(&body);
            return Err(McpError::Transport(format!(
                "SSE connect GET to '{server_id}' returned {status}: {redacted}"
            )));
        }

        let mut decoder = SseDecoder::new();
        let mut buffered_events = Vec::new();
        let post_url = tokio::time::timeout_at(
            deadline,
            wait_for_endpoint_event(
                server_id,
                &base_url,
                &mut resp,
                &mut decoder,
                &mut buffered_events,
            ),
        )
        .await
        .map_err(|_| {
            McpError::Transport(format!(
                "timed out waiting for SSE 'endpoint' event from '{server_id}'"
            ))
        })?
        .map_err(|err| redact_mcp_error(&redactor, err))?;

        let alive = Arc::new(AtomicBool::new(true));
        let pending: PendingMap = Arc::new(StdMutex::new(HashMap::new()));

        let reader_task = {
            let server_id = server_id.to_string();
            let pending = Arc::clone(&pending);
            let alive = Arc::clone(&alive);
            tokio::spawn(async move {
                for ev in buffered_events {
                    handle_legacy_sse_event(&server_id, &ev, &pending, &list_changed_tx);
                }
                let reason = loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => match decoder.push_chunk(&chunk) {
                            Ok(events) => {
                                for ev in events {
                                    handle_legacy_sse_event(
                                        &server_id,
                                        &ev,
                                        &pending,
                                        &list_changed_tx,
                                    );
                                }
                            }
                            Err(err) => break format!("SSE decode error: {err}"),
                        },
                        Ok(None) => {
                            if let Ok(Some(ev)) = decoder.finish() {
                                handle_legacy_sse_event(
                                    &server_id,
                                    &ev,
                                    &pending,
                                    &list_changed_tx,
                                );
                            }
                            break "SSE stream closed".to_string();
                        }
                        Err(err) => break format!("SSE stream read error: {err}"),
                    }
                };
                alive.store(false, Ordering::SeqCst);
                fail_all_pending(&pending, &server_id, &reason);
            })
        };

        Ok(Self {
            server_id: server_id.to_string(),
            post_url,
            client,
            headers,
            redactor,
            pending,
            alive,
            next_id: AtomicI64::new(1),
            reader_task: StdMutex::new(Some(reader_task)),
        })
    }

    async fn post_json(&self, payload: Zeroizing<Vec<u8>>) -> Result<(), McpError> {
        let body_bytes = payload.to_vec();
        drop(payload);
        let resp = self
            .client
            .post(self.post_url.clone())
            .headers(self.headers.clone())
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| {
                McpError::Transport(
                    self.redactor
                        .redact_str(&format!("SSE POST to '{}' failed: {e}", self.server_id)),
                )
            })?;

        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            let body = read_error_body(resp).await;
            let redacted = self.redactor.redact_str(&body);
            Err(McpError::Transport(format!(
                "SSE POST to '{}' returned {status}: {redacted}",
                self.server_id
            )))
        }
    }
}

async fn wait_for_endpoint_event(
    server_id: &str,
    base_url: &reqwest::Url,
    resp: &mut reqwest::Response,
    decoder: &mut SseDecoder,
    buffered_events: &mut Vec<SseEvent>,
) -> Result<reqwest::Url, McpError> {
    let mut discovered: Option<reqwest::Url> = None;

    while discovered.is_none() {
        let Some(chunk) = resp.chunk().await.map_err(|e| {
            McpError::Transport(format!("SSE handshake read failed for '{server_id}': {e}"))
        })?
        else {
            if let Some(ev) = decoder.finish()? {
                if ev.event.as_deref() == Some("endpoint") {
                    return resolve_endpoint_url(base_url, &ev.data);
                }
            }
            return Err(McpError::Protocol(format!(
                "SSE stream for '{server_id}' closed before sending 'endpoint' event"
            )));
        };

        for ev in decoder.push_chunk(&chunk)? {
            if discovered.is_none() && ev.event.as_deref() == Some("endpoint") {
                discovered = Some(resolve_endpoint_url(base_url, &ev.data)?);
            } else {
                if buffered_events.len() >= MAX_PRE_ENDPOINT_EVENTS {
                    return Err(McpError::Protocol(format!(
                        "SSE stream for '{server_id}' sent too many events before 'endpoint'"
                    )));
                }
                buffered_events.push(ev);
            }
        }
    }

    discovered.ok_or_else(|| {
        McpError::Protocol(format!(
            "SSE stream for '{server_id}' did not provide an endpoint"
        ))
    })
}

fn resolve_endpoint_url(
    base_url: &reqwest::Url,
    raw_endpoint: &str,
) -> Result<reqwest::Url, McpError> {
    let trimmed = raw_endpoint.trim();
    if trimmed.is_empty() {
        return Err(McpError::Protocol("empty SSE endpoint event data".into()));
    }
    let resolved = base_url
        .join(trimmed)
        .map_err(|e| McpError::Protocol(format!("invalid SSE endpoint '{trimmed}': {e}")))?;
    if !matches!(resolved.scheme(), "http" | "https") {
        return Err(McpError::Protocol(format!(
            "rejected SSE endpoint with unsupported scheme '{}'",
            resolved.scheme()
        )));
    }
    if resolved.origin() != base_url.origin() {
        return Err(McpError::Protocol(format!(
            "rejected cross-origin SSE endpoint '{}'",
            resolved.origin().ascii_serialization()
        )));
    }
    Ok(resolved)
}

fn handle_legacy_sse_event(
    server_id: &str,
    ev: &SseEvent,
    pending: &PendingMap,
    list_changed_tx: &broadcast::Sender<String>,
) {
    let is_message = matches!(ev.event.as_deref(), None | Some("message"));
    if is_message && !ev.data.trim().is_empty() {
        dispatch_jsonrpc_frame(server_id, &ev.data, pending, list_changed_tx);
    }
}

#[async_trait]
impl UpstreamTransport for LegacySseTransport {
    async fn request(&self, method: &str, params: Option<&Value>) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = lock_unpoisoned(&self.pending);
            if !self.alive.load(Ordering::SeqCst) {
                return Err(McpError::UpstreamUnavailable {
                    server: self.server_id.clone(),
                    message: "Legacy SSE transport is not connected".to_string(),
                });
            }
            pending.insert(id, tx);
        }

        let payload = match serialize_request(&JsonRpcId::Number(id), method, params) {
            Ok(bytes) => bytes,
            Err(err) => {
                lock_unpoisoned(&self.pending).remove(&id);
                return Err(err);
            }
        };

        if let Err(err) = self.post_json(payload).await {
            lock_unpoisoned(&self.pending).remove(&id);
            return Err(err);
        }

        let _guard = PendingGuard {
            pending: &self.pending,
            id,
        };
        match tokio::time::timeout(UPSTREAM_REQUEST_TIMEOUT, rx).await {
            Ok(Ok(res)) => {
                res.map_err(|e| crate::secret_proxy::redact_mcp_error(&self.redactor, e))
            }
            Ok(Err(_)) => Err(McpError::UpstreamUnavailable {
                server: self.server_id.clone(),
                message: "Legacy SSE stream closed before replying".to_string(),
            }),
            Err(_) => Err(McpError::UpstreamUnavailable {
                server: self.server_id.clone(),
                message: "upstream request timed out".to_string(),
            }),
        }
    }

    async fn notify(&self, method: &str, params: Option<&Value>) -> Result<(), McpError> {
        if !self.is_alive() {
            return Err(McpError::UpstreamUnavailable {
                server: self.server_id.clone(),
                message: "Legacy SSE transport is not connected".to_string(),
            });
        }
        let payload = serialize_notification(method, params)?;
        self.post_json(payload).await
    }

    async fn shutdown(&self) {
        self.alive.store(false, Ordering::SeqCst);
        if let Some(handle) = lock_unpoisoned(&self.reader_task).take() {
            handle.abort();
        }
        fail_all_pending(&self.pending, &self.server_id, "transport shut down");
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Default)]
pub struct DefaultTransportFactory;

impl DefaultTransportFactory {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl TransportFactory for DefaultTransportFactory {
    async fn connect(
        &self,
        server_id: &str,
        config: &ServerConfig,
        cwd: Option<&Path>,
        roots: &[McpRoot],
        store: &dyn SecretStore,
        events_tx: broadcast::Sender<DaemonEvent>,
        list_changed_tx: broadcast::Sender<String>,
    ) -> Result<Arc<dyn UpstreamTransport>, McpError> {
        match config.transport {
            TransportKind::Stdio => Ok(Arc::new(
                StdioTransport::connect(
                    server_id,
                    config,
                    cwd,
                    roots,
                    store,
                    events_tx,
                    list_changed_tx,
                )
                .await?,
            )),
            TransportKind::Http => Ok(Arc::new(StreamableHttpTransport::connect(
                server_id,
                config,
                roots,
                store,
                list_changed_tx,
            )?)),
            TransportKind::Sse => Ok(Arc::new(
                LegacySseTransport::connect(server_id, config, roots, store, list_changed_tx)
                    .await?,
            )),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use vaulty_core::config::LifecycleMode;
    use vaulty_vault::{InMemorySecretStore, SecretNamespace};

    use super::*;

    fn test_server_config(transport: TransportKind) -> ServerConfig {
        ServerConfig {
            enabled: true,
            transport,
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            url: None,
            headers: BTreeMap::new(),
            lifecycle: LifecycleMode::Shared,
            idle_timeout_secs: 300,
            managed_npm: None,
        }
    }

    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> (String, HashMap<String, String>, Vec<u8>) {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP headers");
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };

        let header_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let mut lines = header_str.split("\r\n");
        let request_line = lines.next().unwrap().to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let body_start = header_end + 4;
        while raw.len() < body_start + content_len {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP body");
            raw.extend_from_slice(&buf[..n]);
        }
        let body = raw[body_start..body_start + content_len].to_vec();
        (request_line, headers, body)
    }

    #[test]
    fn enriched_path_appends_missing_dirs_without_duplicating() {
        let sep = if cfg!(windows) { ';' } else { ':' };
        let initial = if cfg!(target_os = "macos") {
            "/opt/homebrew/bin:/usr/bin"
        } else if cfg!(windows) {
            r"C:\Windows\System32"
        } else {
            "/usr/bin:/bin"
        };

        let enriched = build_enriched_path(Some(initial));
        let parts: Vec<&str> = enriched.split(sep).collect();

        assert!(parts.contains(&if cfg!(windows) {
            r"C:\Windows\System32"
        } else {
            "/usr/bin"
        }));

        if cfg!(target_os = "macos") {
            assert_eq!(
                parts.iter().filter(|&&p| p == "/opt/homebrew/bin").count(),
                1
            );
            assert_eq!(parts.iter().filter(|&&p| p == "/usr/local/bin").count(), 1);
        }

        if let Some(home) = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .filter(|h| !h.is_empty())
        {
            let home_path = PathBuf::from(home);
            let local_bin = home_path.join(".local/bin");
            let cargo_bin = home_path.join(".cargo/bin");
            assert_eq!(
                parts
                    .iter()
                    .filter(|&&p| Path::new(p) == local_bin.as_path())
                    .count(),
                1
            );
            assert_eq!(
                parts
                    .iter()
                    .filter(|&&p| Path::new(p) == cargo_bin.as_path())
                    .count(),
                1
            );
        }

        let twice = build_enriched_path(Some(&enriched));
        assert_eq!(twice, enriched);

        // Also verify Windows PATHEXT resolver matches bare commands cleanly
        let tmp = tempfile::tempdir().unwrap();
        let fake_cmd = tmp.path().join("npx.cmd");
        std::fs::write(&fake_cmd, b"@echo off").unwrap();
        let resolved = resolve_windows_command(
            "npx",
            &tmp.path().to_string_lossy(),
            Some(OsStr::new(".EXE;.CMD")),
        );
        assert_eq!(resolved, fake_cmd);
    }

    #[tokio::test]
    async fn streamable_http_transport_handles_json_sse_and_session_id() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            // 1. JSON response + sets Mcp-Session-Id
            let (mut s1, _) = listener.accept().await.unwrap();
            let (req_line, headers, body) = read_http_request(&mut s1).await;
            assert!(req_line.starts_with("POST /mcp "));
            assert_eq!(
                headers.get("mcp-protocol-version").map(String::as_str),
                Some(MCP_PROTOCOL_VERSION)
            );
            assert_eq!(
                headers.get("authorization").map(String::as_str),
                Some("Bearer http-secret-xyz")
            );
            assert!(
                headers.get("accept").is_some_and(
                    |a| a.contains("application/json") && a.contains("text/event-stream")
                )
            );
            let req_json: Value = serde_json::from_slice(&body).unwrap();
            let id1 = req_json["id"].as_i64().unwrap();
            let resp_body = serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": id1,
                "result": { "serverInfo": { "name": "mock-http" } }
            }))
            .unwrap();
            let raw_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            s1.write_all(raw_resp.as_bytes()).await.unwrap();
            drop(s1);

            // 2. Notification -> verifies Mcp-Session-Id sent, replies 202
            let (mut s2, _) = listener.accept().await.unwrap();
            let (_, headers2, body2) = read_http_request(&mut s2).await;
            assert_eq!(
                headers2.get("mcp-session-id").map(String::as_str),
                Some("sess-42")
            );
            let notif_json: Value = serde_json::from_slice(&body2).unwrap();
            assert_eq!(notif_json["method"], "notifications/initialized");
            assert!(notif_json.get("id").is_none());
            s2.write_all(
                b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            drop(s2);

            // 3. SSE streamed response -> sends notification + chunked JSON-RPC reply
            let (mut s3, _) = listener.accept().await.unwrap();
            let (_, headers3, body3) = read_http_request(&mut s3).await;
            assert_eq!(
                headers3.get("mcp-session-id").map(String::as_str),
                Some("sess-42")
            );
            let req3: Value = serde_json::from_slice(&body3).unwrap();
            let id3 = req3["id"].as_i64().unwrap();
            s3.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();

            let ev1 = "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\r\n\r\n";
            let c1 = format!("{:x}\r\n{}\r\n", ev1.len(), ev1);
            s3.write_all(c1.as_bytes()).await.unwrap();

            let ev2 = format!("event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id3},\n");
            let ev2_part2 = "data: \"result\":{\"tools\":[{\"name\":\"ping\"}]}}\n\n";
            let c2a = format!("{:x}\r\n{}\r\n", ev2.len(), ev2);
            let c2b = format!("{:x}\r\n{}\r\n0\r\n\r\n", ev2_part2.len(), ev2_part2);
            s3.write_all(c2a.as_bytes()).await.unwrap();
            s3.flush().await.unwrap();
            s3.write_all(c2b.as_bytes()).await.unwrap();
            s3.flush().await.unwrap();
        });

        let store = InMemorySecretStore::unlocked();
        store
            .set(
                SecretNamespace::Infra,
                "http_tok",
                Zeroizing::new("http-secret-xyz".into()),
            )
            .unwrap();

        let mut cfg = test_server_config(TransportKind::Http);
        cfg.url = Some(format!("http://{addr}/mcp"));
        cfg.headers.insert(
            "Authorization".into(),
            "Bearer secret://infra/http_tok".into(),
        );

        let (events_tx, _) = broadcast::channel(16);
        let (list_changed_tx, mut list_changed_rx) = broadcast::channel(16);

        let factory = DefaultTransportFactory::new();
        let transport = factory
            .connect(
                "http_srv",
                &cfg,
                None,
                &[],
                &store,
                events_tx,
                list_changed_tx,
            )
            .await
            .unwrap();
        assert!(transport.is_alive());
        assert!(!format!("{transport:?}").contains("http-secret-xyz"));

        let res1 = transport
            .request("initialize", Some(&json!({})))
            .await
            .unwrap();
        assert_eq!(res1["serverInfo"]["name"], "mock-http");

        transport
            .notify("notifications/initialized", None)
            .await
            .unwrap();

        let res2 = transport.request("tools/list", None).await.unwrap();
        assert_eq!(res2["tools"][0]["name"], "ping");
        assert_eq!(list_changed_rx.recv().await.unwrap(), "http_srv");

        transport.shutdown().await;
        assert!(!transport.is_alive());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn legacy_sse_transport_discovers_relative_endpoint_and_receives_rpc_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            // 1. SSE GET stream
            let (mut sse_stream, _) = listener.accept().await.unwrap();
            let (req_line, headers, _) = read_http_request(&mut sse_stream).await;
            assert!(req_line.starts_with("GET /sse "));
            assert_eq!(
                headers.get("x-api-key").map(String::as_str),
                Some("sse-secret-999")
            );
            sse_stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\nevent: endpoint\ndata: /messages?sessionId=abc123\n\n",
                )
                .await
                .unwrap();
            sse_stream.flush().await.unwrap();

            // 2. POST to discovered relative endpoint
            let (mut post_stream, _) = listener.accept().await.unwrap();
            let (post_line, post_headers, post_body) = read_http_request(&mut post_stream).await;
            assert!(post_line.starts_with("POST /messages?sessionId=abc123 "));
            assert_eq!(
                post_headers.get("x-api-key").map(String::as_str),
                Some("sse-secret-999")
            );
            let req_json: Value = serde_json::from_slice(&post_body).unwrap();
            let req_id = req_json["id"].as_i64().unwrap();
            post_stream
                .write_all(
                    b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            drop(post_stream);

            // Push response & list_changed over SSE stream
            let msg = format!(
                "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{req_id},\"result\":{{\"status\":\"ok\"}}}}\n\nevent: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/list_changed\"}}\n\n"
            );
            sse_stream.write_all(msg.as_bytes()).await.unwrap();
            sse_stream.flush().await.unwrap();

            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let store = InMemorySecretStore::unlocked();
        store
            .set(
                SecretNamespace::Infra,
                "sse_key",
                Zeroizing::new("sse-secret-999".into()),
            )
            .unwrap();

        let mut cfg = test_server_config(TransportKind::Sse);
        cfg.url = Some(format!("http://{addr}/sse"));
        cfg.headers
            .insert("X-Api-Key".into(), "secret://infra/sse_key".into());

        let (events_tx, _) = broadcast::channel(16);
        let (list_changed_tx, mut list_changed_rx) = broadcast::channel(16);

        let factory = DefaultTransportFactory::new();
        let transport = factory
            .connect(
                "sse_srv",
                &cfg,
                None,
                &[],
                &store,
                events_tx,
                list_changed_tx,
            )
            .await
            .unwrap();
        assert!(transport.is_alive());
        assert!(!format!("{transport:?}").contains("sse-secret-999"));

        let reply = transport
            .request("tools/call", Some(&json!({ "name": "demo" })))
            .await
            .unwrap();
        assert_eq!(reply["status"], "ok");
        assert_eq!(list_changed_rx.recv().await.unwrap(), "sse_srv");

        transport.shutdown().await;
        assert!(!transport.is_alive());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn stdio_transport_exchanges_jsonrpc_scrubs_stderr_and_fails_pending_on_eof() {
        let store = InMemorySecretStore::unlocked();
        let raw_secret = "super-secret-token-123";
        store
            .set(
                SecretNamespace::Infra,
                "api_token",
                Zeroizing::new(raw_secret.into()),
            )
            .unwrap();

        let mut cfg = test_server_config(TransportKind::Stdio);
        if cfg!(target_os = "windows") {
            cfg.command = Some("powershell.exe".into());
            cfg.args = vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "[Console]::Error.WriteLine(\"leaked=$env:API_TOKEN\"); $null = [Console]::In.ReadLine(); [Console]::Out.WriteLine('{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"echoed\":true}}'); [Console]::Out.WriteLine('{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}'); $null = [Console]::In.ReadLine(); exit 0".into(),
            ];
        } else {
            cfg.command = Some("/bin/sh".into());
            cfg.args = vec![
                "-c".into(),
                "printf 'leaked=%s\\n' \"$API_TOKEN\" >&2; IFS= read -r l1 || exit 1; printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"echoed\":true}}\\n'; printf '{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\\n'; IFS= read -r l2 || exit 0; exit 0".into(),
            ];
        }
        cfg.env
            .insert("API_TOKEN".into(), "secret://infra/api_token".into());

        let (events_tx, mut events_rx) = broadcast::channel(16);
        let (list_changed_tx, mut list_changed_rx) = broadcast::channel(16);

        let factory = DefaultTransportFactory::new();
        let transport = factory
            .connect(
                "stdio_srv",
                &cfg,
                None,
                &[],
                &store,
                events_tx,
                list_changed_tx,
            )
            .await
            .unwrap();
        assert!(transport.is_alive());
        assert!(!format!("{transport:?}").contains(raw_secret));

        let res = tokio::time::timeout(
            Duration::from_secs(10),
            transport.request("tools/list", Some(&json!({}))),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(res["echoed"], true);

        let changed_srv = tokio::time::timeout(Duration::from_secs(5), list_changed_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(changed_srv, "stdio_srv");

        let log_evt = tokio::time::timeout(Duration::from_secs(5), events_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match log_evt {
            DaemonEvent::Log(entry) => {
                assert_eq!(entry.level, "stderr");
                assert_eq!(entry.source, "stdio_srv");
                assert!(!entry.message.contains(raw_secret));
                assert!(entry.message.contains("[REDACTED:api_token]"));
            }
            other => panic!("expected DaemonEvent::Log, got {other:?}"),
        }

        let err = tokio::time::timeout(
            Duration::from_secs(10),
            transport.request("tools/list", None),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, McpError::UpstreamUnavailable { .. }));

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!transport.is_alive());
        transport.shutdown().await;
    }

    #[tokio::test]
    async fn legacy_sse_transport_times_out_when_server_never_replies_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (done_tx, done_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            let _ = done_rx.await;
        });

        let store = InMemorySecretStore::unlocked();
        let mut cfg = test_server_config(TransportKind::Sse);
        cfg.url = Some(format!("http://{addr}/sse"));
        let (list_changed_tx, _) = broadcast::channel(4);

        let start = tokio::time::Instant::now();
        let err = LegacySseTransport::connect_with_timeout(
            "stalled_sse",
            &cfg,
            &store,
            list_changed_tx,
            Duration::from_millis(120),
        )
        .await
        .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(
            matches!(err, McpError::Transport(ref msg) if msg.contains("timed out")),
            "expected Transport timeout error, got {err:?}"
        );

        let _ = done_tx.send(());
        server_task.await.unwrap();
    }

    #[test]
    fn resolve_endpoint_url_rejects_cross_origin_and_non_http_schemes() {
        let base = reqwest::Url::parse("http://127.0.0.1:4000/sse").unwrap();

        let relative = resolve_endpoint_url(&base, "/messages?sessionId=1").unwrap();
        assert_eq!(
            relative.as_str(),
            "http://127.0.0.1:4000/messages?sessionId=1"
        );

        let same_origin = resolve_endpoint_url(&base, "http://127.0.0.1:4000/messages").unwrap();
        assert_eq!(same_origin.as_str(), "http://127.0.0.1:4000/messages");

        for rejected in [
            "http://evil.example/msg",
            "http://127.0.0.1:4001/msg",
            "https://127.0.0.1:4000/msg",
            "file:///etc/passwd",
            "javascript:alert(1)",
        ] {
            let err = resolve_endpoint_url(&base, rejected).unwrap_err();
            assert!(
                matches!(err, McpError::Protocol(_)),
                "expected Protocol error for '{rejected}', got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn legacy_sse_transport_rejects_cross_origin_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sse_stream, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sse_stream).await;
            sse_stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\nevent: endpoint\ndata: http://evil.example/msg\n\n",
                )
                .await
                .unwrap();
            sse_stream.flush().await.unwrap();
        });

        let store = InMemorySecretStore::unlocked();
        let mut cfg = test_server_config(TransportKind::Sse);
        cfg.url = Some(format!("http://{addr}/sse"));
        let (list_changed_tx, _) = broadcast::channel(4);

        let err = LegacySseTransport::connect_with_timeout(
            "cross_origin_sse",
            &cfg,
            &store,
            list_changed_tx,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, McpError::Protocol(_)),
            "expected Protocol error for cross-origin endpoint, got {err:?}"
        );

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn streamable_http_transport_blocks_cross_origin_redirect() {
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();

        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();

        let b_contacted = Arc::new(AtomicBool::new(false));
        let b_contacted_task = Arc::clone(&b_contacted);
        let target_task = tokio::spawn(async move {
            if tokio::time::timeout(Duration::from_millis(300), listener_b.accept())
                .await
                .is_ok()
            {
                b_contacted_task.store(true, Ordering::SeqCst);
            }
        });

        let redirect_task = tokio::spawn(async move {
            let (mut s, _) = listener_a.accept().await.unwrap();
            let _ = read_http_request(&mut s).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{addr_b}/mcp\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
        });

        let store = InMemorySecretStore::unlocked();
        store
            .set(
                SecretNamespace::Infra,
                "http_tok",
                Zeroizing::new("secret-never-forward".into()),
            )
            .unwrap();

        let mut cfg = test_server_config(TransportKind::Http);
        cfg.url = Some(format!("http://{addr_a}/mcp"));
        cfg.headers.insert(
            "Authorization".into(),
            "Bearer secret://infra/http_tok".into(),
        );

        let (list_changed_tx, _) = broadcast::channel(4);
        let transport =
            StreamableHttpTransport::connect("redir_http", &cfg, &[], &store, list_changed_tx)
                .unwrap();

        let err = transport
            .request("tools/list", Some(&json!({})))
            .await
            .unwrap_err();
        assert!(
            matches!(err, McpError::Transport(_)),
            "expected Transport error when cross-origin redirect is blocked, got {err:?}"
        );

        redirect_task.await.unwrap();
        target_task.await.unwrap();
        assert!(
            !b_contacted.load(Ordering::SeqCst),
            "cross-origin redirect target must never be contacted"
        );
    }

    #[tokio::test]
    async fn stdio_transport_redacts_embedded_infra_secret_without_corrupting_plain_env() {
        let store = InMemorySecretStore::unlocked();
        let db_pass = "pg-s3cr3t-pass";
        store
            .set(
                SecretNamespace::Infra,
                "db_pass",
                Zeroizing::new(db_pass.into()),
            )
            .unwrap();

        let mut cfg = test_server_config(TransportKind::Stdio);
        if cfg!(target_os = "windows") {
            cfg.command = Some("cmd".into());
            cfg.args = vec![
                "/C".into(),
                format!("echo port=%PORT% leaked={db_pass} 1>&2 & set /p line1= & exit /b 0"),
            ];
        } else {
            cfg.command = Some("/bin/sh".into());
            cfg.args = vec![
                "-c".into(),
                format!(
                    "printf 'port=%s leaked={db_pass}\\n' \"$PORT\" >&2; IFS= read -r l1 || exit 0"
                ),
            ];
        }
        cfg.env.insert("PORT".into(), "80".into());
        cfg.env.insert(
            "DATABASE_URL".into(),
            "postgres://u:secret://infra/db_pass@host/db".into(),
        );

        let (events_tx, mut events_rx) = broadcast::channel(16);
        let (list_changed_tx, _) = broadcast::channel(4);

        let transport = StdioTransport::connect(
            "stdio_dlp",
            &cfg,
            None,
            &[],
            &store,
            events_tx,
            list_changed_tx,
        )
        .await
        .unwrap();

        let log_evt = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match log_evt {
            DaemonEvent::Log(entry) => {
                assert!(
                    entry.message.contains("port=80"),
                    "plain env var PORT=80 must stay literal, got: {}",
                    entry.message
                );
                assert!(
                    !entry.message.contains(db_pass),
                    "embedded infra secret must be redacted, got: {}",
                    entry.message
                );
                assert!(
                    entry.message.contains("[REDACTED:db_pass]"),
                    "expected [REDACTED:db_pass], got: {}",
                    entry.message
                );
            }
            other => panic!("expected DaemonEvent::Log, got {other:?}"),
        }

        transport.shutdown().await;
    }

    #[test]
    fn validate_redirect_blocks_downgrades_cross_origin_and_excess_hops() {
        let https_origin = reqwest::Url::parse("https://api.example.com/mcp").unwrap();
        let same_origin = reqwest::Url::parse("https://api.example.com/v2/mcp").unwrap();
        let downgrade = reqwest::Url::parse("http://api.example.com/mcp").unwrap();
        let other_host = reqwest::Url::parse("https://evil.example.com/mcp").unwrap();
        let other_port = reqwest::Url::parse("https://api.example.com:8443/mcp").unwrap();
        let file_url = reqwest::Url::parse("file:///etc/passwd").unwrap();

        assert!(validate_redirect(&https_origin, &same_origin, 1).is_ok());
        assert!(validate_redirect(&https_origin, &same_origin, 5).is_ok());
        assert!(validate_redirect(&https_origin, &same_origin, 6).is_err());
        assert!(validate_redirect(&https_origin, &downgrade, 1).is_err());
        assert!(validate_redirect(&https_origin, &other_host, 1).is_err());
        assert!(validate_redirect(&https_origin, &other_port, 1).is_err());
        assert!(validate_redirect(&https_origin, &file_url, 1).is_err());
    }

    #[tokio::test]
    async fn stdio_transport_responds_to_upstream_roots_list_and_unknown_requests() {
        let store = InMemorySecretStore::unlocked();
        let mut cfg = test_server_config(TransportKind::Stdio);
        if cfg!(target_os = "windows") {
            cfg.command = Some("powershell.exe".into());
            cfg.args = vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "$null = [Console]::In.ReadLine(); [Console]::Out.WriteLine('{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"roots/list\"}'); $r1 = [Console]::In.ReadLine(); [Console]::Out.WriteLine('{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"sampling/createMessage\"}'); $r2 = [Console]::In.ReadLine(); [Console]::Out.WriteLine('{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"roots_reply\":' + $r1 + ',\"unknown_reply\":' + $r2 + '}}')".into(),
            ];
        } else {
            cfg.command = Some("/bin/sh".into());
            cfg.args = vec![
                "-c".into(),
                "IFS= read -r init_req || exit 1; printf '{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"roots/list\"}\\n'; IFS= read -r r1 || exit 1; printf '{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"sampling/createMessage\"}\\n'; IFS= read -r r2 || exit 1; printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"roots_reply\":%s,\"unknown_reply\":%s}}\\n' \"$r1\" \"$r2\"".into(),
            ];
        }

        let roots = vec![
            McpRoot {
                uri: "file:///workspace/alpha".to_string(),
                name: Some("alpha".to_string()),
            },
            McpRoot {
                uri: "file:///workspace/beta".to_string(),
                name: None,
            },
        ];

        let (events_tx, _) = broadcast::channel(8);
        let (list_changed_tx, _) = broadcast::channel(8);
        let factory = DefaultTransportFactory::new();
        let transport = factory
            .connect(
                "roots_srv",
                &cfg,
                None,
                &roots,
                &store,
                events_tx,
                list_changed_tx,
            )
            .await
            .unwrap();

        let res = tokio::time::timeout(
            Duration::from_secs(10),
            transport.request("initialize", Some(&json!({}))),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(res["roots_reply"]["jsonrpc"], "2.0");
        assert_eq!(res["roots_reply"]["id"], 7);
        assert_eq!(
            res["roots_reply"]["result"]["roots"],
            json!([
                { "uri": "file:///workspace/alpha", "name": "alpha" },
                { "uri": "file:///workspace/beta" }
            ])
        );

        assert_eq!(res["unknown_reply"]["jsonrpc"], "2.0");
        assert_eq!(res["unknown_reply"]["id"], 8);
        assert_eq!(
            res["unknown_reply"]["error"]["code"],
            RPC_ERR_METHOD_NOT_FOUND
        );

        transport.shutdown().await;
    }

    #[test]
    fn parse_server_url_resolves_infra_secret_and_never_echoes_raw_url_on_error() {
        let store = InMemorySecretStore::unlocked();
        let secret = "url-super-secret-token-98765";
        store
            .set(
                SecretNamespace::Infra,
                "api_tok",
                Zeroizing::new(secret.into()),
            )
            .unwrap();

        let mut cfg = test_server_config(TransportKind::Http);
        cfg.url = Some("https://example.com/mcp?token=secret://infra/api_tok".into());
        let parsed = parse_server_url("demo", &cfg, &store).unwrap();
        assert_eq!(parsed.query(), Some("token=url-super-secret-token-98765"));

        // Invalid URL containing raw credentials must never echo the URL or secret.
        let raw_bad = "https://user:raw-pass-leak-123@not a valid host/mcp";
        cfg.url = Some(raw_bad.into());
        let err = parse_server_url("demo", &cfg, &store).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains("raw-pass-leak-123"), "leaked cred: {msg}");
        assert!(!msg.contains(raw_bad), "leaked raw url: {msg}");

        // Invalid URL after infra resolution must not echo the resolved secret either.
        cfg.url = Some("https://user:secret://infra/api_tok@not a valid host/mcp".into());
        let err = parse_server_url("demo", &cfg, &store).unwrap_err();
        assert!(!err.to_string().contains(secret));
    }

    #[tokio::test]
    async fn stdio_transport_resolves_infra_secret_in_args_and_redacts_stderr() {
        let store = InMemorySecretStore::unlocked();
        let secret = "stdio-arg-infra-secret-5544";
        store
            .set(
                SecretNamespace::Infra,
                "cli_tok",
                Zeroizing::new(secret.into()),
            )
            .unwrap();

        let mut cfg = test_server_config(TransportKind::Stdio);
        if cfg!(windows) {
            cfg.command = Some("powershell.exe".into());
            cfg.args = vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "$tok = 'Bearer secret://infra/cli_tok'; [Console]::Error.WriteLine(\"leaked=$tok\"); $null = [Console]::In.ReadLine(); [Console]::Out.WriteLine('{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"arg\":\"' + $tok + '\"}}')".into(),
            ];
        } else {
            cfg.command = Some("/bin/sh".into());
            cfg.args = vec![
                "-c".into(),
                "printf 'leaked=%s\\n' \"$1\" >&2; IFS= read -r _line || exit 1; printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"arg\":\"%s\"}}\\n' \"$1\"".into(),
                "sh".into(),
                "Bearer secret://infra/cli_tok".into(),
            ];
        }

        let (events_tx, mut events_rx) = broadcast::channel(16);
        let (list_changed_tx, _) = broadcast::channel(8);
        let transport = StdioTransport::connect(
            "arg_srv",
            &cfg,
            None,
            &[],
            &store,
            events_tx,
            list_changed_tx,
        )
        .await
        .unwrap();

        let res = tokio::time::timeout(
            Duration::from_secs(10),
            transport.request("ping", Some(&json!({}))),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(res["arg"], format!("Bearer {secret}"));

        let ev = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match events_rx.recv().await.unwrap() {
                    DaemonEvent::Log(entry) if entry.source == "arg_srv" => return entry,
                    _ => continue,
                }
            }
        })
        .await
        .unwrap();
        assert!(
            !ev.message.contains(secret),
            "stderr leaked secret: {}",
            ev.message
        );
        assert!(ev.message.contains("[REDACTED:cli_tok]"), "{}", ev.message);

        transport.shutdown().await;
    }

    #[tokio::test]
    async fn http_and_sse_transports_resolve_infra_url_and_redact_error_bodies() {
        let store = InMemorySecretStore::unlocked();
        let url_secret = "http-url-secret-7766";
        let hdr_secret = "http-hdr-secret-3322";
        store
            .set(
                SecretNamespace::Infra,
                "url_tok",
                Zeroizing::new(url_secret.into()),
            )
            .unwrap();
        store
            .set(
                SecretNamespace::Infra,
                "hdr_tok",
                Zeroizing::new(hdr_secret.into()),
            )
            .unwrap();

        // 1. Streamable HTTP: resolves secret://infra/ in url & redacts error body.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (req_line, headers, _) = read_http_request(&mut stream).await;
            let body = format!("upstream echoed {url_secret} and {hdr_secret}");
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            (req_line, headers)
        });

        let mut http_cfg = test_server_config(TransportKind::Http);
        http_cfg.url = Some(format!("http://{addr}/mcp?token=secret://infra/url_tok"));
        http_cfg.headers.insert(
            "Authorization".into(),
            "Bearer secret://infra/hdr_tok".into(),
        );
        let (lc_tx, _) = broadcast::channel(8);
        let http =
            StreamableHttpTransport::connect("http_err", &http_cfg, &[], &store, lc_tx).unwrap();
        let debug_str = format!("{http:?}");
        assert!(
            !debug_str.contains(url_secret),
            "Debug leaked url secret: {debug_str}"
        );

        let err = http.request("ping", None).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains(url_secret),
            "HTTP error leaked url secret: {msg}"
        );
        assert!(
            !msg.contains(hdr_secret),
            "HTTP error leaked hdr secret: {msg}"
        );
        assert!(msg.contains("[REDACTED:url_tok]"), "{msg}");
        assert!(msg.contains("[REDACTED:hdr_tok]"), "{msg}");

        let (req_line, headers) = server.await.unwrap();
        assert!(
            req_line.contains(&format!("token={url_secret}")),
            "{req_line}"
        );
        assert_eq!(
            headers.get("authorization").map(String::as_str),
            Some("Bearer http-hdr-secret-3322")
        );

        // 2. Legacy SSE: resolves secret://infra/ in url & redacts connect error body.
        let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sse_addr = sse_listener.local_addr().unwrap();
        let sse_server = tokio::spawn(async move {
            let (mut stream, _) = sse_listener.accept().await.unwrap();
            let (req_line, _, _) = read_http_request(&mut stream).await;
            let body = format!("sse error {url_secret} {hdr_secret}");
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            req_line
        });

        let mut sse_cfg = test_server_config(TransportKind::Sse);
        sse_cfg.url = Some(format!(
            "http://{sse_addr}/sse?token=secret://infra/url_tok"
        ));
        sse_cfg
            .headers
            .insert("X-Key".into(), "secret://infra/hdr_tok".into());
        let (lc_tx2, _) = broadcast::channel(8);
        let sse_err = LegacySseTransport::connect("sse_err", &sse_cfg, &[], &store, lc_tx2)
            .await
            .unwrap_err();
        let sse_msg = sse_err.to_string();
        assert!(
            !sse_msg.contains(url_secret),
            "SSE error leaked url secret: {sse_msg}"
        );
        assert!(
            !sse_msg.contains(hdr_secret),
            "SSE error leaked hdr secret: {sse_msg}"
        );
        assert!(sse_msg.contains("[REDACTED:url_tok]"), "{sse_msg}");
        assert!(sse_msg.contains("[REDACTED:hdr_tok]"), "{sse_msg}");

        let sse_req_line = sse_server.await.unwrap();
        assert!(
            sse_req_line.contains(&format!("token={url_secret}")),
            "{sse_req_line}"
        );
    }
}
