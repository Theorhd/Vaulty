use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::path::Path;
use thiserror::Error;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use vaulty_core::ipc::{IpcRequest, IpcResponse};
#[cfg(unix)]
use vaulty_core::paths::create_dir_secure;
#[cfg(unix)]
use vaulty_core::CoreError;
use vaulty_mcp::protocol::McpRoot;
use zeroize::Zeroizing;

/// Maximum allowed NDJSON line length (16 MiB) to protect against unbounded memory allocation.
pub const MAX_NDJSON_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Errors returned by cross-platform IPC transport operations.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("IPC JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("IPC protocol error: {0}")]
    Protocol(String),

    #[error("IPC peer disconnected")]
    Disconnected,

    #[error("IPC connect error: {0}")]
    Connect(String),

    #[error("IPC endpoint is already in use by a live daemon")]
    AlreadyInUse,
}

/// Initialization metadata sent by a bridge connection as part of [`IpcHello::Bridge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeInit {
    pub client_name: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub roots: Vec<McpRoot>,
}

/// First NDJSON line exchanged on every IPC connection to select Control or Bridge mode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum IpcHello {
    Control { request: IpcRequest },
    Bridge { init: BridgeInit },
}

/// Cross-platform async IPC stream abstraction (`UnixStream` on Unix, Named Pipe on Windows).
#[derive(Debug)]
pub enum IpcStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    PipeServer(tokio::net::windows::named_pipe::NamedPipeServer),
    #[cfg(windows)]
    PipeClient(tokio::net::windows::named_pipe::NamedPipeClient),
}

impl AsyncRead for IpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(windows)]
            Self::PipeServer(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(windows)]
            Self::PipeClient(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for IpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(windows)]
            Self::PipeServer(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(windows)]
            Self::PipeClient(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(windows)]
            Self::PipeServer(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(windows)]
            Self::PipeClient(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(windows)]
            Self::PipeServer(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(windows)]
            Self::PipeClient(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Cross-platform IPC server listener (`UnixListener` on Unix, Named Pipe server on Windows).
#[derive(Debug)]
pub struct IpcListener {
    endpoint: String,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(unix)]
    lock_file: std::fs::File,
    #[cfg(unix)]
    owns_socket: bool,
    #[cfg(windows)]
    server: tokio::net::windows::named_pipe::NamedPipeServer,
}

impl IpcListener {
    /// Binds an IPC listener at `endpoint`, cleaning stale Unix sockets if unused.
    pub async fn bind(endpoint: &str) -> Result<Self, IpcError> {
        if endpoint.trim().is_empty() {
            return Err(IpcError::Connect("IPC endpoint must not be empty".into()));
        }

        #[cfg(unix)]
        {
            use std::fs::{OpenOptions, TryLockError};
            use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};

            let socket_path = PathBuf::from(endpoint);
            if let Some(parent) = socket_path.parent() {
                if !parent.as_os_str().is_empty() {
                    if !parent.exists() {
                        create_dir_secure(parent).map_err(map_core_error)?;
                    } else if let Ok(meta) = std::fs::metadata(parent) {
                        let mode = meta.permissions().mode() & 0o777;
                        if mode & 0o077 != 0 {
                            tracing::warn!(
                                dir = %parent.display(),
                                mode = format_args!("{mode:o}"),
                                "IPC socket parent directory is accessible to group/others"
                            );
                        }
                    }
                }
            }

            let lock_path = socket_lock_path(&socket_path);
            if let Ok(meta) = std::fs::symlink_metadata(&lock_path) {
                if meta.file_type().is_symlink() {
                    return Err(IpcError::Protocol(format!(
                        "refusing symlink lock file at {}",
                        lock_path.display()
                    )));
                }
            }
            let lock_file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(&lock_path)?;
            match lock_file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    return Err(IpcError::Connect(
                        "another daemon is already running".into(),
                    ));
                }
                Err(TryLockError::Error(err)) => return Err(IpcError::Io(err)),
            }

            match std::fs::symlink_metadata(&socket_path) {
                Ok(meta) => {
                    if !meta.file_type().is_socket() {
                        return Err(IpcError::Protocol(format!(
                            "refusing to remove non-socket file at {}",
                            socket_path.display()
                        )));
                    }
                    // Probe existing socket to avoid clobbering a live daemon that may not hold the lockfile.
                    match tokio::net::UnixStream::connect(&socket_path).await {
                        Ok(_) => return Err(IpcError::AlreadyInUse),
                        Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                            if let Err(rm_err) = std::fs::remove_file(&socket_path) {
                                if rm_err.kind() != std::io::ErrorKind::NotFound {
                                    return Err(IpcError::Io(rm_err));
                                }
                            }
                        }
                        Err(err) => {
                            return Err(IpcError::Connect(format!(
                                "refusing to remove existing socket {} after probe error: {err}",
                                socket_path.display()
                            )));
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(IpcError::Io(err)),
            }

            let listener = tokio::net::UnixListener::bind(&socket_path)?;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

            Ok(Self {
                endpoint: endpoint.to_owned(),
                listener,
                socket_path,
                lock_file,
                owns_socket: true,
            })
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;

            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(endpoint)
                .map_err(|err| {
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                    ) {
                        IpcError::AlreadyInUse
                    } else {
                        IpcError::Io(err)
                    }
                })?;

            Ok(Self {
                endpoint: endpoint.to_owned(),
                server,
            })
        }
    }

    /// Returns the endpoint string this listener is bound to.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Accepts the next incoming IPC connection.
    pub async fn accept(&mut self) -> Result<IpcStream, IpcError> {
        #[cfg(unix)]
        {
            let (stream, _) = self.listener.accept().await?;
            Ok(IpcStream::Unix(stream))
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;

            self.server.connect().await?;
            let next = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.endpoint)?;
            let connected = std::mem::replace(&mut self.server, next);
            Ok(IpcStream::PipeServer(connected))
        }
    }
}

impl Drop for IpcListener {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if self.owns_socket {
                let _ = std::fs::remove_file(&self.socket_path);
            }
            let _ = self.lock_file.unlock();
        }
    }
}

#[cfg(unix)]
fn socket_lock_path(socket_path: &Path) -> PathBuf {
    let mut lock = socket_path.as_os_str().to_os_string();
    lock.push(".lock");
    PathBuf::from(lock)
}

#[cfg(unix)]
fn map_core_error(err: CoreError) -> IpcError {
    match err {
        CoreError::Io { source, .. } => IpcError::Io(source),
        other => IpcError::Connect(other.to_string()),
    }
}

/// Redacts a `serde_json::Error` to category + line/column so secrets in malformed payloads are never echoed.
#[must_use]
pub fn redact_json_error(err: &serde_json::Error) -> IpcError {
    IpcError::Protocol(format!(
        "malformed JSON ({:?} at line {}, column {})",
        err.classify(),
        err.line(),
        err.column()
    ))
}

/// Deserializes a single NDJSON line with redacted parse errors.
pub fn parse_ndjson_line<T: DeserializeOwned>(line: &str) -> Result<T, IpcError> {
    serde_json::from_str(line).map_err(|err| redact_json_error(&err))
}

/// Reads a single `\n`-delimited NDJSON line up to [`MAX_NDJSON_LINE_BYTES`].
///
/// This function is cancel-safe when callers preserve `line_buf` across calls: any bytes
/// already consumed from `reader` stay in `line_buf` if the future is cancelled mid-line.
pub async fn read_ndjson_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line_buf: &mut Zeroizing<Vec<u8>>,
) -> Result<Option<Zeroizing<String>>, IpcError> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if line_buf.is_empty() {
                return Ok(None);
            }
            break;
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=newline_pos];
            if line_buf.len().saturating_add(chunk.len()) > MAX_NDJSON_LINE_BYTES {
                *line_buf = Zeroizing::new(Vec::new());
                return Err(IpcError::Protocol(format!(
                    "NDJSON line exceeds maximum size of {MAX_NDJSON_LINE_BYTES} bytes"
                )));
            }
            line_buf.extend_from_slice(chunk);
            reader.consume(newline_pos + 1);
            break;
        }

        if line_buf.len().saturating_add(available.len()) > MAX_NDJSON_LINE_BYTES {
            *line_buf = Zeroizing::new(Vec::new());
            return Err(IpcError::Protocol(format!(
                "NDJSON line exceeds maximum size of {MAX_NDJSON_LINE_BYTES} bytes"
            )));
        }
        let len = available.len();
        line_buf.extend_from_slice(available);
        reader.consume(len);
    }

    let mut completed = std::mem::take(line_buf);
    if completed.ends_with(b"\n") {
        completed.pop();
    }
    if completed.ends_with(b"\r") {
        completed.pop();
    }

    let raw_bytes: Vec<u8> = std::mem::take(&mut *completed);
    let line = String::from_utf8(raw_bytes).map_err(|err| {
        drop(Zeroizing::new(err.into_bytes()));
        IpcError::Protocol("NDJSON line is not valid UTF-8".into())
    })?;
    Ok(Some(Zeroizing::new(line)))
}

/// Serializes `msg` into a zeroizing buffer and writes it as a single flushed NDJSON line.
pub async fn write_ndjson_line<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), IpcError> {
    let mut payload = Zeroizing::new(serde_json::to_vec(msg)?);
    if payload.contains(&b'\n') {
        return Err(IpcError::Protocol(
            "NDJSON message cannot contain raw newline bytes".into(),
        ));
    }
    payload.push(b'\n');
    writer.write_all(payload.as_slice()).await?;
    writer.flush().await?;
    Ok(())
}

/// Cross-platform IPC client for Control requests, event subscriptions, and Bridge sessions.
#[derive(Debug, Clone, Copy, Default)]
pub struct IpcClient;

impl IpcClient {
    /// Connects a raw [`IpcStream`] to `endpoint`.
    pub async fn connect(endpoint: &str) -> Result<IpcStream, IpcError> {
        if endpoint.trim().is_empty() {
            return Err(IpcError::Connect("IPC endpoint must not be empty".into()));
        }

        #[cfg(unix)]
        {
            let stream = tokio::net::UnixStream::connect(endpoint)
                .await
                .map_err(|err| {
                    IpcError::Connect(format!("failed to connect to {endpoint}: {err}"))
                })?;
            Ok(IpcStream::Unix(stream))
        }

        #[cfg(windows)]
        {
            use std::time::Duration;
            use tokio::net::windows::named_pipe::ClientOptions;

            const ERROR_FILE_NOT_FOUND: i32 = 2;
            const ERROR_PIPE_BUSY: i32 = 231;
            let mut attempts = 0usize;
            let client = loop {
                match ClientOptions::new().open(endpoint) {
                    Ok(client) => break client,
                    Err(err)
                        if matches!(
                            err.raw_os_error(),
                            Some(ERROR_PIPE_BUSY) | Some(ERROR_FILE_NOT_FOUND)
                        ) && attempts < 20 =>
                    {
                        attempts += 1;
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(err) => {
                        return Err(IpcError::Connect(format!(
                            "failed to connect to pipe {endpoint}: {err}"
                        )));
                    }
                }
            };
            Ok(IpcStream::PipeClient(client))
        }
    }

    /// Sends a single [`IpcHello::Control`] request and awaits one [`IpcResponse`].
    pub async fn request(endpoint: &str, req: &IpcRequest) -> Result<IpcResponse, IpcError> {
        let mut stream = Self::connect(endpoint).await?;
        let hello = IpcHello::Control {
            request: req.clone(),
        };
        write_ndjson_line(&mut stream, &hello).await?;
        let mut reader = BufReader::new(stream);
        let mut line_buf = Zeroizing::new(Vec::new());
        let line = read_ndjson_line(&mut reader, &mut line_buf)
            .await?
            .ok_or(IpcError::Disconnected)?;
        parse_ndjson_line::<IpcResponse>(&line)
    }

    /// Opens an event subscription stream by sending `SubscribeEvents`.
    pub async fn subscribe_events(endpoint: &str) -> Result<BufReader<IpcStream>, IpcError> {
        let mut stream = Self::connect(endpoint).await?;
        let hello = IpcHello::Control {
            request: IpcRequest::SubscribeEvents,
        };
        write_ndjson_line(&mut stream, &hello).await?;
        Ok(BufReader::new(stream))
    }

    /// Opens a bidirectional MCP bridge stream by sending [`IpcHello::Bridge`].
    pub async fn open_bridge(endpoint: &str, init: &BridgeInit) -> Result<IpcStream, IpcError> {
        let mut stream = Self::connect(endpoint).await?;
        let hello = IpcHello::Bridge { init: init.clone() };
        write_ndjson_line(&mut stream, &hello).await?;
        Ok(stream)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::BufReader;
    use vaulty_core::ipc::{
        ApprovalDecision, DaemonEvent, LogEntryDto, ServerRuntimeState, ServerStatusSnapshot,
    };

    fn test_endpoint(dir: &tempfile::TempDir, name: &str) -> String {
        #[cfg(unix)]
        {
            dir.path().join(name).to_string_lossy().into_owned()
        }
        #[cfg(windows)]
        {
            let _ = dir;
            format!(r"\\.\pipe\vaulty-test-{}-{name}", std::process::id())
        }
    }

    #[tokio::test]
    async fn control_request_and_response_roundtrip_over_ipc() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(&dir, "control.sock");
        let mut listener = IpcListener::bind(&endpoint).await.unwrap();

        let server = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let mut line_buf = Zeroizing::new(Vec::new());
            let line = read_ndjson_line(&mut reader, &mut line_buf)
                .await
                .unwrap()
                .unwrap();
            let hello: IpcHello = parse_ndjson_line(&line).unwrap();
            assert_eq!(
                hello,
                IpcHello::Control {
                    request: IpcRequest::Ping,
                }
            );
            let resp = IpcResponse::ok(&serde_json::json!({ "pong": true })).unwrap();
            write_ndjson_line(&mut write_half, &resp).await.unwrap();
        });

        let response = IpcClient::request(&endpoint, &IpcRequest::Ping)
            .await
            .unwrap();
        assert_eq!(
            response,
            IpcResponse::Ok {
                data: serde_json::json!({ "pong": true }),
            }
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn subscribe_events_streams_multiple_daemon_events() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(&dir, "events.sock");
        let mut listener = IpcListener::bind(&endpoint).await.unwrap();

        let events = vec![
            DaemonEvent::ServerStateChanged(ServerStatusSnapshot {
                name: "github".into(),
                enabled: true,
                state: ServerRuntimeState::Ready,
                tool_count: 12,
                avg_latency_ms: Some(42),
                last_error: None,
            }),
            DaemonEvent::ApprovalResolved {
                request_id: "req-1".into(),
                decision: ApprovalDecision::ApproveOnce,
            },
            DaemonEvent::Log(LogEntryDto {
                timestamp_unix: 1_800_000_000,
                level: "info".into(),
                source: "hub".into(),
                message: "ready".into(),
            }),
        ];
        let server_events = events.clone();

        let server = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let mut line_buf = Zeroizing::new(Vec::new());
            let line = read_ndjson_line(&mut reader, &mut line_buf)
                .await
                .unwrap()
                .unwrap();
            let hello: IpcHello = parse_ndjson_line(&line).unwrap();
            assert_eq!(
                hello,
                IpcHello::Control {
                    request: IpcRequest::SubscribeEvents,
                }
            );
            for ev in &server_events {
                write_ndjson_line(&mut write_half, ev).await.unwrap();
            }
        });

        let mut reader = IpcClient::subscribe_events(&endpoint).await.unwrap();
        let mut line_buf = Zeroizing::new(Vec::new());
        let mut received = Vec::new();
        while let Some(line) = read_ndjson_line(&mut reader, &mut line_buf).await.unwrap() {
            let ev: DaemonEvent = parse_ndjson_line(&line).unwrap();
            received.push(ev);
        }

        assert_eq!(received, events);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn bridge_mode_exchanges_bidirectional_jsonrpc() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = test_endpoint(&dir, "bridge.sock");
        let mut listener = IpcListener::bind(&endpoint).await.unwrap();

        let init = BridgeInit {
            client_name: "claude_code".into(),
            profile: Some("dev".into()),
            server: None,
            cwd: Some(PathBuf::from("/workspace/project")),
            roots: vec![McpRoot {
                uri: "file:///workspace/project".into(),
                name: Some("project".into()),
            }],
        };
        let expected_init = init.clone();

        let server = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let mut line_buf = Zeroizing::new(Vec::new());

            let hello_line = read_ndjson_line(&mut reader, &mut line_buf)
                .await
                .unwrap()
                .unwrap();
            let hello: IpcHello = parse_ndjson_line(&hello_line).unwrap();
            assert_eq!(
                hello,
                IpcHello::Bridge {
                    init: expected_init
                }
            );

            let rpc_req_line = read_ndjson_line(&mut reader, &mut line_buf)
                .await
                .unwrap()
                .unwrap();
            let rpc_req: serde_json::Value = parse_ndjson_line(&rpc_req_line).unwrap();
            assert_eq!(rpc_req["method"], "tools/list");

            let rpc_resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": rpc_req["id"],
                "result": { "tools": [] }
            });
            write_ndjson_line(&mut write_half, &rpc_resp).await.unwrap();

            let notif = serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/tools/list_changed"
            });
            write_ndjson_line(&mut write_half, &notif).await.unwrap();
        });

        let stream = IpcClient::open_bridge(&endpoint, &init).await.unwrap();
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);

        let rpc_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        });
        write_ndjson_line(&mut write_half, &rpc_req).await.unwrap();

        let mut line_buf = Zeroizing::new(Vec::new());
        let resp_line = read_ndjson_line(&mut reader, &mut line_buf)
            .await
            .unwrap()
            .unwrap();
        let resp: serde_json::Value = parse_ndjson_line(&resp_line).unwrap();
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["tools"], serde_json::json!([]));

        let notif_line = read_ndjson_line(&mut reader, &mut line_buf)
            .await
            .unwrap()
            .unwrap();
        let notif: serde_json::Value = parse_ndjson_line(&notif_line).unwrap();
        assert_eq!(notif["method"], "notifications/tools/list_changed");

        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stale_unix_socket_is_cleaned_up_and_live_daemon_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let nested_dir = dir.path().join("state");
        let sock_path = nested_dir.join("vaulty.sock");
        let endpoint = sock_path.to_string_lossy().into_owned();

        let listener = IpcListener::bind(&endpoint).await.unwrap();
        assert!(sock_path.exists());
        let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);
        let dir_mode = std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let lock_path = socket_lock_path(&sock_path);
        let lock_mode = std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(lock_mode, 0o600);

        let err = IpcListener::bind(&endpoint).await.unwrap_err();
        assert!(
            matches!(err, IpcError::Connect(ref msg) if msg.contains("another daemon is already running")),
            "expected lock contention Connect error, got {err:?}"
        );
        assert!(sock_path.exists());

        drop(listener);
        assert!(!sock_path.exists());

        // Live Unix socket without a lockfile must still be rejected without unlinking.
        let unguarded_live = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let err = IpcListener::bind(&endpoint).await.unwrap_err();
        assert!(matches!(err, IpcError::AlreadyInUse));
        assert!(sock_path.exists());

        // Dropping the std listener leaves behind a stale socket file (simulating a crash).
        drop(unguarded_live);
        assert!(sock_path.exists());

        let rebound = IpcListener::bind(&endpoint).await.unwrap();
        assert!(sock_path.exists());
        let rebound_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(rebound_mode, 0o600);

        drop(rebound);
        assert!(!sock_path.exists());

        // Non-socket regular file must never be removed.
        std::fs::write(&sock_path, b"not-a-socket").unwrap();
        let err = IpcListener::bind(&endpoint).await.unwrap_err();
        assert!(matches!(err, IpcError::Protocol(_)));
        assert_eq!(std::fs::read(&sock_path).unwrap(), b"not-a-socket");
    }

    #[test]
    fn redacts_malformed_json_error_without_echoing_secret_payload() {
        let secret = "SUPER_SECRET_PASSPHRASE_DO_NOT_LEAK";
        let malformed_eof = format!(
            r#"{{"mode":"control","request":{{"type":"unlock_vault","passphrase":"{secret}"#
        );
        let malformed_syntax = format!(
            r#"{{"mode":"control","request":{{"type":"unlock_vault","passphrase":"{secret}" bad}}}}"#
        );
        let unknown_variant = format!(r#"{{"mode":"control","request":{{"type":"{secret}"}}}}"#);
        let wrong_type = format!(
            r#"{{"mode":"control","request":{{"type":"unlock_vault","passphrase":["{secret}"]}}}}"#
        );

        for (raw, expected_category) in [
            (malformed_eof, "Eof"),
            (malformed_syntax, "Syntax"),
            (unknown_variant, "Data"),
            (wrong_type, "Data"),
        ] {
            let err = parse_ndjson_line::<IpcHello>(&raw).unwrap_err();
            match err {
                IpcError::Protocol(msg) => {
                    assert!(!msg.contains(secret), "error leaked secret payload: {msg}");
                    assert!(
                        msg.contains(expected_category),
                        "expected category {expected_category} in: {msg}"
                    );
                    assert!(msg.contains("line "), "missing line info: {msg}");
                    assert!(msg.contains("column "), "missing column info: {msg}");
                }
                other => panic!("expected IpcError::Protocol, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn rejects_oversized_ndjson_line() {
        let mut oversized = vec![b'x'; MAX_NDJSON_LINE_BYTES + 1];
        oversized.push(b'\n');
        let mut reader = BufReader::new(oversized.as_slice());
        let mut line_buf = Zeroizing::new(Vec::new());
        let err = read_ndjson_line(&mut reader, &mut line_buf)
            .await
            .unwrap_err();
        assert!(matches!(err, IpcError::Protocol(_)));
        assert!(line_buf.is_empty());
    }

    #[tokio::test]
    async fn read_ndjson_line_is_cancel_safe_mid_line_over_16kib() {
        let payload = "a".repeat(24 * 1024);
        let wire = format!("{{\"payload\":\"{payload}\"}}\n");
        let expected = format!("{{\"payload\":\"{payload}\"}}");

        let (read_half, mut write_half) = tokio::io::duplex(4096);
        let (tick_tx, mut tick_rx) = tokio::sync::mpsc::channel::<()>(16);

        let writer = tokio::spawn(async move {
            for chunk in wire.as_bytes().chunks(4096) {
                write_half.write_all(chunk).await.unwrap();
                write_half.flush().await.unwrap();
                let _ = tick_tx.send(()).await;
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        });

        let mut reader = BufReader::new(read_half);
        let mut line_buf = Zeroizing::new(Vec::new());
        let mut cancel_count = 0usize;

        let line = loop {
            tokio::select! {
                biased;
                Some(()) = tick_rx.recv() => {
                    cancel_count += 1;
                }
                res = read_ndjson_line(&mut reader, &mut line_buf) => {
                    break res.unwrap().unwrap();
                }
            }
        };

        writer.await.unwrap();
        assert!(cancel_count > 0, "expected select! to cancel read mid-line");
        assert_eq!(line.len(), expected.len());
        assert_eq!(line.as_str(), expected);
        assert!(line_buf.is_empty());
    }

    #[tokio::test]
    async fn read_ndjson_line_clears_buffer_on_invalid_utf8() {
        let invalid = vec![0x66u8, 0x6f, 0x80, 0x6f, b'\n'];
        let mut reader = BufReader::new(invalid.as_slice());
        let mut line_buf = Zeroizing::new(Vec::new());
        let err = read_ndjson_line(&mut reader, &mut line_buf)
            .await
            .unwrap_err();
        assert!(matches!(err, IpcError::Protocol(_)));
        assert!(line_buf.is_empty());
    }
}
