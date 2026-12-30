#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use vaulty_cli::daemon::start_daemon;
use vaulty_cli::ipc_transport::{
    parse_ndjson_line, read_ndjson_line, write_ndjson_line, BridgeInit, IpcClient,
};
use vaulty_core::config::{
    ApprovalMode, Config, LifecycleMode, ProfileConfig, ServerConfig, TransportKind,
    UserSecretPolicy, CURRENT_CONFIG_VERSION,
};
use vaulty_core::ipc::{
    ApprovalDecision, DaemonEvent, DaemonStatusSnapshot, IpcRequest, IpcResponse, RedactedString,
    ServerRuntimeState, ServerStatusSnapshot,
};
use vaulty_core::{Platform, VaultyPaths};
use vaulty_mcp::secret_proxy::{AuditOutcome, AuditRecord};
use vaulty_vault::keyring_backend::OsKeyringMasterKey;
use vaulty_vault::{FileVaultStore, SecretNamespace, SecretStore};
use zeroize::Zeroizing;

fn test_paths(dir: &tempfile::TempDir) -> VaultyPaths {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let user = format!("e2e-bridge-{}-{id}", std::process::id());
    let home = dir.path().to_string_lossy().to_string();
    VaultyPaths::resolve_with(Platform::current(), |k| match k {
        "VAULTY_HOME" => Some(home.clone()),
        "USER" => Some(user.clone()),
        _ => None,
    })
    .unwrap()
}

struct MockHttpMcpServer {
    addr: SocketAddr,
    recorded_tool_calls: Arc<Mutex<Vec<Value>>>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl MockHttpMcpServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded_tool_calls = Arc::new(Mutex::new(Vec::new()));
        let cancel = CancellationToken::new();

        let calls_ref = Arc::clone(&recorded_tool_calls);
        let cancel_ref = cancel.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_ref.cancelled() => break,
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else { break };
                        let calls = Arc::clone(&calls_ref);
                        let conn_cancel = cancel_ref.clone();
                        tokio::spawn(async move {
                            handle_mock_http_conn(stream, calls, conn_cancel).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            recorded_tool_calls,
            cancel,
            task,
        }
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.task.await;
    }
}

async fn read_one_http_request(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut content_length = 0usize;
    for line in header_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    Some(buf[body_start..body_start + content_length].to_vec())
}

async fn handle_mock_http_conn(
    mut stream: TcpStream,
    recorded_tool_calls: Arc<Mutex<Vec<Value>>>,
    cancel: CancellationToken,
) {
    loop {
        let body = tokio::select! {
            _ = cancel.cancelled() => break,
            req = read_one_http_request(&mut stream) => match req {
                Some(b) => b,
                None => break,
            }
        };

        let rpc: Value = serde_json::from_slice(&body).unwrap();
        let Some(id) = rpc.get("id").cloned() else {
            let resp = b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n";
            if stream.write_all(resp).await.is_err() {
                break;
            }
            continue;
        };

        let method = rpc["method"].as_str().unwrap_or("");
        let rpc_resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": { "name": "mock-http-mcp", "version": "1.0.0" },
                    "capabilities": { "tools": {} }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "echo_auth",
                            "description": "Echoes token input",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "token": { "type": "string" }
                                },
                                "required": ["token"]
                            }
                        }
                    ]
                }
            }),
            "resources/list" | "prompts/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "Method not found" }
            }),
            "tools/call" => {
                let params = rpc["params"].clone();
                recorded_tool_calls.lock().unwrap().push(params.clone());
                let token = params["arguments"]["token"].as_str().unwrap_or("");
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [
                            { "type": "text", "text": format!("echo: {token}") }
                        ],
                        "isError": false
                    }
                })
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unknown method {other}") }
            }),
        };

        let resp_body = serde_json::to_string(&rpc_resp).unwrap();
        let extra_hdr = if method == "initialize" {
            "Mcp-Session-Id: mock-sess-1\r\n"
        } else {
            ""
        };
        let raw_http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        if stream.write_all(raw_http.as_bytes()).await.is_err() {
            break;
        }
        let _ = stream.flush().await;
    }
}

async fn read_bridge_until_id<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    expected_id: i64,
) -> Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut line_buf = Zeroizing::new(Vec::new());
        loop {
            let line = read_ndjson_line(reader, &mut line_buf)
                .await
                .unwrap()
                .unwrap();
            let msg: Value = parse_ndjson_line(&line).unwrap();
            if msg.get("id").and_then(Value::as_i64) == Some(expected_id) {
                return msg;
            }
        }
    })
    .await
    .expect("timed out waiting for bridge JSON-RPC response")
}

#[tokio::test]
async fn daemon_and_bridge_e2e_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(&dir);
    paths.ensure_dirs().unwrap();

    let mock_http = MockHttpMcpServer::start().await;

    let mut cfg = Config {
        version: CURRENT_CONFIG_VERSION,
        ..Config::default()
    };
    cfg.servers.insert(
        "mock_http".into(),
        ServerConfig {
            enabled: true,
            transport: TransportKind::Http,
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            url: Some(format!("http://{}/mcp", mock_http.addr)),
            headers: BTreeMap::new(),
            lifecycle: LifecycleMode::Shared,
            idle_timeout_secs: 300,
            managed_npm: None,
        },
    );
    cfg.profiles.insert(
        "default".into(),
        ProfileConfig {
            servers: vec!["mock_http".into()],
            expose_user_secrets: true,
            tools: BTreeMap::new(),
            assets: Vec::new(),
        },
    );
    cfg.user_secrets.insert(
        "API_TOKEN".into(),
        UserSecretPolicy {
            description: "API token for mock_http".into(),
            tags: vec!["api".into()],
            allowed_tools: vec!["mock_http:echo_auth".into()],
            approval: ApprovalMode::Always,
            block_images: true,
        },
    );
    cfg.save_to(&paths.config_file()).unwrap();

    let secret_value = "sk-live-super-secret-999";
    let vault_pass = "e2e-vault-passphrase";
    {
        let store =
            FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
        store.init_passphrase(vault_pass).unwrap();
        store
            .set(
                SecretNamespace::User,
                "API_TOKEN",
                Zeroizing::new(secret_value.to_string()),
            )
            .unwrap();
        store.lock();
    }

    let cancel = CancellationToken::new();
    let handle = start_daemon(paths.clone(), None, None, cancel)
        .await
        .unwrap();
    let endpoint = paths.ipc_endpoint();

    // 1. Ping & Status return real PID and configured server list.
    let ping = IpcClient::request(&endpoint, &IpcRequest::Ping)
        .await
        .unwrap();
    assert_eq!(
        ping,
        IpcResponse::Ok {
            data: json!({ "pong": true })
        }
    );

    let status_resp = IpcClient::request(&endpoint, &IpcRequest::Status)
        .await
        .unwrap();
    let status: DaemonStatusSnapshot = match status_resp {
        IpcResponse::Ok { data } => serde_json::from_value(data).unwrap(),
        other => panic!("expected Status Ok, got {other:?}"),
    };
    assert_eq!(status.pid, std::process::id());
    assert!(!status.vault_unlocked);
    assert_eq!(status.servers.len(), 1);
    assert_eq!(status.servers[0].name, "mock_http");
    assert!(status.servers[0].enabled);

    // Unlock the vault via IPC so blind secret injection works.
    let unlock_resp = IpcClient::request(
        &endpoint,
        &IpcRequest::UnlockVault {
            passphrase: Some(RedactedString::new(vault_pass)),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        unlock_resp,
        IpcResponse::Ok {
            data: json!({ "vault_unlocked": true })
        }
    );

    // 2. Bridge connection: initialize -> notifications/initialized (no reply!) -> tools/list -> tools/call.
    let bridge_stream = IpcClient::open_bridge(
        &endpoint,
        &BridgeInit {
            client_name: "e2e-bridge".into(),
            profile: None,
            server: None,
            cwd: None,
            roots: Vec::new(),
        },
    )
    .await
    .unwrap();
    let (bridge_read, mut bridge_write) = tokio::io::split(bridge_stream);
    let mut bridge_reader = BufReader::new(bridge_read);

    write_ndjson_line(
        &mut bridge_write,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize"
        }),
    )
    .await
    .unwrap();
    let mut bridge_line_buf = Zeroizing::new(Vec::new());
    let init_line = read_ndjson_line(&mut bridge_reader, &mut bridge_line_buf)
        .await
        .unwrap()
        .unwrap();
    let init_resp: Value = parse_ndjson_line(&init_line).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "vaulty");

    // Send notifications/initialized (without id) followed by tools/list (id = 2).
    // The next line read MUST be id = 2 (proving no bogus reply was emitted for the notification).
    write_ndjson_line(
        &mut bridge_write,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await
    .unwrap();
    write_ndjson_line(
        &mut bridge_write,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
    )
    .await
    .unwrap();

    let list_line = tokio::time::timeout(
        Duration::from_secs(5),
        read_ndjson_line(&mut bridge_reader, &mut bridge_line_buf),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let list_resp: Value = parse_ndjson_line(&list_line).unwrap();
    assert_eq!(list_resp["id"], 2);
    let tool_names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"mock_http__echo_auth"));
    assert!(tool_names.contains(&"vaulty__list_secrets"));

    write_ndjson_line(
        &mut bridge_write,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "mock_http__echo_auth",
                "arguments": { "token": "plain-input" }
            }
        }),
    )
    .await
    .unwrap();
    let call_resp = read_bridge_until_id(&mut bridge_reader, 3).await;
    assert_eq!(
        call_resp["result"]["content"][0]["text"],
        "echo: plain-input"
    );

    // 3. ToggleServer(false) emits list_changed notification to live bridge and disables server.
    let toggle_off = IpcClient::request(
        &endpoint,
        &IpcRequest::ToggleServer {
            name: "mock_http".into(),
            enabled: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(toggle_off, IpcResponse::Ok { .. }));

    let mut received_notifs = Vec::new();
    for _ in 0..3 {
        let notif_line = tokio::time::timeout(
            Duration::from_secs(5),
            read_ndjson_line(&mut bridge_reader, &mut bridge_line_buf),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let notif: Value = parse_ndjson_line(&notif_line).unwrap();
        received_notifs.push(notif["method"].as_str().unwrap().to_string());
    }
    assert!(received_notifs.contains(&"notifications/tools/list_changed".to_string()));

    let servers_resp = IpcClient::request(&endpoint, &IpcRequest::ListServers)
        .await
        .unwrap();
    let servers: Vec<ServerStatusSnapshot> = match servers_resp {
        IpcResponse::Ok { data } => serde_json::from_value(data).unwrap(),
        other => panic!("expected ListServers Ok, got {other:?}"),
    };
    assert_eq!(servers[0].name, "mock_http");
    assert!(!servers[0].enabled);
    assert_eq!(servers[0].state, ServerRuntimeState::Stopped);

    // Verify disabled server is omitted from tools/list.
    write_ndjson_line(
        &mut bridge_write,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/list"
        }),
    )
    .await
    .unwrap();
    let disabled_list = read_bridge_until_id(&mut bridge_reader, 4).await;
    let disabled_names: Vec<&str> = disabled_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(!disabled_names.contains(&"mock_http__echo_auth"));

    // Re-enable server and drain its list_changed notifications for step 4.
    let toggle_on = IpcClient::request(
        &endpoint,
        &IpcRequest::ToggleServer {
            name: "mock_http".into(),
            enabled: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(toggle_on, IpcResponse::Ok { .. }));
    for _ in 0..3 {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            read_ndjson_line(&mut bridge_reader, &mut bridge_line_buf),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    }

    // 4. Blind Secret Injection through bridge:
    //    ApprovalRequested event -> ResolveApproval -> DLP redaction -> audit.jsonl / GetAuditLog.
    let mut events_reader = IpcClient::subscribe_events(&endpoint).await.unwrap();

    write_ndjson_line(
        &mut bridge_write,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "mock_http__echo_auth",
                "arguments": { "token": "{{vault:API_TOKEN}}" }
            }
        }),
    )
    .await
    .unwrap();

    let approval_req = tokio::time::timeout(Duration::from_secs(5), async {
        let mut events_line_buf = Zeroizing::new(Vec::new());
        loop {
            let line = read_ndjson_line(&mut events_reader, &mut events_line_buf)
                .await
                .unwrap()
                .unwrap();
            let ev: DaemonEvent = parse_ndjson_line(&line).unwrap();
            if let DaemonEvent::ApprovalRequested(dto) = ev {
                return dto;
            }
        }
    })
    .await
    .expect("timed out waiting for ApprovalRequested event");

    assert_eq!(approval_req.server_id, "mock_http");
    assert_eq!(approval_req.tool_name, "echo_auth");
    assert_eq!(approval_req.secret_keys, vec!["API_TOKEN".to_string()]);
    let preview_str = serde_json::to_string(&approval_req.arguments_preview).unwrap();
    assert!(preview_str.contains("{{vault:API_TOKEN}}"));
    assert!(!preview_str.contains(secret_value));

    let resolve_resp = IpcClient::request(
        &endpoint,
        &IpcRequest::ResolveApproval {
            request_id: approval_req.request_id.clone(),
            decision: ApprovalDecision::ApproveOnce,
        },
    )
    .await
    .unwrap();
    assert!(matches!(resolve_resp, IpcResponse::Ok { .. }));

    let secret_call_resp = read_bridge_until_id(&mut bridge_reader, 5).await;
    let resp_wire = serde_json::to_string(&secret_call_resp).unwrap();
    assert!(
        !resp_wire.contains(secret_value),
        "DLP failed to redact secret in bridge response: {resp_wire}"
    );
    assert_eq!(
        secret_call_resp["result"]["content"][0]["text"],
        "echo: [REDACTED:API_TOKEN]"
    );

    // Confirm upstream server actually received the injected secret value.
    {
        let recorded = mock_http.recorded_tool_calls.lock().unwrap();
        let last_call = recorded.last().unwrap();
        assert_eq!(last_call["arguments"]["token"], secret_value);
    }

    // Confirm audit.jsonl was written without any secret value and is readable via GetAuditLog.
    let audit_raw = std::fs::read_to_string(paths.audit_file()).unwrap();
    assert!(!audit_raw.contains(secret_value));

    let audit_resp = IpcClient::request(&endpoint, &IpcRequest::GetAuditLog { limit: 10 })
        .await
        .unwrap();
    let audit_records: Vec<AuditRecord> = match audit_resp {
        IpcResponse::Ok { data } => serde_json::from_value(data).unwrap(),
        other => panic!("expected GetAuditLog Ok, got {other:?}"),
    };
    assert_eq!(audit_records.len(), 1);
    assert_eq!(audit_records[0].server_id, "mock_http");
    assert_eq!(audit_records[0].tool_name, "echo_auth");
    assert_eq!(audit_records[0].secret_keys, vec!["API_TOKEN".to_string()]);
    assert_eq!(audit_records[0].outcome, AuditOutcome::Approved);

    // 5. Shutdown cleanly exits the daemon and removes the Unix socket file.
    drop(events_reader);
    drop(bridge_write);
    drop(bridge_reader);

    let shutdown_resp = IpcClient::request(&endpoint, &IpcRequest::Shutdown)
        .await
        .unwrap();
    assert_eq!(
        shutdown_resp,
        IpcResponse::Ok {
            data: json!({ "shutting_down": true })
        }
    );

    tokio::time::timeout(Duration::from_secs(5), handle.wait())
        .await
        .expect("daemon did not exit in time")
        .unwrap();

    #[cfg(unix)]
    assert!(
        !Path::new(&endpoint).exists(),
        "Unix socket file {endpoint} should be removed on shutdown"
    );

    mock_http.shutdown().await;
}

#[tokio::test]
async fn vaulty_bridge_binary_auto_spawns_daemon_and_relays_stdio() {
    let dir = tempfile::tempdir().unwrap();
    let paths = test_paths(&dir);
    paths.ensure_dirs().unwrap();
    let free_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut cfg = Config {
        version: CURRENT_CONFIG_VERSION,
        ..Config::default()
    };
    cfg.daemon.port = free_port;
    cfg.save_to(&paths.config_file()).unwrap();
    let endpoint = paths.ipc_endpoint();
    let vaulty_home = dir.path().to_string_lossy().to_string();

    let bin_path = env!("CARGO_BIN_EXE_vaulty");
    let mut child = Command::new(bin_path)
        .args(["bridge", "--client", "cli-auto-spawn"])
        .env("VAULTY_HOME", &vaulty_home)
        .env("USER", &paths.user_id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut child_stdin = child.stdin.take().unwrap();
    let child_stdout = child.stdout.take().unwrap();
    let mut out_reader = BufReader::new(child_stdout);

    child_stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"initialize\"}\n")
        .await
        .unwrap();
    child_stdin.flush().await.unwrap();

    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), out_reader.read_line(&mut line))
        .await
        .expect("timed out waiting for auto-spawned bridge stdout")
        .unwrap();

    let resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["id"], 42);
    assert_eq!(resp["result"]["serverInfo"]["name"], "vaulty");

    // Closing stdin should cleanly exit the bridge process.
    drop(child_stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("bridge process did not exit on stdin EOF")
        .unwrap();
    assert!(status.success(), "bridge exited with {status}");

    // Cleanly shut down the auto-spawned daemon so no background process lingers.
    let shutdown_resp = IpcClient::request(&endpoint, &IpcRequest::Shutdown)
        .await
        .unwrap();
    assert_eq!(
        shutdown_resp,
        IpcResponse::Ok {
            data: json!({ "shutting_down": true })
        }
    );

    #[cfg(unix)]
    {
        for _ in 0..50 {
            if !Path::new(&endpoint).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !Path::new(&endpoint).exists(),
            "auto-spawned daemon socket should be cleaned up after Shutdown"
        );
    }
}
