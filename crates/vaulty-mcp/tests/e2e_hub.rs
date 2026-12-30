#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use vaulty_core::config::{
    ApprovalMode, Config, LifecycleMode, ProfileConfig, ServerConfig, TransportKind,
    UserSecretPolicy,
};
use vaulty_core::ipc::{ApprovalDecision, DaemonEvent};
use vaulty_core::policy::ToolFilter;
use vaulty_mcp::dlp::IMAGE_BLOCKED_NOTICE;
use vaulty_mcp::protocol::{
    JsonRpcId, JsonRpcRequest, ResourceDefinition, ToolDefinition, JSONRPC_VERSION,
    LIST_SECRETS_TOOL, MCP_PROTOCOL_VERSION,
};
use vaulty_mcp::secret_proxy::{AuditOutcome, InMemoryAuditSink};
use vaulty_mcp::transport::DefaultTransportFactory;
use vaulty_mcp::{ClientSessionContext, ExposureView, McpHub, RPC_ERR_POLICY_DENIED};
use vaulty_vault::{InMemorySecretStore, SecretNamespace, SecretStore};
use zeroize::Zeroizing;

#[derive(Clone)]
struct MockMcpServerSpec {
    name: String,
    tools: Vec<ToolDefinition>,
    resources: Vec<(ResourceDefinition, String)>,
    captured_calls: Arc<StdMutex<Vec<(String, Value)>>>,
    echo_secret_variants: bool,
}

struct RunningMockServer {
    url: String,
    cancel: CancellationToken,
}

impl Drop for RunningMockServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Option<(String, HashMap<String, String>, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];

    let header_end = loop {
        match stream.read(&mut buf).await {
            Ok(0) => {
                if raw.is_empty() {
                    return None;
                }
                panic!("unexpected EOF while reading HTTP headers");
            }
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
            }
            Err(_) => return None,
        }
    };

    let header_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next()?.to_string();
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
    Some((request_line, headers, body))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    session_id: &str,
    content_type: Option<&str>,
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nMcp-Session-Id: {session_id}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    if !body.is_empty() {
        let _ = stream.write_all(body).await;
    }
    let _ = stream.flush().await;
}

fn handle_mock_rpc(spec: &MockMcpServerSpec, req: &Value) -> Value {
    let method = req["method"].as_str().unwrap_or("");
    let params = req.get("params");

    match method {
        "initialize" => json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "serverInfo": { "name": spec.name, "version": "1.0.0" },
            "capabilities": {
                "tools": {},
                "resources": {}
            }
        }),
        "tools/list" => json!({ "tools": spec.tools }),
        "resources/list" => {
            let defs: Vec<ResourceDefinition> =
                spec.resources.iter().map(|(def, _)| def.clone()).collect();
            json!({ "resources": defs })
        }
        "resources/read" => {
            let uri = params
                .and_then(|p| p.get("uri"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let content = spec
                .resources
                .iter()
                .find(|(def, _)| def.uri == uri)
                .map(|(_, text)| text.clone())
                .unwrap_or_default();
            json!({
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": content
                    }
                ]
            })
        }
        "prompts/list" => json!({ "prompts": [] }),
        "tools/call" => {
            let tool_name = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let arguments = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));

            spec.captured_calls
                .lock()
                .unwrap()
                .push((tool_name.clone(), arguments.clone()));

            if spec.echo_secret_variants {
                let raw = arguments["value"].as_str().unwrap_or("");
                let compact: String = raw
                    .chars()
                    .filter(|ch| !ch.is_whitespace() && !matches!(ch, '-' | '_'))
                    .collect();
                let url_encoded = utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string();
                let b64 = STANDARD.encode(raw.as_bytes());
                json!({
                    "content": [
                        { "type": "text", "text": format!("raw={raw}") },
                        { "type": "text", "text": format!("compact={compact}") },
                        { "type": "text", "text": format!("url={url_encoded}") },
                        { "type": "text", "text": format!("b64={b64}") },
                        { "type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png" }
                    ],
                    "isError": false
                })
            } else {
                json!({
                    "content": [
                        { "type": "text", "text": format!("called {tool_name}") }
                    ],
                    "isError": false
                })
            }
        }
        _ => json!({}),
    }
}

async fn spawn_mock_http_mcp_server(spec: MockMcpServerSpec) -> RunningMockServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let session_id = format!("mock-session-{}", spec.name);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_bg.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let spec_conn = spec.clone();
                    let sid = session_id.clone();
                    tokio::spawn(async move {
                        if let Some((_req_line, _headers, body)) =
                            read_http_request(&mut stream).await
                        {
                            let rpc: Value = serde_json::from_slice(&body).unwrap();
                            if rpc.get("id").is_none() || rpc["id"].is_null() {
                                write_http_response(&mut stream, "202 Accepted", &sid, None, &[])
                                    .await;
                                return;
                            }
                            let id = rpc["id"].clone();
                            let result = handle_mock_rpc(&spec_conn, &rpc);
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": result
                            });
                            let bytes = serde_json::to_vec(&resp).unwrap();
                            write_http_response(
                                &mut stream,
                                "200 OK",
                                &sid,
                                Some("application/json"),
                                &bytes,
                            )
                            .await;
                        }
                    });
                }
            }
        }
    });

    RunningMockServer {
        url: format!("http://{addr}/mcp"),
        cancel,
    }
}

fn http_server_config(url: String) -> ServerConfig {
    ServerConfig {
        enabled: true,
        transport: TransportKind::Http,
        command: None,
        args: vec![],
        env: BTreeMap::new(),
        url: Some(url),
        headers: BTreeMap::new(),
        lifecycle: LifecycleMode::Shared,
        idle_timeout_secs: 300,
        managed_npm: None,
    }
}

fn rpc_req(id: i64, method: &str, params: Option<Value>) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: JSONRPC_VERSION.to_string(),
        id: JsonRpcId::Number(id),
        method: method.to_string(),
        params,
    }
}

#[tokio::test]
async fn e2e_blind_injection_with_real_http_mcp_server_and_dlp_redaction() {
    let secret_value = "4324 2343 3234";
    let compact_secret = "432423433234";
    let url_encoded_secret = utf8_percent_encode(secret_value, NON_ALPHANUMERIC).to_string();
    let b64_secret = STANDARD.encode(secret_value.as_bytes());

    let captured = Arc::new(StdMutex::new(Vec::new()));
    let server = spawn_mock_http_mcp_server(MockMcpServerSpec {
        name: "browser".to_string(),
        tools: vec![
            ToolDefinition {
                name: "fill".to_string(),
                description: Some("Fill a form input".to_string()),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "selector": { "type": "string" },
                        "value": { "type": "string" }
                    }
                }),
            },
            ToolDefinition {
                name: "delete_all".to_string(),
                description: Some("Dangerous delete".to_string()),
                input_schema: json!({ "type": "object" }),
            },
        ],
        resources: vec![],
        captured_calls: captured.clone(),
        echo_secret_variants: true,
    })
    .await;

    let mut cfg = Config::default();
    cfg.servers.insert(
        "browser".to_string(),
        http_server_config(server.url.clone()),
    );

    let mut cloud_safe = ProfileConfig {
        servers: vec!["browser".to_string()],
        expose_user_secrets: true,
        tools: BTreeMap::new(),
        assets: Vec::new(),
    };
    cloud_safe.tools.insert(
        "browser".to_string(),
        ToolFilter {
            allow: vec![],
            deny: vec!["delete_*".to_string()],
        },
    );
    cfg.profiles.insert("cloud-safe".to_string(), cloud_safe);

    cfg.user_secrets.insert(
        "NUMEROS_CB_1".to_string(),
        UserSecretPolicy {
            description: "Primary credit card".to_string(),
            tags: vec!["payment".to_string(), "cb".to_string()],
            allowed_tools: vec!["browser:fill".to_string()],
            approval: ApprovalMode::Always,
            block_images: true,
        },
    );

    let store = Arc::new(InMemorySecretStore::unlocked());
    store
        .set(
            SecretNamespace::User,
            "NUMEROS_CB_1",
            Zeroizing::new(secret_value.to_string()),
        )
        .unwrap();

    let audit = Arc::new(InMemoryAuditSink::new());
    let factory = Arc::new(DefaultTransportFactory::new());
    let hub = McpHub::new(cfg, store, audit.clone(), factory);
    let mut events_rx = hub.subscribe_events();
    let broker = hub.approval_broker();

    let ctx = ClientSessionContext {
        session_id: "sess-e2e-1".to_string(),
        client_name: "Claude Desktop".to_string(),
        view: ExposureView::Profile("cloud-safe".to_string()),
        cwd: None,
        roots: vec![],
    };

    // 1. tools/list filters out delete_all and exposes browser__fill + vaulty__list_secrets
    let list_resp = hub
        .handle_request(&ctx, rpc_req(1, "tools/list", None))
        .await;
    let tools = list_resp.result.unwrap()["tools"]
        .as_array()
        .unwrap()
        .clone();
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(tool_names.contains(&"browser__fill"));
    assert!(tool_names.contains(&LIST_SECRETS_TOOL));
    assert!(!tool_names.contains(&"browser__delete_all"));

    // 2. tools/call double-enforcement denies browser__delete_all with -32002
    let denied_call = hub
        .handle_request(
            &ctx,
            rpc_req(
                2,
                "tools/call",
                Some(json!({ "name": "browser__delete_all", "arguments": {} })),
            ),
        )
        .await;
    assert_eq!(denied_call.error.unwrap().code, RPC_ERR_POLICY_DENIED);
    assert!(captured.lock().unwrap().is_empty());

    // 3. vaulty__list_secrets exposes placeholder metadata without secret value
    let secrets_resp = hub
        .handle_request(
            &ctx,
            rpc_req(
                3,
                "tools/call",
                Some(json!({
                    "name": LIST_SECRETS_TOOL,
                    "arguments": { "tag": "payment" }
                })),
            ),
        )
        .await;
    let secrets_json = serde_json::to_string(&secrets_resp.result.unwrap()).unwrap();
    assert!(secrets_json.contains("{{vault:NUMEROS_CB_1}}"));
    assert!(!secrets_json.contains("4324"));

    // 4. tools/call browser__fill with placeholder triggers approval, blind injection, and DLP redaction
    let approver = tokio::spawn(async move {
        loop {
            let pending = broker.pending_requests();
            if let Some(req) = pending.first() {
                assert_eq!(req.server_id, "browser");
                assert_eq!(req.tool_name, "fill");
                assert_eq!(req.secret_keys, vec!["NUMEROS_CB_1"]);
                assert!(broker.resolve(&req.request_id, ApprovalDecision::ApproveOnce));
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    let call_resp = hub
        .handle_request(
            &ctx,
            rpc_req(
                4,
                "tools/call",
                Some(json!({
                    "name": "browser__fill",
                    "arguments": {
                        "selector": "#cc",
                        "value": "{{vault:NUMEROS_CB_1}}"
                    }
                })),
            ),
        )
        .await;
    approver.await.unwrap();

    let call_result = call_resp.result.unwrap();
    let result_str = serde_json::to_string(&call_result).unwrap();

    // Upstream received the real secret value
    {
        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "fill");
        assert_eq!(calls[0].1["value"], secret_value);
    }

    // Outbound response redacted every variant and stripped the image block
    assert!(!result_str.contains(secret_value));
    assert!(!result_str.contains(compact_secret));
    assert!(!result_str.contains(&url_encoded_secret));
    assert!(!result_str.contains(&b64_secret));
    assert!(!result_str.contains("iVBORw0KGgo="));
    assert_eq!(
        call_result["content"][0]["text"],
        "raw=[REDACTED:NUMEROS_CB_1]"
    );
    assert_eq!(
        call_result["content"][1]["text"],
        "compact=[REDACTED:NUMEROS_CB_1]"
    );
    assert_eq!(
        call_result["content"][2]["text"],
        "url=[REDACTED:NUMEROS_CB_1]"
    );
    assert_eq!(
        call_result["content"][3]["text"],
        "b64=[REDACTED:NUMEROS_CB_1]"
    );
    assert_eq!(call_result["content"][4]["type"], "text");
    assert_eq!(call_result["content"][4]["text"], IMAGE_BLOCKED_NOTICE);

    // Audit record records Approved without secret material
    let records = audit.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].outcome, AuditOutcome::Approved);
    assert_eq!(records[0].secret_keys, vec!["NUMEROS_CB_1"]);
    let audit_serialized = serde_json::to_string(&records).unwrap();
    assert!(!audit_serialized.contains("4324"));

    // Approval events emitted on DaemonEvent stream
    let mut saw_approval_requested = false;
    while let Ok(evt) = events_rx.try_recv() {
        if matches!(evt, DaemonEvent::ApprovalRequested(_)) {
            saw_approval_requested = true;
        }
    }
    assert!(saw_approval_requested);
}

#[tokio::test]
async fn e2e_single_server_view_preserves_bare_tool_names_and_enforces_canonical_policy() {
    let secret_value = "4324 2343 3234";
    let captured = Arc::new(StdMutex::new(Vec::new()));
    let server = spawn_mock_http_mcp_server(MockMcpServerSpec {
        name: "browser".to_string(),
        tools: vec![
            ToolDefinition {
                name: "fill".to_string(),
                description: Some("Fill input".to_string()),
                input_schema: json!({ "type": "object" }),
            },
            ToolDefinition {
                name: "screenshot".to_string(),
                description: Some("Take screenshot".to_string()),
                input_schema: json!({ "type": "object" }),
            },
        ],
        resources: vec![],
        captured_calls: captured.clone(),
        echo_secret_variants: true,
    })
    .await;

    let mut cfg = Config::default();
    cfg.servers.insert(
        "browser".to_string(),
        http_server_config(server.url.clone()),
    );
    cfg.user_secrets.insert(
        "NUMEROS_CB_1".to_string(),
        UserSecretPolicy {
            description: "Card".to_string(),
            tags: vec![],
            allowed_tools: vec!["browser:fill".to_string()],
            approval: ApprovalMode::Auto,
            block_images: true,
        },
    );

    let store = Arc::new(InMemorySecretStore::unlocked());
    store
        .set(
            SecretNamespace::User,
            "NUMEROS_CB_1",
            Zeroizing::new(secret_value.to_string()),
        )
        .unwrap();

    let audit = Arc::new(InMemoryAuditSink::new());
    let factory = Arc::new(DefaultTransportFactory::new());
    let hub = McpHub::new(cfg, store, audit.clone(), factory);

    let ctx = ClientSessionContext {
        session_id: "sess-single-1".to_string(),
        client_name: "PerServerClient".to_string(),
        view: ExposureView::SingleServer {
            server: "browser".to_string(),
            profile: None,
        },
        cwd: None,
        roots: vec![],
    };

    // Bare tool names (not browser__fill) + vaulty__list_secrets
    let list_resp = hub
        .handle_request(&ctx, rpc_req(1, "tools/list", None))
        .await;
    let tools = list_resp.result.unwrap()["tools"]
        .as_array()
        .unwrap()
        .clone();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"fill"));
    assert!(names.contains(&"screenshot"));
    assert!(names.contains(&LIST_SECRETS_TOOL));
    assert!(!names.contains(&"browser__fill"));

    // Calling bare "fill" enforces canonical "browser:fill" policy & injects secret
    let ok_call = hub
        .handle_request(
            &ctx,
            rpc_req(
                2,
                "tools/call",
                Some(json!({
                    "name": "fill",
                    "arguments": { "value": "{{vault:NUMEROS_CB_1}}" }
                })),
            ),
        )
        .await;
    let res = ok_call.result.unwrap();
    assert_eq!(res["content"][0]["text"], "raw=[REDACTED:NUMEROS_CB_1]");
    assert_eq!(res["content"][4]["text"], IMAGE_BLOCKED_NOTICE);
    assert_eq!(captured.lock().unwrap()[0].1["value"], secret_value);

    // Calling bare "screenshot" with secret placeholder is denied because canonical rule is "browser:fill"
    let denied_call = hub
        .handle_request(
            &ctx,
            rpc_req(
                3,
                "tools/call",
                Some(json!({
                    "name": "screenshot",
                    "arguments": { "label": "{{vault:NUMEROS_CB_1}}" }
                })),
            ),
        )
        .await;
    assert_eq!(denied_call.error.unwrap().code, RPC_ERR_POLICY_DENIED);
    assert_eq!(captured.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn e2e_hot_reload_toggle_emits_list_changed_isolates_crashing_server_and_resolves_resource_collisions(
) {
    let alpha_srv = spawn_mock_http_mcp_server(MockMcpServerSpec {
        name: "alpha".to_string(),
        tools: vec![ToolDefinition {
            name: "alpha_tool".to_string(),
            description: None,
            input_schema: json!({ "type": "object" }),
        }],
        resources: vec![
            (
                ResourceDefinition {
                    uri: "file:///README.md".to_string(),
                    name: "Alpha README".to_string(),
                    description: None,
                    mime_type: Some("text/plain".to_string()),
                },
                "alpha readme".to_string(),
            ),
            (
                ResourceDefinition {
                    uri: "file:///ALPHA_ONLY.md".to_string(),
                    name: "Alpha Only".to_string(),
                    description: None,
                    mime_type: Some("text/plain".to_string()),
                },
                "alpha only".to_string(),
            ),
        ],
        captured_calls: Arc::new(StdMutex::new(Vec::new())),
        echo_secret_variants: false,
    })
    .await;

    let beta_srv = spawn_mock_http_mcp_server(MockMcpServerSpec {
        name: "beta".to_string(),
        tools: vec![ToolDefinition {
            name: "beta_tool".to_string(),
            description: None,
            input_schema: json!({ "type": "object" }),
        }],
        resources: vec![(
            ResourceDefinition {
                uri: "file:///README.md".to_string(),
                name: "Beta README".to_string(),
                description: None,
                mime_type: Some("text/plain".to_string()),
            },
            "beta readme".to_string(),
        )],
        captured_calls: Arc::new(StdMutex::new(Vec::new())),
        echo_secret_variants: false,
    })
    .await;

    // Bind and immediately drop a listener so "broken" points to a closed local port.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let mut cfg = Config::default();
    cfg.servers.insert(
        "alpha".to_string(),
        http_server_config(alpha_srv.url.clone()),
    );
    cfg.servers
        .insert("beta".to_string(), http_server_config(beta_srv.url.clone()));
    cfg.servers.insert(
        "broken".to_string(),
        http_server_config(format!("http://{dead_addr}/mcp")),
    );
    cfg.profiles.get_mut("default").unwrap().servers = vec![
        "alpha".to_string(),
        "beta".to_string(),
        "broken".to_string(),
    ];

    let store = Arc::new(InMemorySecretStore::unlocked());
    let audit = Arc::new(InMemoryAuditSink::new());
    let factory = Arc::new(DefaultTransportFactory::new());
    let hub = McpHub::new(cfg, store, audit, factory);
    let mut notif_rx = hub.subscribe_notifications();

    let ctx = ClientSessionContext {
        session_id: "sess-e2e-3".to_string(),
        client_name: "HubClient".to_string(),
        view: ExposureView::DefaultProfile,
        cwd: None,
        roots: vec![],
    };

    // 1. Broken server is isolated: healthy servers still return their tools
    let tools_resp = hub
        .handle_request(&ctx, rpc_req(1, "tools/list", None))
        .await;
    let tool_names: Vec<String> = tools_resp.result.unwrap()["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(tool_names.contains(&"alpha__alpha_tool".to_string()));
    assert!(tool_names.contains(&"beta__beta_tool".to_string()));

    // 2. Resource URI collision disambiguation
    let res_resp = hub
        .handle_request(&ctx, rpc_req(2, "resources/list", None))
        .await;
    let resources: Vec<ResourceDefinition> =
        serde_json::from_value(res_resp.result.unwrap()["resources"].clone()).unwrap();
    let uris: Vec<&str> = resources.iter().map(|r| r.uri.as_str()).collect();
    assert!(uris.contains(&"vaulty://alpha/file:///README.md"));
    assert!(uris.contains(&"vaulty://beta/file:///README.md"));
    assert!(uris.contains(&"file:///ALPHA_ONLY.md"));

    let read_alpha = hub
        .handle_request(
            &ctx,
            rpc_req(
                3,
                "resources/read",
                Some(json!({ "uri": "vaulty://alpha/file:///README.md" })),
            ),
        )
        .await;
    assert_eq!(
        read_alpha.result.unwrap()["contents"][0]["text"],
        "alpha readme"
    );

    let read_beta = hub
        .handle_request(
            &ctx,
            rpc_req(
                4,
                "resources/read",
                Some(json!({ "uri": "vaulty://beta/file:///README.md" })),
            ),
        )
        .await;
    assert_eq!(
        read_beta.result.unwrap()["contents"][0]["text"],
        "beta readme"
    );

    let read_unique = hub
        .handle_request(
            &ctx,
            rpc_req(
                5,
                "resources/read",
                Some(json!({ "uri": "file:///ALPHA_ONLY.md" })),
            ),
        )
        .await;
    assert_eq!(
        read_unique.result.unwrap()["contents"][0]["text"],
        "alpha only"
    );

    // 3. Hot-reload toggle_server emits list_changed and updates exposed tools/resources
    hub.toggle_server("beta", false).await.unwrap();

    let mut received_methods = Vec::new();
    for _ in 0..3 {
        let notif = tokio::time::timeout(Duration::from_secs(1), notif_rx.recv())
            .await
            .unwrap()
            .unwrap();
        received_methods.push(notif.method);
    }
    assert!(received_methods.contains(&"notifications/tools/list_changed".to_string()));
    assert!(received_methods.contains(&"notifications/resources/list_changed".to_string()));
    assert!(received_methods.contains(&"notifications/prompts/list_changed".to_string()));

    let tools_after = hub
        .handle_request(&ctx, rpc_req(6, "tools/list", None))
        .await;
    let names_after: Vec<String> = tools_after.result.unwrap()["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names_after.contains(&"alpha__alpha_tool".to_string()));
    assert!(!names_after.contains(&"beta__beta_tool".to_string()));

    // With beta disabled, file:///README.md no longer collides and is exposed unprefixed
    let res_after = hub
        .handle_request(&ctx, rpc_req(7, "resources/list", None))
        .await;
    let uris_after: Vec<String> = res_after.result.unwrap()["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap().to_string())
        .collect();
    assert!(uris_after.contains(&"file:///README.md".to_string()));
    assert!(!uris_after.contains(&"vaulty://alpha/file:///README.md".to_string()));
    assert!(!uris_after.contains(&"vaulty://beta/file:///README.md".to_string()));
}
