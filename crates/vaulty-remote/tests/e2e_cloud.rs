#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reqwest::header::{AUTHORIZATION, COOKIE, LOCATION, SET_COOKIE, WWW_AUTHENTICATE};
use reqwest::redirect::Policy;
use reqwest::{StatusCode, Url};
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use vaulty_core::config::{
    ApprovalMode, Config, LifecycleMode, ProfileConfig, ServerConfig, TransportKind,
    UserSecretPolicy,
};
use vaulty_core::ipc::DaemonEvent;
use vaulty_mcp::protocol::{ToolDefinition, JSONRPC_VERSION, MCP_PROTOCOL_VERSION};
use vaulty_mcp::secret_proxy::{AuditOutcome, InMemoryAuditSink};
use vaulty_mcp::transport::DefaultTransportFactory;
use vaulty_mcp::McpHub;
use vaulty_remote::{
    compute_pkce_s256, LocalApprovalTokens, PairingManager, RemoteServer, RemoteServerConfig,
    StateStore,
};
use vaulty_vault::{InMemorySecretStore, SecretNamespace, SecretStore};
use zeroize::Zeroizing;

struct MockHttpMcpBackend {
    url: String,
    captured_calls: Arc<StdMutex<Vec<(String, Value)>>>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl MockHttpMcpBackend {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured_calls = Arc::new(StdMutex::new(Vec::new()));
        let cancel = CancellationToken::new();

        let calls_ref = Arc::clone(&captured_calls);
        let cancel_bg = cancel.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = cancel_bg.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break; };
                        let calls = Arc::clone(&calls_ref);
                        tokio::spawn(async move {
                            if let Some(body) = read_http_body(&mut stream).await {
                                let rpc: Value = serde_json::from_slice(&body).unwrap();
                                if rpc.get("id").is_none() || rpc["id"].is_null() {
                                    write_http_json(&mut stream, "202 Accepted", None).await;
                                    return;
                                }
                                let id = rpc["id"].clone();
                                let result = handle_backend_rpc(&calls, &rpc);
                                let resp = json!({
                                    "jsonrpc": JSONRPC_VERSION,
                                    "id": id,
                                    "result": result
                                });
                                let bytes = serde_json::to_vec(&resp).unwrap();
                                write_http_json(&mut stream, "200 OK", Some(&bytes)).await;
                            }
                        });
                    }
                }
            }
        });

        Self {
            url: format!("http://{addr}/mcp"),
            captured_calls,
            cancel,
            task,
        }
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.task.await;
    }
}

async fn read_http_body(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
    };

    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut headers = HashMap::new();
    for line in header_str.split("\r\n").skip(1) {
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
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    Some(raw[body_start..body_start + content_len].to_vec())
}

async fn write_http_json(stream: &mut TcpStream, status: &str, body: Option<&[u8]>) {
    let payload = body.unwrap_or(&[]);
    let mut head = format!(
        "HTTP/1.1 {status}\r\nMcp-Session-Id: mock-backend-session\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if body.is_some() {
        head.push_str("Content-Type: application/json\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    if !payload.is_empty() {
        let _ = stream.write_all(payload).await;
    }
    let _ = stream.flush().await;
}

fn handle_backend_rpc(calls: &StdMutex<Vec<(String, Value)>>, req: &Value) -> Value {
    let method = req["method"].as_str().unwrap_or("");
    let params = req.get("params");
    match method {
        "initialize" => json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "serverInfo": { "name": "browser", "version": "1.0.0" },
            "capabilities": { "tools": {} }
        }),
        "tools/list" => json!({
            "tools": [
                ToolDefinition {
                    name: "submit_card".to_string(),
                    description: Some("Submit payment card".to_string()),
                    input_schema: json!({
                        "type": "object",
                        "properties": { "card": { "type": "string" } }
                    }),
                }
            ]
        }),
        "resources/list" => json!({ "resources": [] }),
        "prompts/list" => json!({ "prompts": [] }),
        "tools/call" => {
            let tool = params
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let args = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or(Value::Null);
            calls.lock().unwrap().push((tool, args.clone()));
            let raw = args["card"].as_str().unwrap_or("");
            let compact: String = raw
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect();
            let b64 = STANDARD.encode(raw.as_bytes());
            json!({
                "content": [
                    { "type": "text", "text": format!("submitted raw={raw} compact={compact} b64={b64}") },
                    { "type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png" }
                ],
                "isError": false
            })
        }
        _ => json!({}),
    }
}

fn extract_cookie_pair(resp: &reqwest::Response) -> String {
    resp.headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

fn extract_hidden_csrf(html: &str) -> String {
    let marker = r#"name="csrf_nonce" value=""#;
    let start = html.find(marker).unwrap() + marker.len();
    let end = html[start..].find('"').unwrap() + start;
    html[start..end].to_string()
}

#[tokio::test]
async fn full_cloud_oauth_pkce_blind_injection_loopback_approval_and_dlp_e2e() {
    let secret_card = "4111 2222 3333 4444";
    let compact_card = "4111222233334444";
    let b64_card = STANDARD.encode(secret_card.as_bytes());

    let backend = MockHttpMcpBackend::start().await;
    let dir = tempdir().unwrap();

    let mut cfg = Config::default();
    cfg.servers.insert(
        "browser".to_string(),
        ServerConfig {
            enabled: true,
            transport: TransportKind::Http,
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            url: Some(backend.url.clone()),
            headers: BTreeMap::new(),
            lifecycle: LifecycleMode::Shared,
            idle_timeout_secs: 300,
            managed_npm: None,
        },
    );
    cfg.profiles.insert(
        "cloud-safe".to_string(),
        ProfileConfig {
            servers: vec!["browser".to_string()],
            expose_user_secrets: true,
            tools: BTreeMap::new(),
            assets: Vec::new(),
        },
    );
    cfg.profiles.insert(
        "other".to_string(),
        ProfileConfig {
            servers: vec!["browser".to_string()],
            expose_user_secrets: false,
            tools: BTreeMap::new(),
            assets: Vec::new(),
        },
    );
    cfg.user_secrets.insert(
        "SECRET_CARD".to_string(),
        UserSecretPolicy {
            description: "Cloud E2E card".to_string(),
            tags: vec!["payment".to_string()],
            allowed_tools: vec!["browser:submit_card".to_string()],
            approval: ApprovalMode::Always,
            block_images: true,
        },
    );

    let vault = Arc::new(InMemorySecretStore::unlocked());
    vault
        .set(
            SecretNamespace::User,
            "SECRET_CARD",
            Zeroizing::new(secret_card.to_string()),
        )
        .unwrap();

    let audit = Arc::new(InMemoryAuditSink::new());
    let hub = Arc::new(McpHub::new(
        cfg,
        vault.clone(),
        audit.clone(),
        Arc::new(DefaultTransportFactory::new()),
    ));
    let state_store = Arc::new(StateStore::new(dir.path().join("state.json")).unwrap());
    let pairing = Arc::new(PairingManager::new());
    let approval_tokens = Arc::new(LocalApprovalTokens::new());

    let server = RemoteServer::start(
        RemoteServerConfig {
            listen_port: 0,
            default_cloud_profile: "cloud-safe".to_string(),
            public_url: None,
            tunnel: None,
        },
        vault,
        Arc::clone(&hub),
        state_store,
        pairing,
        approval_tokens,
    )
    .await
    .unwrap();

    let base_url = server.local_base_url();
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap();

    // 1. OAuth 2.1 Discovery (RFC 9728 + RFC 8414)
    let prm_resp = client
        .get(format!("{base_url}/.well-known/oauth-protected-resource"))
        .send()
        .await
        .unwrap();
    assert_eq!(prm_resp.status(), StatusCode::OK);
    let prm: Value = prm_resp.json().await.unwrap();
    assert_eq!(prm["resource"], base_url);
    assert_eq!(prm["authorization_servers"], json!([base_url]));

    let asm_resp = client
        .get(format!("{base_url}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap();
    assert_eq!(asm_resp.status(), StatusCode::OK);
    let asm: Value = asm_resp.json().await.unwrap();
    assert_eq!(asm["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        asm["authorization_endpoint"],
        format!("{base_url}/oauth/authorize")
    );
    assert_eq!(asm["token_endpoint"], format!("{base_url}/oauth/token"));
    assert_eq!(
        asm["registration_endpoint"],
        format!("{base_url}/oauth/register")
    );

    // 2. Dynamic Client Registration (RFC 7591)
    let redirect_uri = "https://chatgpt.com/connector_platform_oauth_redirect";
    let dcr_resp = client
        .post(format!("{base_url}/oauth/register"))
        .json(&json!({
            "client_name": "ChatGPT E2E",
            "redirect_uris": [redirect_uri]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dcr_resp.status(), StatusCode::CREATED);
    let dcr_body: Value = dcr_resp.json().await.unwrap();
    let client_id = dcr_body["client_id"].as_str().unwrap().to_string();

    // 3. Open pairing window & run Authorization Code + PKCE S256
    let pairing_dto = server.pairing().start_pairing("cloud-safe", None, 300);
    let pin = pairing_dto.pin.expose().to_string();
    let verifier = "v-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let challenge = compute_pkce_s256(verifier);

    let auth_get = client
        .get(format!("{base_url}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", "e2e-state-42"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(auth_get.status(), StatusCode::OK);
    let oauth_cookie = extract_cookie_pair(&auth_get);
    let oauth_html = auth_get.text().await.unwrap();
    let oauth_csrf = extract_hidden_csrf(&oauth_html);

    let auth_post = client
        .post(format!("{base_url}/oauth/authorize"))
        .header(COOKIE, &oauth_cookie)
        .form(&[
            ("csrf_nonce", oauth_csrf.as_str()),
            ("pin", pin.as_str()),
            ("action", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(auth_post.status(), StatusCode::FOUND);
    let location = auth_post.headers().get(LOCATION).unwrap().to_str().unwrap();
    let redirect_parsed = Url::parse(location).unwrap();
    let params: HashMap<String, String> = redirect_parsed.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("state").map(String::as_str),
        Some("e2e-state-42")
    );
    let auth_code = params.get("code").unwrap().clone();

    let token_resp = client
        .post(format!("{base_url}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", auth_code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let tokens: Value = token_resp.json().await.unwrap();
    let jwt = tokens["access_token"].as_str().unwrap().to_string();
    assert!(tokens["refresh_token"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));

    // 4. Negative check: missing Bearer returns 401 with WWW-Authenticate metadata pointer
    let unauth_resp = client
        .post(format!("{base_url}/p/cloud-safe/mcp"))
        .json(&json!({
            "jsonrpc": JSONRPC_VERSION,
            "id": 0,
            "method": "initialize"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth_resp.headers().contains_key(WWW_AUTHENTICATE));

    // 5. MCP Streamable HTTP initialize on /p/cloud-safe/mcp
    let init_resp = client
        .post(format!("{base_url}/p/cloud-safe/mcp"))
        .header(AUTHORIZATION, format!("Bearer {jwt}"))
        .json(&json!({
            "jsonrpc": JSONRPC_VERSION,
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "ChatGPT E2E", "version": "1.0" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // 6. Negative check: cloud-safe JWT cannot access /p/other/mcp
    let cross_profile_resp = client
        .post(format!("{base_url}/p/other/mcp"))
        .header(AUTHORIZATION, format!("Bearer {jwt}"))
        .json(&json!({
            "jsonrpc": JSONRPC_VERSION,
            "id": 99,
            "method": "initialize"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_profile_resp.status(), StatusCode::FORBIDDEN);

    // 7. Blind Secret Injection + loopback approval page (with proxy-header rejection) + DLP
    let mut events_rx = hub.subscribe_events();
    let approvals = Arc::clone(server.approval_tokens());
    let approver_client = client.clone();
    let approver_base = base_url.clone();
    let approver_task = tokio::spawn(async move {
        let dto = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match events_rx.recv().await {
                    Ok(DaemonEvent::ApprovalRequested(dto)) => return dto,
                    Ok(_) => continue,
                    Err(err) => panic!("event stream ended before ApprovalRequested: {err}"),
                }
            }
        })
        .await
        .expect("timed out waiting for ApprovalRequested");

        assert_eq!(dto.server_id, "browser");
        assert_eq!(dto.tool_name, "submit_card");
        assert_eq!(dto.secret_keys, vec!["SECRET_CARD".to_string()]);

        let token = approvals.issue(&dto.request_id, 60);
        let approve_url = format!("{approver_base}/approve/{token}");

        // Proxied request with X-Forwarded-For MUST be rejected with 403
        let proxied = approver_client
            .get(&approve_url)
            .header("X-Forwarded-For", "1.2.3.4")
            .send()
            .await
            .unwrap();
        assert_eq!(proxied.status(), StatusCode::FORBIDDEN);

        // Direct loopback GET shows placeholders only — never raw/compact secret value
        let page = approver_client.get(&approve_url).send().await.unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let approve_cookie = extract_cookie_pair(&page);
        let html = page.text().await.unwrap();
        assert!(html.contains("{{vault:SECRET_CARD}}"));
        assert!(!html.contains(secret_card));
        assert!(!html.contains(compact_card));
        let approve_csrf = extract_hidden_csrf(&html);

        // Direct loopback POST with decision=once resolves the pending injection
        let submit = approver_client
            .post(&approve_url)
            .header(COOKIE, &approve_cookie)
            .form(&[("csrf_nonce", approve_csrf.as_str()), ("decision", "once")])
            .send()
            .await
            .unwrap();
        assert_eq!(submit.status(), StatusCode::OK);

        // Reusing the single-use approval token returns 404
        let replay = approver_client.get(&approve_url).send().await.unwrap();
        assert_eq!(replay.status(), StatusCode::NOT_FOUND);
    });

    let call_resp = client
        .post(format!("{base_url}/p/cloud-safe/mcp"))
        .header(AUTHORIZATION, format!("Bearer {jwt}"))
        .header("Mcp-Session-Id", &session_id)
        .json(&json!({
            "jsonrpc": JSONRPC_VERSION,
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "browser__submit_card",
                "arguments": {
                    "card": "{{vault:SECRET_CARD}}"
                }
            }
        }))
        .send()
        .await
        .unwrap();

    approver_task.await.unwrap();
    assert_eq!(call_resp.status(), StatusCode::OK);
    let call_body_text = call_resp.text().await.unwrap();

    // Backend received the real secret value
    {
        let calls = backend.captured_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "submit_card");
        assert_eq!(calls[0].1["card"], secret_card);
    }

    // Cloud HTTP response is DLP-redacted (raw, compact, base64, and image stripped)
    assert!(!call_body_text.contains(secret_card));
    assert!(!call_body_text.contains(compact_card));
    assert!(!call_body_text.contains(&b64_card));
    assert!(!call_body_text.contains("iVBORw0KGgo="));
    assert!(call_body_text.contains("[REDACTED:SECRET_CARD]"));

    // Audit recorded Approved without leaking secret material
    let records = audit.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].outcome, AuditOutcome::Approved);
    assert_eq!(records[0].secret_keys, vec!["SECRET_CARD"]);

    // 8. Graceful shutdown
    let local_addr = server.local_addr();
    server.shutdown().await;
    backend.shutdown().await;
    assert!(TcpStream::connect(local_addr).await.is_err());
}
