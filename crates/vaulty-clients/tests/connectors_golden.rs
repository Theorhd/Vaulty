#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use vaulty_clients::{
    all_builtin_connectors, detect_installed_clients, find_connector, generic_connector,
    import_from_clients, sanitize_server_name, ClientError, ClientKind, ConfigFormat,
    DetectedClient,
};
use vaulty_core::config::{
    ClientBinding, ClientTransportKind, Config, ExposureMode, TransportKind,
};
use vaulty_core::Platform;
use vaulty_vault::store::{InMemorySecretStore, SecretNamespace, SecretStore};
use vaulty_vault::VaultError;

fn env_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    move |k: &str| map.get(k).cloned()
}

fn p(base: &str, segs: &[&str]) -> PathBuf {
    let mut pb = PathBuf::from(base);
    for s in segs {
        pb.push(s);
    }
    pb
}

#[test]
fn all_eight_builtin_connectors_resolve_exact_os_paths() {
    let connectors = all_builtin_connectors();
    assert_eq!(connectors.len(), 8);

    let mac_env = env_from(&[("HOME", "/Users/alice")]);
    let linux_env = env_from(&[("HOME", "/home/alice")]);
    let win_env = env_from(&[
        ("APPDATA", r"C:\Users\alice\AppData\Roaming"),
        ("USERPROFILE", r"C:\Users\alice"),
    ]);

    let expected = [
        (
            "claude_desktop",
            ClientKind::ClaudeDesktop,
            ClientTransportKind::Stdio,
            p(
                "/Users/alice",
                &[
                    "Library",
                    "Application Support",
                    "Claude",
                    "claude_desktop_config.json",
                ],
            ),
            p(
                "/home/alice",
                &[".config", "Claude", "claude_desktop_config.json"],
            ),
            p(
                r"C:\Users\alice\AppData\Roaming",
                &["Claude", "claude_desktop_config.json"],
            ),
        ),
        (
            "claude_code",
            ClientKind::ClaudeCode,
            ClientTransportKind::Http,
            p("/Users/alice", &[".claude.json"]),
            p("/home/alice", &[".claude.json"]),
            p(r"C:\Users\alice", &[".claude.json"]),
        ),
        (
            "codex",
            ClientKind::Codex,
            ClientTransportKind::Http,
            p("/Users/alice", &[".codex", "config.toml"]),
            p("/home/alice", &[".codex", "config.toml"]),
            p(r"C:\Users\alice", &[".codex", "config.toml"]),
        ),
        (
            "antigravity",
            ClientKind::Antigravity,
            ClientTransportKind::Http,
            p(
                "/Users/alice",
                &[".gemini", "antigravity", "mcp_config.json"],
            ),
            p(
                "/home/alice",
                &[".gemini", "antigravity", "mcp_config.json"],
            ),
            p(
                r"C:\Users\alice",
                &[".gemini", "antigravity", "mcp_config.json"],
            ),
        ),
        (
            "gemini_cli",
            ClientKind::GeminiCli,
            ClientTransportKind::Http,
            p("/Users/alice", &[".gemini", "settings.json"]),
            p("/home/alice", &[".gemini", "settings.json"]),
            p(r"C:\Users\alice", &[".gemini", "settings.json"]),
        ),
        (
            "cursor",
            ClientKind::Cursor,
            ClientTransportKind::Http,
            p("/Users/alice", &[".cursor", "mcp.json"]),
            p("/home/alice", &[".cursor", "mcp.json"]),
            p(r"C:\Users\alice", &[".cursor", "mcp.json"]),
        ),
        (
            "windsurf",
            ClientKind::Windsurf,
            ClientTransportKind::Http,
            p("/Users/alice", &[".codeium", "windsurf", "mcp_config.json"]),
            p("/home/alice", &[".codeium", "windsurf", "mcp_config.json"]),
            p(
                r"C:\Users\alice",
                &[".codeium", "windsurf", "mcp_config.json"],
            ),
        ),
        (
            "vscode",
            ClientKind::VsCode,
            ClientTransportKind::Http,
            p(
                "/Users/alice",
                &["Library", "Application Support", "Code", "User", "mcp.json"],
            ),
            p("/home/alice", &[".config", "Code", "User", "mcp.json"]),
            p(
                r"C:\Users\alice\AppData\Roaming",
                &["Code", "User", "mcp.json"],
            ),
        ),
    ];

    for (idx, (id, kind, transport, mac, linux, win)) in expected.iter().enumerate() {
        let c = &connectors[idx];
        assert_eq!(c.id(), *id);
        assert_eq!(c.kind(), *kind);
        assert_eq!(c.preferred_transport(), *transport);
        assert_eq!(c.config_path(Platform::MacOs, &mac_env), Some(mac.clone()));
        assert_eq!(
            c.config_path(Platform::Linux, &linux_env),
            Some(linux.clone())
        );
        assert_eq!(
            c.config_path(Platform::Windows, &win_env),
            Some(win.clone())
        );

        let found = find_connector(id).expect("connector should be found by id");
        assert_eq!(found.id(), *id);
    }

    assert!(find_connector("nonexistent").is_none());

    let empty_env = env_from(&[]);
    for c in &connectors {
        assert_eq!(c.config_path(Platform::MacOs, &empty_env), None);
        assert_eq!(c.config_path(Platform::Windows, &empty_env), None);
    }
}

#[test]
fn json_hub_connect_and_disconnect_preserve_unrelated_keys_and_unmanaged_servers() {
    let cursor = find_connector("cursor").unwrap();
    let cfg_path = PathBuf::from("/tmp/cursor/mcp.json");

    let existing = r#"{
  "theme": "dark",
  "telemetry": false,
  "mcpServers": {
    "local_tool": {
      "command": "node",
      "args": ["tool.js"],
      "env": {
        "PORT": "9000"
      }
    }
  }
}
"#;

    let binding = ClientBinding {
        profile: "work".into(),
        mode: ExposureMode::Hub,
        transport: ClientTransportKind::Http,
        managed_entries: vec![],
    };

    let plan = cursor
        .plan_connect(
            Some(existing),
            &cfg_path,
            &binding,
            4173,
            Some("vlty_secret_123"),
            "/usr/local/bin/vaulty",
            &["ignored_in_hub".into()],
        )
        .unwrap();

    assert_eq!(plan.managed_entries, vec!["vaulty"]);
    assert!(plan.patched_contents.ends_with('\n'));
    assert!(plan.diff_preview.contains("+      \"type\": \"http\""));
    assert!(plan
        .diff_preview
        .contains("+      \"url\": \"http://127.0.0.1:4173/p/work/mcp\""));

    let parsed: serde_json::Value = serde_json::from_str(&plan.patched_contents).unwrap();
    assert_eq!(parsed["theme"], "dark");
    assert_eq!(parsed["telemetry"], false);
    assert_eq!(parsed["mcpServers"]["local_tool"]["command"], "node");
    assert_eq!(parsed["mcpServers"]["local_tool"]["env"]["PORT"], "9000");
    assert_eq!(parsed["mcpServers"]["vaulty"]["type"], "http");
    assert_eq!(
        parsed["mcpServers"]["vaulty"]["url"],
        "http://127.0.0.1:4173/p/work/mcp"
    );
    assert_eq!(
        parsed["mcpServers"]["vaulty"]["headers"]["Authorization"],
        "Bearer vlty_secret_123"
    );

    let disconnect_plan = cursor
        .plan_disconnect(&plan.patched_contents, &cfg_path, &plan.managed_entries)
        .unwrap();
    let after_disconnect: serde_json::Value =
        serde_json::from_str(&disconnect_plan.patched_contents).unwrap();
    assert_eq!(after_disconnect["theme"], "dark");
    assert_eq!(after_disconnect["telemetry"], false);
    assert_eq!(
        after_disconnect["mcpServers"]["local_tool"]["command"],
        "node"
    );
    assert!(after_disconnect["mcpServers"].get("vaulty").is_none());
}

#[test]
fn json_default_profile_and_stdio_and_vscode_per_server_round_trip() {
    // Claude Desktop stdio hub
    let claude_desktop = find_connector("claude_desktop").unwrap();
    let desktop_binding = ClientBinding {
        profile: "default".into(),
        mode: ExposureMode::Hub,
        transport: ClientTransportKind::Stdio,
        managed_entries: vec![],
    };
    let desktop_plan = claude_desktop
        .plan_connect(
            None,
            &PathBuf::from("/tmp/claude_desktop_config.json"),
            &desktop_binding,
            4173,
            None,
            "/opt/homebrew/bin/vaulty",
            &[],
        )
        .unwrap();
    assert_eq!(
        desktop_plan.patched_contents,
        r#"{
  "mcpServers": {
    "vaulty": {
      "args": [
        "bridge",
        "--profile",
        "default",
        "--client",
        "claude_desktop"
      ],
      "command": "/opt/homebrew/bin/vaulty"
    }
  }
}
"#
    );

    // Claude Code HTTP default profile without token -> /mcp and no headers key
    let claude_code = find_connector("claude_code").unwrap();
    let code_binding = ClientBinding {
        profile: "default".into(),
        mode: ExposureMode::Hub,
        transport: ClientTransportKind::Http,
        managed_entries: vec![],
    };
    let code_plan = claude_code
        .plan_connect(
            Some("  "),
            &PathBuf::from("/tmp/.claude.json"),
            &code_binding,
            4173,
            None,
            "vaulty",
            &[],
        )
        .unwrap();
    let code_val: serde_json::Value = serde_json::from_str(&code_plan.patched_contents).unwrap();
    assert_eq!(
        code_val["mcpServers"]["vaulty"]["url"],
        "http://127.0.0.1:4173/mcp"
    );
    assert!(code_val["mcpServers"]["vaulty"].get("headers").is_none());

    // VS Code uses "servers" root key and PerServer exposure mode
    let vscode = find_connector("vscode").unwrap();
    let existing_vscode = r#"{
  "inputs": [{ "type": "promptString", "id": "gh" }],
  "servers": {
    "existing_sse": {
      "type": "sse",
      "url": "https://mcp.example.com/sse",
      "headers": {
        "X-Custom": "1"
      }
    }
  }
}
"#;
    let vscode_binding = ClientBinding {
        profile: "default".into(),
        mode: ExposureMode::PerServer,
        transport: ClientTransportKind::Http,
        managed_entries: vec![],
    };
    let vscode_path = PathBuf::from("/tmp/vscode/mcp.json");
    let vscode_plan = vscode
        .plan_connect(
            Some(existing_vscode),
            &vscode_path,
            &vscode_binding,
            5000,
            Some("tok"),
            "vaulty",
            &["github".into(), "postgres".into()],
        )
        .unwrap();

    assert_eq!(
        vscode_plan.managed_entries,
        vec!["vaulty-github", "vaulty-postgres"]
    );
    let vs_val: serde_json::Value = serde_json::from_str(&vscode_plan.patched_contents).unwrap();
    assert_eq!(vs_val["inputs"][0]["id"], "gh");
    assert_eq!(vs_val["servers"]["existing_sse"]["type"], "sse");
    assert_eq!(
        vs_val["servers"]["vaulty-github"]["url"],
        "http://127.0.0.1:5000/s/github/mcp"
    );
    assert_eq!(
        vs_val["servers"]["vaulty-postgres"]["url"],
        "http://127.0.0.1:5000/s/postgres/mcp"
    );
    assert!(vs_val.get("mcpServers").is_none());

    // Switch VS Code from PerServer HTTP to Hub Stdio -> stale managed_entries removed
    let rebind = ClientBinding {
        profile: "default".into(),
        mode: ExposureMode::Hub,
        transport: ClientTransportKind::Stdio,
        managed_entries: vscode_plan.managed_entries.clone(),
    };
    let rebind_plan = vscode
        .plan_connect(
            Some(&vscode_plan.patched_contents),
            &vscode_path,
            &rebind,
            5000,
            None,
            "/usr/bin/vaulty",
            &["github".into(), "postgres".into()],
        )
        .unwrap();
    let vs_rebound: serde_json::Value =
        serde_json::from_str(&rebind_plan.patched_contents).unwrap();
    assert!(vs_rebound["servers"].get("vaulty-github").is_none());
    assert!(vs_rebound["servers"].get("vaulty-postgres").is_none());
    assert_eq!(
        vs_rebound["servers"]["existing_sse"]["url"],
        "https://mcp.example.com/sse"
    );
    assert_eq!(
        vs_rebound["servers"]["vaulty"]["args"],
        serde_json::json!(["bridge", "--profile", "default", "--client", "vscode"])
    );

    // PerServer Stdio check
    let per_srv_stdio = ClientBinding {
        profile: "default".into(),
        mode: ExposureMode::PerServer,
        transport: ClientTransportKind::Stdio,
        managed_entries: vec![],
    };
    let per_srv_plan = vscode
        .plan_connect(
            None,
            &vscode_path,
            &per_srv_stdio,
            5000,
            None,
            "/bin/vaulty",
            &["github".into()],
        )
        .unwrap();
    let per_srv_val: serde_json::Value =
        serde_json::from_str(&per_srv_plan.patched_contents).unwrap();
    assert_eq!(
        per_srv_val["servers"]["vaulty-github"]["args"],
        serde_json::json!(["bridge", "--server", "github", "--client", "vscode"])
    );
}

#[test]
fn codex_toml_connect_and_disconnect_preserve_comments_verbatim() {
    let codex = find_connector("codex").unwrap();
    let path = PathBuf::from("/tmp/.codex/config.toml");

    let initial_toml = r#"# Codex user configuration
model = "o3"
approval_policy = "on-request" # inline comment

[profiles.fast]
model = "o4-mini"

# Existing unmanaged MCP server
[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]

[mcp_servers.github.env]
GITHUB_PERSONAL_ACCESS_TOKEN = "ghp_abc"
"#;

    let binding = ClientBinding {
        profile: "default".into(),
        mode: ExposureMode::Hub,
        transport: ClientTransportKind::Http,
        managed_entries: vec![],
    };

    let connect_plan = codex
        .plan_connect(
            Some(initial_toml),
            &path,
            &binding,
            4173,
            Some("vlty_tok_99"),
            "vaulty",
            &[],
        )
        .unwrap();

    let expected_connected = r#"# Codex user configuration
model = "o3"
approval_policy = "on-request" # inline comment

[profiles.fast]
model = "o4-mini"

# Existing unmanaged MCP server
[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]

[mcp_servers.github.env]
GITHUB_PERSONAL_ACCESS_TOKEN = "ghp_abc"

[mcp_servers.vaulty]
url = "http://127.0.0.1:4173/mcp"
http_headers = { Authorization = "Bearer vlty_tok_99" }
"#;
    assert_eq!(connect_plan.patched_contents, expected_connected);
    assert_eq!(connect_plan.managed_entries, vec!["vaulty"]);

    // read_servers reads both unmanaged stdio and vaulty http_headers
    let parsed_servers = codex
        .read_servers(&connect_plan.patched_contents, &path)
        .unwrap();
    assert_eq!(parsed_servers.len(), 2);
    assert_eq!(parsed_servers[0].0, "github");
    assert_eq!(parsed_servers[0].1.transport, TransportKind::Stdio);
    assert_eq!(parsed_servers[0].1.command.as_deref(), Some("npx"));
    assert_eq!(
        parsed_servers[0]
            .1
            .env
            .get("GITHUB_PERSONAL_ACCESS_TOKEN")
            .map(String::as_str),
        Some("ghp_abc")
    );
    assert_eq!(parsed_servers[1].0, "vaulty");
    assert_eq!(parsed_servers[1].1.transport, TransportKind::Http);
    assert_eq!(
        parsed_servers[1].1.url.as_deref(),
        Some("http://127.0.0.1:4173/mcp")
    );
    assert_eq!(
        parsed_servers[1]
            .1
            .headers
            .get("Authorization")
            .map(String::as_str),
        Some("Bearer vlty_tok_99")
    );

    // Disconnect restores the original TOML verbatim (with comments, ordering, and unmanaged server)
    let disconnect_plan = codex
        .plan_disconnect(
            &connect_plan.patched_contents,
            &path,
            &connect_plan.managed_entries,
        )
        .unwrap();
    assert_eq!(disconnect_plan.patched_contents, initial_toml);
    assert!(disconnect_plan.managed_entries.is_empty());
}

#[test]
fn codex_toml_per_server_stdio_mode() {
    let codex = find_connector("codex").unwrap();
    let path = PathBuf::from("/tmp/.codex/config.toml");
    let binding = ClientBinding {
        profile: "dev".into(),
        mode: ExposureMode::PerServer,
        transport: ClientTransportKind::Stdio,
        managed_entries: vec![],
    };

    let plan = codex
        .plan_connect(
            None,
            &path,
            &binding,
            4173,
            None,
            "/usr/local/bin/vaulty",
            &["stripe".into()],
        )
        .unwrap();

    assert_eq!(
        plan.patched_contents,
        r#"[mcp_servers.vaulty-stripe]
command = "/usr/local/bin/vaulty"
args = ["bridge", "--server", "stripe", "--client", "codex"]
"#
    );
}

#[test]
fn corrupted_json_and_toml_return_config_parse_without_modifying_files() {
    let tmp = tempfile::tempdir().unwrap();
    let json_path = tmp.path().join("broken.json");
    let broken_json = "{\n  \"mcpServers\": {\n    \"bad\": \n  }\n}\n";
    fs::write(&json_path, broken_json).unwrap();

    let json_conn = generic_connector(json_path.clone(), ConfigFormat::Json);
    let binding = ClientBinding {
        profile: "default".into(),
        mode: ExposureMode::Hub,
        transport: ClientTransportKind::Http,
        managed_entries: vec![],
    };

    let err_read = json_conn.read_servers(broken_json, &json_path).unwrap_err();
    match &err_read {
        ClientError::ConfigParse { path, message } => {
            assert_eq!(path, &json_path);
            assert!(
                message.contains("line") && message.contains("column"),
                "expected line/column in JSON error, got: {message}"
            );
        }
        other => panic!("expected ConfigParse, got {other:?}"),
    }

    let err_connect = json_conn
        .plan_connect(
            Some(broken_json),
            &json_path,
            &binding,
            4173,
            None,
            "vaulty",
            &[],
        )
        .unwrap_err();
    assert!(matches!(err_connect, ClientError::ConfigParse { .. }));

    let err_disconnect = json_conn
        .plan_disconnect(broken_json, &json_path, &["vaulty".into()])
        .unwrap_err();
    assert!(matches!(err_disconnect, ClientError::ConfigParse { .. }));
    assert_eq!(fs::read_to_string(&json_path).unwrap(), broken_json);

    let toml_path = tmp.path().join("broken.toml");
    let broken_toml = "[mcp_servers.bad\ncommand = \"npx\"\n";
    fs::write(&toml_path, broken_toml).unwrap();
    let toml_conn = generic_connector(toml_path.clone(), ConfigFormat::Toml);

    assert!(matches!(
        toml_conn.read_servers(broken_toml, &toml_path),
        Err(ClientError::ConfigParse { .. })
    ));
    assert!(matches!(
        toml_conn.plan_connect(
            Some(broken_toml),
            &toml_path,
            &binding,
            4173,
            None,
            "vaulty",
            &[]
        ),
        Err(ClientError::ConfigParse { .. })
    ));
    assert!(matches!(
        toml_conn.plan_disconnect(broken_toml, &toml_path, &["vaulty".into()]),
        Err(ClientError::ConfigParse { .. })
    ));
    assert_eq!(fs::read_to_string(&toml_path).unwrap(), broken_toml);
}

#[test]
fn generic_connector_supports_custom_json_and_toml_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let custom_json = tmp.path().join("custom.json");
    let custom_toml = tmp.path().join("custom.toml");

    let jc = generic_connector(custom_json.clone(), ConfigFormat::Json);
    let tc = generic_connector(custom_toml.clone(), ConfigFormat::Toml);
    let env = env_from(&[]);

    assert_eq!(jc.kind(), ClientKind::Generic);
    assert_eq!(tc.kind(), ClientKind::Generic);
    assert_eq!(
        jc.config_path(Platform::MacOs, &env),
        Some(custom_json.clone())
    );
    assert_eq!(
        tc.config_path(Platform::Linux, &env),
        Some(custom_toml.clone())
    );

    let binding = ClientBinding {
        profile: "default".into(),
        mode: ExposureMode::Hub,
        transport: ClientTransportKind::Http,
        managed_entries: vec![],
    };

    let j_plan = jc
        .plan_connect(
            None,
            &custom_json,
            &binding,
            4173,
            Some("tok"),
            "vaulty",
            &[],
        )
        .unwrap();
    let j_servers = jc
        .read_servers(&j_plan.patched_contents, &custom_json)
        .unwrap();
    assert_eq!(j_servers.len(), 1);
    assert_eq!(j_servers[0].0, "vaulty");

    let t_plan = tc
        .plan_connect(
            None,
            &custom_toml,
            &binding,
            4173,
            Some("tok"),
            "vaulty",
            &[],
        )
        .unwrap();
    let t_servers = tc
        .read_servers(&t_plan.patched_contents, &custom_toml)
        .unwrap();
    assert_eq!(t_servers.len(), 1);
    assert_eq!(t_servers[0].0, "vaulty");
}

#[test]
fn detect_and_import_skips_vaulty_deduplicates_extracts_secrets_and_checks_locked_store() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();

    // Populate Claude Code (~/.claude.json), Codex (~/.codex/config.toml), and broken Cursor (~/.cursor/mcp.json)
    let claude_code_path = home.join(".claude.json");
    fs::write(
        &claude_code_path,
        r#"{
  "mcpServers": {
    "vaulty": {
      "type": "http",
      "url": "http://127.0.0.1:4173/mcp"
    },
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_TOKEN": "ghp_live_secret_111",
        "LOG_LEVEL": "info"
      }
    }
  }
}
"#,
    )
    .unwrap();

    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let codex_path = codex_dir.join("config.toml");
    fs::write(
        &codex_path,
        r#"[mcp_servers.vaulty-github]
url = "http://127.0.0.1:4173/s/github/mcp"

[mcp_servers.github]
command = "npx"
args = ["duplicate-should-skip"]

[mcp_servers.remote_api]
url = "https://mcp.example.com/sse"
type = "sse"
http_headers = { Authorization = "Bearer api_secret_222" }
"#,
    )
    .unwrap();

    let cursor_dir = home.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    fs::write(cursor_dir.join("mcp.json"), "{ invalid json").unwrap();

    let env = env_from(&[("HOME", home.to_str().unwrap())]);
    let detected = detect_installed_clients(Platform::Linux, &env);
    assert_eq!(detected.len(), 8);

    let existing_ids: Vec<&str> = detected
        .iter()
        .filter(|c| c.exists)
        .map(|c| c.id.as_str())
        .collect();
    assert_eq!(existing_ids, vec!["claude_code", "codex", "cursor"]);

    // Locked vault must propagate VaultError::Locked cleanly
    let locked_store = InMemorySecretStore::default();
    let mut cfg_locked = Config::default();
    let locked_res = import_from_clients(&detected, &mut cfg_locked, &locked_store);
    assert!(matches!(
        locked_res,
        Err(ClientError::Vault(VaultError::Locked))
    ));
    assert!(cfg_locked.servers.is_empty());

    // Unlocked vault imports servers, extracts secrets, skips vaulty*, deduplicates, and records parse errors
    let store = InMemorySecretStore::unlocked();
    let mut cfg = Config::default();
    let summary = import_from_clients(&detected, &mut cfg, &store).unwrap();

    assert_eq!(summary.imported_servers, vec!["github", "remote_api"]);
    assert_eq!(summary.skipped_duplicates, vec!["github"]);
    assert_eq!(
        summary.migrated_secret_keys,
        vec!["github_github_token", "remote_api_authorization"]
    );
    assert_eq!(summary.errors.len(), 1);
    assert_eq!(summary.errors[0].0, "cursor");

    assert!(!cfg.servers.contains_key("vaulty"));
    assert!(!cfg.servers.contains_key("vaulty-github"));
    assert_eq!(cfg.servers.len(), 2);

    let gh = &cfg.servers["github"];
    assert_eq!(
        gh.env.get("GITHUB_TOKEN").map(String::as_str),
        Some("secret://infra/github_github_token")
    );
    assert_eq!(gh.env.get("LOG_LEVEL").map(String::as_str), Some("info"));

    let remote = &cfg.servers["remote_api"];
    assert_eq!(remote.transport, TransportKind::Sse);
    assert_eq!(
        remote.headers.get("Authorization").map(String::as_str),
        Some("Bearer secret://infra/remote_api_authorization")
    );

    assert_eq!(
        cfg.profiles["default"].servers,
        vec!["github".to_string(), "remote_api".to_string()]
    );

    assert_eq!(
        &*store
            .get(SecretNamespace::Infra, "github_github_token")
            .unwrap(),
        "ghp_live_secret_111"
    );
    assert_eq!(
        &*store
            .get(SecretNamespace::Infra, "remote_api_authorization")
            .unwrap(),
        "api_secret_222"
    );

    // Also test generic detected client in import_from_clients
    let generic_path = home.join("extra.json");
    fs::write(
        &generic_path,
        r#"{"mcpServers":{"extra":{"command":"uvx","args":["mcp-extra"]}}}"#,
    )
    .unwrap();
    let generic_detected = vec![DetectedClient {
        kind: ClientKind::Generic,
        id: "generic".into(),
        display_name: "Generic JSON".into(),
        config_path: generic_path,
        exists: true,
        preferred_transport: ClientTransportKind::Http,
    }];
    let generic_summary = import_from_clients(&generic_detected, &mut cfg, &store).unwrap();
    assert_eq!(generic_summary.imported_servers, vec!["extra"]);
    assert!(cfg.servers.contains_key("extra"));
}

#[test]
fn import_sanitizes_server_names_and_skips_invalid_servers_without_orphan_secrets() {
    assert_eq!(sanitize_server_name("my:ns/srv\\v1 2"), "my-ns-srv-v1-2");
    assert_eq!(sanitize_server_name("foo___bar"), "foo-bar");
    assert_eq!(sanitize_server_name("__vaulty__"), "srv-vaulty");
    assert_eq!(sanitize_server_name(":::_"), "srv-");
    assert_eq!(sanitize_server_name("remote_api"), "remote_api");

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("client.json");
    fs::write(
        &cfg_path,
        r#"{
  "mcpServers": {
    "acme:prod/api\\v1": {
      "command": "npx",
      "args": ["acme-mcp"],
      "env": { "API_KEY": "valid_secret" }
    },
    "broken_stdio": {
      "command": "   ",
      "env": { "API_KEY": "must_not_leak_to_store" }
    },
    "broken_remote": {
      "url": "ftp://invalid.example.com/mcp",
      "headers": { "Authorization": "Bearer also_must_not_leak" }
    }
  }
}"#,
    )
    .unwrap();

    let detected = vec![DetectedClient {
        kind: ClientKind::Generic,
        id: "generic".into(),
        display_name: "Generic JSON".into(),
        config_path: cfg_path,
        exists: true,
        preferred_transport: ClientTransportKind::Http,
    }];

    let store = InMemorySecretStore::unlocked();
    let mut cfg = Config::default();
    let summary = import_from_clients(&detected, &mut cfg, &store).unwrap();

    assert_eq!(summary.imported_servers, vec!["acme-prod-api-v1"]);
    assert_eq!(summary.errors.len(), 2);
    assert_eq!(
        summary.migrated_secret_keys,
        vec!["acme-prod-api-v1_api_key"]
    );
    cfg.validate().unwrap();

    // Only the valid server's secret was written; invalid servers produced zero orphan secrets.
    let keys = store.list_keys(SecretNamespace::Infra).unwrap();
    assert_eq!(keys, vec!["acme-prod-api-v1_api_key"]);
}

#[test]
fn import_prevents_cross_server_and_existing_infra_secret_collisions() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("clients.json");
    // "a" + "B_API_KEY" and "a_b" + "API_KEY" both sanitize to base key "a_b_api_key".
    fs::write(
        &cfg_path,
        r#"{
  "mcpServers": {
    "a": {
      "command": "cmd-a",
      "env": { "B_API_KEY": "secret_from_a" }
    },
    "a_b": {
      "command": "cmd-ab",
      "env": { "API_KEY": "secret_from_ab" }
    }
  }
}"#,
    )
    .unwrap();

    let detected = vec![DetectedClient {
        kind: ClientKind::Generic,
        id: "generic".into(),
        display_name: "Generic JSON".into(),
        config_path: cfg_path,
        exists: true,
        preferred_transport: ClientTransportKind::Http,
    }];

    // Pre-populate store with "a_b_api_key" so imported servers must append _2 and _3!
    let store = InMemorySecretStore::unlocked();
    store
        .set(
            SecretNamespace::Infra,
            "a_b_api_key",
            zeroize::Zeroizing::new("preexisting_secret".into()),
        )
        .unwrap();

    let mut cfg = Config::default();
    let summary = import_from_clients(&detected, &mut cfg, &store).unwrap();

    assert_eq!(summary.imported_servers, vec!["a", "a_b"]);
    assert_eq!(
        summary.migrated_secret_keys,
        vec!["a_b_api_key_2", "a_b_api_key_3"]
    );
    assert_eq!(
        cfg.servers["a"].env.get("B_API_KEY").map(String::as_str),
        Some("secret://infra/a_b_api_key_2")
    );
    assert_eq!(
        cfg.servers["a_b"].env.get("API_KEY").map(String::as_str),
        Some("secret://infra/a_b_api_key_3")
    );

    assert_eq!(
        &*store.get(SecretNamespace::Infra, "a_b_api_key").unwrap(),
        "preexisting_secret"
    );
    assert_eq!(
        &*store.get(SecretNamespace::Infra, "a_b_api_key_2").unwrap(),
        "secret_from_a"
    );
    assert_eq!(
        &*store.get(SecretNamespace::Infra, "a_b_api_key_3").unwrap(),
        "secret_from_ab"
    );
}

#[test]
fn json_connector_reads_windsurf_server_url_and_gemini_http_url() {
    let windsurf = find_connector("windsurf").unwrap();
    let windsurf_servers = windsurf
        .read_servers(
            r#"{
  "mcpServers": {
    "ws_remote": {
      "serverUrl": "https://windsurf.example.com/mcp",
      "headers": { "Authorization": "Bearer ws_tok" }
    }
  }
}"#,
            &PathBuf::from("/tmp/windsurf/mcp_config.json"),
        )
        .unwrap();
    assert_eq!(windsurf_servers.len(), 1);
    assert_eq!(windsurf_servers[0].0, "ws_remote");
    assert_eq!(windsurf_servers[0].1.transport, TransportKind::Http);
    assert_eq!(
        windsurf_servers[0].1.url.as_deref(),
        Some("https://windsurf.example.com/mcp")
    );

    let gemini = find_connector("gemini_cli").unwrap();
    let gemini_servers = gemini
        .read_servers(
            r#"{
  "mcpServers": {
    "gem_remote": {
      "httpUrl": "https://gemini.example.com/mcp"
    }
  }
}"#,
            &PathBuf::from("/tmp/gemini/settings.json"),
        )
        .unwrap();
    assert_eq!(gemini_servers.len(), 1);
    assert_eq!(gemini_servers[0].0, "gem_remote");
    assert_eq!(gemini_servers[0].1.transport, TransportKind::Http);
    assert_eq!(
        gemini_servers[0].1.url.as_deref(),
        Some("https://gemini.example.com/mcp")
    );
}
