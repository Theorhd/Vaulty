use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

use vaulty_core::config::{ClientTransportKind, Config};
use vaulty_core::Platform;
use vaulty_vault::store::{SecretNamespace, SecretStore};

use crate::{
    extract_secrets_from_server, ClientConnector, ClientError, ClientKind, DetectedClient,
    JsonConnector, TomlConnector,
};

/// File format supported by [`generic_connector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Json,
    Toml,
}

/// Aggregated outcome of importing servers from detected local MCP client configs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportSummary {
    pub imported_servers: Vec<String>,
    pub skipped_duplicates: Vec<String>,
    pub migrated_secret_keys: Vec<String>,
    pub errors: Vec<(String, String)>,
}

fn non_empty_env(env_get: &dyn Fn(&str) -> Option<String>, key: &str) -> Option<PathBuf> {
    env_get(key)
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
}

fn join_segments(base: PathBuf, segments: &[&str]) -> PathBuf {
    let mut path = base;
    for seg in segments {
        path.push(seg);
    }
    path
}

fn home_relative(
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
    unix_segments: &[&str],
    windows_segments: &[&str],
) -> Option<PathBuf> {
    match platform {
        Platform::MacOs | Platform::Linux => {
            non_empty_env(env_get, "HOME").map(|home| join_segments(home, unix_segments))
        }
        Platform::Windows => non_empty_env(env_get, "USERPROFILE")
            .map(|profile| join_segments(profile, windows_segments)),
    }
}

fn appdata_or_home_config(
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
    mac_segments: &[&str],
    linux_segments: &[&str],
    windows_appdata_segments: &[&str],
) -> Option<PathBuf> {
    match platform {
        Platform::MacOs => {
            non_empty_env(env_get, "HOME").map(|home| join_segments(home, mac_segments))
        }
        Platform::Linux => {
            non_empty_env(env_get, "HOME").map(|home| join_segments(home, linux_segments))
        }
        Platform::Windows => non_empty_env(env_get, "APPDATA")
            .map(|appdata| join_segments(appdata, windows_appdata_segments)),
    }
}

/// Returns all 8 built-in local MCP client connectors in Spec §6.1 order.
#[must_use]
pub fn all_builtin_connectors() -> Vec<Box<dyn ClientConnector>> {
    vec![
        Box::new(JsonConnector::new(
            ClientKind::ClaudeDesktop,
            "claude_desktop",
            "Claude Desktop",
            "mcpServers",
            ClientTransportKind::Stdio,
            |platform, env_get| {
                appdata_or_home_config(
                    platform,
                    env_get,
                    &[
                        "Library",
                        "Application Support",
                        "Claude",
                        "claude_desktop_config.json",
                    ],
                    &[".config", "Claude", "claude_desktop_config.json"],
                    &["Claude", "claude_desktop_config.json"],
                )
            },
        )),
        Box::new(JsonConnector::new(
            ClientKind::ClaudeCode,
            "claude_code",
            "Claude Code",
            "mcpServers",
            ClientTransportKind::Http,
            |platform, env_get| {
                home_relative(platform, env_get, &[".claude.json"], &[".claude.json"])
            },
        )),
        Box::new(TomlConnector::new(
            ClientKind::Codex,
            "codex",
            "Codex",
            "mcp_servers",
            ClientTransportKind::Http,
            |platform, env_get| {
                home_relative(
                    platform,
                    env_get,
                    &[".codex", "config.toml"],
                    &[".codex", "config.toml"],
                )
            },
        )),
        Box::new(JsonConnector::new(
            ClientKind::Antigravity,
            "antigravity",
            "Antigravity",
            "mcpServers",
            ClientTransportKind::Http,
            |platform, env_get| {
                home_relative(
                    platform,
                    env_get,
                    &[".gemini", "antigravity", "mcp_config.json"],
                    &[".gemini", "antigravity", "mcp_config.json"],
                )
            },
        )),
        Box::new(JsonConnector::new(
            ClientKind::GeminiCli,
            "gemini_cli",
            "Gemini CLI",
            "mcpServers",
            ClientTransportKind::Http,
            |platform, env_get| {
                home_relative(
                    platform,
                    env_get,
                    &[".gemini", "settings.json"],
                    &[".gemini", "settings.json"],
                )
            },
        )),
        Box::new(JsonConnector::new(
            ClientKind::Cursor,
            "cursor",
            "Cursor",
            "mcpServers",
            ClientTransportKind::Http,
            |platform, env_get| {
                home_relative(
                    platform,
                    env_get,
                    &[".cursor", "mcp.json"],
                    &[".cursor", "mcp.json"],
                )
            },
        )),
        Box::new(JsonConnector::new(
            ClientKind::Windsurf,
            "windsurf",
            "Windsurf",
            "mcpServers",
            ClientTransportKind::Http,
            |platform, env_get| {
                home_relative(
                    platform,
                    env_get,
                    &[".codeium", "windsurf", "mcp_config.json"],
                    &[".codeium", "windsurf", "mcp_config.json"],
                )
            },
        )),
        Box::new(JsonConnector::new(
            ClientKind::VsCode,
            "vscode",
            "VS Code",
            "servers",
            ClientTransportKind::Http,
            |platform, env_get| {
                appdata_or_home_config(
                    platform,
                    env_get,
                    &["Library", "Application Support", "Code", "User", "mcp.json"],
                    &[".config", "Code", "User", "mcp.json"],
                    &["Code", "User", "mcp.json"],
                )
            },
        )),
    ]
}

/// Finds a built-in connector by its canonical client ID (e.g. `"claude_desktop"`).
#[must_use]
pub fn find_connector(id: &str) -> Option<Box<dyn ClientConnector>> {
    all_builtin_connectors()
        .into_iter()
        .find(|connector| connector.id() == id)
}

/// Builds a connector targeting an arbitrary JSON or TOML MCP configuration file path.
#[must_use]
pub fn generic_connector(path: PathBuf, format: ConfigFormat) -> Box<dyn ClientConnector> {
    match format {
        ConfigFormat::Json => Box::new(JsonConnector::new(
            ClientKind::Generic,
            "generic",
            "Generic JSON",
            "mcpServers",
            ClientTransportKind::Http,
            move |_platform, _env_get| Some(path.clone()),
        )),
        ConfigFormat::Toml => Box::new(TomlConnector::new(
            ClientKind::Generic,
            "generic",
            "Generic TOML",
            "mcp_servers",
            ClientTransportKind::Http,
            move |_platform, _env_get| Some(path.clone()),
        )),
    }
}

/// Resolves config paths for all built-in clients on `platform` and checks whether each file exists.
#[must_use]
pub fn detect_installed_clients(
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
) -> Vec<DetectedClient> {
    all_builtin_connectors()
        .into_iter()
        .filter_map(|connector| {
            let config_path = connector.config_path(platform, env_get)?;
            let exists = config_path.is_file();
            Some(DetectedClient {
                kind: connector.kind(),
                id: connector.id().to_string(),
                display_name: connector.display_name().to_string(),
                config_path,
                exists,
                preferred_transport: connector.preferred_transport(),
            })
        })
        .collect()
}

fn connector_for_detected(client: &DetectedClient) -> Option<Box<dyn ClientConnector>> {
    if client.kind == ClientKind::Generic {
        let format = match client
            .config_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("toml") => ConfigFormat::Toml,
            _ => ConfigFormat::Json,
        };
        Some(generic_connector(client.config_path.clone(), format))
    } else {
        find_connector(&client.id)
    }
}

fn is_managed_vaulty_entry(name: &str) -> bool {
    name == "vaulty" || name.starts_with("vaulty-")
}

/// Imports MCP servers from existing detected client config files into `config`,
/// extracting plaintext secrets into `SecretNamespace::Infra` inside `store`.
pub fn import_from_clients(
    clients: &[DetectedClient],
    config: &mut Config,
    store: &dyn SecretStore,
) -> Result<ImportSummary, ClientError> {
    let mut summary = ImportSummary::default();

    for client in clients {
        if !client.exists {
            continue;
        }

        let Some(connector) = connector_for_detected(client) else {
            summary.errors.push((
                client.id.clone(),
                format!("unsupported client '{}'", client.id),
            ));
            continue;
        };

        let raw = match fs::read_to_string(&client.config_path) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                summary.errors.push((client.id.clone(), err.to_string()));
                continue;
            }
        };

        let servers = match connector.read_servers(&raw, &client.config_path) {
            Ok(list) => list,
            Err(err) => {
                summary.errors.push((client.id.clone(), err.to_string()));
                continue;
            }
        };

        for (server_name, server_cfg) in servers {
            if is_managed_vaulty_entry(&server_name) {
                continue;
            }

            if config.servers.contains_key(&server_name) {
                summary.skipped_duplicates.push(server_name);
                continue;
            }

            let (patched_cfg, extracted_secrets) =
                extract_secrets_from_server(&server_name, &server_cfg);

            for (key, secret) in extracted_secrets {
                store.set(SecretNamespace::Infra, &key, secret)?;
                summary.migrated_secret_keys.push(key);
            }

            config.servers.insert(server_name.clone(), patched_cfg);
            if let Some(default_profile) = config.profiles.get_mut("default") {
                if !default_profile.servers.contains(&server_name) {
                    default_profile.servers.push(server_name.clone());
                }
            }
            summary.imported_servers.push(server_name);
        }
    }

    Ok(summary)
}
