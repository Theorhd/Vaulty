use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::paths::write_atomic_secure;
use crate::policy::{is_valid_canonical_rule, ToolFilter};
use crate::CoreError;

pub const CURRENT_CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub tunnel: TunnelConfig,
    #[serde(default)]
    pub servers: BTreeMap<String, ServerConfig>,
    #[serde(default = "default_profiles")]
    pub profiles: BTreeMap<String, ProfileConfig>,
    #[serde(default)]
    pub user_secrets: BTreeMap<String, UserSecretPolicy>,
    #[serde(default)]
    pub clients: BTreeMap<String, ClientBinding>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: CURRENT_CONFIG_VERSION,
            daemon: DaemonConfig::default(),
            tunnel: TunnelConfig::default(),
            servers: BTreeMap::new(),
            profiles: default_profiles(),
            user_secrets: BTreeMap::new(),
            clients: BTreeMap::new(),
        }
    }
}

fn default_version() -> u32 {
    CURRENT_CONFIG_VERSION
}

fn default_profiles() -> BTreeMap<String, ProfileConfig> {
    let mut map = BTreeMap::new();
    map.insert("default".to_string(), ProfileConfig::default());
    map
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_secs: u64,
    #[serde(default = "default_auto_lock")]
    pub auto_lock_secs: u64,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            approval_timeout_secs: default_approval_timeout(),
            auto_lock_secs: default_auto_lock(),
            log_level: default_log_level(),
        }
    }
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    4173
}

fn default_approval_timeout() -> u64 {
    120
}

fn default_auto_lock() -> u64 {
    900
}

fn default_log_level() -> String {
    "info".to_string()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelDriverKind {
    #[default]
    None,
    Tailscale,
    CloudflaredQuick,
    CloudflaredNamed,
    External,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelConfig {
    #[serde(default)]
    pub driver: TunnelDriverKind,
    #[serde(default = "default_cloud_profile")]
    pub profile: String,
    #[serde(default)]
    pub public_url: String,
    #[serde(default)]
    pub cloudflare_token: Option<String>,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            driver: TunnelDriverKind::None,
            profile: default_cloud_profile(),
            public_url: String::new(),
            cloudflare_token: None,
        }
    }
}

fn default_cloud_profile() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Stdio,
    Http,
    Sse,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LifecycleMode {
    #[default]
    Shared,
    PerSession,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub transport: TransportKind,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub lifecycle: LifecycleMode,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,
}

fn default_true() -> bool {
    true
}

fn default_idle_timeout() -> u64 {
    300
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default = "default_true")]
    pub expose_user_secrets: bool,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolFilter>,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            expose_user_secrets: true,
            tools: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    #[default]
    Always,
    Session,
    Auto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSecretPolicy {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub approval: ApprovalMode,
    #[serde(default = "default_true")]
    pub block_images: bool,
}

impl Default for UserSecretPolicy {
    fn default() -> Self {
        Self {
            description: String::new(),
            tags: Vec::new(),
            allowed_tools: Vec::new(),
            approval: ApprovalMode::Always,
            block_images: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExposureMode {
    #[default]
    Hub,
    PerServer,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientTransportKind {
    #[default]
    Http,
    Stdio,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientBinding {
    #[serde(default = "default_cloud_profile")]
    pub profile: String,
    #[serde(default)]
    pub mode: ExposureMode,
    #[serde(default)]
    pub transport: ClientTransportKind,
    #[serde(default)]
    pub managed_entries: Vec<String>,
}

impl Config {
    pub fn parse_toml(raw: &str) -> Result<Self, CoreError> {
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_toml_string(&self) -> Result<String, CoreError> {
        self.validate()?;
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if self.version != CURRENT_CONFIG_VERSION {
            return Err(CoreError::UnsupportedConfigVersion {
                found: self.version,
                supported: CURRENT_CONFIG_VERSION,
            });
        }

        if self.daemon.host != "127.0.0.1"
            && self.daemon.host != "localhost"
            && self.daemon.host != "::1"
        {
            return Err(CoreError::ConfigValidation(format!(
                "daemon.host must be loopback (127.0.0.1, localhost, or ::1), got '{}'",
                self.daemon.host
            )));
        }

        if self.daemon.port == 0 {
            return Err(CoreError::ConfigValidation(
                "daemon.port must be greater than 0".into(),
            ));
        }

        if self.daemon.approval_timeout_secs == 0 {
            return Err(CoreError::ConfigValidation(
                "daemon.approval_timeout_secs must be greater than 0".into(),
            ));
        }

        for (name, server) in &self.servers {
            if name.is_empty()
                || name == "vaulty"
                || name.contains(':')
                || name.contains("__")
                || name.contains('/')
                || name.contains('\\')
                || name.chars().any(char::is_whitespace)
            {
                return Err(CoreError::ConfigValidation(format!(
                    "server name '{name}' must be non-empty, not 'vaulty', and cannot contain ':', '__', '/', '\\', or whitespace"
                )));
            }
            match server.transport {
                TransportKind::Stdio => {
                    if server.command.as_deref().unwrap_or("").trim().is_empty() {
                        return Err(CoreError::ConfigValidation(format!(
                            "stdio server '{name}' requires a non-empty 'command'"
                        )));
                    }
                }
                TransportKind::Http | TransportKind::Sse => {
                    let url = server.url.as_deref().unwrap_or("").trim();
                    if !url.starts_with("http://") && !url.starts_with("https://") {
                        return Err(CoreError::ConfigValidation(format!(
                            "remote server '{name}' requires an http:// or https:// 'url'"
                        )));
                    }
                }
            }
        }

        for (profile_name, profile) in &self.profiles {
            if profile_name.is_empty()
                || profile_name.contains('/')
                || profile_name.contains('\\')
                || profile_name.chars().any(char::is_whitespace)
            {
                return Err(CoreError::ConfigValidation(format!(
                    "profile name '{profile_name}' must be non-empty and cannot contain '/', '\\', or whitespace"
                )));
            }
            for srv in &profile.servers {
                if !self.servers.contains_key(srv) {
                    return Err(CoreError::ConfigValidation(format!(
                        "profile '{profile_name}' references unknown server '{srv}'"
                    )));
                }
            }
            for srv in profile.tools.keys() {
                if !self.servers.contains_key(srv) {
                    return Err(CoreError::ConfigValidation(format!(
                        "profile '{profile_name}' tool filter references unknown server '{srv}'"
                    )));
                }
            }
        }

        if !self.profiles.contains_key(&self.tunnel.profile) {
            return Err(CoreError::ConfigValidation(format!(
                "tunnel.profile '{}' does not exist in [profiles]",
                self.tunnel.profile
            )));
        }

        if self.tunnel.driver == TunnelDriverKind::External
            && !self.tunnel.public_url.starts_with("https://")
        {
            return Err(CoreError::ConfigValidation(
                "tunnel.public_url must start with https:// when driver = 'external'".into(),
            ));
        }

        if self.tunnel.driver == TunnelDriverKind::CloudflaredNamed
            && self
                .tunnel
                .cloudflare_token
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
        {
            return Err(CoreError::ConfigValidation(
                "tunnel.cloudflare_token is required when driver = 'cloudflared_named'".into(),
            ));
        }

        for (key, policy) in &self.user_secrets {
            if key.trim().is_empty()
                || key.contains('{')
                || key.contains('}')
                || key.contains(':')
                || key.chars().any(char::is_whitespace)
            {
                return Err(CoreError::ConfigValidation(format!(
                    "user_secrets key '{key}' must be non-empty and cannot contain '{{', '}}', ':', or whitespace"
                )));
            }
            for rule in &policy.allowed_tools {
                if !is_valid_canonical_rule(rule) {
                    return Err(CoreError::ConfigValidation(format!(
                        "user_secrets.{key}.allowed_tools rule '{rule}' must use canonical '<server>:<tool>' format"
                    )));
                }
            }
        }

        for (client_id, binding) in &self.clients {
            if !self.profiles.contains_key(&binding.profile) {
                return Err(CoreError::ConfigValidation(format!(
                    "clients.{client_id}.profile '{}' does not exist in [profiles]",
                    binding.profile
                )));
            }
        }

        Ok(())
    }

    pub fn load_from(path: &Path) -> Result<Self, CoreError> {
        let raw = fs::read_to_string(path).map_err(|source| CoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_toml(&raw)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), CoreError> {
        let rendered = self.to_toml_string()?;
        write_atomic_secure(path, rendered.as_bytes())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SAMPLE_VALID_TOML: &str = r#"
version = 1

[daemon]
host = "127.0.0.1"
port = 4173
approval_timeout_secs = 120
auto_lock_secs = 900
log_level = "info"

[tunnel]
driver = "tailscale"
profile = "cloud-safe"

[servers.github]
enabled = true
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
env = { GITHUB_PERSONAL_ACCESS_TOKEN = "secret://infra/github_token" }
lifecycle = "shared"
idle_timeout_secs = 300

[servers.playwright]
enabled = true
transport = "stdio"
command = "npx"
args = ["-y", "@playwright/mcp"]
lifecycle = "per-session"

[profiles.default]
servers = ["github", "playwright"]
expose_user_secrets = true

[profiles.cloud-safe]
servers = ["github", "playwright"]
expose_user_secrets = true
[profiles.cloud-safe.tools.github]
deny = ["delete_*", "push_files"]

[user_secrets.NUMEROS_CB_1]
description = "Numéro de carte bancaire principale"
tags = ["paiement", "cb"]
allowed_tools = ["playwright:browser_type", "playwright:fill"]
approval = "always"
block_images = true

[clients.claude_code]
profile = "default"
mode = "hub"
transport = "http"
managed_entries = ["vaulty"]
"#;

    #[test]
    fn parses_valid_spec_config_and_roundtrips_to_disk() {
        let cfg = Config::parse_toml(SAMPLE_VALID_TOML).unwrap();
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.servers.len(), 2);
        assert!(cfg.user_secrets["NUMEROS_CB_1"].block_images);

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        cfg.save_to(&file).unwrap();
        let loaded = Config::load_from(&file).unwrap();
        assert_eq!(cfg, loaded);
    }

    #[test]
    fn rejects_unsupported_version() {
        let err = Config::parse_toml("version = 99\n").unwrap_err();
        assert!(matches!(
            err,
            CoreError::UnsupportedConfigVersion {
                found: 99,
                supported: 1
            }
        ));
    }

    #[test]
    fn rejects_non_loopback_daemon_host() {
        let raw = r#"
version = 1
[daemon]
host = "0.0.0.0"
"#;
        let err = Config::parse_toml(raw).unwrap_err();
        assert!(matches!(err, CoreError::ConfigValidation(_)));
    }

    #[test]
    fn rejects_invalid_user_secret_allowed_tools_syntax() {
        let raw = r#"
version = 1
[user_secrets.CB]
allowed_tools = ["playwright__fill"]
"#;
        let err = Config::parse_toml(raw).unwrap_err();
        assert!(matches!(err, CoreError::ConfigValidation(_)));
    }

    #[test]
    fn rejects_profile_referencing_unknown_server() {
        let raw = r#"
version = 1
[profiles.default]
servers = ["ghost"]
"#;
        let err = Config::parse_toml(raw).unwrap_err();
        assert!(matches!(err, CoreError::ConfigValidation(_)));
    }

    #[test]
    fn rejects_external_tunnel_without_https_public_url() {
        let raw = r#"
version = 1
[tunnel]
driver = "external"
public_url = "http://insecure.example.com"
"#;
        let err = Config::parse_toml(raw).unwrap_err();
        assert!(matches!(err, CoreError::ConfigValidation(_)));
    }

    #[test]
    fn rejects_stdio_server_without_command_and_http_server_without_url() {
        let raw_stdio = r#"
version = 1
[servers.bad]
transport = "stdio"
"#;
        assert!(matches!(
            Config::parse_toml(raw_stdio),
            Err(CoreError::ConfigValidation(_))
        ));

        let raw_http = r#"
version = 1
[servers.bad]
transport = "http"
"#;
        assert!(matches!(
            Config::parse_toml(raw_http),
            Err(CoreError::ConfigValidation(_))
        ));
    }

    #[test]
    fn default_config_is_valid_and_rejects_other_invalid_invariants() {
        assert!(Config::default().validate().is_ok());

        let zero_port = "version = 1\n[daemon]\nport = 0\n";
        assert!(matches!(
            Config::parse_toml(zero_port),
            Err(CoreError::ConfigValidation(_))
        ));

        let cloudflared_no_token = "version = 1\n[tunnel]\ndriver = \"cloudflared_named\"\n";
        assert!(matches!(
            Config::parse_toml(cloudflared_no_token),
            Err(CoreError::ConfigValidation(_))
        ));

        let client_unknown_profile = "version = 1\n[clients.cursor]\nprofile = \"missing\"\n";
        assert!(matches!(
            Config::parse_toml(client_unknown_profile),
            Err(CoreError::ConfigValidation(_))
        ));

        let bad_server_name =
            "version = 1\n[servers.\"a:b\"]\ntransport = \"stdio\"\ncommand = \"echo\"\n";
        assert!(matches!(
            Config::parse_toml(bad_server_name),
            Err(CoreError::ConfigValidation(_))
        ));
    }

    #[test]
    fn rejects_reserved_and_delimiter_server_names() {
        for name in ["", "vaulty", "a:b", "my__srv", "a/b", r"a\b", "bad name"] {
            let mut cfg = Config::default();
            cfg.servers.insert(
                name.to_string(),
                ServerConfig {
                    enabled: true,
                    transport: TransportKind::Stdio,
                    command: Some("echo".into()),
                    args: Vec::new(),
                    env: BTreeMap::new(),
                    url: None,
                    headers: BTreeMap::new(),
                    lifecycle: LifecycleMode::Shared,
                    idle_timeout_secs: 300,
                },
            );
            assert!(
                matches!(cfg.validate(), Err(CoreError::ConfigValidation(_))),
                "expected server name {name:?} to be rejected"
            );
        }
    }

    #[test]
    fn rejects_empty_and_delimiter_profile_names() {
        for name in ["", "a/b", r"a\b", "bad profile"] {
            let mut cfg = Config::default();
            cfg.profiles
                .insert(name.to_string(), ProfileConfig::default());
            assert!(
                matches!(cfg.validate(), Err(CoreError::ConfigValidation(_))),
                "expected profile name {name:?} to be rejected"
            );
        }
    }

    #[test]
    fn rejects_invalid_user_secret_key_delimiters() {
        for key in ["", "   ", "a{b", "a}b", "a:b", "bad key", "bad\tkey"] {
            let mut cfg = Config::default();
            cfg.user_secrets
                .insert(key.to_string(), UserSecretPolicy::default());
            assert!(
                matches!(cfg.validate(), Err(CoreError::ConfigValidation(_))),
                "expected user_secrets key {key:?} to be rejected"
            );
        }
    }
}
