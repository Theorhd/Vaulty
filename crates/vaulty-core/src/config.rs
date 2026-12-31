use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::paths::write_atomic_secure;
use crate::policy::{is_valid_canonical_rule, ToolFilter};
use crate::CoreError;

pub const CURRENT_CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    #[serde(default)]
    pub assets: BTreeMap<String, AssetConfig>,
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
            assets: BTreeMap::new(),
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
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_secs: u64,
    #[serde(default = "default_auto_lock")]
    pub auto_lock_secs: u64,
    #[serde(default = "default_skill_scan_interval")]
    pub skill_scan_interval_secs: u64,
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
            skill_scan_interval_secs: default_skill_scan_interval(),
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

fn default_skill_scan_interval() -> u64 {
    300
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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

impl std::fmt::Debug for TunnelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelConfig")
            .field("driver", &self.driver)
            .field("profile", &self.profile)
            .field("public_url", &self.public_url)
            .field(
                "cloudflare_token",
                &self.cloudflare_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

fn redact_map(map: &BTreeMap<String, String>) -> BTreeMap<&str, &str> {
    map.iter()
        .map(|(k, v)| {
            let shown = if v.starts_with("secret://infra/") {
                v.as_str()
            } else {
                "[REDACTED]"
            };
            (k.as_str(), shown)
        })
        .collect()
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("enabled", &self.enabled)
            .field("transport", &self.transport)
            .field("command", &self.command)
            .field("args", &self.args)
            .field("env", &redact_map(&self.env))
            .field("url", &self.url)
            .field("headers", &redact_map(&self.headers))
            .field("lifecycle", &self.lifecycle)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .field("managed_npm", &self.managed_npm)
            .finish()
    }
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

/// Metadata for an `npx`-origin MCP server installed locally under `<state_dir>/mcp-packages/<server>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedNpmConfig {
    /// Original npm package specification (e.g. `@modelcontextprotocol/server-github` or `@pkg/foo@1.2.3`).
    pub package: String,
    /// Canonical installed package name inside `node_modules`.
    pub package_name: String,
    /// Resolved version from the installed package's `package.json`.
    pub installed_version: String,
    /// Selected binary name from `package.json` `bin`.
    pub bin_name: String,
    /// Absolute path to the resolved entry point inside `<state_dir>/mcp-packages/<server>`.
    pub bin_path: String,
    /// Whether the server is launched via `node <bin_path>` (`true`) or `<bin_path>` directly (`false`).
    #[serde(default)]
    pub run_with_node: bool,
    /// Explicit binary name originally passed via `npx -p <pkg> <bin>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_bin: Option<String>,
    /// Arguments forwarded to the MCP server (excluding the entry point path).
    #[serde(default)]
    pub server_args: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_npm: Option<ManagedNpmConfig>,
}

fn default_true() -> bool {
    true
}

fn default_idle_timeout() -> u64 {
    300
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default = "default_true")]
    pub expose_user_secrets: bool,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolFilter>,
    #[serde(default)]
    pub assets: Vec<String>,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            expose_user_secrets: true,
            tools: BTreeMap::new(),
            assets: Vec::new(),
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
#[serde(deny_unknown_fields)]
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

/// Canonical built-in local client identifiers recognized by Vaulty.
pub const KNOWN_CLIENT_IDS: &[&str] = &[
    "claude_desktop",
    "claude_code",
    "codex",
    "antigravity",
    "gemini_cli",
    "cursor",
    "windsurf",
    "vscode",
];

/// Category of a managed encrypted asset stored in Vaulty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Skill,
    Rule,
    Command,
    Agent,
    File,
}

impl AssetKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Skill => "skill",
            Self::Rule => "rule",
            Self::Command => "command",
            Self::Agent => "agent",
            Self::File => "file",
        }
    }
}

/// Deployment scope of an encrypted asset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetScope {
    #[default]
    Global,
    Project,
}

impl AssetScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Project => "project",
        }
    }
}

/// Non-sensitive metadata for an encrypted asset stored under `<config_dir>/assets/<id>.vasset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetConfig {
    pub kind: AssetKind,
    #[serde(default)]
    pub scope: AssetScope,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub bundle_sha256: String,
    #[serde(default)]
    pub clients: Vec<String>,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub projects: Vec<String>,
}

impl AssetConfig {
    #[must_use]
    pub fn new(kind: AssetKind, scope: AssetScope, bundle_sha256: impl Into<String>) -> Self {
        Self {
            kind,
            scope,
            description: String::new(),
            tags: Vec::new(),
            enabled: true,
            sensitive: false,
            bundle_sha256: bundle_sha256.into(),
            clients: Vec::new(),
            targets: Vec::new(),
            projects: Vec::new(),
        }
    }
}

/// Validates an asset identifier (`[a-zA-Z0-9._-]`, 1..=64 chars, no leading `.`/`-`, no `..`).
#[must_use]
pub fn is_valid_asset_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    if id.starts_with('.') || id.starts_with('-') || id.contains("..") {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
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
                || name == "."
                || name == ".."
                || name.chars().any(char::is_control)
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
                    if let Some(ref npm) = server.managed_npm {
                        for (field, value) in [
                            ("package", npm.package.as_str()),
                            ("package_name", npm.package_name.as_str()),
                            ("bin_name", npm.bin_name.as_str()),
                            ("bin_path", npm.bin_path.as_str()),
                        ] {
                            if value.trim().is_empty() || value.contains('\0') {
                                return Err(CoreError::ConfigValidation(format!(
                                    "server '{name}' managed_npm.{field} must be non-empty and free of NUL bytes"
                                )));
                            }
                        }
                    }
                }
                TransportKind::Http | TransportKind::Sse => {
                    let url = server.url.as_deref().unwrap_or("").trim();
                    if (!url.starts_with("http://") && !url.starts_with("https://"))
                        || url.len() <= "http://".len()
                        || url.chars().any(|c| c.is_whitespace() || c.is_control())
                    {
                        return Err(CoreError::ConfigValidation(format!(
                            "remote server '{name}' requires an http:// or https:// 'url'"
                        )));
                    }
                    if server.managed_npm.is_some() {
                        return Err(CoreError::ConfigValidation(format!(
                            "server '{name}' cannot define managed_npm on non-stdio transport"
                        )));
                    }
                }
            }
        }

        for (profile_name, profile) in &self.profiles {
            if profile_name.is_empty()
                || profile_name == "."
                || profile_name == ".."
                || profile_name.chars().any(char::is_control)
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
            for asset_id in &profile.assets {
                if !self.assets.contains_key(asset_id) {
                    return Err(CoreError::ConfigValidation(format!(
                        "profile '{profile_name}' references unknown asset '{asset_id}'"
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

        for (asset_id, asset) in &self.assets {
            if !is_valid_asset_id(asset_id) {
                return Err(CoreError::ConfigValidation(format!(
                    "asset id '{asset_id}' must be 1-64 ASCII [a-zA-Z0-9._-] characters, not start with '.' or '-', and not contain '..'"
                )));
            }
            for client_id in &asset.clients {
                if !KNOWN_CLIENT_IDS.contains(&client_id.as_str()) {
                    return Err(CoreError::ConfigValidation(format!(
                        "assets.{asset_id}.clients contains unknown client '{client_id}'"
                    )));
                }
            }
            if asset.kind == AssetKind::File && asset.targets.is_empty() {
                return Err(CoreError::ConfigValidation(format!(
                    "assets.{asset_id} of kind 'file' requires at least one entry in 'targets'"
                )));
            }
            for target in &asset.targets {
                if target.trim().is_empty() || target.contains('\0') {
                    return Err(CoreError::ConfigValidation(format!(
                        "assets.{asset_id}.targets contains an empty or invalid path"
                    )));
                }
            }
            for project in &asset.projects {
                if project.trim().is_empty() || project.contains('\0') {
                    return Err(CoreError::ConfigValidation(format!(
                        "assets.{asset_id}.projects contains an empty or invalid path"
                    )));
                }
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
                    managed_npm: None,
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

    #[test]
    fn validates_assets_config_and_rejects_invalid_entries() {
        let mut cfg = Config::default();
        let mut skill = AssetConfig::new(AssetKind::Skill, AssetScope::Global, "abc123");
        skill.clients = vec!["claude_code".into(), "cursor".into()];
        cfg.assets.insert("rust-pro".into(), skill);

        let mut file_asset = AssetConfig::new(AssetKind::File, AssetScope::Global, "def456");
        file_asset.sensitive = true;
        file_asset.targets = vec!["~/.config/demo/app.env".into()];
        cfg.assets.insert("demo-env".into(), file_asset);

        cfg.profiles.get_mut("default").unwrap().assets = vec!["rust-pro".into()];
        let serialized = cfg.to_toml_string().unwrap();
        let reparsed = Config::parse_toml(&serialized).unwrap();
        assert_eq!(reparsed, cfg);

        for bad_id in ["", ".hidden", "-dash", "a..b", "a/b", "bad id"] {
            let mut bad = Config::default();
            bad.assets.insert(
                bad_id.into(),
                AssetConfig::new(AssetKind::Skill, AssetScope::Global, "abc"),
            );
            assert!(matches!(
                bad.validate(),
                Err(CoreError::ConfigValidation(_))
            ));
        }

        let mut bad_client = Config::default();
        let mut a = AssetConfig::new(AssetKind::Skill, AssetScope::Global, "abc");
        a.clients = vec!["unknown_client".into()];
        bad_client.assets.insert("s1".into(), a);
        assert!(matches!(
            bad_client.validate(),
            Err(CoreError::ConfigValidation(_))
        ));

        let mut bad_file = Config::default();
        bad_file.assets.insert(
            "f1".into(),
            AssetConfig::new(AssetKind::File, AssetScope::Global, "abc"),
        );
        assert!(matches!(
            bad_file.validate(),
            Err(CoreError::ConfigValidation(_))
        ));

        let mut bad_profile_asset = Config::default();
        bad_profile_asset
            .profiles
            .get_mut("default")
            .unwrap()
            .assets = vec!["missing-asset".into()];
        assert!(matches!(
            bad_profile_asset.validate(),
            Err(CoreError::ConfigValidation(_))
        ));
    }

    #[test]
    fn validates_and_roundtrips_managed_npm_config() {
        let mut cfg = Config::default();
        cfg.servers.insert(
            "github".to_string(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("node".into()),
                args: vec![
                    "/state/mcp-packages/github/node_modules/pkg/index.js".into(),
                    "--flag".into(),
                ],
                env: BTreeMap::new(),
                url: None,
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 300,
                managed_npm: Some(ManagedNpmConfig {
                    package: "@modelcontextprotocol/server-github".into(),
                    package_name: "@modelcontextprotocol/server-github".into(),
                    installed_version: "2025.4.8".into(),
                    bin_name: "mcp-server-github".into(),
                    bin_path: "/state/mcp-packages/github/node_modules/pkg/index.js".into(),
                    run_with_node: true,
                    explicit_bin: None,
                    server_args: vec!["--flag".into()],
                }),
            },
        );

        let rendered = cfg.to_toml_string().unwrap();
        let reparsed = Config::parse_toml(&rendered).unwrap();
        assert_eq!(reparsed, cfg);

        // Reject managed_npm on non-stdio transport.
        let mut bad_http = cfg.clone();
        let srv = bad_http.servers.get_mut("github").unwrap();
        srv.transport = TransportKind::Http;
        srv.url = Some("https://example.com/mcp".into());
        assert!(matches!(
            bad_http.validate(),
            Err(CoreError::ConfigValidation(_))
        ));

        // Reject empty required managed_npm fields.
        let mut bad_field = cfg;
        bad_field
            .servers
            .get_mut("github")
            .unwrap()
            .managed_npm
            .as_mut()
            .unwrap()
            .bin_path = "   ".into();
        assert!(matches!(
            bad_field.validate(),
            Err(CoreError::ConfigValidation(_))
        ));
    }
}
