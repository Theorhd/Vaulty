use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vaulty_clients::{detect_installed_clients, find_connector, DetectedClient};
use vaulty_core::config::{Config, TransportKind, TunnelDriverKind};
use vaulty_core::ipc::{DaemonStatusSnapshot, IpcRequest, IpcResponse};
use vaulty_core::{Platform, VaultyPaths};
use vaulty_mcp::transport::build_enriched_path;
use vaulty_vault::envelope::KdfMode;
use vaulty_vault::keyring_backend::{MasterKeyProvider, OsKeyringMasterKey};
use vaulty_vault::resolver::collect_infra_references;
use vaulty_vault::{FileVaultStore, VaultError};

use crate::ipc_transport::IpcClient;

const DOCTOR_PING_TIMEOUT: Duration = Duration::from_millis(500);
const DOCTOR_STATUS_TIMEOUT: Duration = Duration::from_secs(1);

/// Health severity level of an individual `vaulty doctor` check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warn,
    Error,
}

impl CheckStatus {
    fn tag(self) -> &'static str {
        match self {
            Self::Ok => "[OK]",
            Self::Warn => "[WARN]",
            Self::Error => "[ERROR]",
        }
    }

    fn escalate(self, other: Self) -> Self {
        match (self, other) {
            (Self::Error, _) | (_, Self::Error) => Self::Error,
            (Self::Warn, _) | (_, Self::Warn) => Self::Warn,
            _ => Self::Ok,
        }
    }
}

/// Result of a single diagnostic check performed by `vaulty doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Aggregate check counts for a [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorSummary {
    pub total: usize,
    pub ok: usize,
    pub warn: usize,
    pub error: usize,
}

/// Structured output returned by `vaulty doctor` (and `--json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
    pub summary: DoctorSummary,
    pub healthy: bool,
}

impl DoctorReport {
    /// Builds a [`DoctorReport`] from an ordered list of checks.
    ///
    /// `healthy` is `true` iff no check has [`CheckStatus::Error`] (warnings are allowed).
    #[must_use]
    pub fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let mut ok = 0usize;
        let mut warn = 0usize;
        let mut error = 0usize;
        for c in &checks {
            match c.status {
                CheckStatus::Ok => ok += 1,
                CheckStatus::Warn => warn += 1,
                CheckStatus::Error => error += 1,
            }
        }
        let summary = DoctorSummary {
            total: checks.len(),
            ok,
            warn,
            error,
        };
        let healthy = error == 0;
        Self {
            checks,
            summary,
            healthy,
        }
    }
}

/// Error returned from `handle_doctor` when one or more checks reported [`CheckStatus::Error`].
///
/// The CLI entrypoint uses this marker to exit with status code `1` without appending
/// extra error text after already-printed human or `--json` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoctorFailed;

impl fmt::Display for DoctorFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("vaulty doctor found one or more errors")
    }
}

impl std::error::Error for DoctorFailed {}

/// Injectable keyring probe returning `Ok(true)` if a master key entry exists,
/// `Ok(false)` if keyring is accessible with no entry yet, or `Err(reason)` if unavailable.
pub type KeyringProbeFn = dyn Fn() -> Result<bool, String> + Send + Sync;

/// Dependency overrides for running `vaulty doctor` deterministically in tests.
pub struct DoctorOptions {
    pub platform: Platform,
    pub path_env: Option<String>,
    pub enrich_path: bool,
    pub current_exe: Option<PathBuf>,
    pub detected_clients: Vec<DetectedClient>,
    pub keyring_probe: Arc<KeyringProbeFn>,
    pub check_port_availability: bool,
}

impl fmt::Debug for DoctorOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoctorOptions")
            .field("platform", &self.platform)
            .field("has_path_env", &self.path_env.is_some())
            .field("enrich_path", &self.enrich_path)
            .field("current_exe", &self.current_exe)
            .field("detected_clients", &self.detected_clients)
            .field("check_port_availability", &self.check_port_availability)
            .finish_non_exhaustive()
    }
}

impl DoctorOptions {
    /// Constructs production options from the current process environment.
    #[must_use]
    pub fn from_env() -> Self {
        let platform = Platform::current();
        let path_env = std::env::var("PATH").ok();
        let current_exe = std::env::current_exe().ok();
        let detected_clients = detect_installed_clients(platform, &|k| std::env::var(k).ok());
        let keyring_probe: Arc<KeyringProbeFn> = Arc::new(probe_os_keyring);
        Self {
            platform,
            path_env,
            enrich_path: true,
            current_exe,
            detected_clients,
            keyring_probe,
            check_port_availability: true,
        }
    }
}

/// Safely probes OS keyring availability without ever printing, returning, or retaining DEK bytes.
fn probe_os_keyring() -> Result<bool, String> {
    let provider = OsKeyringMasterKey::default();
    match provider.load_dek() {
        Ok(Some(_dek)) => Ok(true), // Zeroizing<[u8; 32]> is dropped immediately.
        Ok(None) => Ok(false),
        Err(err) => Err(err.to_string()),
    }
}

/// Runs all 6 Spec §8.4 diagnostic checks against `paths` using the live system environment.
pub async fn run_doctor(paths: &VaultyPaths) -> DoctorReport {
    let opts = DoctorOptions::from_env();
    run_doctor_with(paths, &opts).await
}

/// Runs all 6 Spec §8.4 diagnostic checks with injectable environment options.
pub async fn run_doctor_with(paths: &VaultyPaths, opts: &DoctorOptions) -> DoctorReport {
    let enriched_path = if opts.enrich_path {
        build_enriched_path(opts.path_env.as_deref())
    } else {
        opts.path_env.clone().unwrap_or_default()
    };

    // 1. Vault & Keyring
    let vault_check = check_vault_and_keyring(paths, opts.keyring_probe.as_ref());

    // 2. Config (config.toml)
    let (config_check, parsed_cfg) = check_config(paths);
    let cfg_ref = parsed_cfg.as_ref();

    // 3. Daemon & IPC Socket/Pipe
    let daemon_check = check_daemon_and_ipc(paths, cfg_ref, opts.check_port_availability).await;

    // 4. Local Clients & Adapters
    let clients_check = check_local_clients(
        cfg_ref,
        &opts.detected_clients,
        opts.current_exe.as_deref(),
        &enriched_path,
    );

    // 5. Upstream Server Dependencies
    let upstream_check = check_upstream_dependencies(paths, cfg_ref, &enriched_path);

    // 6. Remote / Tunnel Readiness
    let remote_check = check_remote_and_tunnel(paths, cfg_ref, &enriched_path);

    // 7. Encrypted Assets & Skills Storage
    let assets_check = check_assets(paths, cfg_ref);

    DoctorReport::from_checks(vec![
        vault_check,
        config_check,
        daemon_check,
        clients_check,
        upstream_check,
        remote_check,
        assets_check,
    ])
}

/// Formats a [`DoctorReport`] for human-readable terminal display.
#[must_use]
pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    for check in &report.checks {
        out.push_str(&format!(
            "{:<7} {}: {}\n",
            check.status.tag(),
            check.name,
            check.message
        ));
        if let Some(hint) = &check.hint {
            out.push_str(&format!("        Hint: {hint}\n"));
        }
    }
    let overall = if report.healthy {
        "healthy"
    } else {
        "unhealthy"
    };
    out.push_str(&format!(
        "\nSummary: {} ok, {} warn, {} error ({overall})\n",
        report.summary.ok, report.summary.warn, report.summary.error
    ));
    out
}

// ---------------------------------------------------------------------------
// Check 1: Vault & Keyring / Master key
// ---------------------------------------------------------------------------

fn check_vault_and_keyring(paths: &VaultyPaths, keyring_probe: &KeyringProbeFn) -> DoctorCheck {
    let name = "Vault & Keyring".to_string();
    let vault_path = paths.vault_file();
    let mut status = CheckStatus::Ok;
    let mut messages: Vec<String> = Vec::new();
    let mut hints: Vec<String> = Vec::new();

    let mut kdf_mode: Option<KdfMode> = None;
    if !vault_path.exists() {
        status = status.escalate(CheckStatus::Warn);
        messages.push(format!(
            "vault.enc not initialized at {}",
            vault_path.display()
        ));
        hints.push("Run `vaulty secret set <KEY>` to initialize the encrypted vault.".to_string());
    } else {
        if let Err(err) = fs::File::open(&vault_path) {
            status = status.escalate(CheckStatus::Error);
            messages.push(format!("vault.enc is unreadable ({err})"));
            hints.push(format!(
                "Verify file ownership and permissions on {}.",
                vault_path.display()
            ));
        } else {
            if let Some(mode_warn) = check_unix_strict_perms(&vault_path, 0o600) {
                status = status.escalate(CheckStatus::Warn);
                messages.push(mode_warn);
                hints.push(format!("Run `chmod 600 {}`.", vault_path.display()));
            }

            let store =
                FileVaultStore::new(vault_path.clone(), Arc::new(OsKeyringMasterKey::default()));
            match store.kdf_mode() {
                Ok(mode) => {
                    kdf_mode = Some(mode);
                    let mode_label = match mode {
                        KdfMode::OsKeyringDek => "os-keyring",
                        KdfMode::Argon2idPassphrase => "argon2id-passphrase",
                    };
                    messages.push(format!("vault.enc readable (kdf={mode_label})"));
                }
                Err(VaultError::NotInitialized(_)) => {
                    status = status.escalate(CheckStatus::Warn);
                    messages.push("vault.enc exists but appears uninitialized".to_string());
                }
                Err(err) => {
                    status = status.escalate(CheckStatus::Error);
                    messages.push(format!("vault.enc header invalid: {err}"));
                    hints.push("Verify vault.enc integrity or restore from backup.".to_string());
                }
            }
        }
    }

    match keyring_probe() {
        Ok(true) => messages.push("OS keyring accessible (master key entry present)".to_string()),
        Ok(false) => messages.push("OS keyring accessible (no master key entry yet)".to_string()),
        Err(reason) => {
            if kdf_mode == Some(KdfMode::OsKeyringDek) {
                status = status.escalate(CheckStatus::Error);
                messages.push(format!("OS keyring unavailable: {reason}"));
                hints.push(
                    "Unlock the OS keyring / Secret Service or switch to passphrase mode."
                        .to_string(),
                );
            } else if kdf_mode == Some(KdfMode::Argon2idPassphrase) {
                messages
                    .push("OS keyring unavailable (not required in passphrase mode)".to_string());
            } else {
                status = status.escalate(CheckStatus::Warn);
                messages.push(format!("OS keyring unavailable: {reason}"));
                hints.push(
                    "Use passphrase mode on headless systems without an OS keyring.".to_string(),
                );
            }
        }
    }

    DoctorCheck {
        name,
        status,
        message: messages.join("; "),
        hint: (!hints.is_empty()).then(|| hints.join(" ")),
    }
}

// ---------------------------------------------------------------------------
// Check 2: Config (config.toml)
// ---------------------------------------------------------------------------

fn check_config(paths: &VaultyPaths) -> (DoctorCheck, Option<Config>) {
    let name = "Config (config.toml)".to_string();
    let cfg_path = paths.config_file();

    if !cfg_path.exists() {
        return (
            DoctorCheck {
                name,
                status: CheckStatus::Warn,
                message: format!(
                    "config.toml not found at {} (defaults apply)",
                    cfg_path.display()
                ),
                hint: Some("Run `vaulty add` or `vaulty up` to generate config.toml.".to_string()),
            },
            None,
        );
    }

    let mut status = CheckStatus::Ok;
    let mut messages: Vec<String> = Vec::new();
    let mut hints: Vec<String> = Vec::new();

    if let Some(mode_warn) = check_unix_strict_perms(&cfg_path, 0o600) {
        status = status.escalate(CheckStatus::Warn);
        messages.push(mode_warn);
        hints.push(format!("Run `chmod 600 {}`.", cfg_path.display()));
    }

    let raw = match fs::read_to_string(&cfg_path) {
        Ok(text) => text,
        Err(err) => {
            return (
                DoctorCheck {
                    name,
                    status: CheckStatus::Error,
                    message: format!("failed to read config.toml: {err}"),
                    hint: Some(format!("Check permissions on {}.", cfg_path.display())),
                },
                None,
            );
        }
    };

    // Parse without echoing raw secret snippets from malformed lines.
    let cfg: Config = match toml::from_str(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            let location = err
                .span()
                .map(|span| byte_offset_to_line_col(&raw, span.start))
                .map(|(line, col)| format!(" (line {line}, col {col})"))
                .unwrap_or_default();
            return (
                DoctorCheck {
                    name,
                    status: CheckStatus::Error,
                    message: format!("invalid TOML syntax in config.toml{location}"),
                    hint: Some(
                        "Fix the syntax error in config.toml and re-run `vaulty doctor`."
                            .to_string(),
                    ),
                },
                None,
            );
        }
    };

    if let Err(err) = cfg.validate() {
        status = status.escalate(CheckStatus::Error);
        messages.push(format!("config validation failed: {err}"));
        hints.push("Review config.toml against Vaulty schema v1.".to_string());
    }

    // Validate secret://infra/... syntax across server env, headers, urls, and tunnel token.
    let mut bad_refs = 0usize;
    let mut infra_ref_count = 0usize;

    for (srv_name, srv) in &cfg.servers {
        for (k, v) in &srv.env {
            match collect_infra_references(v) {
                Ok(keys) => infra_ref_count += keys.len(),
                Err(VaultError::ForbiddenReference(_)) => {
                    bad_refs += 1;
                    status = status.escalate(CheckStatus::Error);
                    messages.push(format!(
                        "server '{srv_name}' env '{k}' uses a forbidden non-infra secret:// reference"
                    ));
                }
                Err(VaultError::InvalidReference(reason)) => {
                    bad_refs += 1;
                    status = status.escalate(CheckStatus::Error);
                    messages.push(format!(
                        "server '{srv_name}' env '{k}' has invalid secret:// reference ({reason})"
                    ));
                }
                Err(_) => {
                    bad_refs += 1;
                    status = status.escalate(CheckStatus::Error);
                    messages.push(format!(
                        "server '{srv_name}' env '{k}' has broken secret:// reference"
                    ));
                }
            }
        }
        for (k, v) in &srv.headers {
            match collect_infra_references(v) {
                Ok(keys) => infra_ref_count += keys.len(),
                Err(VaultError::ForbiddenReference(_)) => {
                    bad_refs += 1;
                    status = status.escalate(CheckStatus::Error);
                    messages.push(format!(
                        "server '{srv_name}' header '{k}' uses a forbidden non-infra secret:// reference"
                    ));
                }
                Err(VaultError::InvalidReference(reason)) => {
                    bad_refs += 1;
                    status = status.escalate(CheckStatus::Error);
                    messages.push(format!(
                        "server '{srv_name}' header '{k}' has invalid secret:// reference ({reason})"
                    ));
                }
                Err(_) => {
                    bad_refs += 1;
                    status = status.escalate(CheckStatus::Error);
                    messages.push(format!(
                        "server '{srv_name}' header '{k}' has broken secret:// reference"
                    ));
                }
            }
        }
        if let Some(url) = &srv.url {
            match collect_infra_references(url) {
                Ok(keys) => infra_ref_count += keys.len(),
                Err(VaultError::ForbiddenReference(_)) => {
                    bad_refs += 1;
                    status = status.escalate(CheckStatus::Error);
                    messages.push(format!(
                        "server '{srv_name}' url uses a forbidden non-infra secret:// reference"
                    ));
                }
                Err(VaultError::InvalidReference(reason)) => {
                    bad_refs += 1;
                    status = status.escalate(CheckStatus::Error);
                    messages.push(format!(
                        "server '{srv_name}' url has invalid secret:// reference ({reason})"
                    ));
                }
                Err(_) => {
                    bad_refs += 1;
                    status = status.escalate(CheckStatus::Error);
                    messages.push(format!(
                        "server '{srv_name}' url has broken secret:// reference"
                    ));
                }
            }
        }
    }

    if let Some(tok) = cfg.tunnel.cloudflare_token.as_deref() {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            if !trimmed.starts_with("secret://infra/") {
                bad_refs += 1;
                status = status.escalate(CheckStatus::Error);
                messages.push(
                    "tunnel.cloudflare_token must use secret://infra/<key> (plaintext value detected)"
                        .to_string(),
                );
                hints.push(
                    "Store the token via `vaulty secret set <KEY> --kind infra` and reference it as secret://infra/<KEY>."
                        .to_string(),
                );
            } else {
                match collect_infra_references(trimmed) {
                    Ok(keys) if !keys.is_empty() => infra_ref_count += keys.len(),
                    Ok(_) | Err(_) => {
                        bad_refs += 1;
                        status = status.escalate(CheckStatus::Error);
                        messages.push(
                            "tunnel.cloudflare_token has invalid secret://infra/<key> syntax"
                                .to_string(),
                        );
                    }
                }
            }
        }
    }

    if bad_refs > 0 {
        hints.push("Use only valid `secret://infra/<key>` references in config.toml.".to_string());
    }

    if status != CheckStatus::Error {
        messages.push(format!(
            "valid v{} ({} server(s), {} profile(s), {} infra secret ref(s))",
            cfg.version,
            cfg.servers.len(),
            cfg.profiles.len(),
            infra_ref_count
        ));
    }

    (
        DoctorCheck {
            name,
            status,
            message: messages.join("; "),
            hint: (!hints.is_empty()).then(|| hints.join(" ")),
        },
        Some(cfg),
    )
}

fn byte_offset_to_line_col(text: &str, offset: usize) -> (usize, usize) {
    let clamped = offset.min(text.len());
    let mut line = 1usize;
    let mut col = 1usize;
    for (idx, ch) in text.char_indices() {
        if idx >= clamped {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

// ---------------------------------------------------------------------------
// Check 3: Daemon & IPC Socket/Pipe
// ---------------------------------------------------------------------------

async fn check_daemon_and_ipc(
    paths: &VaultyPaths,
    cfg: Option<&Config>,
    check_port_availability: bool,
) -> DoctorCheck {
    let name = "Daemon & IPC".to_string();
    let endpoint = paths.ipc_endpoint();
    let mut status = CheckStatus::Ok;
    let mut messages: Vec<String> = Vec::new();
    let mut hints: Vec<String> = Vec::new();

    let sock_exists = cfg!(unix) && fs::symlink_metadata(Path::new(&endpoint)).is_ok();
    if cfg!(unix) && sock_exists {
        if let Some(mode_warn) = check_unix_strict_perms(Path::new(&endpoint), 0o600) {
            status = status.escalate(CheckStatus::Warn);
            messages.push(mode_warn);
            hints.push(format!("Run `chmod 600 {endpoint}` or restart the daemon."));
        }
    }

    let ping_ok = matches!(
        tokio::time::timeout(
            DOCTOR_PING_TIMEOUT,
            IpcClient::request(&endpoint, &IpcRequest::Ping),
        )
        .await,
        Ok(Ok(IpcResponse::Ok { .. }))
    );

    if ping_ok {
        match tokio::time::timeout(
            DOCTOR_STATUS_TIMEOUT,
            IpcClient::request(&endpoint, &IpcRequest::Status),
        )
        .await
        {
            Ok(Ok(IpcResponse::Ok { data })) => {
                if let Ok(snap) = serde_json::from_value::<DaemonStatusSnapshot>(data) {
                    let vault_state = if snap.vault_unlocked {
                        "unlocked"
                    } else {
                        "locked"
                    };
                    messages.push(format!(
                        "running (pid={}, vault={vault_state}, http={}, pending_approvals={})",
                        snap.pid, snap.http_bind, snap.pending_approvals
                    ));
                    if !snap.vault_unlocked {
                        status = status.escalate(CheckStatus::Warn);
                        hints.push(
                            "Run `vaulty unlock` to unlock the vault in the daemon.".to_string(),
                        );
                    }
                } else {
                    messages.push("running and responding to IPC".to_string());
                }
            }
            _ => {
                messages.push("running and responding to IPC ping".to_string());
            }
        }
    } else if sock_exists {
        status = status.escalate(CheckStatus::Warn);
        messages.push(format!("stale IPC socket detected at {endpoint}"));
        hints.push(format!(
            "Run `vaulty up` (cleans stale sockets) or remove {endpoint}."
        ));
    } else {
        status = status.escalate(CheckStatus::Warn);
        messages.push("daemon is not running".to_string());
        hints.push("Start it with `vaulty up` or connect via `vaulty bridge`.".to_string());
    }

    if !ping_ok && check_port_availability {
        let port = cfg.map(|c| c.daemon.port).unwrap_or(4173);
        if let Err(err) = std::net::TcpListener::bind(("127.0.0.1", port)) {
            if err.kind() == std::io::ErrorKind::AddrInUse {
                status = status.escalate(CheckStatus::Warn);
                messages.push(format!("port 127.0.0.1:{port} is already in use"));
                hints.push(
                    "Stop the conflicting process or change `[daemon].port` in config.toml."
                        .to_string(),
                );
            }
        }
    }

    DoctorCheck {
        name,
        status,
        message: messages.join("; "),
        hint: (!hints.is_empty()).then(|| hints.join(" ")),
    }
}

// ---------------------------------------------------------------------------
// Check 4: Local Clients & Adapters
// ---------------------------------------------------------------------------

fn check_local_clients(
    cfg: Option<&Config>,
    detected_clients: &[DetectedClient],
    current_exe: Option<&Path>,
    enriched_path: &str,
) -> DoctorCheck {
    let name = "Local Clients".to_string();
    let expected_port = cfg.map(|c| c.daemon.port).unwrap_or(4173);
    let mut status = CheckStatus::Ok;
    let mut messages: Vec<String> = Vec::new();
    let mut hints: Vec<String> = Vec::new();
    let mut detected_count = 0usize;
    let mut connected_count = 0usize;

    for client in detected_clients {
        let binding = cfg.and_then(|c| c.clients.get(&client.id));
        if !client.exists {
            if binding.is_some() {
                status = status.escalate(CheckStatus::Warn);
                messages.push(format!(
                    "{} is bound in config.toml but config file is missing ({})",
                    client.id,
                    client.config_path.display()
                ));
                hints.push(format!(
                    "Reconnect with `vaulty connect {}` or clean up with `vaulty disconnect {}`.",
                    client.id, client.id
                ));
            }
            continue;
        }
        detected_count += 1;

        let raw = match fs::read_to_string(&client.config_path) {
            Ok(text) => text,
            Err(err) => {
                status = status.escalate(CheckStatus::Warn);
                messages.push(format!("{} config unreadable ({err})", client.id));
                hints.push(format!(
                    "Verify permissions on {}.",
                    client.config_path.display()
                ));
                continue;
            }
        };

        let Some(connector) = find_connector(&client.id) else {
            continue;
        };
        let servers = match connector.read_servers(&raw, &client.config_path) {
            Ok(list) => list,
            Err(_) => {
                status = status.escalate(CheckStatus::Warn);
                messages.push(format!(
                    "{} config is malformed ({})",
                    client.id,
                    client.config_path.display()
                ));
                hints.push(format!(
                    "Inspect {} for JSON/TOML syntax errors.",
                    client.config_path.display()
                ));
                continue;
            }
        };

        let vaulty_entries: Vec<_> = servers
            .into_iter()
            .filter(|(srv_name, _)| srv_name == "vaulty" || srv_name.starts_with("vaulty-"))
            .collect();

        if vaulty_entries.is_empty() {
            if binding.is_some() {
                status = status.escalate(CheckStatus::Warn);
                messages.push(format!(
                    "{} is bound in config.toml but has no vaulty entry",
                    client.id
                ));
                hints.push(format!("Re-run `vaulty connect {}`.", client.id));
            }
            continue;
        }

        connected_count += 1;
        for (entry_name, entry_cfg) in vaulty_entries {
            match entry_cfg.transport {
                TransportKind::Stdio => {
                    let cmd = entry_cfg.command.as_deref().unwrap_or("");
                    if cmd.is_empty() || resolve_executable(cmd, enriched_path).is_none() {
                        status = status.escalate(CheckStatus::Warn);
                        messages.push(format!(
                            "{} entry '{entry_name}' points to missing executable '{cmd}'",
                            client.id
                        ));
                        hints.push(format!(
                            "Re-run `vaulty connect {} --mode bridge` to update executable path.",
                            client.id
                        ));
                    } else if let Some(exe) = current_exe {
                        if Path::new(cmd).is_absolute() && Path::new(cmd) != exe {
                            status = status.escalate(CheckStatus::Warn);
                            messages.push(format!(
                                "{} entry '{entry_name}' points to stale vaulty path '{cmd}'",
                                client.id
                            ));
                            hints.push(format!(
                                "Re-run `vaulty connect {}` to point to {}.",
                                client.id,
                                exe.display()
                            ));
                        }
                    }
                }
                TransportKind::Http | TransportKind::Sse => {
                    let url = entry_cfg.url.as_deref().unwrap_or("");
                    if !url_matches_loopback_port(url, expected_port) {
                        status = status.escalate(CheckStatus::Warn);
                        messages.push(format!(
                            "{} entry '{entry_name}' URL does not match expected loopback port {expected_port}",
                            client.id
                        ));
                        hints.push(format!(
                            "Re-run `vaulty connect {}` to sync port {expected_port}.",
                            client.id
                        ));
                    }
                }
            }
        }
    }

    if messages.is_empty() {
        if detected_count == 0 {
            messages.push("no local MCP client configs detected".to_string());
        } else {
            messages.push(format!(
                "{detected_count} client(s) detected, {connected_count} connected to Vaulty"
            ));
        }
    }

    DoctorCheck {
        name,
        status,
        message: messages.join("; "),
        hint: (!hints.is_empty()).then(|| hints.join(" ")),
    }
}

fn url_matches_loopback_port(url: &str, expected_port: u16) -> bool {
    let Some(rest) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let port_str = if let Some(after_bracket) = authority.strip_prefix("[::1]") {
        after_bracket.strip_prefix(':')
    } else if let Some(after_ip) = authority.strip_prefix("127.0.0.1") {
        after_ip.strip_prefix(':')
    } else if let Some(after_lh) = authority.strip_prefix("localhost") {
        after_lh.strip_prefix(':')
    } else {
        None
    };
    port_str
        .and_then(|p| p.parse::<u16>().ok())
        .is_some_and(|p| p == expected_port)
}

// ---------------------------------------------------------------------------
// Check 5: Upstream Server Dependencies
// ---------------------------------------------------------------------------

fn check_upstream_dependencies(
    paths: &VaultyPaths,
    cfg: Option<&Config>,
    enriched_path: &str,
) -> DoctorCheck {
    let name = "Upstream Dependencies".to_string();
    let Some(cfg) = cfg else {
        return DoctorCheck {
            name,
            status: CheckStatus::Ok,
            message: "no config loaded; skipping upstream checks".to_string(),
            hint: None,
        };
    };

    if cfg.servers.is_empty() {
        return DoctorCheck {
            name,
            status: CheckStatus::Ok,
            message: "no upstream MCP servers configured".to_string(),
            hint: None,
        };
    }

    let mut status = CheckStatus::Ok;
    let mut messages: Vec<String> = Vec::new();
    let mut hints: Vec<String> = Vec::new();

    for (srv_name, srv) in &cfg.servers {
        match srv.transport {
            TransportKind::Stdio => {
                let sev = if srv.enabled {
                    CheckStatus::Error
                } else {
                    CheckStatus::Warn
                };
                let state_label = if srv.enabled { "enabled" } else { "disabled" };

                if let Some(ref npm) = srv.managed_npm {
                    let pkg_dir = paths.mcp_package_dir(srv_name);
                    let bin_path = Path::new(&npm.bin_path);
                    if !pkg_dir.is_dir() || !bin_path.is_file() {
                        status = status.escalate(sev);
                        messages.push(format!(
                            "server '{srv_name}' ({state_label}) local npm entry '{}' is missing",
                            npm.bin_path
                        ));
                        hints.push(format!(
                            "Run `vaulty npm update {srv_name}` to reinstall the local MCP package."
                        ));
                        continue;
                    }
                    if npm.run_with_node && resolve_executable("node", enriched_path).is_none() {
                        status = status.escalate(sev);
                        messages.push(format!(
                            "server '{srv_name}' ({state_label}) requires 'node' in PATH to run '{}'",
                            npm.bin_path
                        ));
                        hints.push(
                            "Install Node.js or ensure `node` is available in PATH.".to_string(),
                        );
                        continue;
                    }
                    continue;
                }

                let cmd = srv.command.as_deref().unwrap_or("").trim();
                if cmd.is_empty() || resolve_executable(cmd, enriched_path).is_none() {
                    status = status.escalate(sev);
                    messages.push(format!(
                        "server '{srv_name}' ({state_label}) command '{cmd}' not found in PATH"
                    ));
                    hints.push(format!(
                        "Install '{cmd}' or update the command path for server '{srv_name}'."
                    ));
                }
            }
            TransportKind::Http | TransportKind::Sse => {
                let url = srv.url.as_deref().unwrap_or("").trim();
                if !is_valid_http_url(url) {
                    let sev = if srv.enabled {
                        CheckStatus::Error
                    } else {
                        CheckStatus::Warn
                    };
                    status = status.escalate(sev);
                    messages.push(format!("server '{srv_name}' has invalid HTTP/SSE URL"));
                    hints.push(format!(
                        "Set a valid http:// or https:// URL for server '{srv_name}'."
                    ));
                }
            }
        }
    }

    if messages.is_empty() {
        messages.push(format!(
            "all {} configured upstream server(s) verified (not spawned)",
            cfg.servers.len()
        ));
    }

    DoctorCheck {
        name,
        status,
        message: messages.join("; "),
        hint: (!hints.is_empty()).then(|| hints.join(" ")),
    }
}

fn is_valid_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or("");
    if hostport.is_empty() {
        return false;
    }
    if let Some(after_bracket) = hostport.strip_prefix('[') {
        let Some((ipv6, remainder)) = after_bracket.split_once(']') else {
            return false;
        };
        if ipv6.is_empty() {
            return false;
        }
        match remainder.strip_prefix(':') {
            None => remainder.is_empty(),
            Some(port) => !port.is_empty() && port.parse::<u16>().is_ok(),
        }
    } else {
        let (host, port_opt) = match hostport.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        };
        if host.is_empty() {
            return false;
        }
        match port_opt {
            None => true,
            Some(port) => !port.is_empty() && port.parse::<u16>().is_ok(),
        }
    }
}

// ---------------------------------------------------------------------------
// Check 6: Remote / Tunnel Readiness
// ---------------------------------------------------------------------------

fn check_remote_and_tunnel(
    paths: &VaultyPaths,
    cfg: Option<&Config>,
    enriched_path: &str,
) -> DoctorCheck {
    let name = "Remote & Tunnel".to_string();
    let mut status = CheckStatus::Ok;
    let mut messages: Vec<String> = Vec::new();
    let mut hints: Vec<String> = Vec::new();

    let state_path = paths.state_file();
    if state_path.exists() {
        if let Some(mode_warn) = check_unix_strict_perms(&state_path, 0o600) {
            status = status.escalate(CheckStatus::Warn);
            messages.push(mode_warn);
            hints.push(format!("Run `chmod 600 {}`.", state_path.display()));
        }
        match fs::read_to_string(&state_path) {
            Ok(raw) => {
                if serde_json::from_str::<serde_json::Value>(&raw).is_err() {
                    status = status.escalate(CheckStatus::Error);
                    messages.push("state.json is invalid JSON".to_string());
                    hints.push("Repair or back up and remove corrupted state.json.".to_string());
                }
            }
            Err(err) => {
                status = status.escalate(CheckStatus::Error);
                messages.push(format!("state.json is unreadable ({err})"));
            }
        }
    }

    let Some(cfg) = cfg else {
        if status != CheckStatus::Error {
            messages.push("remote tunnel disabled (default)".to_string());
        }
        return DoctorCheck {
            name,
            status,
            message: messages.join("; "),
            hint: (!hints.is_empty()).then(|| hints.join(" ")),
        };
    };

    if let Some(tok) = cfg.tunnel.cloudflare_token.as_deref() {
        let trimmed = tok.trim();
        if !trimmed.is_empty() && !trimmed.starts_with("secret://infra/") {
            status = status.escalate(CheckStatus::Error);
            messages.push("plaintext token detected in tunnel.cloudflare_token".to_string());
            hints.push(
                "Move the Cloudflare token to the vault and use secret://infra/<key>.".to_string(),
            );
        }
    }

    match cfg.tunnel.driver {
        TunnelDriverKind::None => {
            if status != CheckStatus::Error {
                messages.push("remote tunnel disabled (driver = none)".to_string());
            }
        }
        TunnelDriverKind::Tailscale => {
            if resolve_executable("tailscale", enriched_path).is_none() {
                status = status.escalate(CheckStatus::Error);
                messages.push("tailscale binary not found in PATH".to_string());
                hints.push("Install Tailscale or change `[tunnel].driver`.".to_string());
            } else {
                messages.push("tailscale binary available".to_string());
            }
        }
        TunnelDriverKind::CloudflaredQuick => {
            if resolve_executable("cloudflared", enriched_path).is_none() {
                status = status.escalate(CheckStatus::Error);
                messages.push("cloudflared binary not found in PATH".to_string());
                hints.push("Install cloudflared or change `[tunnel].driver`.".to_string());
            } else {
                messages.push("cloudflared binary available (quick tunnel)".to_string());
            }
        }
        TunnelDriverKind::CloudflaredNamed => {
            if resolve_executable("cloudflared", enriched_path).is_none() {
                status = status.escalate(CheckStatus::Error);
                messages.push("cloudflared binary not found in PATH".to_string());
                hints.push("Install cloudflared or change `[tunnel].driver`.".to_string());
            } else {
                messages.push("cloudflared binary available (named tunnel)".to_string());
            }
            let has_valid_ref = cfg
                .tunnel
                .cloudflare_token
                .as_deref()
                .map(str::trim)
                .is_some_and(|t| {
                    t.starts_with("secret://infra/")
                        && collect_infra_references(t).is_ok_and(|refs| !refs.is_empty())
                });
            if !has_valid_ref {
                status = status.escalate(CheckStatus::Error);
                messages.push(
                    "tunnel.cloudflare_token missing or not a valid secret://infra/<key> reference"
                        .to_string(),
                );
                hints.push(
                    "Set `cloudflare_token = \"secret://infra/<key>\"` under `[tunnel]`."
                        .to_string(),
                );
            }
        }
        TunnelDriverKind::External => {
            if !cfg.tunnel.public_url.starts_with("https://")
                || !is_valid_http_url(&cfg.tunnel.public_url)
            {
                status = status.escalate(CheckStatus::Error);
                messages.push("tunnel.public_url must be a valid https:// URL".to_string());
                hints.push(
                    "Set `[tunnel].public_url = \"https://your-domain.example\"`.".to_string(),
                );
            } else {
                messages.push("external HTTPS tunnel configured".to_string());
            }
        }
    }

    DoctorCheck {
        name,
        status,
        message: messages.join("; "),
        hint: (!hints.is_empty()).then(|| hints.join(" ")),
    }
}

// ---------------------------------------------------------------------------
// 7. Encrypted Assets & Skills Storage
// ---------------------------------------------------------------------------

fn check_assets(paths: &VaultyPaths, cfg: Option<&Config>) -> DoctorCheck {
    let name = "Assets & Skills".to_string();
    let assets_dir = paths.assets_dir();
    let mut status = CheckStatus::Ok;
    let mut messages = Vec::new();
    let mut hints = Vec::new();

    if assets_dir.exists() {
        if let Some(perm_warn) = check_unix_strict_perms(&assets_dir, 0o700) {
            status = status.escalate(CheckStatus::Error);
            messages.push(perm_warn);
            hints.push(format!("Run `chmod 700 {}`.", assets_dir.display()));
        }
    }

    let state_file = paths.assets_state_file();
    if state_file.exists() {
        if let Some(perm_warn) = check_unix_strict_perms(&state_file, 0o600) {
            status = status.escalate(CheckStatus::Error);
            messages.push(perm_warn);
            hints.push(format!("Run `chmod 600 {}`.", state_file.display()));
        }
        if let Err(err) = vaulty_assets::AssetSyncState::load_from(&state_file) {
            status = status.escalate(CheckStatus::Error);
            messages.push(format!("assets-state.json unreadable: {err}"));
            hints.push("Run `vaulty asset status` or remove corrupted assets-state.json.".into());
        }
    }

    let Some(cfg) = cfg else {
        if messages.is_empty() {
            messages.push("skipped asset consistency checks (config.toml invalid)".into());
            status = status.escalate(CheckStatus::Warn);
        }
        return DoctorCheck {
            name,
            status,
            message: messages.join("; "),
            hint: (!hints.is_empty()).then(|| hints.join(" ")),
        };
    };

    let mut missing_blobs = Vec::new();
    let mut corrupt_blobs = Vec::new();
    for asset_id in cfg.assets.keys() {
        let blob_path = paths.asset_blob_file(asset_id);
        if !blob_path.exists() {
            missing_blobs.push(asset_id.clone());
            continue;
        }
        if let Some(perm_warn) = check_unix_strict_perms(&blob_path, 0o600) {
            status = status.escalate(CheckStatus::Error);
            messages.push(perm_warn);
            hints.push(format!("Run `chmod 600 {}`.", blob_path.display()));
        }
        match fs::read(&blob_path) {
            Ok(bytes) => {
                if let Err(err) = vaulty_assets::validate_asset_envelope_header(&bytes) {
                    corrupt_blobs.push(format!("{asset_id} ({err})"));
                }
            }
            Err(err) => corrupt_blobs.push(format!("{asset_id} ({err})")),
        }
    }

    if !missing_blobs.is_empty() {
        status = status.escalate(CheckStatus::Error);
        messages.push(format!(
            "missing encrypted blob(s) for: {}",
            missing_blobs.join(", ")
        ));
        hints.push("Re-import missing assets with `vaulty asset add --overwrite` or remove them with `vaulty asset rm`.".into());
    }
    if !corrupt_blobs.is_empty() {
        status = status.escalate(CheckStatus::Error);
        messages.push(format!(
            "corrupted .vasset envelope(s): {}",
            corrupt_blobs.join(", ")
        ));
        hints.push("Restore from backup or re-add corrupted assets.".into());
    }

    // Check for orphan .vasset files not referenced in config.toml
    let mut orphan_blobs = Vec::new();
    if let Ok(entries) = fs::read_dir(&assets_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("vasset") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    if !cfg.assets.contains_key(stem) {
                        orphan_blobs.push(stem.to_string());
                    }
                }
            }
        }
    }
    if !orphan_blobs.is_empty() {
        orphan_blobs.sort();
        status = status.escalate(CheckStatus::Warn);
        messages.push(format!(
            "orphan .vasset file(s) not in config.toml: {}",
            orphan_blobs.join(", ")
        ));
        hints.push(
            "Remove unused orphan .vasset files from the assets directory if obsolete.".into(),
        );
    }

    if messages.is_empty() {
        messages.push(format!("{} encrypted asset(s) verified", cfg.assets.len()));
    }

    DoctorCheck {
        name,
        status,
        message: messages.join("; "),
        hint: (!hints.is_empty()).then(|| hints.join(" ")),
    }
}

// ---------------------------------------------------------------------------
// Platform helpers
// ---------------------------------------------------------------------------

fn check_unix_strict_perms(path: &Path, expected_mode: u32) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Some(format!(
                    "{} has overly permissive mode {:04o} (expected {:04o})",
                    path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
                    mode,
                    expected_mode
                ));
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = (path, expected_mode);
        None
    }
}

/// Resolves an executable path without spawning it, checking enriched `PATH` and executable bits.
pub(crate) fn resolve_executable(command: &str, enriched_path: &str) -> Option<PathBuf> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }

    let cmd_path = Path::new(trimmed);
    if trimmed.contains('/') || trimmed.contains('\\') {
        return is_executable_file(cmd_path).then(|| cmd_path.to_path_buf());
    }

    #[cfg(windows)]
    let exts: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    for dir in std::env::split_paths(enriched_path) {
        let candidate = dir.join(trimmed);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        if cmd_path.extension().is_none() {
            for ext in &exts {
                let with_ext = dir.join(format!("{trimmed}{}", ext.to_ascii_lowercase()));
                if is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
                let with_orig = dir.join(format!("{trimmed}{ext}"));
                if is_executable_file(&with_orig) {
                    return Some(with_orig);
                }
            }
        }
    }

    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tempfile::tempdir;
    use vaulty_core::config::{LifecycleMode, ServerConfig};
    use vaulty_core::paths::write_atomic_secure;
    use vaulty_vault::{SecretNamespace, SecretStore};
    use zeroize::Zeroizing;

    fn test_paths(dir: &tempfile::TempDir) -> VaultyPaths {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let user = format!("doctor-test-{}-{id}", std::process::id());
        let home = dir.path().to_string_lossy().to_string();
        VaultyPaths::resolve_with(Platform::current(), |k| match k {
            "VAULTY_HOME" => Some(home.clone()),
            "USER" => Some(user.clone()),
            _ => None,
        })
        .unwrap()
    }

    fn test_opts(path_env: Option<String>, keyring_ok: bool) -> DoctorOptions {
        let probe: Arc<KeyringProbeFn> = if keyring_ok {
            Arc::new(|| Ok(true))
        } else {
            Arc::new(|| Err("no keyring in test".to_string()))
        };
        DoctorOptions {
            platform: Platform::current(),
            path_env,
            enrich_path: false,
            current_exe: None,
            detected_clients: Vec::new(),
            keyring_probe: probe,
            check_port_availability: false,
        }
    }

    fn find_check<'a>(report: &'a DoctorReport, name: &str) -> &'a DoctorCheck {
        report
            .checks
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("missing check '{name}'"))
    }

    #[tokio::test]
    async fn healthy_tempdir_reports_zero_errors_and_valid_json() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let cfg = Config::default();
        cfg.save_to(&paths.config_file()).unwrap();

        let store =
            FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
        store.init_passphrase("doctor-test-pass").unwrap();
        store
            .set(
                SecretNamespace::Infra,
                "gh_token",
                Zeroizing::new("SUPER_SECRET_SHOULD_NOT_APPEAR".to_string()),
            )
            .unwrap();
        store.lock();

        write_atomic_secure(&paths.state_file(), b"{}").unwrap();

        let report = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        assert_eq!(report.checks.len(), 7);
        assert!(report.healthy, "expected healthy report: {report:?}");
        assert_eq!(report.summary.error, 0);
        assert_eq!(
            find_check(&report, "Vault & Keyring").status,
            CheckStatus::Ok
        );
        assert_eq!(
            find_check(&report, "Config (config.toml)").status,
            CheckStatus::Ok
        );
        assert_eq!(
            find_check(&report, "Remote & Tunnel").status,
            CheckStatus::Ok
        );

        let json = serde_json::to_string_pretty(&report).unwrap();
        let decoded: DoctorReport = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, report);
        assert!(!json.contains("SUPER_SECRET_SHOULD_NOT_APPEAR"));

        let rendered = format_doctor_report(&report);
        assert!(rendered.contains("[OK]"));
        assert!(rendered.contains("healthy"));
        assert!(!rendered.contains("SUPER_SECRET_SHOULD_NOT_APPEAR"));
    }

    #[tokio::test]
    async fn broken_config_and_plaintext_tunnel_token_report_error() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        // Invalid TOML syntax
        write_atomic_secure(
            &paths.config_file(),
            b"version = 1\n[servers.bad\nsecret = \"DO_NOT_LEAK_ME\"\n",
        )
        .unwrap();
        let report_bad_toml = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        let cfg_check = find_check(&report_bad_toml, "Config (config.toml)");
        assert_eq!(cfg_check.status, CheckStatus::Error);
        assert!(cfg_check.hint.is_some());
        assert!(!cfg_check.message.contains("DO_NOT_LEAK_ME"));
        assert!(!report_bad_toml.healthy);

        // Plaintext cloudflare_token (MUST use secret://infra/...)
        let plaintext_tok = "cf_plaintext_secret_token_999";
        let mut cfg = Config::default();
        cfg.tunnel.driver = TunnelDriverKind::CloudflaredNamed;
        cfg.tunnel.cloudflare_token = Some(plaintext_tok.to_string());
        cfg.save_to(&paths.config_file()).unwrap();

        let report_plain = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        assert!(!report_plain.healthy);
        let cfg_check = find_check(&report_plain, "Config (config.toml)");
        let remote_check = find_check(&report_plain, "Remote & Tunnel");
        assert_eq!(cfg_check.status, CheckStatus::Error);
        assert_eq!(remote_check.status, CheckStatus::Error);
        assert!(!cfg_check.message.contains(plaintext_tok));
        assert!(!remote_check.message.contains(plaintext_tok));
        assert!(cfg_check.hint.is_some());
    }

    #[tokio::test]
    async fn forbidden_user_secret_ref_in_config_reports_error() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let mut env = BTreeMap::new();
        env.insert("CARD".to_string(), "secret://user/MY_CARD".to_string());
        let mut cfg = Config::default();
        cfg.servers.insert(
            "demo".to_string(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("/bin/sh".to_string()),
                args: Vec::new(),
                env,
                url: None,
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 0,
                managed_npm: None,
            },
        );
        cfg.save_to(&paths.config_file()).unwrap();

        let report = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        assert!(!report.healthy);
        assert_eq!(
            find_check(&report, "Config (config.toml)").status,
            CheckStatus::Error
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn world_readable_0644_permissions_report_warn() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        Config::default().save_to(&paths.config_file()).unwrap();
        write_atomic_secure(&paths.state_file(), b"{}").unwrap();
        let store =
            FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
        store.init_passphrase("doctor-perm-pass").unwrap();
        store.lock();

        for p in [paths.config_file(), paths.vault_file(), paths.state_file()] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let report = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        assert_eq!(
            find_check(&report, "Vault & Keyring").status,
            CheckStatus::Warn
        );
        assert_eq!(
            find_check(&report, "Config (config.toml)").status,
            CheckStatus::Warn
        );
        assert_eq!(
            find_check(&report, "Remote & Tunnel").status,
            CheckStatus::Warn
        );
        assert!(find_check(&report, "Vault & Keyring")
            .message
            .contains("0644"));
    }

    #[tokio::test]
    async fn missing_stdio_command_reports_error_without_spawning() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let mut cfg = Config::default();
        cfg.servers.insert(
            "ghost".to_string(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("definitely-missing-mcp-bin-xyz".to_string()),
                args: Vec::new(),
                env: BTreeMap::new(),
                url: None,
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 0,
                managed_npm: None,
            },
        );
        cfg.save_to(&paths.config_file()).unwrap();

        let report = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        assert!(!report.healthy);
        let upstream = find_check(&report, "Upstream Dependencies");
        assert_eq!(upstream.status, CheckStatus::Error);
        assert!(upstream.message.contains("ghost"));
    }

    #[tokio::test]
    async fn missing_managed_npm_bin_reports_error_with_update_hint() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let missing_bin = paths
            .mcp_package_dir("localmcp")
            .join("node_modules/pkg/index.js");
        let mut cfg = Config::default();
        cfg.servers.insert(
            "localmcp".to_string(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("node".to_string()),
                args: vec![missing_bin.to_string_lossy().into_owned()],
                env: BTreeMap::new(),
                url: None,
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 0,
                managed_npm: Some(vaulty_core::config::ManagedNpmConfig {
                    package: "pkg".into(),
                    package_name: "pkg".into(),
                    installed_version: "1.0.0".into(),
                    bin_name: "pkg".into(),
                    bin_path: missing_bin.to_string_lossy().into_owned(),
                    run_with_node: true,
                    explicit_bin: None,
                    server_args: Vec::new(),
                }),
            },
        );
        cfg.save_to(&paths.config_file()).unwrap();

        let report = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        let upstream = find_check(&report, "Upstream Dependencies");
        assert_eq!(upstream.status, CheckStatus::Error);
        assert!(upstream.message.contains("localmcp"));
        assert!(upstream
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("vaulty npm update localmcp"));
        assert!(upstream.hint.is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stale_unix_socket_is_detected() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();
        Config::default().save_to(&paths.config_file()).unwrap();

        let sock_path = paths.ipc_endpoint();
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        drop(listener);
        assert!(Path::new(&sock_path).exists());

        let report = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        let daemon = find_check(&report, "Daemon & IPC");
        assert_eq!(daemon.status, CheckStatus::Warn);
        assert!(daemon.message.contains("stale"));
        assert!(daemon.hint.is_some());
    }

    #[tokio::test]
    async fn remote_tunnel_missing_binary_and_external_https_validation() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let mut cfg = Config::default();
        cfg.tunnel.driver = TunnelDriverKind::Tailscale;
        cfg.save_to(&paths.config_file()).unwrap();

        let report_missing = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        let remote_missing = find_check(&report_missing, "Remote & Tunnel");
        assert_eq!(remote_missing.status, CheckStatus::Error);
        assert!(remote_missing.message.contains("tailscale"));

        cfg.tunnel.driver = TunnelDriverKind::External;
        cfg.tunnel.public_url = "https://vaulty.example.com".to_string();
        cfg.save_to(&paths.config_file()).unwrap();

        let report_ext = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        let remote_ext = find_check(&report_ext, "Remote & Tunnel");
        assert_eq!(remote_ext.status, CheckStatus::Ok);
    }

    #[tokio::test]
    async fn keyring_unavailable_reports_warn_when_uninitialized_and_ok_for_passphrase_vault() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();
        Config::default().save_to(&paths.config_file()).unwrap();

        // Uninitialized vault + unavailable keyring -> Warn
        let report_uninit = run_doctor_with(&paths, &test_opts(Some(String::new()), false)).await;
        let vault_uninit = find_check(&report_uninit, "Vault & Keyring");
        assert_eq!(vault_uninit.status, CheckStatus::Warn);
        assert!(vault_uninit.message.contains("keyring unavailable"));

        // Passphrase vault + unavailable keyring -> Ok
        let store =
            FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
        store.init_passphrase("doctor-kp-pass").unwrap();
        store.lock();

        let report_pass = run_doctor_with(&paths, &test_opts(Some(String::new()), false)).await;
        let vault_pass = find_check(&report_pass, "Vault & Keyring");
        assert_eq!(vault_pass.status, CheckStatus::Ok);
        assert!(vault_pass.message.contains("passphrase"));
    }

    #[tokio::test]
    async fn local_clients_detects_mismatched_http_port() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let mut cfg = Config::default();
        cfg.daemon.port = 4173;
        cfg.save_to(&paths.config_file()).unwrap();

        let client_cfg = dir.path().join("cursor_mcp.json");
        fs::write(
            &client_cfg,
            r#"{"mcpServers":{"vaulty":{"url":"http://127.0.0.1:9999/mcp","headers":{"Authorization":"Bearer SECRET_LOOPBACK_TOK"}}}}"#,
        )
        .unwrap();

        let mut opts = test_opts(Some(String::new()), true);
        opts.detected_clients = vec![DetectedClient {
            kind: vaulty_clients::ClientKind::Cursor,
            id: "cursor".to_string(),
            display_name: "Cursor".to_string(),
            config_path: client_cfg,
            exists: true,
            preferred_transport: vaulty_core::config::ClientTransportKind::Http,
        }];

        let report = run_doctor_with(&paths, &opts).await;
        let clients = find_check(&report, "Local Clients");
        assert_eq!(clients.status, CheckStatus::Warn);
        assert!(clients.message.contains("4173"));
        assert!(!clients.message.contains("SECRET_LOOPBACK_TOK"));
    }

    #[test]
    fn is_valid_http_url_rejects_empty_host_whitespace_and_bad_ports() {
        for bad in [
            "http://:8080",
            "https://:443/mcp",
            "http://bad host/",
            "http://user@:8080",
            "http://[]:8080",
            "http://example.com:abc",
            "http://example.com:99999",
            "http://a:b:8080",
            "ftp://example.com",
        ] {
            assert!(!is_valid_http_url(bad), "expected invalid URL: {bad}");
        }
        for good in [
            "http://127.0.0.1:4173/mcp",
            "https://vaulty.example.com",
            "http://[::1]:8080/mcp",
            "https://user@example.com:8443/sse",
        ] {
            assert!(is_valid_http_url(good), "expected valid URL: {good}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn permission_warning_preserves_summary_in_config_and_remote_checks() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        Config::default().save_to(&paths.config_file()).unwrap();
        fs::write(paths.state_file(), r#"{"version":1}"#).unwrap();
        fs::set_permissions(paths.config_file(), fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(paths.state_file(), fs::Permissions::from_mode(0o644)).unwrap();

        let report = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        let cfg_check = find_check(&report, "Config (config.toml)");
        assert_eq!(cfg_check.status, CheckStatus::Warn);
        assert!(cfg_check.message.contains("0644"));
        assert!(cfg_check.message.contains("valid v"));

        let remote_check = find_check(&report, "Remote & Tunnel");
        assert_eq!(remote_check.status, CheckStatus::Warn);
        assert!(remote_check.message.contains("0644"));
        assert!(remote_check.message.contains("remote tunnel disabled"));
    }

    #[tokio::test]
    async fn doctor_assets_check_detects_missing_corrupt_and_orphan_blobs() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let store =
            FileVaultStore::new(paths.vault_file(), Arc::new(OsKeyringMasterKey::default()));
        store.init_passphrase("doctor-assets-pass").unwrap();

        let mut cfg = Config::default();
        let bundle =
            vaulty_assets::AssetBundle::from_single_bytes("rule.md", b"Rule\n", false).unwrap();
        vaulty_assets::save_asset_blob(&paths, "good-rule", &bundle, &store).unwrap();
        cfg.assets.insert(
            "good-rule".into(),
            vaulty_core::config::AssetConfig::new(
                vaulty_core::config::AssetKind::Rule,
                vaulty_core::config::AssetScope::Global,
                bundle.bundle_sha256.clone(),
            ),
        );
        cfg.save_to(&paths.config_file()).unwrap();

        let ok_report = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        assert_eq!(
            find_check(&ok_report, "Assets & Skills").status,
            CheckStatus::Ok
        );

        // Orphan blob triggers Warn
        write_atomic_secure(&paths.asset_blob_file("orphan-skill"), b"VLTA\x00\x01").unwrap();
        let warn_report = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        let assets_warn = find_check(&warn_report, "Assets & Skills");
        assert_eq!(assets_warn.status, CheckStatus::Warn);
        assert!(assets_warn.message.contains("orphan-skill"));

        // Corrupt configured blob triggers Error
        write_atomic_secure(&paths.asset_blob_file("good-rule"), b"BAD!").unwrap();
        let err_report = run_doctor_with(&paths, &test_opts(Some(String::new()), true)).await;
        let assets_err = find_check(&err_report, "Assets & Skills");
        assert_eq!(assets_err.status, CheckStatus::Error);
        assert!(assets_err.message.contains("good-rule"));
    }
}
