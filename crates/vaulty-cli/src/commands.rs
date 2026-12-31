use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use tokio::io::BufReader;
use vaulty_clients::{
    all_builtin_connectors, apply_connect_plan, detect_installed_clients, find_connector,
    generic_connector, import_from_clients, ClientConnector, ClientKind, ConfigFormat,
    DetectedClient, JsonConnector, TomlConnector,
};
use vaulty_core::config::{
    ClientBinding, ClientTransportKind, Config, ExposureMode, LifecycleMode, ManagedNpmConfig,
    ProfileConfig, ServerConfig, TransportKind, UserSecretPolicy,
};
use vaulty_core::ipc::{
    ApprovalRequestDto, CloudClientSummary, DaemonEvent, DaemonStatusSnapshot, IpcRequest,
    IpcResponse, PairingSessionDto, RedactedString,
};
use vaulty_core::policy::{is_valid_canonical_rule, is_valid_secret_key, ToolFilter};
use vaulty_core::{Platform, VaultyPaths};
use vaulty_remote::{generate_random_hex, sha256_hex, StateStore};
use vaulty_vault::envelope::KdfMode;
use vaulty_vault::keyring_backend::OsKeyringMasterKey;
use vaulty_vault::{FileVaultStore, InMemorySecretStore, SecretNamespace, SecretStore, VaultError};
use zeroize::Zeroizing;

use crate::bridge::{ensure_daemon_running, run_bridge};
use crate::cli::{
    AddServerArgs, ApproveArgs, CloudCommands, Commands, ConnectArgs, ConnectMode, DisconnectArgs,
    EditServerArgs, HubCommands, HubInstallArgs, HubSourceArg, ImportArgs, NpmCommands,
    ProfileCommands, SecretCommands, SecretKindArg, SecretSetArgs,
};
use crate::daemon::{run_daemon_until_signal, SecretsListResponse, UserSecretMetadata};
use crate::doctor::{format_doctor_report, run_doctor, DoctorFailed};
use crate::hub_catalog::{
    fetch_registry_entries, filter_catalog, load_curated_catalog, load_local_catalog,
    merge_catalogs, refresh_hub_cache, HubCategory, HubEntry, HubInstallSpec, HubSource,
};
use crate::ipc_transport::{parse_ndjson_line, read_ndjson_line, IpcClient, IpcError};
use crate::npm_installer::{
    apply_installed_npm, build_local_command_and_args, install_local_npm_mcp, parse_npx_invocation,
    remove_local_npm_mcp, revert_managed_npm_to_npx, NpxDetection, ParsedNpxSpec, SystemNpmRunner,
};

const IPC_TIMEOUT: Duration = Duration::from_secs(10);
const IPC_VAULT_TIMEOUT: Duration = Duration::from_secs(30);

fn ipc_timeout_for(req: &IpcRequest) -> Duration {
    match req {
        IpcRequest::UnlockVault { .. }
        | IpcRequest::SetSecret { .. }
        | IpcRequest::DeleteSecret { .. }
        | IpcRequest::AddAsset { .. }
        | IpcRequest::ImportAssets { .. }
        | IpcRequest::SyncAssets { .. }
        | IpcRequest::PullAsset { .. }
        | IpcRequest::UninstallAsset { .. }
        | IpcRequest::RemoveAsset { .. } => IPC_VAULT_TIMEOUT,
        _ => IPC_TIMEOUT,
    }
}

/// Dispatches a parsed CLI command against `paths`.
pub async fn dispatch(
    paths: &VaultyPaths,
    command: Commands,
    json_output: bool,
) -> anyhow::Result<()> {
    match command {
        Commands::Add(args) => handle_add(paths, args).await,
        Commands::Ls => handle_ls(paths, json_output).await,
        Commands::Edit(args) => handle_edit(paths, args).await,
        Commands::Rm { name, yes } => handle_rm(paths, &name, yes).await,
        Commands::Enable { name } => handle_set_enabled(paths, &name, true).await,
        Commands::Disable { name } => handle_set_enabled(paths, &name, false).await,
        Commands::Restart { name } => handle_restart(paths, &name).await,
        Commands::Import(args) => handle_import(paths, args, json_output).await,
        Commands::Npm { action } => handle_npm(paths, action, json_output).await,
        Commands::Hub { action } => handle_hub(paths, action, json_output).await,

        Commands::Secret { action } => match action {
            SecretCommands::Set(args) => handle_secret_set(paths, args).await,
            SecretCommands::Ls { kind } => handle_secret_ls(paths, kind, json_output).await,
            SecretCommands::Rm { key, kind } => handle_secret_rm(paths, &key, kind).await,
        },
        Commands::Lock => handle_lock(paths).await,
        Commands::Unlock => handle_unlock(paths).await,

        Commands::Profile { action } => handle_profile(paths, action, json_output).await,

        Commands::Connect(args) => handle_connect(paths, args).await,
        Commands::Disconnect(args) => handle_disconnect(paths, args).await,
        Commands::Clients => handle_clients(paths, json_output),

        Commands::Up { foreground } => handle_up(paths, foreground).await,
        Commands::Down => handle_down(paths).await,
        Commands::Status => handle_status(paths, json_output).await,
        Commands::Logs { lines, follow } => handle_logs(paths, lines, follow, json_output).await,
        Commands::Daemon => run_daemon_until_signal(paths.clone()).await,
        Commands::Bridge {
            profile,
            server,
            client,
        } => run_bridge(paths, profile, server, client).await,

        Commands::Pair { profile, ttl } => handle_pair(paths, &profile, ttl, json_output).await,
        Commands::Cloud { action } => match action {
            CloudCommands::Clients => handle_cloud_clients(paths, json_output).await,
            CloudCommands::Revoke { client_id } => handle_cloud_revoke(paths, &client_id).await,
        },

        Commands::Approve(args) => handle_approve(paths, args, json_output).await,

        Commands::Asset { action } => {
            crate::asset_commands::dispatch_asset_command(paths, action, None, json_output).await
        }
        Commands::Skill { action } => {
            crate::asset_commands::dispatch_asset_command(
                paths,
                action,
                Some(vaulty_core::config::AssetKind::Skill),
                json_output,
            )
            .await
        }

        Commands::Doctor => handle_doctor(paths, json_output).await,
    }
}

// ---------------------------------------------------------------------------
// Config & IPC helpers
// ---------------------------------------------------------------------------

pub(crate) fn load_or_default_config(paths: &VaultyPaths) -> anyhow::Result<Config> {
    let cfg_path = paths.config_file();
    if cfg_path.exists() {
        Config::load_from(&cfg_path)
            .with_context(|| format!("failed to load config from {}", cfg_path.display()))
    } else {
        Ok(Config::default())
    }
}

pub(crate) fn save_config_validated(paths: &VaultyPaths, cfg: &Config) -> anyhow::Result<()> {
    paths
        .ensure_dirs()
        .context("failed to create Vaulty dirs")?;
    cfg.validate().context("configuration validation failed")?;
    cfg.save_to(&paths.config_file())
        .with_context(|| format!("failed to save config to {}", paths.config_file().display()))
}

async fn send_ipc(paths: &VaultyPaths, req: &IpcRequest) -> anyhow::Result<IpcResponse> {
    let endpoint = paths.ipc_endpoint();
    tokio::time::timeout(ipc_timeout_for(req), IpcClient::request(&endpoint, req))
        .await
        .with_context(|| format!("timed out waiting for Vaulty daemon at `{endpoint}`"))?
        .with_context(|| format!("failed to reach Vaulty daemon at `{endpoint}`"))
}

pub(crate) async fn try_send_ipc(
    paths: &VaultyPaths,
    req: &IpcRequest,
) -> anyhow::Result<Option<IpcResponse>> {
    let endpoint = paths.ipc_endpoint();
    match tokio::time::timeout(ipc_timeout_for(req), IpcClient::request(&endpoint, req)).await {
        Ok(Ok(resp)) => Ok(Some(resp)),
        Ok(Err(IpcError::Connect(_))) => Ok(None),
        Ok(Err(err)) => Err(err).with_context(|| format!("IPC request to `{endpoint}` failed")),
        Err(_) => bail!("timed out waiting for Vaulty daemon at `{endpoint}`"),
    }
}

async fn notify_reload_if_running(paths: &VaultyPaths) {
    let endpoint = paths.ipc_endpoint();
    match tokio::time::timeout(
        IPC_TIMEOUT,
        IpcClient::request(&endpoint, &IpcRequest::ReloadConfig),
    )
    .await
    {
        Ok(Ok(IpcResponse::Ok { .. })) => {}
        Ok(Ok(IpcResponse::Error { code, message })) => {
            eprintln!("Warning: daemon rejected config reload ({code}: {message}).");
        }
        Ok(Err(_)) | Err(_) => {
            eprintln!("Note: Vaulty daemon is not running; changes will apply on next start.");
        }
    }
}

/// Reloads daemon config without printing anything to stdout/stderr (safe for TUI mode).
pub(crate) async fn notify_reload_silent(paths: &VaultyPaths) -> Result<bool, String> {
    let endpoint = paths.ipc_endpoint();
    match tokio::time::timeout(
        IPC_TIMEOUT,
        IpcClient::request(&endpoint, &IpcRequest::ReloadConfig),
    )
    .await
    {
        Ok(Ok(IpcResponse::Ok { .. })) => Ok(true),
        Ok(Ok(IpcResponse::Error { code, message })) => Err(format!("{code}: {message}")),
        Ok(Err(_)) | Err(_) => Ok(false),
    }
}

/// Applies a pure configuration mutation, validates, writes atomically, and silently reloads daemon.
pub(crate) async fn mutate_config_silent<F>(paths: &VaultyPaths, mutate: F) -> anyhow::Result<bool>
where
    F: FnOnce(&mut Config) -> anyhow::Result<()>,
{
    let mut cfg = load_or_default_config(paths)?;
    mutate(&mut cfg)?;
    save_config_validated(paths, &cfg)?;
    match notify_reload_silent(paths).await {
        Ok(reloaded) => Ok(reloaded),
        Err(err) => bail!("config saved, but daemon reload failed: {err}"),
    }
}

fn parse_kv_pair(raw: &str, label: &str) -> anyhow::Result<(String, String)> {
    let Some((key, value)) = raw.split_once('=') else {
        bail!("invalid {label} entry '{raw}': expected KEY=VALUE");
    };
    let key = key.trim();
    if key.is_empty() {
        bail!("invalid {label} entry '{raw}': key must not be empty");
    }
    Ok((key.to_string(), value.to_string()))
}

pub(crate) fn confirm_action(prompt: &str, yes: bool) -> anyhow::Result<bool> {
    if yes {
        return Ok(true);
    }
    if !io::stdin().is_terminal() {
        bail!("refusing to prompt in non-interactive mode; pass --yes to confirm");
    }
    print!("{prompt} [y/N]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Reads a single secret line from `reader`, stripping trailing `\r`/`\n`, into `Zeroizing<String>`.
/// Refuses empty values.
pub fn read_secret_from_reader<R: BufRead>(reader: &mut R) -> anyhow::Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new(String::new());
    let read = reader
        .read_line(&mut buf)
        .context("failed to read secret value from input")?;
    if read == 0 {
        bail!("no secret value provided on stdin");
    }
    while buf.ends_with(['\n', '\r']) {
        buf.pop();
    }
    if buf.is_empty() {
        bail!("secret value must not be empty");
    }
    Ok(buf)
}

fn read_secret_value(
    prompt: &str,
    value_stdin: bool,
    confirm: bool,
) -> anyhow::Result<Zeroizing<String>> {
    if value_stdin || !io::stdin().is_terminal() {
        let stdin = io::stdin();
        let mut locked = stdin.lock();
        return read_secret_from_reader(&mut locked);
    }

    let first = Zeroizing::new(
        rpassword::prompt_password(prompt).context("failed to read secret from terminal")?,
    );
    if first.is_empty() {
        bail!("secret value must not be empty");
    }
    if confirm {
        let second = Zeroizing::new(
            rpassword::prompt_password("Confirm value: ")
                .context("failed to read confirmation from terminal")?,
        );
        if first.as_str() != second.as_str() {
            bail!("values do not match");
        }
    }
    Ok(first)
}

fn validate_secret_key(key: &str) -> anyhow::Result<()> {
    if !is_valid_secret_key(key) {
        bail!(
            "secret key '{key}' must be non-empty and cannot contain '{{', '}}', ':', or whitespace"
        );
    }
    Ok(())
}

fn open_vault_store(paths: &VaultyPaths) -> Arc<FileVaultStore> {
    Arc::new(FileVaultStore::new(
        paths.vault_file(),
        Arc::new(OsKeyringMasterKey::default()),
    ))
}

pub(crate) fn ensure_unlocked_vault_for_write(
    paths: &VaultyPaths,
    passphrase_from_stdin: bool,
) -> anyhow::Result<Arc<FileVaultStore>> {
    paths
        .ensure_dirs()
        .context("failed to create Vaulty dirs")?;
    let store = open_vault_store(paths);
    if !paths.vault_file().exists() {
        store
            .init_keyring()
            .context("failed to initialize vault using OS keyring; unlock or initialize with a passphrase first")?;
        return Ok(store);
    }

    match store.kdf_mode().context("failed to inspect vault header")? {
        KdfMode::OsKeyringDek => {
            store
                .unlock_keyring()
                .context("failed to unlock vault using OS keyring")?;
        }
        KdfMode::Argon2idPassphrase => {
            let pass = read_secret_value("Vault passphrase: ", passphrase_from_stdin, false)?;
            store
                .unlock_passphrase(pass.as_str())
                .context("failed to unlock vault with provided passphrase")?;
        }
    }
    Ok(store)
}

pub(crate) fn print_json<T: Serialize>(value: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

// ---------------------------------------------------------------------------
// Servers: add, ls, edit, rm, enable, disable, restart, import
// ---------------------------------------------------------------------------

pub async fn handle_add(paths: &VaultyPaths, args: AddServerArgs) -> anyhow::Result<()> {
    let msg = add_server_inner(paths, args, false).await?;
    println!("{msg}");
    Ok(())
}

pub(crate) async fn add_server_inner(
    paths: &VaultyPaths,
    args: AddServerArgs,
    quiet: bool,
) -> anyhow::Result<String> {
    if args.cwd.is_some() {
        bail!("--cwd is not yet supported in config.toml v1");
    }

    let mut cfg = load_or_default_config(paths)?;
    if cfg.servers.contains_key(&args.name) {
        bail!(
            "server '{}' already exists (use `vaulty edit` to modify it)",
            args.name
        );
    }

    let transport: TransportKind = match (args.transport, &args.command, &args.url) {
        (Some(t), _, _) => t.into(),
        (None, Some(_), None) => TransportKind::Stdio,
        (None, None, Some(_)) => TransportKind::Http,
        (None, None, None) => bail!("either --command (stdio) or --url (http/sse) is required"),
        (None, Some(_), Some(_)) => bail!("specify only one of --command or --url"),
    };

    let mut env = BTreeMap::new();
    for raw in &args.env {
        let (k, v) = parse_kv_pair(raw, "env")?;
        env.insert(k, v);
    }
    let mut headers = BTreeMap::new();
    for raw in &args.header {
        let (k, v) = parse_kv_pair(raw, "header")?;
        headers.insert(k, v);
    }

    let mut server_cfg = ServerConfig {
        enabled: !args.disabled,
        transport,
        command: args.command,
        args: args.args,
        env,
        url: args.url,
        headers,
        lifecycle: args.mode.into(),
        idle_timeout_secs: args.idle_timeout,
        managed_npm: None,
    };

    let mut installed_local: Option<(String, String)> = None;
    if server_cfg.transport == TransportKind::Stdio && !args.npx {
        if let Some(cmd) = server_cfg.command.as_deref() {
            match parse_npx_invocation(cmd, &server_cfg.args) {
                NpxDetection::NotNpx => {}
                NpxDetection::Unsupported(reason) => {
                    bail!(
                        "{reason}. Pass --npx to keep running via npx without local installation."
                    );
                }
                NpxDetection::Supported(spec) => {
                    let runner = SystemNpmRunner;
                    let installed =
                        install_local_npm_mcp(paths, &args.name, &spec, &runner)
                            .await
                            .with_context(|| {
                                "failed to install MCP package locally (pass --npx to keep running via npx)"
                            })?;
                    installed_local = Some((
                        installed.managed_npm.package_name.clone(),
                        installed.managed_npm.installed_version.clone(),
                    ));
                    apply_installed_npm(&mut server_cfg, installed);
                }
            }
        }
    }

    cfg.servers.insert(args.name.clone(), server_cfg);

    let target_profile = args.profile.as_deref().unwrap_or("default");
    if let Some(profile) = cfg.profiles.get_mut(target_profile) {
        if !profile.servers.contains(&args.name) {
            profile.servers.push(args.name.clone());
        }
    } else if args.profile.is_some() {
        if installed_local.is_some() {
            let _ = remove_local_npm_mcp(paths, &args.name);
        }
        bail!("unknown profile '{target_profile}' (create it first with `vaulty profile create`)");
    }

    if let Err(err) = save_config_validated(paths, &cfg) {
        if installed_local.is_some() {
            let _ = remove_local_npm_mcp(paths, &args.name);
        }
        return Err(err);
    }
    if !quiet {
        notify_reload_if_running(paths).await;
    } else {
        let _ = notify_reload_silent(paths).await;
    }
    if let Some((pkg, ver)) = installed_local {
        Ok(format!(
            "Added server '{}' (installed locally: {pkg}@{ver}).",
            args.name
        ))
    } else {
        Ok(format!("Added server '{}'.", args.name))
    }
}

#[derive(Debug, Serialize)]
struct ServerListEntry {
    name: String,
    enabled: bool,
    transport: TransportKind,
    lifecycle: LifecycleMode,
    target: String,
    profiles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    managed_npm: Option<ManagedNpmConfig>,
    is_npx: bool,
}

pub async fn handle_ls(paths: &VaultyPaths, json_output: bool) -> anyhow::Result<()> {
    let cfg = load_or_default_config(paths)?;
    let entries: Vec<ServerListEntry> = cfg
        .servers
        .iter()
        .map(|(name, srv)| {
            let target = match srv.transport {
                TransportKind::Stdio => srv.command.clone().unwrap_or_default(),
                TransportKind::Http | TransportKind::Sse => srv.url.clone().unwrap_or_default(),
            };
            let is_npx = srv.transport == TransportKind::Stdio
                && srv.managed_npm.is_none()
                && srv
                    .command
                    .as_deref()
                    .is_some_and(crate::npm_installer::is_npx_command);
            let profiles = cfg
                .profiles
                .iter()
                .filter(|(_, p)| p.servers.contains(name))
                .map(|(pname, _)| pname.clone())
                .collect();
            ServerListEntry {
                name: name.clone(),
                enabled: srv.enabled,
                transport: srv.transport,
                lifecycle: srv.lifecycle,
                target,
                profiles,
                managed_npm: srv.managed_npm.clone(),
                is_npx,
            }
        })
        .collect();

    if json_output {
        return print_json(&entries);
    }

    if entries.is_empty() {
        println!("No MCP servers configured. Use `vaulty add` or `vaulty import`.");
        return Ok(());
    }

    for entry in entries {
        let state = if entry.enabled { "enabled" } else { "disabled" };
        let profiles = if entry.profiles.is_empty() {
            "-".to_string()
        } else {
            entry.profiles.join(",")
        };
        let npm_tag = if let Some(ref npm) = entry.managed_npm {
            format!(
                "  [local npm {}@{}]",
                npm.package_name, npm.installed_version
            )
        } else if entry.is_npx {
            "  [npx]".to_string()
        } else {
            String::new()
        };
        println!(
            "{}  [{}]  {:?}/{:?}{}  {}  (profiles: {})",
            entry.name, state, entry.transport, entry.lifecycle, npm_tag, entry.target, profiles
        );
    }
    Ok(())
}

pub async fn handle_edit(paths: &VaultyPaths, args: EditServerArgs) -> anyhow::Result<()> {
    let msg = edit_server_inner(paths, args, false).await?;
    println!("{msg}");
    Ok(())
}

pub(crate) async fn edit_server_inner(
    paths: &VaultyPaths,
    args: EditServerArgs,
    quiet: bool,
) -> anyhow::Result<String> {
    if args.cwd.is_some() {
        bail!("--cwd is not yet supported in config.toml v1");
    }

    let mut cfg = load_or_default_config(paths)?;
    let Some(srv) = cfg.servers.get_mut(&args.name) else {
        bail!("unknown server '{}'", args.name);
    };

    let was_managed_npm = srv.managed_npm.is_some();
    let mut should_remove_local_dir = false;
    let mut installed_local: Option<(String, String)> = None;
    let mut installed_fresh = false;
    let new_command = args.command.clone();
    let new_args_provided = !args.args.is_empty();

    if let Some(t) = args.transport {
        srv.transport = t.into();
    }
    if let Some(url) = args.url {
        srv.url = Some(url);
    }
    for raw in &args.env {
        let (k, v) = parse_kv_pair(raw, "env")?;
        srv.env.insert(k, v);
    }
    for raw in &args.header {
        let (k, v) = parse_kv_pair(raw, "header")?;
        srv.headers.insert(k, v);
    }
    if let Some(mode) = args.mode {
        srv.lifecycle = mode.into();
    }
    if let Some(idle) = args.idle_timeout {
        srv.idle_timeout_secs = idle;
    }

    if srv.transport != TransportKind::Stdio {
        if let Some(cmd) = new_command {
            srv.command = Some(cmd);
        }
        if new_args_provided {
            srv.args = args.args;
        }
        if was_managed_npm {
            srv.managed_npm = None;
            should_remove_local_dir = true;
        }
    } else if args.npx {
        if let Some(cmd) = new_command {
            srv.command = Some(cmd);
            if new_args_provided {
                srv.args = args.args;
            } else if was_managed_npm {
                srv.args.clear();
            }
        } else if let Some(mut npm) = srv.managed_npm.take() {
            if new_args_provided {
                npm.server_args = args.args;
            }
            let (npx_cmd, npx_args) = revert_managed_npm_to_npx(&npm);
            srv.command = Some(npx_cmd);
            srv.args = npx_args;
        } else if new_args_provided {
            srv.args = args.args;
        }
        if was_managed_npm {
            srv.managed_npm = None;
            should_remove_local_dir = true;
        }
    } else if let Some(cmd) = new_command {
        let effective_args: Vec<String> = if new_args_provided {
            args.args
        } else if was_managed_npm {
            Vec::new()
        } else {
            srv.args.clone()
        };
        match parse_npx_invocation(&cmd, &effective_args) {
            NpxDetection::Supported(spec) => {
                let runner = SystemNpmRunner;
                let installed = install_local_npm_mcp(paths, &args.name, &spec, &runner)
                    .await
                    .with_context(|| {
                        "failed to install MCP package locally (pass --npx to keep running via npx)"
                    })?;
                installed_local = Some((
                    installed.managed_npm.package_name.clone(),
                    installed.managed_npm.installed_version.clone(),
                ));
                installed_fresh = !was_managed_npm;
                apply_installed_npm(srv, installed);
            }
            NpxDetection::Unsupported(reason) => {
                bail!("{reason}. Pass --npx to keep running via npx without local installation.");
            }
            NpxDetection::NotNpx => {
                srv.command = Some(cmd);
                srv.args = effective_args;
                if was_managed_npm {
                    srv.managed_npm = None;
                    should_remove_local_dir = true;
                }
            }
        }
    } else if new_args_provided {
        if let Some(ref mut npm) = srv.managed_npm {
            npm.server_args = args.args;
            let (local_cmd, local_args) = build_local_command_and_args(npm);
            srv.command = Some(local_cmd);
            srv.args = local_args;
        } else if let Some(cmd) = srv.command.clone() {
            match parse_npx_invocation(&cmd, &args.args) {
                NpxDetection::Supported(spec) => {
                    let runner = SystemNpmRunner;
                    let installed = install_local_npm_mcp(paths, &args.name, &spec, &runner)
                        .await
                        .with_context(|| {
                            "failed to install MCP package locally (pass --npx to keep running via npx)"
                        })?;
                    installed_local = Some((
                        installed.managed_npm.package_name.clone(),
                        installed.managed_npm.installed_version.clone(),
                    ));
                    installed_fresh = true;
                    apply_installed_npm(srv, installed);
                }
                NpxDetection::Unsupported(reason) => {
                    bail!(
                        "{reason}. Pass --npx to keep running via npx without local installation."
                    );
                }
                NpxDetection::NotNpx => {
                    srv.args = args.args;
                }
            }
        } else {
            srv.args = args.args;
        }
    }

    if let Err(err) = save_config_validated(paths, &cfg) {
        if installed_fresh {
            let _ = remove_local_npm_mcp(paths, &args.name);
        }
        return Err(err);
    }

    let mut warn_suffix = String::new();
    if should_remove_local_dir {
        if let Err(err) = remove_local_npm_mcp(paths, &args.name) {
            if !quiet {
                eprintln!(
                    "Warning: failed to remove local npm package directory for '{}': {err}",
                    args.name
                );
            } else {
                warn_suffix = format!(" (cleanup warning: {err})");
            }
        }
    }

    if !quiet {
        notify_reload_if_running(paths).await;
    } else {
        let _ = notify_reload_silent(paths).await;
    }
    if let Some((pkg, ver)) = installed_local {
        Ok(format!(
            "Updated server '{}' (installed locally: {pkg}@{ver}).{warn_suffix}",
            args.name
        ))
    } else {
        Ok(format!("Updated server '{}'.{warn_suffix}", args.name))
    }
}

pub(crate) async fn rm_server_silent(paths: &VaultyPaths, name: &str) -> anyhow::Result<String> {
    let mut cfg = load_or_default_config(paths)?;
    if !cfg.servers.contains_key(name) {
        bail!("unknown server '{name}'");
    }
    cfg.servers.remove(name);
    for profile in cfg.profiles.values_mut() {
        profile.servers.retain(|s| s != name);
        profile.tools.remove(name);
    }
    save_config_validated(paths, &cfg)?;
    let _ = remove_local_npm_mcp(paths, name);
    let _ = notify_reload_silent(paths).await;
    Ok(format!("Removed server '{name}'."))
}

pub(crate) async fn toggle_server_silent(
    paths: &VaultyPaths,
    name: &str,
    enabled: bool,
) -> anyhow::Result<String> {
    let mut cfg = load_or_default_config(paths)?;
    let Some(srv) = cfg.servers.get_mut(name) else {
        bail!("unknown server '{name}'");
    };
    srv.enabled = enabled;
    save_config_validated(paths, &cfg)?;
    let _ = try_send_ipc(
        paths,
        &IpcRequest::ToggleServer {
            name: name.to_string(),
            enabled,
        },
    )
    .await;
    let verb = if enabled { "Enabled" } else { "Disabled" };
    Ok(format!("{verb} server '{name}'."))
}

pub async fn handle_rm(paths: &VaultyPaths, name: &str, yes: bool) -> anyhow::Result<()> {
    let mut cfg = load_or_default_config(paths)?;
    if !cfg.servers.contains_key(name) {
        bail!("unknown server '{name}'");
    }

    if !confirm_action(&format!("Remove server '{name}'?"), yes)? {
        println!("Cancelled.");
        return Ok(());
    }

    cfg.servers.remove(name);
    for profile in cfg.profiles.values_mut() {
        profile.servers.retain(|s| s != name);
        profile.tools.remove(name);
    }

    save_config_validated(paths, &cfg)?;
    if let Err(err) = remove_local_npm_mcp(paths, name) {
        eprintln!("Warning: failed to remove local npm package directory for '{name}': {err}");
    }
    notify_reload_if_running(paths).await;
    println!("Removed server '{name}'.");
    Ok(())
}

pub async fn handle_set_enabled(
    paths: &VaultyPaths,
    name: &str,
    enabled: bool,
) -> anyhow::Result<()> {
    let mut cfg = load_or_default_config(paths)?;
    let Some(srv) = cfg.servers.get_mut(name) else {
        bail!("unknown server '{name}'");
    };
    srv.enabled = enabled;
    save_config_validated(paths, &cfg)?;

    let endpoint = paths.ipc_endpoint();
    match tokio::time::timeout(
        IPC_TIMEOUT,
        IpcClient::request(
            &endpoint,
            &IpcRequest::ToggleServer {
                name: name.to_string(),
                enabled,
            },
        ),
    )
    .await
    {
        Ok(Ok(IpcResponse::Ok { .. })) => {}
        Ok(Ok(IpcResponse::Error { code, message })) => {
            eprintln!("Warning: daemon toggle returned error ({code}: {message}).");
        }
        Ok(Err(_)) | Err(_) => {
            eprintln!("Note: Vaulty daemon is not running; change saved to config.toml.");
        }
    }

    let verb = if enabled { "Enabled" } else { "Disabled" };
    println!("{verb} server '{name}'.");
    Ok(())
}

async fn handle_restart(paths: &VaultyPaths, name: &str) -> anyhow::Result<()> {
    match send_ipc(
        paths,
        &IpcRequest::RestartServer {
            name: name.to_string(),
        },
    )
    .await?
    {
        IpcResponse::Ok { .. } => {
            println!("Restarted server '{name}'.");
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("{code}: {message}"),
    }
}

#[derive(Debug, Serialize)]
struct ImportJsonOutput {
    dry_run: bool,
    imported_servers: Vec<String>,
    skipped_duplicates: Vec<String>,
    migrated_secret_keys: Vec<String>,
    local_npm_candidates: Vec<String>,
    installed_local_servers: Vec<String>,
    warnings: Vec<String>,
    errors: Vec<(String, String)>,
}

async fn install_imported_npx_servers(
    paths: &VaultyPaths,
    cfg: &mut Config,
    imported_servers: &[String],
) -> (Vec<String>, Vec<String>) {
    let runner = SystemNpmRunner;
    let mut installed_local = Vec::new();
    let mut warnings = Vec::new();

    for name in imported_servers {
        let Some(srv) = cfg.servers.get_mut(name) else {
            continue;
        };
        if srv.transport != TransportKind::Stdio || srv.managed_npm.is_some() {
            continue;
        }
        let Some(cmd) = srv.command.as_deref() else {
            continue;
        };
        match parse_npx_invocation(cmd, &srv.args) {
            NpxDetection::NotNpx => {}
            NpxDetection::Unsupported(reason) => {
                warnings.push(format!("server '{name}': kept npx ({reason})"));
            }
            NpxDetection::Supported(spec) => {
                match install_local_npm_mcp(paths, name, &spec, &runner).await {
                    Ok(installed) => {
                        apply_installed_npm(srv, installed);
                        installed_local.push(name.clone());
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "server '{name}': local npm install failed, kept npx ({err})"
                        ));
                    }
                }
            }
        }
    }

    (installed_local, warnings)
}

fn collect_import_npx_candidates(
    cfg: &Config,
    imported_servers: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut candidates = Vec::new();
    let mut warnings = Vec::new();
    for name in imported_servers {
        let Some(srv) = cfg.servers.get(name) else {
            continue;
        };
        if srv.transport != TransportKind::Stdio || srv.managed_npm.is_some() {
            continue;
        }
        let Some(cmd) = srv.command.as_deref() else {
            continue;
        };
        match parse_npx_invocation(cmd, &srv.args) {
            NpxDetection::NotNpx => {}
            NpxDetection::Supported(_) => candidates.push(name.clone()),
            NpxDetection::Unsupported(reason) => {
                warnings.push(format!("server '{name}': would keep npx ({reason})"));
            }
        }
    }
    (candidates, warnings)
}

struct StagingSecretStore {
    existing_infra_keys: std::sync::Mutex<Vec<String>>,
    pending_infra: std::sync::Mutex<Vec<(String, Zeroizing<String>)>>,
}

impl StagingSecretStore {
    fn with_existing_infra_keys(existing_infra_keys: Vec<String>) -> Self {
        Self {
            existing_infra_keys: std::sync::Mutex::new(existing_infra_keys),
            pending_infra: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn take_pending(&self) -> Vec<(String, Zeroizing<String>)> {
        self.pending_infra
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }
}

impl SecretStore for StagingSecretStore {
    fn is_unlocked(&self) -> bool {
        true
    }

    fn get(&self, ns: SecretNamespace, key: &str) -> Result<Zeroizing<String>, VaultError> {
        Err(VaultError::NotFound {
            namespace: ns.as_str(),
            key: key.to_string(),
        })
    }

    fn set(
        &self,
        ns: SecretNamespace,
        key: &str,
        value: Zeroizing<String>,
    ) -> Result<(), VaultError> {
        if ns != SecretNamespace::Infra {
            return Err(VaultError::ForbiddenReference(format!(
                "import may only write infra secrets, got '{}'",
                ns.as_str()
            )));
        }
        if let Ok(mut keys) = self.existing_infra_keys.lock() {
            if !keys.iter().any(|k| k == key) {
                keys.push(key.to_string());
            }
        }
        let mut pending = self.pending_infra.lock().map_err(|_| VaultError::Locked)?;
        pending.push((key.to_string(), value));
        Ok(())
    }

    fn delete(&self, _ns: SecretNamespace, _key: &str) -> Result<bool, VaultError> {
        Ok(false)
    }

    fn list_keys(&self, ns: SecretNamespace) -> Result<Vec<String>, VaultError> {
        if ns != SecretNamespace::Infra {
            return Ok(Vec::new());
        }
        Ok(self
            .existing_infra_keys
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default())
    }

    fn get_oauth_signing_seed(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
        Err(VaultError::Locked)
    }

    fn get_or_create_oauth_signing_seed(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Err(VaultError::Locked)
    }

    fn get_asset_master_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
        Err(VaultError::Locked)
    }

    fn get_or_create_asset_master_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Err(VaultError::Locked)
    }
}

async fn rollback_daemon_infra_secrets(paths: &VaultyPaths, keys: Vec<String>) {
    for key in keys.into_iter().rev() {
        let _ = send_ipc(
            paths,
            &IpcRequest::DeleteSecret {
                namespace: "infra".to_string(),
                key,
            },
        )
        .await;
    }
}

async fn handle_import(
    paths: &VaultyPaths,
    args: ImportArgs,
    json_output: bool,
) -> anyhow::Result<()> {
    let detected = detect_installed_clients(Platform::current(), &|k| env::var(k).ok());
    let targets: Vec<DetectedClient> = if !args.clients.is_empty() {
        let mut selected = Vec::new();
        for id in &args.clients {
            if let Some(c) = detected.iter().find(|c| c.id == *id) {
                selected.push(c.clone());
            } else {
                bail!("unknown client id '{id}'");
            }
        }
        selected
    } else {
        let _ = args.all;
        detected.into_iter().filter(|c| c.exists).collect()
    };

    if targets.is_empty() {
        if json_output {
            return print_json(&ImportJsonOutput {
                dry_run: args.dry_run,
                imported_servers: Vec::new(),
                skipped_duplicates: Vec::new(),
                migrated_secret_keys: Vec::new(),
                local_npm_candidates: Vec::new(),
                installed_local_servers: Vec::new(),
                warnings: Vec::new(),
                errors: Vec::new(),
            });
        }
        println!("No existing local MCP client configs detected to import.");
        return Ok(());
    }

    let mut cfg = load_or_default_config(paths)?;

    if args.dry_run {
        let mem_store = InMemorySecretStore::unlocked();
        let summary = import_from_clients(&targets, &mut cfg, &mem_store)?;
        let (local_npm_candidates, warnings) = if args.npx {
            (Vec::new(), Vec::new())
        } else {
            collect_import_npx_candidates(&cfg, &summary.imported_servers)
        };
        if json_output {
            return print_json(&ImportJsonOutput {
                dry_run: true,
                imported_servers: summary.imported_servers,
                skipped_duplicates: summary.skipped_duplicates,
                migrated_secret_keys: summary.migrated_secret_keys,
                local_npm_candidates,
                installed_local_servers: Vec::new(),
                warnings,
                errors: summary.errors,
            });
        }
        println!(
            "Dry run: {} server(s) to import, {} duplicate(s) skipped, {} secret key(s) to migrate, {} eligible for local npm install.",
            summary.imported_servers.len(),
            summary.skipped_duplicates.len(),
            summary.migrated_secret_keys.len(),
            local_npm_candidates.len()
        );
        for s in &summary.imported_servers {
            let suffix = if local_npm_candidates.contains(s) {
                " [local npm]"
            } else {
                ""
            };
            println!("  + {s}{suffix}");
        }
        for w in &warnings {
            eprintln!("  ! {w}");
        }
        for (cid, err) in &summary.errors {
            eprintln!("  ! [{cid}] {err}");
        }
        return Ok(());
    }

    if !confirm_action(
        &format!(
            "Import MCP servers from {} client config(s) and migrate detected secrets into vault?",
            targets.len()
        ),
        args.yes,
    )? {
        println!("Cancelled.");
        return Ok(());
    }

    let list_resp = try_send_ipc(paths, &IpcRequest::ListSecrets).await?;
    let (summary, installed_local_servers, warnings) = match list_resp {
        Some(IpcResponse::Ok { data }) => {
            let list: SecretsListResponse = serde_json::from_value(data)?;
            if !list.vault_unlocked {
                bail!(
                    "vault_locked: vault is locked; run `vaulty unlock` before importing secrets"
                );
            }
            let staging = StagingSecretStore::with_existing_infra_keys(list.infra_keys);
            let summary = import_from_clients(&targets, &mut cfg, &staging)?;
            let (installed_local, warnings) = if args.npx {
                (Vec::new(), Vec::new())
            } else {
                install_imported_npx_servers(paths, &mut cfg, &summary.imported_servers).await
            };
            let pending = staging.take_pending();
            let mut pushed_keys = Vec::with_capacity(pending.len());
            for (key, secret) in pending {
                match send_ipc(
                    paths,
                    &IpcRequest::SetSecret {
                        namespace: "infra".to_string(),
                        key: key.clone(),
                        value: RedactedString::new(secret.as_str()),
                    },
                )
                .await
                {
                    Ok(IpcResponse::Ok { .. }) => pushed_keys.push(key),
                    Ok(IpcResponse::Error { code, message }) => {
                        for name in &installed_local {
                            let _ = remove_local_npm_mcp(paths, name);
                        }
                        rollback_daemon_infra_secrets(paths, pushed_keys).await;
                        bail!("{code}: {message}");
                    }
                    Err(err) => {
                        for name in &installed_local {
                            let _ = remove_local_npm_mcp(paths, name);
                        }
                        rollback_daemon_infra_secrets(paths, pushed_keys).await;
                        return Err(err);
                    }
                }
            }
            if !summary.imported_servers.is_empty() {
                if let Err(err) = save_config_validated(paths, &cfg) {
                    for name in &installed_local {
                        let _ = remove_local_npm_mcp(paths, name);
                    }
                    rollback_daemon_infra_secrets(paths, pushed_keys).await;
                    return Err(err);
                }
                notify_reload_if_running(paths).await;
            }
            (summary, installed_local, warnings)
        }
        Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
        None => {
            let store = ensure_unlocked_vault_for_write(paths, false)?;
            let summary = import_from_clients(&targets, &mut cfg, store.as_ref())?;
            store.lock();
            let (installed_local, warnings) = if args.npx {
                (Vec::new(), Vec::new())
            } else {
                install_imported_npx_servers(paths, &mut cfg, &summary.imported_servers).await
            };
            if !summary.imported_servers.is_empty() {
                if let Err(err) = save_config_validated(paths, &cfg) {
                    for name in &installed_local {
                        let _ = remove_local_npm_mcp(paths, name);
                    }
                    return Err(err);
                }
                notify_reload_if_running(paths).await;
            }
            (summary, installed_local, warnings)
        }
    };

    if json_output {
        return print_json(&ImportJsonOutput {
            dry_run: false,
            imported_servers: summary.imported_servers,
            skipped_duplicates: summary.skipped_duplicates,
            migrated_secret_keys: summary.migrated_secret_keys,
            local_npm_candidates: Vec::new(),
            installed_local_servers,
            warnings,
            errors: summary.errors,
        });
    }

    println!(
        "Imported {} server(s) ({} installed locally), skipped {} duplicate(s), migrated {} secret key(s).",
        summary.imported_servers.len(),
        installed_local_servers.len(),
        summary.skipped_duplicates.len(),
        summary.migrated_secret_keys.len()
    );
    for w in &warnings {
        eprintln!("  ! {w}");
    }
    for (cid, err) in &summary.errors {
        eprintln!("  ! [{cid}] {err}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Managed local npm packages: migrate, update
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct NpmMigrateCandidate {
    pub name: String,
    pub package: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explicit_bin: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct NpmMigrateResult {
    pub name: String,
    pub package: String,
    pub installed_version: String,
}

#[derive(Debug, Serialize)]
pub struct NpmMigrateReport {
    pub dry_run: bool,
    pub candidates: Vec<NpmMigrateCandidate>,
    pub migrated: Vec<NpmMigrateResult>,
    pub skipped: Vec<String>,
    pub failures: Vec<(String, String)>,
}

#[derive(Debug, Serialize)]
pub struct NpmUpdateResult {
    pub name: String,
    pub package: String,
    pub old_version: String,
    pub new_version: String,
    pub updated: bool,
}

#[derive(Debug, Serialize)]
pub struct NpmUpdateReport {
    pub results: Vec<NpmUpdateResult>,
    pub failures: Vec<(String, String)>,
}

async fn handle_npm(
    paths: &VaultyPaths,
    action: NpmCommands,
    json_output: bool,
) -> anyhow::Result<()> {
    match action {
        NpmCommands::Migrate { name, dry_run } => {
            handle_npm_migrate(paths, name.as_deref(), dry_run, json_output).await
        }
        NpmCommands::Update { name } => {
            handle_npm_update(paths, name.as_deref(), json_output).await
        }
    }
}

async fn handle_npm_migrate(
    paths: &VaultyPaths,
    target: Option<&str>,
    dry_run: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    let mut cfg = load_or_default_config(paths)?;
    let names: Vec<String> = match target {
        Some(name) => {
            let Some(srv) = cfg.servers.get(name) else {
                bail!("unknown server '{name}'");
            };
            if srv.managed_npm.is_some() {
                if json_output {
                    return print_json(&NpmMigrateReport {
                        dry_run,
                        candidates: Vec::new(),
                        migrated: Vec::new(),
                        skipped: vec![name.to_string()],
                        failures: Vec::new(),
                    });
                }
                println!("Server '{name}' is already installed locally.");
                return Ok(());
            }
            if srv.transport != TransportKind::Stdio
                || !srv
                    .command
                    .as_deref()
                    .is_some_and(crate::npm_installer::is_npx_command)
            {
                bail!("server '{name}' is not an npx stdio server");
            }
            vec![name.to_string()]
        }
        None => cfg
            .servers
            .iter()
            .filter(|(_, srv)| {
                srv.transport == TransportKind::Stdio
                    && srv.managed_npm.is_none()
                    && srv
                        .command
                        .as_deref()
                        .is_some_and(crate::npm_installer::is_npx_command)
            })
            .map(|(n, _)| n.clone())
            .collect(),
    };

    let mut report = NpmMigrateReport {
        dry_run,
        candidates: Vec::new(),
        migrated: Vec::new(),
        skipped: Vec::new(),
        failures: Vec::new(),
    };

    let mut eligible: Vec<(String, ParsedNpxSpec)> = Vec::new();
    for name in names {
        let Some(srv) = cfg.servers.get(&name) else {
            continue;
        };
        let cmd = srv.command.as_deref().unwrap_or("");
        match parse_npx_invocation(cmd, &srv.args) {
            NpxDetection::NotNpx => report.skipped.push(name),
            NpxDetection::Unsupported(reason) => report.failures.push((name, reason)),
            NpxDetection::Supported(spec) => {
                report.candidates.push(NpmMigrateCandidate {
                    name: name.clone(),
                    package: spec.package_spec.clone(),
                    explicit_bin: spec.explicit_bin.clone(),
                });
                eligible.push((name, spec));
            }
        }
    }

    if !dry_run {
        let runner = SystemNpmRunner;
        for (name, spec) in eligible {
            match install_local_npm_mcp(paths, &name, &spec, &runner).await {
                Ok(installed) => {
                    let version = installed.managed_npm.installed_version.clone();
                    let package = installed.managed_npm.package_name.clone();
                    if let Some(srv) = cfg.servers.get_mut(&name) {
                        apply_installed_npm(srv, installed);
                    }
                    report.migrated.push(NpmMigrateResult {
                        name,
                        package,
                        installed_version: version,
                    });
                }
                Err(err) => {
                    report.failures.push((name, err.to_string()));
                }
            }
        }

        if !report.migrated.is_empty() {
            save_config_validated(paths, &cfg)?;
            notify_reload_if_running(paths).await;
        }
    }

    if json_output {
        print_json(&report)?;
    } else if dry_run {
        if report.candidates.is_empty() && report.failures.is_empty() {
            println!("No npx servers eligible for migration.");
        } else {
            println!(
                "Dry run: {} npx server(s) eligible for local migration:",
                report.candidates.len()
            );
            for c in &report.candidates {
                println!("  + {} ({})", c.name, c.package);
            }
            for (n, err) in &report.failures {
                eprintln!("  ! {n}: {err}");
            }
        }
    } else {
        println!(
            "Migrated {} server(s), {} failed.",
            report.migrated.len(),
            report.failures.len()
        );
        for m in &report.migrated {
            println!("  + {} ({}@{})", m.name, m.package, m.installed_version);
        }
        for (n, err) in &report.failures {
            eprintln!("  ! {n}: {err}");
        }
    }

    if !report.failures.is_empty() && !dry_run {
        bail!("{} server migration(s) failed", report.failures.len());
    }
    Ok(())
}

async fn handle_npm_update(
    paths: &VaultyPaths,
    target: Option<&str>,
    json_output: bool,
) -> anyhow::Result<()> {
    let mut cfg = load_or_default_config(paths)?;
    let targets: Vec<(String, ManagedNpmConfig)> = match target {
        Some(name) => {
            let Some(srv) = cfg.servers.get(name) else {
                bail!("unknown server '{name}'");
            };
            let Some(ref npm) = srv.managed_npm else {
                bail!("server '{name}' is not a managed local npm server");
            };
            vec![(name.to_string(), npm.clone())]
        }
        None => cfg
            .servers
            .iter()
            .filter_map(|(n, srv)| srv.managed_npm.clone().map(|npm| (n.clone(), npm)))
            .collect(),
    };

    let mut report = NpmUpdateReport {
        results: Vec::new(),
        failures: Vec::new(),
    };

    if targets.is_empty() {
        if json_output {
            return print_json(&report);
        }
        println!("No managed local npm servers configured.");
        return Ok(());
    }

    let runner = SystemNpmRunner;
    let mut any_changed = false;
    for (name, old_npm) in targets {
        let spec = ParsedNpxSpec {
            package_spec: old_npm.package.clone(),
            explicit_bin: old_npm.explicit_bin.clone(),
            server_args: old_npm.server_args.clone(),
        };
        match install_local_npm_mcp(paths, &name, &spec, &runner).await {
            Ok(installed) => {
                let new_version = installed.managed_npm.installed_version.clone();
                let package = installed.managed_npm.package_name.clone();
                let updated = new_version != old_npm.installed_version
                    || installed.managed_npm.bin_path != old_npm.bin_path;
                if let Some(srv) = cfg.servers.get_mut(&name) {
                    apply_installed_npm(srv, installed);
                }
                any_changed = true;
                report.results.push(NpmUpdateResult {
                    name,
                    package,
                    old_version: old_npm.installed_version,
                    new_version,
                    updated,
                });
            }
            Err(err) => {
                report.failures.push((name, err.to_string()));
            }
        }
    }

    if any_changed {
        save_config_validated(paths, &cfg)?;
        notify_reload_if_running(paths).await;
    }

    if json_output {
        print_json(&report)?;
    } else {
        for r in &report.results {
            if r.updated {
                println!(
                    "  ~ {} ({}): {} -> {}",
                    r.name, r.package, r.old_version, r.new_version
                );
            } else {
                println!(
                    "  = {} ({}): up to date ({})",
                    r.name, r.package, r.new_version
                );
            }
        }
        for (n, err) in &report.failures {
            eprintln!("  ! {n}: {err}");
        }
    }

    if !report.failures.is_empty() {
        bail!("{} package update(s) failed", report.failures.len());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Hub / Discover ("Top Trends") — CLI & shared 1-click installer
// ---------------------------------------------------------------------------

/// Options for installing a [`HubEntry`] via CLI or TUI.
#[derive(Default)]
pub(crate) struct HubInstallOptions {
    pub name: Option<String>,
    pub profile: Option<String>,
    pub npx: bool,
    pub disabled: bool,
    pub env_values: BTreeMap<String, String>,
    pub secret_env_values: BTreeMap<String, Zeroizing<String>>,
    pub header_values: BTreeMap<String, String>,
    pub secret_header_values: BTreeMap<String, Zeroizing<String>>,
}

#[derive(Debug, Serialize)]
struct HubListOutputItem<'a> {
    #[serde(flatten)]
    entry: &'a HubEntry,
    installed: bool,
}

async fn handle_hub(
    paths: &VaultyPaths,
    action: HubCommands,
    json_output: bool,
) -> anyhow::Result<()> {
    let cfg = load_or_default_config(paths)?;
    match action {
        HubCommands::List {
            category,
            featured,
            source,
        } => {
            let cat_filter = match category {
                Some(ref raw) => Some(
                    HubCategory::parse(raw)
                        .ok_or_else(|| anyhow::anyhow!("unknown category '{raw}'"))?,
                ),
                None => None,
            };
            let entries = load_local_catalog(paths);
            let filtered: Vec<&HubEntry> = filter_catalog(&entries, "", cat_filter, featured)
                .into_iter()
                .filter(|e| match source {
                    HubSourceArg::All => true,
                    HubSourceArg::Curated => {
                        matches!(e.source, HubSource::Curated | HubSource::Both)
                    }
                    HubSourceArg::Registry => {
                        matches!(e.source, HubSource::Registry | HubSource::Both)
                    }
                })
                .collect();

            if json_output {
                let out: Vec<HubListOutputItem<'_>> = filtered
                    .into_iter()
                    .map(|entry| HubListOutputItem {
                        installed: cfg.servers.contains_key(&entry.id),
                        entry,
                    })
                    .collect();
                return print_json(&out);
            }

            if filtered.is_empty() {
                println!("No Hub entries match your filters.");
                return Ok(());
            }
            for e in filtered {
                let star = if e.featured { "★" } else { " " };
                let inst = if cfg.servers.contains_key(&e.id) {
                    " [installed]"
                } else {
                    ""
                };
                let secrets_tag = if e.has_required_inputs() {
                    " [keys]"
                } else {
                    ""
                };
                println!(
                    "{star} {:<20} {:<12} {:<4}{inst}{secrets_tag}  {}",
                    e.id,
                    e.category.label(),
                    e.install.mode_label(),
                    e.name
                );
            }
            Ok(())
        }
        HubCommands::Search { query, live } => {
            let mut entries = load_local_catalog(paths);
            if live {
                match fetch_registry_entries(Some(&query)).await {
                    Ok(remote) => {
                        entries = merge_catalogs(entries, remote);
                    }
                    Err(err) => {
                        if !json_output {
                            eprintln!("Warning: live registry search failed ({err}); showing local catalog.");
                        }
                    }
                }
            }
            let filtered = filter_catalog(&entries, &query, None, false);
            if json_output {
                let out: Vec<HubListOutputItem<'_>> = filtered
                    .into_iter()
                    .map(|entry| HubListOutputItem {
                        installed: cfg.servers.contains_key(&entry.id),
                        entry,
                    })
                    .collect();
                return print_json(&out);
            }
            if filtered.is_empty() {
                println!("No Hub entries found for '{query}'.");
                return Ok(());
            }
            for e in filtered {
                let inst = if cfg.servers.contains_key(&e.id) {
                    " [installed]"
                } else {
                    ""
                };
                println!(
                    "  {:<20} {:<12} {:<4}{inst}  {} — {}",
                    e.id,
                    e.category.label(),
                    e.install.mode_label(),
                    e.name,
                    e.description
                );
            }
            Ok(())
        }
        HubCommands::Show { id } => {
            let entries = load_local_catalog(paths);
            let Some(entry) = entries.iter().find(|e| e.id == id) else {
                bail!("unknown hub entry '{id}' (run `vaulty hub list` or `vaulty hub refresh`)");
            };
            if json_output {
                return print_json(entry);
            }
            println!("{} ({})", entry.name, entry.id);
            println!(
                "Category: {} | Source: {} | Mode: {}",
                entry.category.label(),
                entry.source.label(),
                entry.install.mode_label()
            );
            if let Some(ref ver) = entry.version {
                println!("Version:  {ver}");
            }
            if !entry.publisher.is_empty() {
                println!("Author:   {}", entry.publisher);
            }
            println!("Desc:     {}", entry.description);
            if let Some(ref hp) = entry.homepage {
                println!("Homepage: {hp}");
            }
            if !entry.env_vars.is_empty() {
                println!("Env vars:");
                for v in &entry.env_vars {
                    let req = if v.required { "required" } else { "optional" };
                    let sec = if v.is_secret { ", secret" } else { "" };
                    println!("  - {} ({req}{sec}): {}", v.name, v.description);
                }
            }
            if !entry.headers.is_empty() {
                println!("Headers:");
                for h in &entry.headers {
                    let req = if h.required { "required" } else { "optional" };
                    let sec = if h.is_secret { ", secret" } else { "" };
                    println!("  - {} ({req}{sec}): {}", h.name, h.description);
                }
            }
            Ok(())
        }
        HubCommands::Refresh => {
            let cache = refresh_hub_cache(paths).await?;
            let merged = merge_catalogs(load_curated_catalog(), cache.entries.clone());
            if json_output {
                return print_json(&serde_json::json!({
                    "fetched_at_unix": cache.fetched_at_unix,
                    "registry_entries": cache.entries.len(),
                    "total_merged": merged.len(),
                }));
            }
            println!(
                "Refreshed Hub cache: {} registry entries ({} total with curated Top Trends).",
                cache.entries.len(),
                merged.len()
            );
            Ok(())
        }
        HubCommands::Install(args) => handle_hub_install_cli(paths, args).await,
    }
}

async fn handle_hub_install_cli(paths: &VaultyPaths, args: HubInstallArgs) -> anyhow::Result<()> {
    let entries = load_local_catalog(paths);
    let Some(entry) = entries.into_iter().find(|e| e.id == args.id) else {
        bail!(
            "unknown hub entry '{}' (run `vaulty hub list` or `vaulty hub refresh`)",
            args.id
        );
    };

    let mut env_values = BTreeMap::new();
    for raw in &args.env {
        let (k, v) = parse_kv_pair(raw, "env")?;
        if entry
            .env_vars
            .iter()
            .any(|spec| spec.name == k && spec.is_secret)
            || (vaulty_clients::is_sensitive_key(&k) && !v.starts_with("secret://infra/"))
        {
            bail!(
                "refusing secret env var '{k}' as a CLI argument; omit --env {k}=... to enter it via masked prompt"
            );
        }
        env_values.insert(k, v);
    }
    let mut header_values = BTreeMap::new();
    for raw in &args.header {
        let (k, v) = parse_kv_pair(raw, "header")?;
        if entry
            .headers
            .iter()
            .any(|spec| spec.name == k && spec.is_secret)
            || (vaulty_clients::is_sensitive_key(&k) && !v.starts_with("secret://infra/"))
        {
            bail!(
                "refusing secret header '{k}' as a CLI argument; omit --header {k}=... to enter it via masked prompt"
            );
        }
        header_values.insert(k, v);
    }

    let mut secret_env_values = BTreeMap::new();
    for var in &entry.env_vars {
        if var.is_secret {
            if var.required || io::stdin().is_terminal() {
                if !io::stdin().is_terminal() && var.required {
                    bail!(
                        "missing required secret '{}' for '{}' (run in a TTY or install via the TUI)",
                        var.name,
                        entry.id
                    );
                }
                let label = if var.required {
                    format!("Secret {} ({}): ", var.name, var.description)
                } else {
                    format!("Optional secret {} (Enter to skip): ", var.name)
                };
                let raw = Zeroizing::new(
                    rpassword::prompt_password(&label)
                        .with_context(|| format!("failed to read '{}'", var.name))?,
                );
                if !raw.is_empty() {
                    secret_env_values.insert(var.name.clone(), raw);
                } else if var.required {
                    bail!("required secret '{}' cannot be empty", var.name);
                }
            }
        } else if !env_values.contains_key(&var.name) {
            if let Some(ref def) = var.default_value {
                env_values.insert(var.name.clone(), def.clone());
            } else if var.required && io::stdin().is_terminal() {
                print!("Value for {} ({}): ", var.name, var.description);
                io::stdout().flush()?;
                let mut line = String::new();
                io::stdin().read_line(&mut line)?;
                let trimmed = line.trim().to_string();
                if trimmed.is_empty() {
                    bail!("required env var '{}' cannot be empty", var.name);
                }
                env_values.insert(var.name.clone(), trimmed);
            }
        }
    }

    let mut secret_header_values = BTreeMap::new();
    for hdr in &entry.headers {
        if hdr.is_secret && (hdr.required || io::stdin().is_terminal()) {
            if !io::stdin().is_terminal() && hdr.required {
                bail!(
                    "missing required secret header '{}' for '{}'",
                    hdr.name,
                    entry.id
                );
            }
            let label = if hdr.required {
                format!("Secret header {}: ", hdr.name)
            } else {
                format!("Optional secret header {} (Enter to skip): ", hdr.name)
            };
            let raw = Zeroizing::new(
                rpassword::prompt_password(&label)
                    .with_context(|| format!("failed to read header '{}'", hdr.name))?,
            );
            if !raw.is_empty() {
                secret_header_values.insert(hdr.name.clone(), raw);
            } else if hdr.required {
                bail!("required header '{}' cannot be empty", hdr.name);
            }
        }
    }

    let msg = install_hub_entry_silent(
        paths,
        &entry,
        HubInstallOptions {
            name: args.name,
            profile: args.profile,
            npx: args.npx,
            disabled: args.disabled,
            env_values,
            secret_env_values,
            header_values,
            secret_header_values,
        },
        true,
    )
    .await?;
    println!("{msg}");
    Ok(())
}

/// Installs and configures a [`HubEntry`] silently (safe for TUI mode).
///
/// Secrets are ALWAYS stored encrypted in the `infra` namespace and referenced as
/// `secret://infra/<key>` in `config.toml`. Rolls back secrets and local npm dirs on failure.
fn find_installed_skill_dir(skill: Option<&str>, entry_id: &str) -> Option<std::path::PathBuf> {
    let mut names: Vec<String> = Vec::new();
    if let Some(s) = skill.map(str::trim).filter(|s| !s.is_empty()) {
        names.push(s.to_string());
    }
    let trimmed_id = entry_id.strip_prefix("skill-").unwrap_or(entry_id);
    if !names.iter().any(|n| n == trimmed_id) {
        names.push(trimmed_id.to_string());
    }
    if !names.iter().any(|n| n == entry_id) {
        names.push(entry_id.to_string());
    }

    names.retain(|n| vaulty_core::config::is_valid_asset_id(n));
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
    {
        roots.push(home.join(".agents/skills"));
        roots.push(home.join(".claude/skills"));
        roots.push(home.join(".cursor/skills"));
        roots.push(home.join(".gemini/config/skills"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.join(".agents/skills"));
        roots.push(cwd.join(".claude/skills"));
        roots.push(cwd.join(".cursor/skills"));
        roots.push(cwd.join(".gemini/config/skills"));
    }

    for root in roots {
        for name in &names {
            let candidate = root.join(name);
            if candidate.join("SKILL.md").is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub(crate) async fn install_hub_entry_silent(
    paths: &VaultyPaths,
    entry: &HubEntry,
    opts: HubInstallOptions,
    allow_offline_vault: bool,
) -> anyhow::Result<String> {
    if let HubInstallSpec::Skill {
        ref repo,
        ref skill,
    } = entry.install
    {
        if !crate::hub_catalog::is_safe_skill_repo(repo) {
            bail!("refusing to install skill: invalid repository '{repo}' (expected owner/repo)");
        }
        if let Some(s) = skill.as_deref().filter(|s| !s.trim().is_empty()) {
            if !vaulty_core::config::is_valid_asset_id(s) {
                bail!("refusing to install skill: invalid skill name '{s}'");
            }
        }
        let enriched_path =
            vaulty_mcp::transport::build_enriched_path(std::env::var("PATH").ok().as_deref());
        let npx_bin = crate::doctor::resolve_executable("npx", &enriched_path)
            .unwrap_or_else(|| std::path::PathBuf::from("npx"));
        let skills_pkg =
            std::env::var("VAULTY_SKILLS_PACKAGE").unwrap_or_else(|_| "skills".to_string());
        if !crate::hub_catalog::is_safe_package_identifier(&skills_pkg) {
            bail!("invalid VAULTY_SKILLS_PACKAGE value");
        }
        let mut cmd = tokio::process::Command::new(npx_bin);
        cmd.arg("-y")
            .arg(&skills_pkg)
            .arg("add")
            .arg("--")
            .arg(repo);
        if let Some(s) = skill.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.arg("--skill").arg(s);
        }
        cmd.arg("-y")
            .env("PATH", &enriched_path)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let output = tokio::time::timeout(std::time::Duration::from_secs(300), cmd.output())
            .await
            .map_err(|_| anyhow::anyhow!("`npx skills add` timed out after 300s"))?
            .context("failed to run `npx skills add` (is Node.js/npx installed?)")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "skill install failed for '{}' ({}): {}",
                entry.name,
                repo,
                stderr.trim()
            );
        }

        let target = skill
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| format!("{repo} ({s})"))
            .unwrap_or_else(|| repo.clone());

        // Automatically import the installed skill directory into Vaulty Assets when found.
        let skill_dir = find_installed_skill_dir(skill.as_deref(), &entry.id);
        if let Some(dir) = skill_dir {
            let asset_id = crate::hub_catalog::sanitize_server_id(
                skill
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&entry.id),
            );
            let req = IpcRequest::AddAsset {
                id: asset_id.clone(),
                source_path: dir.to_string_lossy().into_owned(),
                kind: Some(vaulty_core::config::AssetKind::Skill),
                scope: vaulty_core::config::AssetScope::Global,
                clients: Vec::new(),
                targets: Vec::new(),
                projects: Vec::new(),
                description: entry.description.clone(),
                tags: entry.tags.clone(),
                sensitive: false,
                allow_secrets: false,
                overwrite: false,
            };
            let import_res: anyhow::Result<()> = match try_send_ipc(paths, &req).await {
                Ok(Some(IpcResponse::Ok { .. })) => Ok(()),
                Ok(Some(IpcResponse::Error { code, message })) => {
                    Err(anyhow::anyhow!("{code}: {message}"))
                }
                Ok(None) if allow_offline_vault => {
                    let store = ensure_unlocked_vault_for_write(paths, false)?;
                    let mut cfg = load_or_default_config(paths)?;
                    crate::asset_commands::exec_add_asset(
                        paths,
                        &mut cfg,
                        store.as_ref(),
                        &asset_id,
                        &dir,
                        Some(vaulty_core::config::AssetKind::Skill),
                        vaulty_core::config::AssetScope::Global,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        entry.description.clone(),
                        entry.tags.clone(),
                        false,
                        false,
                        false,
                    )
                    .map(|_| ())
                }
                Ok(None) => Err(anyhow::anyhow!(
                    "daemon offline; unlock vault or run `vaulty asset import`"
                )),
                Err(e) => Err(e),
            };
            return match import_res {
                Ok(()) => Ok(format!(
                    "Installed skill '{}' from {target} and imported into Assets as '{asset_id}'.",
                    entry.name
                )),
                Err(err) => Ok(format!(
                    "Installed skill '{}' from {target} (Assets import skipped: {err}).",
                    entry.name
                )),
            };
        }

        return Ok(format!(
            "Installed skill '{}' from {target} (no SKILL.md dir found to auto-import into Assets).",
            entry.name
        ));
    }

    let mut cfg = load_or_default_config(paths)?;
    let server_name = opts
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&entry.id)
        .to_string();

    if cfg.servers.contains_key(&server_name) {
        bail!("server '{server_name}' already exists (choose a different alias with --name)");
    }

    let target_profile = opts.profile.as_deref().unwrap_or("default");
    if !cfg.profiles.contains_key(target_profile) {
        bail!("unknown profile '{target_profile}' (create it first)");
    }

    // Validate mandatory env vars & headers before touching vault or disk.
    for v in &entry.env_vars {
        if v.required {
            let present = if v.is_secret {
                opts.secret_env_values
                    .get(&v.name)
                    .is_some_and(|s| !s.is_empty())
            } else {
                opts.env_values
                    .get(&v.name)
                    .is_some_and(|s| !s.trim().is_empty())
                    || v.default_value.as_deref().is_some_and(|s| !s.is_empty())
            };
            if !present {
                bail!("missing required variable '{}'", v.name);
            }
        }
    }
    for h in &entry.headers {
        if h.required {
            let present = if h.is_secret {
                opts.secret_header_values
                    .get(&h.name)
                    .is_some_and(|s| !s.is_empty())
            } else {
                opts.header_values
                    .get(&h.name)
                    .is_some_and(|s| !s.trim().is_empty())
            };
            if !present {
                bail!("missing required header '{}'", h.name);
            }
        }
    }

    // Collect infra secrets to store securely.
    let mut pending_secrets: Vec<(String, Zeroizing<String>)> = Vec::new();
    let mut srv_cfg = entry.install.to_server_config(!opts.disabled);

    for (k, v) in opts.env_values {
        if !v.trim().is_empty() {
            srv_cfg.env.insert(k, v);
        }
    }
    for v in &entry.env_vars {
        if !v.is_secret && !srv_cfg.env.contains_key(&v.name) {
            if let Some(ref def) = v.default_value {
                srv_cfg.env.insert(v.name.clone(), def.clone());
            }
        }
    }
    for (k, secret) in opts.secret_env_values {
        if secret.is_empty() {
            continue;
        }
        let hint = entry
            .env_vars
            .iter()
            .find(|e| e.name == k)
            .and_then(|e| e.secret_key_hint.as_deref());
        let infra_key = entry.infra_key_for(&k, hint);
        srv_cfg.env.insert(k, format!("secret://infra/{infra_key}"));
        pending_secrets.push((infra_key, secret));
    }
    for (k, v) in opts.header_values {
        if !v.trim().is_empty() {
            srv_cfg.headers.insert(k, v);
        }
    }
    for (k, secret) in opts.secret_header_values {
        if secret.is_empty() {
            continue;
        }
        let hint = entry
            .headers
            .iter()
            .find(|h| h.name == k)
            .and_then(|h| h.secret_key_hint.as_deref());
        let infra_key = entry.infra_key_for(&k, hint);
        let value_ref = if k.eq_ignore_ascii_case("authorization") {
            format!("Bearer secret://infra/{infra_key}")
        } else {
            format!("secret://infra/{infra_key}")
        };
        srv_cfg.headers.insert(k, value_ref);
        pending_secrets.push((infra_key, secret));
    }

    // Store infra secrets via daemon IPC (or offline vault for CLI).
    let mut stored_daemon_keys: Vec<String> = Vec::new();
    let mut offline_store: Option<Arc<FileVaultStore>> = None;
    let mut stored_offline_keys: Vec<String> = Vec::new();
    if !pending_secrets.is_empty() {
        match try_send_ipc(paths, &IpcRequest::ListSecrets).await? {
            Some(IpcResponse::Ok { data }) => {
                let list: SecretsListResponse = serde_json::from_value(data)?;
                if !list.vault_unlocked {
                    bail!("vault_locked: unlock the vault before installing a server with secrets");
                }
                for (key, secret) in pending_secrets {
                    match send_ipc(
                        paths,
                        &IpcRequest::SetSecret {
                            namespace: "infra".to_string(),
                            key: key.clone(),
                            value: RedactedString::new(secret.as_str()),
                        },
                    )
                    .await
                    {
                        Ok(IpcResponse::Ok { .. }) => stored_daemon_keys.push(key),
                        Ok(IpcResponse::Error { code, message }) => {
                            rollback_daemon_infra_secrets(paths, stored_daemon_keys).await;
                            bail!("{code}: {message}");
                        }
                        Err(err) => {
                            rollback_daemon_infra_secrets(paths, stored_daemon_keys).await;
                            return Err(err);
                        }
                    }
                }
            }
            Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
            None => {
                if !allow_offline_vault {
                    bail!("daemon is offline; start Vaulty daemon (System tab) to store secrets");
                }
                let store = ensure_unlocked_vault_for_write(paths, false)?;
                for (key, secret) in pending_secrets {
                    store
                        .set(SecretNamespace::Infra, &key, secret)
                        .with_context(|| format!("failed to store infra secret '{key}'"))?;
                    stored_offline_keys.push(key);
                }
                offline_store = Some(store);
            }
        }
    }

    let rollback_secrets = |store: &Option<Arc<FileVaultStore>>, keys: &[String]| {
        if let Some(s) = store {
            for k in keys {
                let _ = s.delete(SecretNamespace::Infra, k);
            }
            s.lock();
        }
    };

    // Install npm package locally unless --npx was requested.
    let mut installed_local: Option<(String, String)> = None;
    if let HubInstallSpec::Npm {
        ref package,
        ref args,
    } = entry.install
    {
        if !opts.npx {
            let spec = ParsedNpxSpec {
                package_spec: package.clone(),
                explicit_bin: None,
                server_args: args.clone(),
            };
            let runner = SystemNpmRunner;
            match install_local_npm_mcp(paths, &server_name, &spec, &runner).await {
                Ok(installed) => {
                    installed_local = Some((
                        installed.managed_npm.package_name.clone(),
                        installed.managed_npm.installed_version.clone(),
                    ));
                    apply_installed_npm(&mut srv_cfg, installed);
                }
                Err(err) => {
                    rollback_secrets(&offline_store, &stored_offline_keys);
                    rollback_daemon_infra_secrets(paths, stored_daemon_keys).await;
                    return Err(err).context(
                        "failed to install MCP package locally (retry with --npx to skip local install)",
                    );
                }
            }
        }
    }

    cfg.servers.insert(server_name.clone(), srv_cfg);
    if let Some(profile) = cfg.profiles.get_mut(target_profile) {
        if !profile.servers.contains(&server_name) {
            profile.servers.push(server_name.clone());
        }
    }

    if let Err(err) = save_config_validated(paths, &cfg) {
        if installed_local.is_some() {
            let _ = remove_local_npm_mcp(paths, &server_name);
        }
        rollback_secrets(&offline_store, &stored_offline_keys);
        rollback_daemon_infra_secrets(paths, stored_daemon_keys).await;
        return Err(err);
    }

    if let Some(s) = offline_store {
        s.lock();
    }
    let _ = notify_reload_silent(paths).await;

    if let Some((pkg, ver)) = installed_local {
        Ok(format!(
            "Installed '{server_name}' from Hub ({pkg}@{ver}, profile '{target_profile}')."
        ))
    } else {
        Ok(format!(
            "Installed '{server_name}' from Hub (profile '{target_profile}')."
        ))
    }
}

// ---------------------------------------------------------------------------
// Secrets: set, ls, rm, lock, unlock
// ---------------------------------------------------------------------------

async fn handle_secret_set(paths: &VaultyPaths, args: SecretSetArgs) -> anyhow::Result<()> {
    validate_secret_key(&args.key)?;

    for rule in &args.allowed_tools {
        if !is_valid_canonical_rule(rule) {
            bail!(
                "invalid --allow-tool rule '{rule}': expected canonical '<server>:<tool>' format"
            );
        }
    }

    let ns: SecretNamespace = args.kind.into();
    let value = read_secret_value(
        &format!("Secret value for {} ({}): ", args.key, ns.as_str()),
        args.value_stdin,
        true,
    )?;
    handle_secret_set_with_value(paths, args, value).await
}

async fn handle_secret_set_with_value(
    paths: &VaultyPaths,
    args: SecretSetArgs,
    value: Zeroizing<String>,
) -> anyhow::Result<()> {
    validate_secret_key(&args.key)?;

    for rule in &args.allowed_tools {
        if !is_valid_canonical_rule(rule) {
            bail!(
                "invalid --allow-tool rule '{rule}': expected canonical '<server>:<tool>' format"
            );
        }
    }

    if value.is_empty() {
        bail!("secret value must not be empty");
    }

    let ns: SecretNamespace = args.kind.into();
    let ipc_req = IpcRequest::SetSecret {
        namespace: ns.as_str().to_string(),
        key: args.key.clone(),
        value: RedactedString::new(value.as_str()),
    };
    let stored_via_ipc = match try_send_ipc(paths, &ipc_req).await? {
        Some(IpcResponse::Ok { .. }) => true,
        Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
        None => {
            // For passphrase vaults, avoid reading passphrase from the same piped stdin already used for the secret.
            let store = ensure_unlocked_vault_for_write(paths, false)?;
            store
                .set(ns, &args.key, value)
                .context("failed to store secret in vault")?;
            store.lock();
            false
        }
    };

    if ns == SecretNamespace::User {
        let mut cfg = load_or_default_config(paths)?;
        let policy = cfg
            .user_secrets
            .entry(args.key.clone())
            .or_insert_with(UserSecretPolicy::default);
        if let Some(label) = args.label {
            policy.description = label;
        }
        if !args.tags.is_empty() {
            policy.tags = args.tags;
        }
        if !args.allowed_tools.is_empty() {
            policy.allowed_tools = args.allowed_tools;
        }
        if let Some(approval) = args.approval {
            policy.approval = approval.into();
        }
        if let Some(block_images) = args.block_images {
            policy.block_images = block_images;
        }
        save_config_validated(paths, &cfg)?;
        if stored_via_ipc {
            notify_reload_if_running(paths).await;
        }
    }

    println!("Stored {} secret '{}'.", ns.as_str(), args.key);
    Ok(())
}

#[derive(Debug, Serialize)]
struct FilteredSecretsOutput {
    vault_unlocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    infra_keys: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_secrets: Option<Vec<UserSecretMetadata>>,
}

async fn handle_secret_ls(
    paths: &VaultyPaths,
    kind: Option<SecretKindArg>,
    json_output: bool,
) -> anyhow::Result<()> {
    let resp = match tokio::time::timeout(
        IPC_TIMEOUT,
        IpcClient::request(&paths.ipc_endpoint(), &IpcRequest::ListSecrets),
    )
    .await
    {
        Ok(Ok(IpcResponse::Ok { data })) => serde_json::from_value::<SecretsListResponse>(data)?,
        _ => read_local_secrets_metadata(paths)?,
    };

    let filtered = FilteredSecretsOutput {
        vault_unlocked: resp.vault_unlocked,
        infra_keys: match kind {
            None | Some(SecretKindArg::Infra) => Some(resp.infra_keys),
            Some(SecretKindArg::User) => None,
        },
        user_secrets: match kind {
            None | Some(SecretKindArg::User) => Some(resp.user_secrets),
            Some(SecretKindArg::Infra) => None,
        },
    };

    if json_output {
        return print_json(&filtered);
    }

    println!(
        "Vault: {}",
        if filtered.vault_unlocked {
            "unlocked"
        } else {
            "locked"
        }
    );

    if let Some(infra) = &filtered.infra_keys {
        println!("Infra secrets ({}):", infra.len());
        for key in infra {
            println!("  - {key}");
        }
    }
    if let Some(user) = &filtered.user_secrets {
        println!("User secrets ({}):", user.len());
        for item in user {
            let value_state = if item.has_value { "set" } else { "missing" };
            let tools = if item.allowed_tools.is_empty() {
                "none (deny-by-default)".to_string()
            } else {
                item.allowed_tools.join(", ")
            };
            println!(
                "  - {} [value={}, approval={:?}, block_images={}, tools={}] {}",
                item.key, value_state, item.approval, item.block_images, tools, item.description
            );
        }
    }
    Ok(())
}

fn read_local_secrets_metadata(paths: &VaultyPaths) -> anyhow::Result<SecretsListResponse> {
    let cfg = load_or_default_config(paths)?;
    let store = open_vault_store(paths);
    let mut unlocked = false;
    let mut infra_keys = Vec::new();
    let mut user_keys = std::collections::HashSet::new();

    if paths.vault_file().exists()
        && matches!(store.kdf_mode(), Ok(KdfMode::OsKeyringDek))
        && store.unlock_keyring().is_ok()
    {
        unlocked = true;
        infra_keys = store.list_keys(SecretNamespace::Infra).unwrap_or_default();
        user_keys = store
            .list_keys(SecretNamespace::User)
            .unwrap_or_default()
            .into_iter()
            .collect();
        store.lock();
    }

    let user_secrets = cfg
        .user_secrets
        .iter()
        .map(|(key, policy)| UserSecretMetadata {
            key: key.clone(),
            description: policy.description.clone(),
            tags: policy.tags.clone(),
            allowed_tools: policy.allowed_tools.clone(),
            approval: policy.approval,
            block_images: policy.block_images,
            has_value: user_keys.contains(key),
        })
        .collect();

    Ok(SecretsListResponse {
        vault_unlocked: unlocked,
        infra_keys,
        user_secrets,
    })
}

async fn handle_secret_rm(
    paths: &VaultyPaths,
    key: &str,
    kind: Option<SecretKindArg>,
) -> anyhow::Result<()> {
    validate_secret_key(key)?;
    let (removed_user, removed_infra, deleted_via_ipc) = match kind {
        Some(SecretKindArg::User) => {
            match try_send_ipc(
                paths,
                &IpcRequest::DeleteSecret {
                    namespace: "user".to_string(),
                    key: key.to_string(),
                },
            )
            .await?
            {
                Some(IpcResponse::Ok { data }) => {
                    let deleted = data
                        .get("deleted")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    (deleted, false, true)
                }
                Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
                None => {
                    let store = ensure_unlocked_vault_for_write(paths, false)?;
                    let u = store.delete(SecretNamespace::User, key)?;
                    store.lock();
                    (u, false, false)
                }
            }
        }
        Some(SecretKindArg::Infra) => {
            match try_send_ipc(
                paths,
                &IpcRequest::DeleteSecret {
                    namespace: "infra".to_string(),
                    key: key.to_string(),
                },
            )
            .await?
            {
                Some(IpcResponse::Ok { data }) => {
                    let deleted = data
                        .get("deleted")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    (false, deleted, true)
                }
                Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
                None => {
                    let store = ensure_unlocked_vault_for_write(paths, false)?;
                    let i = store.delete(SecretNamespace::Infra, key)?;
                    store.lock();
                    (false, i, false)
                }
            }
        }
        None => {
            match try_send_ipc(
                paths,
                &IpcRequest::DeleteSecret {
                    namespace: "user".to_string(),
                    key: key.to_string(),
                },
            )
            .await?
            {
                Some(IpcResponse::Ok { data }) => {
                    let u = data
                        .get("deleted")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let i = match send_ipc(
                        paths,
                        &IpcRequest::DeleteSecret {
                            namespace: "infra".to_string(),
                            key: key.to_string(),
                        },
                    )
                    .await?
                    {
                        IpcResponse::Ok { data } => data
                            .get("deleted")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false),
                        IpcResponse::Error { code, message } => bail!("{code}: {message}"),
                    };
                    (u, i, true)
                }
                Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
                None => {
                    let store = ensure_unlocked_vault_for_write(paths, false)?;
                    let u = store.delete(SecretNamespace::User, key)?;
                    let i = store.delete(SecretNamespace::Infra, key)?;
                    store.lock();
                    (u, i, false)
                }
            }
        }
    };

    let mut cfg = load_or_default_config(paths)?;
    let removed_policy =
        matches!(kind, None | Some(SecretKindArg::User)) && cfg.user_secrets.remove(key).is_some();
    if removed_policy {
        save_config_validated(paths, &cfg)?;
        if deleted_via_ipc {
            notify_reload_if_running(paths).await;
        }
    }

    if !removed_user && !removed_infra && !removed_policy {
        bail!("secret '{key}' not found");
    }

    println!("Removed secret '{key}'.");
    Ok(())
}

async fn handle_lock(paths: &VaultyPaths) -> anyhow::Result<()> {
    match send_ipc(paths, &IpcRequest::LockVault).await? {
        IpcResponse::Ok { .. } => {
            println!("Vault locked.");
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("{code}: {message}"),
    }
}

async fn handle_unlock(paths: &VaultyPaths) -> anyhow::Result<()> {
    let passphrase = if paths.vault_file().exists() {
        let store = open_vault_store(paths);
        match store.kdf_mode() {
            Ok(KdfMode::Argon2idPassphrase) => {
                let pass = read_secret_value("Vault passphrase: ", false, false)?;
                Some(RedactedString::new(pass.as_str()))
            }
            Ok(KdfMode::OsKeyringDek) => None,
            Err(VaultError::NotInitialized(_)) => {
                bail!(
                    "vault is not initialized at {}",
                    paths.vault_file().display()
                );
            }
            Err(err) => return Err(err).context("failed to inspect vault header"),
        }
    } else {
        None
    };

    match send_ipc(paths, &IpcRequest::UnlockVault { passphrase }).await? {
        IpcResponse::Ok { .. } => {
            println!("Vault unlocked.");
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("{code}: {message}"),
    }
}

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------

pub async fn handle_profile(
    paths: &VaultyPaths,
    action: ProfileCommands,
    json_output: bool,
) -> anyhow::Result<()> {
    match action {
        ProfileCommands::Ls => {
            let cfg = load_or_default_config(paths)?;
            if json_output {
                return print_json(&cfg.profiles);
            }
            for (name, p) in &cfg.profiles {
                println!(
                    "{name}  [expose_user_secrets={}]  servers: [{}]",
                    p.expose_user_secrets,
                    p.servers.join(", ")
                );
            }
            Ok(())
        }
        ProfileCommands::Create {
            name,
            expose_user_secrets,
            servers,
        } => {
            let mut cfg = load_or_default_config(paths)?;
            if cfg.profiles.contains_key(&name) {
                bail!("profile '{name}' already exists");
            }
            cfg.profiles.insert(
                name.clone(),
                ProfileConfig {
                    servers,
                    expose_user_secrets: expose_user_secrets.unwrap_or(true),
                    tools: BTreeMap::new(),
                    assets: Vec::new(),
                },
            );
            save_config_validated(paths, &cfg)?;
            notify_reload_if_running(paths).await;
            println!("Created profile '{name}'.");
            Ok(())
        }
        ProfileCommands::Show { name } => {
            let cfg = load_or_default_config(paths)?;
            let Some(profile) = cfg.profiles.get(&name) else {
                bail!("unknown profile '{name}'");
            };
            if json_output {
                return print_json(profile);
            }
            println!("Profile: {name}");
            println!("  expose_user_secrets: {}", profile.expose_user_secrets);
            println!("  servers: [{}]", profile.servers.join(", "));
            if !profile.tools.is_empty() {
                println!("  tool filters:");
                for (srv, filter) in &profile.tools {
                    println!(
                        "    - {srv}: allow={:?} deny={:?}",
                        filter.allow, filter.deny
                    );
                }
            }
            Ok(())
        }
        ProfileCommands::AddServer { profile, server } => {
            let mut cfg = load_or_default_config(paths)?;
            if !cfg.servers.contains_key(&server) {
                bail!("unknown server '{server}'");
            }
            let Some(p) = cfg.profiles.get_mut(&profile) else {
                bail!("unknown profile '{profile}'");
            };
            if !p.servers.contains(&server) {
                p.servers.push(server.clone());
            }
            save_config_validated(paths, &cfg)?;
            notify_reload_if_running(paths).await;
            println!("Added server '{server}' to profile '{profile}'.");
            Ok(())
        }
        ProfileCommands::RmServer { profile, server } => {
            let mut cfg = load_or_default_config(paths)?;
            let Some(p) = cfg.profiles.get_mut(&profile) else {
                bail!("unknown profile '{profile}'");
            };
            p.servers.retain(|s| s != &server);
            p.tools.remove(&server);
            save_config_validated(paths, &cfg)?;
            notify_reload_if_running(paths).await;
            println!("Removed server '{server}' from profile '{profile}'.");
            Ok(())
        }
        ProfileCommands::SetToolRule {
            profile,
            server,
            allow,
            deny,
        } => {
            let mut cfg = load_or_default_config(paths)?;
            if !cfg.servers.contains_key(&server) {
                bail!("unknown server '{server}'");
            }
            let Some(p) = cfg.profiles.get_mut(&profile) else {
                bail!("unknown profile '{profile}'");
            };
            p.tools.insert(server.clone(), ToolFilter { allow, deny });
            save_config_validated(paths, &cfg)?;
            notify_reload_if_running(paths).await;
            println!("Updated tool rules for '{server}' in profile '{profile}'.");
            Ok(())
        }
        ProfileCommands::SetSecrets { profile, expose } => {
            let mut cfg = load_or_default_config(paths)?;
            let Some(p) = cfg.profiles.get_mut(&profile) else {
                bail!("unknown profile '{profile}'");
            };
            p.expose_user_secrets = expose;
            save_config_validated(paths, &cfg)?;
            notify_reload_if_running(paths).await;
            println!("Set expose_user_secrets={expose} on profile '{profile}'.");
            Ok(())
        }
        ProfileCommands::Rm { name } => {
            if name == "default" {
                bail!("cannot remove the default profile");
            }
            let mut cfg = load_or_default_config(paths)?;
            if cfg.profiles.remove(&name).is_none() {
                bail!("unknown profile '{name}'");
            }
            save_config_validated(paths, &cfg)?;
            notify_reload_if_running(paths).await;
            println!("Removed profile '{name}'.");
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Clients: connect, disconnect, clients
// ---------------------------------------------------------------------------

fn resolve_connector_and_path(
    client_id: &str,
    config_path_override: Option<&Path>,
) -> anyhow::Result<(Box<dyn ClientConnector>, PathBuf)> {
    if let Some(override_path) = config_path_override {
        let connector: Box<dyn ClientConnector> = if client_id == "generic" {
            let format = match override_path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                Some("toml") => ConfigFormat::Toml,
                _ => ConfigFormat::Json,
            };
            generic_connector(override_path.to_path_buf(), format)
        } else {
            let base = find_connector(client_id)
                .with_context(|| format!("unknown client '{client_id}'"))?;
            let path = override_path.to_path_buf();
            match base.kind() {
                ClientKind::Codex => Box::new(TomlConnector::new(
                    ClientKind::Codex,
                    "codex",
                    "Codex",
                    "mcp_servers",
                    ClientTransportKind::Http,
                    move |_, _| Some(path.clone()),
                )),
                ClientKind::VsCode => Box::new(JsonConnector::new(
                    ClientKind::VsCode,
                    "vscode",
                    "VS Code",
                    "servers",
                    ClientTransportKind::Http,
                    move |_, _| Some(path.clone()),
                )),
                other_kind => {
                    let id_static: &'static str = match other_kind {
                        ClientKind::ClaudeDesktop => "claude_desktop",
                        ClientKind::ClaudeCode => "claude_code",
                        ClientKind::Antigravity => "antigravity",
                        ClientKind::GeminiCli => "gemini_cli",
                        ClientKind::Cursor => "cursor",
                        ClientKind::Windsurf => "windsurf",
                        _ => "generic",
                    };
                    let display = match other_kind {
                        ClientKind::ClaudeDesktop => "Claude Desktop",
                        ClientKind::ClaudeCode => "Claude Code",
                        ClientKind::Antigravity => "Antigravity",
                        ClientKind::GeminiCli => "Gemini CLI",
                        ClientKind::Cursor => "Cursor",
                        ClientKind::Windsurf => "Windsurf",
                        _ => "Generic JSON",
                    };
                    Box::new(JsonConnector::new(
                        other_kind,
                        id_static,
                        display,
                        "mcpServers",
                        base.preferred_transport(),
                        move |_, _| Some(path.clone()),
                    ))
                }
            }
        };
        return Ok((connector, override_path.to_path_buf()));
    }

    if client_id == "generic" {
        bail!("--config-path is required when connecting/disconnecting `generic`");
    }

    let connector = find_connector(client_id).with_context(|| {
        let supported: Vec<String> = all_builtin_connectors()
            .into_iter()
            .map(|c| c.id().to_string())
            .collect();
        format!(
            "unknown client '{client_id}'; supported clients: {}, generic",
            supported.join(", ")
        )
    })?;
    let path = connector
        .config_path(Platform::current(), &|k| env::var(k).ok())
        .with_context(|| format!("could not resolve config path for client '{client_id}'"))?;
    Ok((connector, path))
}

pub async fn handle_connect(paths: &VaultyPaths, args: ConnectArgs) -> anyhow::Result<()> {
    let mut cfg = load_or_default_config(paths)?;
    let (connector, target_path) =
        resolve_connector_and_path(&args.client, args.config_path.as_deref())?;

    let (profile_name, exposure_mode, servers_list) = if let Some(srv) = &args.server {
        if !cfg.servers.contains_key(srv) {
            bail!("unknown server '{srv}'");
        }
        (
            "default".to_string(),
            ExposureMode::PerServer,
            vec![srv.clone()],
        )
    } else {
        let p_name = args
            .profile
            .clone()
            .unwrap_or_else(|| "default".to_string());
        let Some(p) = cfg.profiles.get(&p_name) else {
            bail!("unknown profile '{p_name}'");
        };
        (p_name, args.exposure.into(), p.servers.clone())
    };

    let transport = match args.mode {
        Some(ConnectMode::Bridge) => ClientTransportKind::Stdio,
        Some(ConnectMode::Http) => ClientTransportKind::Http,
        None => connector.preferred_transport(),
    };

    let binding = ClientBinding {
        profile: profile_name.clone(),
        mode: exposure_mode,
        transport,
        managed_entries: Vec::new(),
    };

    let existing_raw = if target_path.exists() {
        Some(
            fs::read_to_string(&target_path)
                .with_context(|| format!("failed to read {}", target_path.display()))?,
        )
    } else {
        None
    };

    let vaulty_bin = env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "vaulty".to_string());

    if args.dry_run {
        let preview_token =
            (transport == ClientTransportKind::Http).then_some("REDACTED_PREVIEW_TOKEN");
        let plan = connector.plan_connect(
            existing_raw.as_deref(),
            &target_path,
            &binding,
            cfg.daemon.port,
            preview_token,
            &vaulty_bin,
            &servers_list,
        )?;
        println!("Dry run for {} ({}):", args.client, target_path.display());
        if plan.diff_preview.is_empty() {
            println!("  (no changes)");
        } else {
            print!("{}", plan.diff_preview);
        }
        return Ok(());
    }

    paths
        .ensure_dirs()
        .context("failed to create Vaulty dirs")?;
    let was_connected_http = cfg
        .clients
        .get(&args.client)
        .is_some_and(|b| b.transport == ClientTransportKind::Http);

    let (raw_token, token_hash) = if transport == ClientTransportKind::Http {
        let tok = generate_random_hex(32);
        let hash = sha256_hex(tok.as_str());
        (Some(tok), Some(hash))
    } else {
        (None, None)
    };

    let plan = connector.plan_connect(
        existing_raw.as_deref(),
        &target_path,
        &binding,
        cfg.daemon.port,
        raw_token.as_deref().map(String::as_str),
        &vaulty_bin,
        &servers_list,
    )?;

    enum TokenRegistration {
        None,
        Daemon,
        Offline(StateStore),
    }

    async fn rollback_local_token(
        reg: &TokenRegistration,
        paths: &VaultyPaths,
        client_id: &str,
        hash: &str,
    ) {
        match reg {
            TokenRegistration::Daemon => {
                let _ = send_ipc(
                    paths,
                    &IpcRequest::RevokeLocalTokenHash {
                        client_id: client_id.to_string(),
                        token_hash: hash.to_string(),
                    },
                )
                .await;
            }
            TokenRegistration::Offline(store) => {
                let _ = store.revoke_local_token_hash(client_id, hash);
            }
            TokenRegistration::None => {}
        }
    }

    let token_reg = if let Some(hash) = token_hash.as_deref() {
        match try_send_ipc(
            paths,
            &IpcRequest::RegisterLocalToken {
                client_id: args.client.clone(),
                profile: profile_name.clone(),
                token_hash: hash.to_string(),
            },
        )
        .await?
        {
            Some(IpcResponse::Ok { .. }) => TokenRegistration::Daemon,
            Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
            None => {
                let store = StateStore::new(paths.state_file())
                    .context("failed to open state.json for loopback token registration")?;
                store
                    .register_local_token_hash(&args.client, &profile_name, hash)
                    .context("failed to register loopback bearer token")?;
                TokenRegistration::Offline(store)
            }
        }
    } else {
        TokenRegistration::None
    };

    let backup = match apply_connect_plan(&paths.backups_dir(), &plan) {
        Ok(b) => b,
        Err(err) => {
            if let Some(hash) = token_hash.as_deref() {
                rollback_local_token(&token_reg, paths, &args.client, hash).await;
            }
            return Err(err.into());
        }
    };

    let mut updated_binding = binding;
    updated_binding.managed_entries = plan.managed_entries.clone();
    cfg.clients.insert(args.client.clone(), updated_binding);
    if let Err(err) = save_config_validated(paths, &cfg) {
        if let Some(hash) = token_hash.as_deref() {
            rollback_local_token(&token_reg, paths, &args.client, hash).await;
        }
        return Err(err);
    }

    if was_connected_http {
        if let Some(hash) = token_hash.as_deref() {
            match &token_reg {
                TokenRegistration::Daemon => {
                    match send_ipc(
                        paths,
                        &IpcRequest::PruneLocalTokens {
                            client_id: args.client.clone(),
                            keep_token_hash: hash.to_string(),
                        },
                    )
                    .await
                    {
                        Ok(IpcResponse::Ok { .. }) => {}
                        Ok(IpcResponse::Error { code, message }) => {
                            eprintln!(
                                "Warning: failed to revoke previous loopback token(s) ({code}: {message})."
                            );
                        }
                        Err(err) => {
                            eprintln!(
                                "Warning: failed to revoke previous loopback token(s): {err}."
                            );
                        }
                    }
                }
                TokenRegistration::Offline(store) => {
                    if let Err(err) = store.revoke_local_tokens_except(&args.client, hash) {
                        eprintln!("Warning: failed to revoke previous loopback token(s): {err}.");
                    }
                }
                TokenRegistration::None => {}
            }
        } else {
            // Reconnecting from HTTP to bridge: revoke all prior local tokens for this client.
            match try_send_ipc(
                paths,
                &IpcRequest::RevokeLocalTokens {
                    client_id: args.client.clone(),
                },
            )
            .await
            {
                Ok(Some(IpcResponse::Ok { .. })) => {}
                Ok(Some(IpcResponse::Error { code, message })) => {
                    eprintln!(
                        "Warning: failed to revoke previous loopback token(s) ({code}: {message})."
                    );
                }
                Ok(None) => {
                    if paths.state_file().exists() {
                        match StateStore::new(paths.state_file()) {
                            Ok(store) => {
                                if let Err(err) = store.revoke_local_tokens_for_client(&args.client)
                                {
                                    eprintln!(
                                        "Warning: failed to revoke previous loopback token(s): {err}."
                                    );
                                }
                            }
                            Err(err) => {
                                eprintln!(
                                    "Warning: failed to open state.json to revoke previous loopback token(s): {err}."
                                );
                            }
                        }
                    }
                }
                Err(err) => {
                    eprintln!("Warning: failed to revoke previous loopback token(s): {err}.");
                }
            }
        }
    }

    let safe_diff = match &raw_token {
        Some(tok) if !tok.is_empty() => plan.diff_preview.replace(tok.as_str(), "[REDACTED]"),
        _ => plan.diff_preview.clone(),
    };
    if !safe_diff.is_empty() {
        print!("{safe_diff}");
    }
    if let Some(b) = backup {
        println!("Backup saved to {}", b.display());
    }
    notify_reload_if_running(paths).await;
    println!(
        "Connected '{}' to {} via {:?}.",
        args.client,
        target_path.display(),
        transport
    );
    Ok(())
}

pub async fn handle_disconnect(paths: &VaultyPaths, args: DisconnectArgs) -> anyhow::Result<()> {
    let mut cfg = load_or_default_config(paths)?;
    let (connector, target_path) =
        resolve_connector_and_path(&args.client, args.config_path.as_deref())?;

    let managed_entries = cfg
        .clients
        .get(&args.client)
        .map(|b| b.managed_entries.clone())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| vec!["vaulty".to_string()]);

    if target_path.exists() {
        let existing_raw = fs::read_to_string(&target_path)
            .with_context(|| format!("failed to read {}", target_path.display()))?;
        let plan = connector.plan_disconnect(&existing_raw, &target_path, &managed_entries)?;
        if let Some(backup) = apply_connect_plan(&paths.backups_dir(), &plan)? {
            println!("Backup saved to {}", backup.display());
        }
    }

    let removed_binding = cfg.clients.remove(&args.client).is_some();
    if removed_binding {
        save_config_validated(paths, &cfg)?;
    }

    let revoked_tokens = match try_send_ipc(
        paths,
        &IpcRequest::RevokeLocalTokens {
            client_id: args.client.clone(),
        },
    )
    .await?
    {
        Some(IpcResponse::Ok { data }) => data
            .get("revoked")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0),
        Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
        None => {
            if paths.state_file().exists() {
                let store = StateStore::new(paths.state_file())
                    .context("failed to open state.json to revoke loopback tokens")?;
                store.revoke_local_tokens_for_client(&args.client)?
            } else {
                0
            }
        }
    };

    notify_reload_if_running(paths).await;
    println!(
        "Disconnected '{}' (revoked {} loopback token(s)).",
        args.client, revoked_tokens
    );
    Ok(())
}

#[derive(Debug, Serialize)]
struct ClientStatusEntry {
    id: String,
    display_name: String,
    config_path: String,
    installed: bool,
    connected: bool,
    profile: Option<String>,
    transport: Option<ClientTransportKind>,
}

fn handle_clients(paths: &VaultyPaths, json_output: bool) -> anyhow::Result<()> {
    let cfg = load_or_default_config(paths)?;
    let detected = detect_installed_clients(Platform::current(), &|k| env::var(k).ok());
    let entries: Vec<ClientStatusEntry> = detected
        .into_iter()
        .map(|c| {
            let binding = cfg.clients.get(&c.id);
            ClientStatusEntry {
                id: c.id,
                display_name: c.display_name,
                config_path: c.config_path.to_string_lossy().into_owned(),
                installed: c.exists,
                connected: binding.is_some(),
                profile: binding.map(|b| b.profile.clone()),
                transport: binding.map(|b| b.transport),
            }
        })
        .collect();

    if json_output {
        return print_json(&entries);
    }

    for entry in entries {
        let installed = if entry.installed {
            "detected"
        } else {
            "not found"
        };
        let conn = if entry.connected {
            format!(
                "connected (profile={}, transport={:?})",
                entry.profile.as_deref().unwrap_or("default"),
                entry.transport.unwrap_or(ClientTransportKind::Http)
            )
        } else {
            "disconnected".to_string()
        };
        println!(
            "{:<15} [{installed:<9}]  {conn}  {}",
            entry.id, entry.config_path
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Daemon & Runtime: up, down, status, logs
// ---------------------------------------------------------------------------

async fn handle_up(paths: &VaultyPaths, foreground: bool) -> anyhow::Result<()> {
    if foreground {
        return run_daemon_until_signal(paths.clone()).await;
    }
    ensure_daemon_running(paths).await?;
    println!("Vaulty daemon is running.");
    Ok(())
}

async fn handle_down(paths: &VaultyPaths) -> anyhow::Result<()> {
    let endpoint = paths.ipc_endpoint();
    match tokio::time::timeout(
        IPC_TIMEOUT,
        IpcClient::request(&endpoint, &IpcRequest::Shutdown),
    )
    .await
    {
        Ok(Ok(IpcResponse::Ok { .. })) => {
            println!("Vaulty daemon shutting down.");
            Ok(())
        }
        Ok(Ok(IpcResponse::Error { code, message })) => bail!("{code}: {message}"),
        Ok(Err(_)) => {
            println!("Vaulty daemon is not running.");
            Ok(())
        }
        Err(_) => bail!("timed out waiting for Vaulty daemon at `{endpoint}` to shut down"),
    }
}

pub async fn handle_status(paths: &VaultyPaths, json_output: bool) -> anyhow::Result<()> {
    let endpoint = paths.ipc_endpoint();
    match tokio::time::timeout(
        Duration::from_secs(2),
        IpcClient::request(&endpoint, &IpcRequest::Status),
    )
    .await
    {
        Ok(Ok(IpcResponse::Ok { data })) => {
            if json_output {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                let status: DaemonStatusSnapshot = serde_json::from_value(data)?;
                println!("Daemon running (PID {})", status.pid);
                println!(
                    "Vault: {}",
                    if status.vault_unlocked {
                        "unlocked"
                    } else {
                        "locked"
                    }
                );
                println!("HTTP bind: {}", status.http_bind);
                println!(
                    "Tunnel: {} (active: {}, profile: {})",
                    status.tunnel.driver, status.tunnel.active, status.tunnel.profile
                );
                println!("Pending approvals: {}", status.pending_approvals);
                println!("Servers ({}):", status.servers.len());
                for srv in status.servers {
                    println!(
                        "  - {} [enabled={}, state={:?}, tools={}]",
                        srv.name, srv.enabled, srv.state, srv.tool_count
                    );
                }
            }
            Ok(())
        }
        Ok(Ok(IpcResponse::Error { code, message })) => bail!("{code}: {message}"),
        Ok(Err(_)) => {
            if json_output {
                println!("{}", serde_json::json!({ "running": false }));
            } else {
                println!("Vaulty daemon is not running.");
            }
            Ok(())
        }
        Err(_) => bail!("timed out waiting for Vaulty daemon at `{endpoint}`"),
    }
}

fn format_log_tail_line(line: &str, json_output: bool) -> String {
    if json_output {
        serde_json::json!({ "line": line }).to_string()
    } else {
        line.to_string()
    }
}

async fn handle_logs(
    paths: &VaultyPaths,
    lines: usize,
    follow: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    let log_path = paths.log_file();
    let tail: Vec<String> = if log_path.exists() {
        let raw = fs::read_to_string(&log_path)
            .with_context(|| format!("failed to read log file {}", log_path.display()))?;
        let all_lines: Vec<&str> = raw.lines().collect();
        let start = all_lines.len().saturating_sub(lines);
        all_lines[start..]
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        Vec::new()
    };

    if json_output && !follow {
        return print_json(&serde_json::json!({ "lines": tail }));
    }

    for line in &tail {
        println!("{}", format_log_tail_line(line, json_output));
    }

    if !follow {
        if tail.is_empty() {
            println!("No log entries found.");
        }
        return Ok(());
    }

    let endpoint = paths.ipc_endpoint();
    let mut reader: BufReader<_> = IpcClient::subscribe_events(&endpoint)
        .await
        .context("failed to subscribe to daemon log stream")?;
    let mut line_buf = Zeroizing::new(Vec::new());
    while let Some(line) = read_ndjson_line(&mut reader, &mut line_buf).await? {
        if let Ok(DaemonEvent::Log(entry)) = parse_ndjson_line::<DaemonEvent>(&line) {
            if json_output {
                println!("{}", serde_json::to_string(&entry)?);
            } else {
                println!(
                    "[{}] {} {}: {}",
                    entry.timestamp_unix, entry.level, entry.source, entry.message
                );
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cloud & Pairing
// ---------------------------------------------------------------------------

async fn handle_pair(
    paths: &VaultyPaths,
    profile: &str,
    ttl_secs: u64,
    json_output: bool,
) -> anyhow::Result<()> {
    match send_ipc(
        paths,
        &IpcRequest::StartPairing {
            profile: profile.to_string(),
            ttl_secs,
        },
    )
    .await?
    {
        IpcResponse::Ok { data } => {
            let dto: PairingSessionDto = serde_json::from_value(data)?;
            if json_output {
                return print_json(&serde_json::json!({
                    "pin": dto.pin.expose(),
                    "profile": dto.profile,
                    "public_mcp_url": dto.public_mcp_url,
                    "expires_at_unix": dto.expires_at_unix,
                }));
            }
            println!("Pairing session started for profile '{}'.", dto.profile);
            println!("PIN: {}", dto.pin.expose());
            if let Some(url) = dto.public_mcp_url {
                println!("MCP URL: {url}");
            }
            println!("Expires at (unix): {}", dto.expires_at_unix);
            println!("Warning: Never share this PIN with anyone; it grants OAuth pairing access.");
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("{code}: {message}"),
    }
}

async fn handle_cloud_clients(paths: &VaultyPaths, json_output: bool) -> anyhow::Result<()> {
    match send_ipc(paths, &IpcRequest::ListCloudClients).await? {
        IpcResponse::Ok { data } => {
            let clients: Vec<CloudClientSummary> = serde_json::from_value(data)?;
            if json_output {
                return print_json(&clients);
            }
            if clients.is_empty() {
                println!("No cloud OAuth clients paired.");
                return Ok(());
            }
            for c in clients {
                println!(
                    "{}  {}  [profile={}]  created={}",
                    c.client_id, c.client_name, c.profile, c.created_at_unix
                );
            }
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("{code}: {message}"),
    }
}

async fn handle_cloud_revoke(paths: &VaultyPaths, client_id: &str) -> anyhow::Result<()> {
    #[derive(Deserialize)]
    struct RevokeResult {
        revoked: bool,
    }
    match send_ipc(
        paths,
        &IpcRequest::RevokeCloudClient {
            client_id: client_id.to_string(),
        },
    )
    .await?
    {
        IpcResponse::Ok { data } => {
            let res: RevokeResult = serde_json::from_value(data)?;
            if res.revoked {
                println!("Revoked cloud client '{client_id}'.");
            } else {
                println!("Cloud client '{client_id}' was not found (any residual tokens cleared).");
            }
            Ok(())
        }
        IpcResponse::Error { code, message } => bail!("{code}: {message}"),
    }
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

async fn handle_approve(
    paths: &VaultyPaths,
    args: ApproveArgs,
    json_output: bool,
) -> anyhow::Result<()> {
    if args.list || args.request_id.is_none() {
        match send_ipc(paths, &IpcRequest::ListPendingApprovals).await? {
            IpcResponse::Ok { data } => {
                let pending: Vec<ApprovalRequestDto> = serde_json::from_value(data)?;
                if json_output {
                    return print_json(&pending);
                }
                if pending.is_empty() {
                    println!("No pending approval requests.");
                    return Ok(());
                }
                for req in pending {
                    println!(
                        "{}  client={}  profile={}  target={}:{}  secrets={:?}  expires={}",
                        req.request_id,
                        req.client_name,
                        req.profile,
                        req.server_id,
                        req.tool_name,
                        req.secret_keys,
                        req.expires_at_unix
                    );
                }
                Ok(())
            }
            IpcResponse::Error { code, message } => bail!("{code}: {message}"),
        }
    } else {
        let Some(request_id) = args.request_id.as_deref() else {
            bail!("request_id is required");
        };
        let decision = args.resolved_decision();
        match send_ipc(
            paths,
            &IpcRequest::ResolveApproval {
                request_id: request_id.to_string(),
                decision,
            },
        )
        .await?
        {
            IpcResponse::Ok { .. } => {
                println!("Resolved approval '{request_id}' with {decision:?}.");
                Ok(())
            }
            IpcResponse::Error { code, message } => bail!("{code}: {message}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Doctor
// ---------------------------------------------------------------------------

async fn handle_doctor(paths: &VaultyPaths, json_output: bool) -> anyhow::Result<()> {
    let report = run_doctor(paths).await;
    if json_output {
        print_json(&report)?;
    } else {
        print!("{}", format_doctor_report(&report));
    }
    if !report.healthy {
        return Err(DoctorFailed.into());
    }
    Ok(())
}

pub(crate) async fn handle_npm_migrate_silent(
    paths: &VaultyPaths,
    target: Option<&str>,
    dry_run: bool,
) -> anyhow::Result<String> {
    let mut cfg = load_or_default_config(paths)?;
    let names: Vec<String> = match target {
        Some(name) => {
            let Some(srv) = cfg.servers.get(name) else {
                bail!("unknown server '{name}'");
            };
            if srv.managed_npm.is_some() {
                return Ok(format!("Server '{name}' is already installed locally."));
            }
            if srv.transport != TransportKind::Stdio
                || !srv
                    .command
                    .as_deref()
                    .is_some_and(crate::npm_installer::is_npx_command)
            {
                bail!("server '{name}' is not an npx stdio server");
            }
            vec![name.to_string()]
        }
        None => cfg
            .servers
            .iter()
            .filter(|(_, srv)| {
                srv.transport == TransportKind::Stdio
                    && srv.managed_npm.is_none()
                    && srv
                        .command
                        .as_deref()
                        .is_some_and(crate::npm_installer::is_npx_command)
            })
            .map(|(n, _)| n.clone())
            .collect(),
    };

    let mut eligible = Vec::new();
    let mut failures = Vec::new();
    for name in names {
        let Some(srv) = cfg.servers.get(&name) else {
            continue;
        };
        match parse_npx_invocation(srv.command.as_deref().unwrap_or(""), &srv.args) {
            NpxDetection::NotNpx => {}
            NpxDetection::Unsupported(reason) => failures.push((name, reason)),
            NpxDetection::Supported(spec) => eligible.push((name, spec)),
        }
    }

    if dry_run {
        if eligible.is_empty() && failures.is_empty() {
            return Ok("No npx servers eligible for migration.".to_string());
        }
        return Ok(format!(
            "Dry run: {} eligible, {} unsupported.",
            eligible.len(),
            failures.len()
        ));
    }

    let runner = SystemNpmRunner;
    let mut migrated = 0usize;
    for (name, spec) in eligible {
        match install_local_npm_mcp(paths, &name, &spec, &runner).await {
            Ok(installed) => {
                if let Some(srv) = cfg.servers.get_mut(&name) {
                    apply_installed_npm(srv, installed);
                }
                migrated += 1;
            }
            Err(err) => failures.push((name, err.to_string())),
        }
    }

    if migrated > 0 {
        save_config_validated(paths, &cfg)?;
        let _ = notify_reload_silent(paths).await;
    }

    if !failures.is_empty() {
        let first = failures
            .first()
            .map(|(n, e)| format!("{n}: {e}"))
            .unwrap_or_default();
        bail!(
            "Migrated {migrated} server(s), {} failed ({first})",
            failures.len()
        );
    }
    Ok(format!("Migrated {migrated} npx server(s) locally."))
}

pub(crate) async fn handle_npm_update_silent(
    paths: &VaultyPaths,
    target: Option<&str>,
) -> anyhow::Result<String> {
    let mut cfg = load_or_default_config(paths)?;
    let targets: Vec<(String, ManagedNpmConfig)> = match target {
        Some(name) => {
            let Some(srv) = cfg.servers.get(name) else {
                bail!("unknown server '{name}'");
            };
            let Some(ref npm) = srv.managed_npm else {
                bail!("server '{name}' is not a managed local npm server");
            };
            vec![(name.to_string(), npm.clone())]
        }
        None => cfg
            .servers
            .iter()
            .filter_map(|(n, srv)| srv.managed_npm.clone().map(|npm| (n.clone(), npm)))
            .collect(),
    };

    if targets.is_empty() {
        return Ok("No managed local npm servers configured.".to_string());
    }

    let runner = SystemNpmRunner;
    let mut updated = 0usize;
    let mut up_to_date = 0usize;
    let mut failures = Vec::new();
    let mut any_changed = false;

    for (name, old_npm) in targets {
        let spec = ParsedNpxSpec {
            package_spec: old_npm.package.clone(),
            explicit_bin: old_npm.explicit_bin.clone(),
            server_args: old_npm.server_args.clone(),
        };
        match install_local_npm_mcp(paths, &name, &spec, &runner).await {
            Ok(installed) => {
                if installed.managed_npm.installed_version != old_npm.installed_version
                    || installed.managed_npm.bin_path != old_npm.bin_path
                {
                    updated += 1;
                } else {
                    up_to_date += 1;
                }
                if let Some(srv) = cfg.servers.get_mut(&name) {
                    apply_installed_npm(srv, installed);
                }
                any_changed = true;
            }
            Err(err) => failures.push((name, err.to_string())),
        }
    }

    if any_changed {
        save_config_validated(paths, &cfg)?;
        let _ = notify_reload_silent(paths).await;
    }

    if !failures.is_empty() {
        let first = failures
            .first()
            .map(|(n, e)| format!("{n}: {e}"))
            .unwrap_or_default();
        bail!(
            "Updated {updated}, {up_to_date} up to date, {} failed ({first})",
            failures.len()
        );
    }
    Ok(format!(
        "npm update complete: {updated} updated, {up_to_date} up to date."
    ))
}

pub(crate) async fn import_servers_silent(
    paths: &VaultyPaths,
    clients: Vec<String>,
    dry_run: bool,
    npx: bool,
) -> anyhow::Result<String> {
    let detected = detect_installed_clients(Platform::current(), &|k| env::var(k).ok());
    let targets: Vec<DetectedClient> = if !clients.is_empty() {
        let mut selected = Vec::new();
        for id in &clients {
            if let Some(c) = detected.iter().find(|c| c.id == *id) {
                selected.push(c.clone());
            } else {
                bail!("unknown client id '{id}'");
            }
        }
        selected
    } else {
        detected.into_iter().filter(|c| c.exists).collect()
    };

    if targets.is_empty() {
        return Ok("No local MCP client configs detected to import.".to_string());
    }

    let mut cfg = load_or_default_config(paths)?;
    if dry_run {
        let mem_store = InMemorySecretStore::unlocked();
        let summary = import_from_clients(&targets, &mut cfg, &mem_store)?;
        let (candidates, warnings) = if npx {
            (Vec::new(), Vec::new())
        } else {
            collect_import_npx_candidates(&cfg, &summary.imported_servers)
        };
        return Ok(format!(
            "Dry run: {} server(s), {} dup skipped, {} local npm candidate(s), {} warning(s).",
            summary.imported_servers.len(),
            summary.skipped_duplicates.len(),
            candidates.len(),
            warnings.len()
        ));
    }

    let (summary, installed_local, warnings) =
        match try_send_ipc(paths, &IpcRequest::ListSecrets).await? {
            Some(IpcResponse::Ok { data }) => {
                let list: SecretsListResponse = serde_json::from_value(data)?;
                if !list.vault_unlocked {
                    bail!("vault_locked: unlock the vault before importing secrets");
                }
                let staging = StagingSecretStore::with_existing_infra_keys(list.infra_keys);
                let summary = import_from_clients(&targets, &mut cfg, &staging)?;
                let (installed_local, warnings) = if npx {
                    (Vec::new(), Vec::new())
                } else {
                    install_imported_npx_servers(paths, &mut cfg, &summary.imported_servers).await
                };
                let pending = staging.take_pending();
                let mut pushed_keys = Vec::with_capacity(pending.len());
                for (key, secret) in pending {
                    match send_ipc(
                        paths,
                        &IpcRequest::SetSecret {
                            namespace: "infra".to_string(),
                            key: key.clone(),
                            value: RedactedString::new(secret.as_str()),
                        },
                    )
                    .await
                    {
                        Ok(IpcResponse::Ok { .. }) => pushed_keys.push(key),
                        Ok(IpcResponse::Error { code, message }) => {
                            for name in &installed_local {
                                let _ = remove_local_npm_mcp(paths, name);
                            }
                            rollback_daemon_infra_secrets(paths, pushed_keys).await;
                            bail!("{code}: {message}");
                        }
                        Err(err) => {
                            for name in &installed_local {
                                let _ = remove_local_npm_mcp(paths, name);
                            }
                            rollback_daemon_infra_secrets(paths, pushed_keys).await;
                            return Err(err);
                        }
                    }
                }
                if !summary.imported_servers.is_empty() {
                    if let Err(err) = save_config_validated(paths, &cfg) {
                        for name in &installed_local {
                            let _ = remove_local_npm_mcp(paths, name);
                        }
                        rollback_daemon_infra_secrets(paths, pushed_keys).await;
                        return Err(err);
                    }
                    let _ = notify_reload_silent(paths).await;
                }
                (summary, installed_local, warnings)
            }
            Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
            None => bail!("daemon is offline; start Vaulty daemon (System tab) before importing"),
        };

    let warn_note = if warnings.is_empty() {
        String::new()
    } else {
        format!(", {} warning(s) (kept npx)", warnings.len())
    };
    Ok(format!(
        "Imported {} server(s) ({} local npm, {} dup skipped{warn_note}).",
        summary.imported_servers.len(),
        installed_local.len(),
        summary.skipped_duplicates.len(),
    ))
}

pub(crate) async fn connect_client_silent(
    paths: &VaultyPaths,
    args: ConnectArgs,
) -> anyhow::Result<String> {
    let mut cfg = load_or_default_config(paths)?;
    let (connector, target_path) =
        resolve_connector_and_path(&args.client, args.config_path.as_deref())?;

    let (profile_name, exposure_mode, servers_list) = if let Some(srv) = &args.server {
        if !cfg.servers.contains_key(srv) {
            bail!("unknown server '{srv}'");
        }
        (
            "default".to_string(),
            ExposureMode::PerServer,
            vec![srv.clone()],
        )
    } else {
        let p_name = args
            .profile
            .clone()
            .unwrap_or_else(|| "default".to_string());
        let Some(p) = cfg.profiles.get(&p_name) else {
            bail!("unknown profile '{p_name}'");
        };
        (p_name, args.exposure.into(), p.servers.clone())
    };

    let transport = match args.mode {
        Some(ConnectMode::Bridge) => ClientTransportKind::Stdio,
        Some(ConnectMode::Http) => ClientTransportKind::Http,
        None => connector.preferred_transport(),
    };

    let binding = ClientBinding {
        profile: profile_name.clone(),
        mode: exposure_mode,
        transport,
        managed_entries: Vec::new(),
    };

    let existing_raw = if target_path.exists() {
        Some(
            fs::read_to_string(&target_path)
                .with_context(|| format!("failed to read {}", target_path.display()))?,
        )
    } else {
        None
    };

    let vaulty_bin = env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "vaulty".to_string());

    if args.dry_run {
        let preview_token =
            (transport == ClientTransportKind::Http).then_some("REDACTED_PREVIEW_TOKEN");
        let plan = connector.plan_connect(
            existing_raw.as_deref(),
            &target_path,
            &binding,
            cfg.daemon.port,
            preview_token,
            &vaulty_bin,
            &servers_list,
        )?;
        let state = if plan.diff_preview.is_empty() {
            "no changes"
        } else {
            "changes pending"
        };
        return Ok(format!(
            "Dry run connect '{}' ({:?}): {state}",
            args.client, transport
        ));
    }

    paths.ensure_dirs()?;
    let was_connected_http = cfg
        .clients
        .get(&args.client)
        .is_some_and(|b| b.transport == ClientTransportKind::Http);

    let (raw_token, token_hash) = if transport == ClientTransportKind::Http {
        let tok = generate_random_hex(32);
        let hash = sha256_hex(tok.as_str());
        (Some(tok), Some(hash))
    } else {
        (None, None)
    };

    let plan = connector.plan_connect(
        existing_raw.as_deref(),
        &target_path,
        &binding,
        cfg.daemon.port,
        raw_token.as_deref().map(String::as_str),
        &vaulty_bin,
        &servers_list,
    )?;

    let registered_daemon = if let Some(hash) = token_hash.as_deref() {
        match try_send_ipc(
            paths,
            &IpcRequest::RegisterLocalToken {
                client_id: args.client.clone(),
                profile: profile_name.clone(),
                token_hash: hash.to_string(),
            },
        )
        .await?
        {
            Some(IpcResponse::Ok { .. }) => true,
            Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
            None => {
                let store = StateStore::new(paths.state_file())?;
                store.register_local_token_hash(&args.client, &profile_name, hash)?;
                false
            }
        }
    } else {
        false
    };

    if let Err(err) = apply_connect_plan(&paths.backups_dir(), &plan) {
        if let Some(hash) = token_hash.as_deref() {
            if registered_daemon {
                let _ = send_ipc(
                    paths,
                    &IpcRequest::RevokeLocalTokenHash {
                        client_id: args.client.clone(),
                        token_hash: hash.to_string(),
                    },
                )
                .await;
            } else if let Ok(store) = StateStore::new(paths.state_file()) {
                let _ = store.revoke_local_token_hash(&args.client, hash);
            }
        }
        return Err(err.into());
    }

    let mut updated_binding = binding;
    updated_binding.managed_entries = plan.managed_entries;
    cfg.clients.insert(args.client.clone(), updated_binding);
    if let Err(err) = save_config_validated(paths, &cfg) {
        if let Some(hash) = token_hash.as_deref() {
            if registered_daemon {
                let _ = send_ipc(
                    paths,
                    &IpcRequest::RevokeLocalTokenHash {
                        client_id: args.client.clone(),
                        token_hash: hash.to_string(),
                    },
                )
                .await;
            } else if let Ok(store) = StateStore::new(paths.state_file()) {
                let _ = store.revoke_local_token_hash(&args.client, hash);
            }
        }
        return Err(err);
    }

    if was_connected_http {
        if let Some(hash) = token_hash.as_deref() {
            if registered_daemon {
                let _ = send_ipc(
                    paths,
                    &IpcRequest::PruneLocalTokens {
                        client_id: args.client.clone(),
                        keep_token_hash: hash.to_string(),
                    },
                )
                .await;
            } else if let Ok(store) = StateStore::new(paths.state_file()) {
                let _ = store.revoke_local_tokens_except(&args.client, hash);
            }
        } else {
            let _ = try_send_ipc(
                paths,
                &IpcRequest::RevokeLocalTokens {
                    client_id: args.client.clone(),
                },
            )
            .await;
        }
    }

    let _ = notify_reload_silent(paths).await;
    Ok(format!("Connected '{}' via {:?}.", args.client, transport))
}

pub(crate) async fn disconnect_client_silent(
    paths: &VaultyPaths,
    client_id: &str,
    config_path: Option<&Path>,
) -> anyhow::Result<String> {
    let mut cfg = load_or_default_config(paths)?;
    let (connector, target_path) = resolve_connector_and_path(client_id, config_path)?;
    let managed_entries = cfg
        .clients
        .get(client_id)
        .map(|b| b.managed_entries.clone())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| vec!["vaulty".to_string()]);

    if target_path.exists() {
        let existing_raw = fs::read_to_string(&target_path)
            .with_context(|| format!("failed to read {}", target_path.display()))?;
        let plan = connector.plan_disconnect(&existing_raw, &target_path, &managed_entries)?;
        let _ = apply_connect_plan(&paths.backups_dir(), &plan)?;
    }

    if cfg.clients.remove(client_id).is_some() {
        save_config_validated(paths, &cfg)?;
    }

    let revoked = match try_send_ipc(
        paths,
        &IpcRequest::RevokeLocalTokens {
            client_id: client_id.to_string(),
        },
    )
    .await?
    {
        Some(IpcResponse::Ok { data }) => data
            .get("revoked")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0),
        Some(IpcResponse::Error { code, message }) => bail!("{code}: {message}"),
        None => {
            if paths.state_file().exists() {
                StateStore::new(paths.state_file())?.revoke_local_tokens_for_client(client_id)?
            } else {
                0
            }
        }
    };

    let _ = notify_reload_silent(paths).await;
    Ok(format!(
        "Disconnected '{client_id}' (revoked {revoked} token(s))."
    ))
}

pub(crate) async fn daemon_up_silent(paths: &VaultyPaths) -> anyhow::Result<String> {
    ensure_daemon_running(paths).await?;
    Ok("Vaulty daemon is running.".to_string())
}

pub(crate) async fn daemon_down_silent(paths: &VaultyPaths) -> anyhow::Result<String> {
    let endpoint = paths.ipc_endpoint();
    match tokio::time::timeout(
        IPC_TIMEOUT,
        IpcClient::request(&endpoint, &IpcRequest::Shutdown),
    )
    .await
    {
        Ok(Ok(IpcResponse::Ok { .. })) => Ok("Vaulty daemon shutting down.".to_string()),
        Ok(Ok(IpcResponse::Error { code, message })) => bail!("{code}: {message}"),
        Ok(Err(_)) => Ok("Vaulty daemon is not running.".to_string()),
        Err(_) => bail!("timed out waiting for Vaulty daemon to shut down"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Cursor;

    use clap::Parser;
    use tempfile::tempdir;

    use super::*;
    use crate::cli::Cli;

    fn test_paths(dir: &tempfile::TempDir) -> VaultyPaths {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let user = format!("cli-test-{}-{id}", std::process::id());
        let home = dir.path().to_string_lossy().to_string();
        VaultyPaths::resolve_with(Platform::current(), |k| match k {
            "VAULTY_HOME" => Some(home.clone()),
            "USER" => Some(user.clone()),
            _ => None,
        })
        .unwrap()
    }

    #[test]
    fn read_secret_from_reader_strips_crlf_and_rejects_empty() {
        let mut ok_lf = Cursor::new(b"s3cr3t-value\n".as_slice());
        assert_eq!(
            read_secret_from_reader(&mut ok_lf).unwrap().as_str(),
            "s3cr3t-value"
        );

        let mut ok_crlf = Cursor::new(b"my-pass\r\n".as_slice());
        assert_eq!(
            read_secret_from_reader(&mut ok_crlf).unwrap().as_str(),
            "my-pass"
        );

        let mut empty_nl = Cursor::new(b"\n".as_slice());
        assert!(read_secret_from_reader(&mut empty_nl).is_err());

        let mut eof = Cursor::new(b"".as_slice());
        assert!(read_secret_from_reader(&mut eof).is_err());
    }

    #[tokio::test]
    async fn server_lifecycle_add_ls_disable_rm() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);

        let cli = Cli::try_parse_from([
            "vaulty",
            "add",
            "github",
            "--npx",
            "--command",
            "npx",
            "--arg=-y",
            "--arg=@modelcontextprotocol/server-github",
            "--env",
            "TOKEN=secret://infra/gh_token",
        ])
        .unwrap();
        dispatch(&paths, cli.command.unwrap(), false).await.unwrap();

        let cfg = Config::load_from(&paths.config_file()).unwrap();
        assert!(cfg.servers.contains_key("github"));
        assert!(cfg.servers["github"].enabled);
        assert!(cfg.profiles["default"]
            .servers
            .contains(&"github".to_string()));

        handle_ls(&paths, true).await.unwrap();

        handle_set_enabled(&paths, "github", false).await.unwrap();
        let cfg = Config::load_from(&paths.config_file()).unwrap();
        assert!(!cfg.servers["github"].enabled);

        handle_rm(&paths, "github", true).await.unwrap();
        let cfg = Config::load_from(&paths.config_file()).unwrap();
        assert!(!cfg.servers.contains_key("github"));
        assert!(!cfg.profiles["default"]
            .servers
            .contains(&"github".to_string()));
    }

    #[tokio::test]
    async fn profile_create_add_server_set_tool_rule_roundtrip() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);

        let add = Cli::try_parse_from(["vaulty", "add", "github", "--command", "echo"]).unwrap();
        dispatch(&paths, add.command.unwrap(), false).await.unwrap();

        let create = Cli::try_parse_from([
            "vaulty",
            "profile",
            "create",
            "cloud-safe",
            "--expose-user-secrets",
            "false",
        ])
        .unwrap();
        dispatch(&paths, create.command.unwrap(), false)
            .await
            .unwrap();

        let add_srv =
            Cli::try_parse_from(["vaulty", "profile", "add-server", "cloud-safe", "github"])
                .unwrap();
        dispatch(&paths, add_srv.command.unwrap(), false)
            .await
            .unwrap();

        let set_rule = Cli::try_parse_from([
            "vaulty",
            "profile",
            "set-tool-rule",
            "cloud-safe",
            "github",
            "--allow",
            "list_*",
            "--deny",
            "delete_*",
        ])
        .unwrap();
        dispatch(&paths, set_rule.command.unwrap(), false)
            .await
            .unwrap();

        let cfg = Config::load_from(&paths.config_file()).unwrap();
        let p = &cfg.profiles["cloud-safe"];
        assert!(!p.expose_user_secrets);
        assert_eq!(p.servers, vec!["github".to_string()]);
        assert_eq!(p.tools["github"].allow, vec!["list_*".to_string()]);
        assert_eq!(p.tools["github"].deny, vec!["delete_*".to_string()]);
    }

    #[tokio::test]
    async fn connect_dry_run_bridge_http_and_disconnect_manage_tokens_and_client_config() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        let client_cfg_path = dir.path().join("cursor_mcp.json");
        fs::write(
            &client_cfg_path,
            r#"{"mcpServers":{"existing":{"command":"foo"}}}"#,
        )
        .unwrap();

        // Dry run must NOT modify disk or create state.json.
        let dry = Cli::try_parse_from([
            "vaulty",
            "connect",
            "cursor",
            "--mode",
            "http",
            "--config-path",
            client_cfg_path.to_str().unwrap(),
            "--dry-run",
        ])
        .unwrap();
        dispatch(&paths, dry.command.unwrap(), false).await.unwrap();
        assert!(!paths.state_file().exists());
        let after_dry = fs::read_to_string(&client_cfg_path).unwrap();
        assert!(!after_dry.contains("vaulty"));

        // Real HTTP connect creates hashed local token in state.json and patches client JSON.
        let conn_http = Cli::try_parse_from([
            "vaulty",
            "connect",
            "cursor",
            "--mode",
            "http",
            "--config-path",
            client_cfg_path.to_str().unwrap(),
        ])
        .unwrap();
        dispatch(&paths, conn_http.command.unwrap(), false)
            .await
            .unwrap();

        let patched_http: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&client_cfg_path).unwrap()).unwrap();
        let auth_hdr = patched_http["mcpServers"]["vaulty"]["headers"]["Authorization"]
            .as_str()
            .unwrap();
        let raw_token = auth_hdr.strip_prefix("Bearer ").unwrap();
        assert_eq!(raw_token.len(), 64);

        let state_disk = fs::read_to_string(paths.state_file()).unwrap();
        assert!(!state_disk.contains(raw_token));
        let state_store = StateStore::new(paths.state_file()).unwrap();
        assert!(state_store.verify_local_token(raw_token).is_some());

        // Disconnect removes vaulty entry, preserves existing server, and revokes token.
        let disc = Cli::try_parse_from([
            "vaulty",
            "disconnect",
            "cursor",
            "--config-path",
            client_cfg_path.to_str().unwrap(),
        ])
        .unwrap();
        dispatch(&paths, disc.command.unwrap(), false)
            .await
            .unwrap();

        let after_disc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&client_cfg_path).unwrap()).unwrap();
        assert!(after_disc["mcpServers"].get("existing").is_some());
        assert!(after_disc["mcpServers"].get("vaulty").is_none());

        let reloaded_state = StateStore::new(paths.state_file()).unwrap();
        assert!(reloaded_state.verify_local_token(raw_token).is_none());

        // Bridge connect configures stdio shim without registering a loopback token.
        let conn_bridge = Cli::try_parse_from([
            "vaulty",
            "connect",
            "cursor",
            "--mode",
            "bridge",
            "--config-path",
            client_cfg_path.to_str().unwrap(),
        ])
        .unwrap();
        dispatch(&paths, conn_bridge.command.unwrap(), false)
            .await
            .unwrap();

        let patched_bridge: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&client_cfg_path).unwrap()).unwrap();
        let args = patched_bridge["mcpServers"]["vaulty"]["args"]
            .as_array()
            .unwrap();
        assert_eq!(args[0], "bridge");
        assert!(patched_bridge["mcpServers"]["vaulty"]
            .get("headers")
            .is_none());
    }

    #[test]
    fn format_log_tail_line_emits_valid_json_when_json_output_enabled() {
        let raw = "hello \"world\" \\ line\nnext";
        assert_eq!(format_log_tail_line(raw, false), raw);

        let json_line = format_log_tail_line(raw, true);
        assert!(!json_line.contains('\n'));
        let parsed: serde_json::Value = serde_json::from_str(&json_line).unwrap();
        assert_eq!(parsed["line"], raw);
    }

    #[test]
    fn staging_secret_store_collects_infra_secrets_only_and_tracks_keys() {
        let staging = StagingSecretStore::with_existing_infra_keys(vec!["EXISTING".into()]);
        assert!(staging.is_unlocked());
        assert_eq!(
            staging.list_keys(SecretNamespace::Infra).unwrap(),
            vec!["EXISTING".to_string()]
        );
        assert!(staging
            .set(
                SecretNamespace::User,
                "USER_KEY",
                Zeroizing::new("secret".into())
            )
            .is_err());
        staging
            .set(
                SecretNamespace::Infra,
                "NEW_KEY",
                Zeroizing::new("ghp_staged".into()),
            )
            .unwrap();
        assert_eq!(
            staging.list_keys(SecretNamespace::Infra).unwrap(),
            vec!["EXISTING".to_string(), "NEW_KEY".to_string()]
        );
        let pending = staging.take_pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, "NEW_KEY");
        assert_eq!(pending[0].1.as_str(), "ghp_staged");
        assert!(staging.take_pending().is_empty());
    }

    #[tokio::test]
    async fn handle_secret_set_and_rm_route_through_live_daemon_ipc() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let pass = "cli-live-secret-pass";
        {
            let store = open_vault_store(&paths);
            store.init_passphrase(pass).unwrap();
            store.lock();
        }

        let handle = crate::daemon::start_daemon(
            paths.clone(),
            None,
            None,
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap();

        let make_set_args = || SecretSetArgs {
            key: "LIVE_USER_KEY".into(),
            kind: SecretKindArg::User,
            label: Some("Live key".into()),
            tags: vec!["live".into()],
            allowed_tools: vec!["srv:tool".into()],
            approval: None,
            block_images: Some(true),
            value_stdin: true,
        };
        let secret_val = "ultra-secret-cli-ipc-999";

        // Locked daemon fails cleanly without creating user_secrets config metadata.
        let locked_err = handle_secret_set_with_value(
            &paths,
            make_set_args(),
            Zeroizing::new(secret_val.to_string()),
        )
        .await
        .unwrap_err();
        assert!(locked_err.to_string().contains("vault_locked"));
        assert!(!load_or_default_config(&paths)
            .unwrap()
            .user_secrets
            .contains_key("LIVE_USER_KEY"));

        // Unlock daemon and write secret via CLI helper -> live daemon IPC.
        let unlock = send_ipc(
            &paths,
            &IpcRequest::UnlockVault {
                passphrase: Some(RedactedString::new(pass)),
            },
        )
        .await
        .unwrap();
        assert!(matches!(unlock, IpcResponse::Ok { .. }));

        handle_secret_set_with_value(
            &paths,
            make_set_args(),
            Zeroizing::new(secret_val.to_string()),
        )
        .await
        .unwrap();

        let ls_resp = send_ipc(&paths, &IpcRequest::ListSecrets).await.unwrap();
        let ls_json = serde_json::to_string(&ls_resp).unwrap();
        assert!(!ls_json.contains(secret_val));
        let IpcResponse::Ok { data } = ls_resp else {
            panic!("expected ListSecrets Ok");
        };
        let parsed: SecretsListResponse = serde_json::from_value(data).unwrap();
        assert!(parsed.vault_unlocked);
        let item = parsed
            .user_secrets
            .iter()
            .find(|u| u.key == "LIVE_USER_KEY")
            .unwrap();
        assert!(item.has_value);

        handle
            .state()
            .emit_log("info", "test", format!("echo {secret_val}"));
        {
            let logs = handle.state().logs.lock().unwrap();
            let last = logs.back().unwrap();
            assert!(!last.message.contains(secret_val));
            assert!(last.message.contains("[REDACTED:LIVE_USER_KEY]"));
        }

        // Remove secret through live daemon IPC.
        handle_secret_rm(&paths, "LIVE_USER_KEY", Some(SecretKindArg::User))
            .await
            .unwrap();
        let cfg = Config::load_from(&paths.config_file()).unwrap();
        assert!(!cfg.user_secrets.contains_key("LIVE_USER_KEY"));
        let redactor = handle.state().log_redactor.read().unwrap().clone();
        assert_eq!(redactor.redact_str(secret_val), secret_val);

        handle.shutdown_and_wait().await.unwrap();
    }

    async fn http_mcp_init_status(port: u16, bearer: &str) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "cli-test", "version": "1" }
            }
        })
        .to_string();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        text.lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap()
    }

    #[tokio::test]
    async fn handle_connect_reconnect_and_disconnect_sync_live_daemon_tokens() {
        let dir = tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut cfg = Config::default();
        cfg.daemon.port = port;
        cfg.save_to(&paths.config_file()).unwrap();

        let handle = crate::daemon::start_daemon_with_remote(
            paths.clone(),
            None,
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap();

        let client_cfg_path = dir.path().join("cursor_mcp.json");
        fs::write(&client_cfg_path, r#"{"mcpServers":{}}"#).unwrap();

        let make_connect_args = || ConnectArgs {
            client: "cursor".into(),
            profile: None,
            server: None,
            exposure: crate::cli::ExposureArg::Hub,
            mode: Some(ConnectMode::Http),
            config_path: Some(client_cfg_path.clone()),
            dry_run: false,
        };
        handle_connect(&paths, make_connect_args()).await.unwrap();

        let read_tok = |path: &Path| -> String {
            let v: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
            v["mcpServers"]["vaulty"]["headers"]["Authorization"]
                .as_str()
                .unwrap()
                .strip_prefix("Bearer ")
                .unwrap()
                .to_string()
        };
        let tok1 = read_tok(&client_cfg_path);
        assert_eq!(http_mcp_init_status(port, &tok1).await, 200);

        // Reconnect rotates token and revokes tok1 live (Minor #3a).
        handle_connect(&paths, make_connect_args()).await.unwrap();
        let tok2 = read_tok(&client_cfg_path);
        assert_ne!(tok1, tok2);
        assert_eq!(http_mcp_init_status(port, &tok1).await, 401);
        assert_eq!(http_mcp_init_status(port, &tok2).await, 200);

        // Disconnect revokes tok2 immediately on the live daemon.
        handle_disconnect(
            &paths,
            DisconnectArgs {
                client: "cursor".into(),
                config_path: Some(client_cfg_path),
            },
        )
        .await
        .unwrap();
        assert_eq!(http_mcp_init_status(port, &tok2).await, 401);

        handle.shutdown_and_wait().await.unwrap();
    }

    #[tokio::test]
    async fn handle_connect_http_to_bridge_revokes_previous_local_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(&dir);
        paths.ensure_dirs().unwrap();
        let client_cfg_path = dir.path().join("cursor-mcp.json");

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut cfg = Config::default();
        cfg.daemon.port = port;
        cfg.save_to(&paths.config_file()).unwrap();

        let handle = crate::daemon::start_daemon_with_remote(
            paths.clone(),
            None,
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap();

        handle_connect(
            &paths,
            ConnectArgs {
                client: "cursor".into(),
                profile: None,
                server: None,
                exposure: crate::cli::ExposureArg::Hub,
                mode: Some(ConnectMode::Http),
                config_path: Some(client_cfg_path.clone()),
                dry_run: false,
            },
        )
        .await
        .unwrap();

        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&client_cfg_path).unwrap()).unwrap();
        let tok_http = v["mcpServers"]["vaulty"]["headers"]["Authorization"]
            .as_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap()
            .to_string();
        assert_eq!(http_mcp_init_status(port, &tok_http).await, 200);

        // Reconnecting via bridge revokes the previous HTTP bearer token live.
        handle_connect(
            &paths,
            ConnectArgs {
                client: "cursor".into(),
                profile: None,
                server: None,
                exposure: crate::cli::ExposureArg::Hub,
                mode: Some(ConnectMode::Bridge),
                config_path: Some(client_cfg_path),
                dry_run: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(http_mcp_init_status(port, &tok_http).await, 401);

        handle.shutdown_and_wait().await.unwrap();
    }
}
