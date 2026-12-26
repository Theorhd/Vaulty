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
    ClientBinding, ClientTransportKind, Config, ExposureMode, LifecycleMode, ProfileConfig,
    ServerConfig, TransportKind, UserSecretPolicy,
};
use vaulty_core::ipc::{
    ApprovalRequestDto, CloudClientSummary, DaemonEvent, DaemonStatusSnapshot, IpcRequest,
    IpcResponse, PairingSessionDto, RedactedString,
};
use vaulty_core::policy::{is_valid_canonical_rule, ToolFilter};
use vaulty_core::{Platform, VaultyPaths};
use vaulty_remote::StateStore;
use vaulty_vault::envelope::KdfMode;
use vaulty_vault::keyring_backend::OsKeyringMasterKey;
use vaulty_vault::{FileVaultStore, InMemorySecretStore, SecretNamespace, SecretStore, VaultError};
use zeroize::Zeroizing;

use crate::bridge::{ensure_daemon_running, run_bridge};
use crate::cli::{
    AddServerArgs, ApproveArgs, CloudCommands, Commands, ConnectArgs, ConnectMode, DisconnectArgs,
    EditServerArgs, ImportArgs, ProfileCommands, SecretCommands, SecretKindArg, SecretSetArgs,
};
use crate::daemon::{run_daemon_until_signal, SecretsListResponse, UserSecretMetadata};
use crate::doctor::{format_doctor_report, run_doctor, DoctorFailed};
use crate::ipc_transport::{parse_ndjson_line, read_ndjson_line, IpcClient};

const IPC_TIMEOUT: Duration = Duration::from_secs(3);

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

        Commands::Doctor => handle_doctor(paths, json_output).await,
    }
}

// ---------------------------------------------------------------------------
// Config & IPC helpers
// ---------------------------------------------------------------------------

fn load_or_default_config(paths: &VaultyPaths) -> anyhow::Result<Config> {
    let cfg_path = paths.config_file();
    if cfg_path.exists() {
        Config::load_from(&cfg_path)
            .with_context(|| format!("failed to load config from {}", cfg_path.display()))
    } else {
        Ok(Config::default())
    }
}

fn save_config_validated(paths: &VaultyPaths, cfg: &Config) -> anyhow::Result<()> {
    paths
        .ensure_dirs()
        .context("failed to create Vaulty dirs")?;
    cfg.validate().context("configuration validation failed")?;
    cfg.save_to(&paths.config_file())
        .with_context(|| format!("failed to save config to {}", paths.config_file().display()))
}

async fn send_ipc(paths: &VaultyPaths, req: &IpcRequest) -> anyhow::Result<IpcResponse> {
    let endpoint = paths.ipc_endpoint();
    tokio::time::timeout(IPC_TIMEOUT, IpcClient::request(&endpoint, req))
        .await
        .with_context(|| format!("timed out waiting for Vaulty daemon at `{endpoint}`"))?
        .with_context(|| format!("failed to reach Vaulty daemon at `{endpoint}`"))
}

async fn is_daemon_running(paths: &VaultyPaths) -> bool {
    let endpoint = paths.ipc_endpoint();
    matches!(
        tokio::time::timeout(
            Duration::from_millis(500),
            IpcClient::request(&endpoint, &IpcRequest::Ping),
        )
        .await,
        Ok(Ok(IpcResponse::Ok { .. }))
    )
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

fn confirm_action(prompt: &str, yes: bool) -> anyhow::Result<bool> {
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
    if key.trim().is_empty()
        || key.contains('{')
        || key.contains('}')
        || key.contains(':')
        || key.chars().any(char::is_whitespace)
    {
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

fn ensure_unlocked_vault_for_write(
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

fn print_json<T: Serialize>(value: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

// ---------------------------------------------------------------------------
// Servers: add, ls, edit, rm, enable, disable, restart, import
// ---------------------------------------------------------------------------

pub async fn handle_add(paths: &VaultyPaths, args: AddServerArgs) -> anyhow::Result<()> {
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

    let server_cfg = ServerConfig {
        enabled: !args.disabled,
        transport,
        command: args.command,
        args: args.args,
        env,
        url: args.url,
        headers,
        lifecycle: args.mode.into(),
        idle_timeout_secs: args.idle_timeout,
    };

    cfg.servers.insert(args.name.clone(), server_cfg);

    let target_profile = args.profile.as_deref().unwrap_or("default");
    if let Some(profile) = cfg.profiles.get_mut(target_profile) {
        if !profile.servers.contains(&args.name) {
            profile.servers.push(args.name.clone());
        }
    } else if args.profile.is_some() {
        bail!("unknown profile '{target_profile}' (create it first with `vaulty profile create`)");
    }

    save_config_validated(paths, &cfg)?;
    notify_reload_if_running(paths).await;
    println!("Added server '{}'.", args.name);
    Ok(())
}

#[derive(Debug, Serialize)]
struct ServerListEntry {
    name: String,
    enabled: bool,
    transport: TransportKind,
    lifecycle: LifecycleMode,
    target: String,
    profiles: Vec<String>,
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
        println!(
            "{}  [{}]  {:?}/{:?}  {}  (profiles: {})",
            entry.name, state, entry.transport, entry.lifecycle, entry.target, profiles
        );
    }
    Ok(())
}

pub async fn handle_edit(paths: &VaultyPaths, args: EditServerArgs) -> anyhow::Result<()> {
    if args.cwd.is_some() {
        bail!("--cwd is not yet supported in config.toml v1");
    }

    let mut cfg = load_or_default_config(paths)?;
    let Some(srv) = cfg.servers.get_mut(&args.name) else {
        bail!("unknown server '{}'", args.name);
    };

    if let Some(t) = args.transport {
        srv.transport = t.into();
    }
    if let Some(cmd) = args.command {
        srv.command = Some(cmd);
    }
    if let Some(url) = args.url {
        srv.url = Some(url);
    }
    if !args.args.is_empty() {
        srv.args = args.args;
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

    save_config_validated(paths, &cfg)?;
    notify_reload_if_running(paths).await;
    println!("Updated server '{}'.", args.name);
    Ok(())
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
    errors: Vec<(String, String)>,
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
        if json_output {
            return print_json(&ImportJsonOutput {
                dry_run: true,
                imported_servers: summary.imported_servers,
                skipped_duplicates: summary.skipped_duplicates,
                migrated_secret_keys: summary.migrated_secret_keys,
                errors: summary.errors,
            });
        }
        println!(
            "Dry run: {} server(s) to import, {} duplicate(s) skipped, {} secret key(s) to migrate.",
            summary.imported_servers.len(),
            summary.skipped_duplicates.len(),
            summary.migrated_secret_keys.len()
        );
        for s in &summary.imported_servers {
            println!("  + {s}");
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

    let store = ensure_unlocked_vault_for_write(paths, false)?;
    let summary = import_from_clients(&targets, &mut cfg, store.as_ref())?;
    store.lock();

    if !summary.imported_servers.is_empty() {
        save_config_validated(paths, &cfg)?;
        notify_reload_if_running(paths).await;
    }

    if json_output {
        return print_json(&ImportJsonOutput {
            dry_run: false,
            imported_servers: summary.imported_servers,
            skipped_duplicates: summary.skipped_duplicates,
            migrated_secret_keys: summary.migrated_secret_keys,
            errors: summary.errors,
        });
    }

    println!(
        "Imported {} server(s), skipped {} duplicate(s), migrated {} secret key(s).",
        summary.imported_servers.len(),
        summary.skipped_duplicates.len(),
        summary.migrated_secret_keys.len()
    );
    for (cid, err) in &summary.errors {
        eprintln!("  ! [{cid}] {err}");
    }
    Ok(())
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

    // For passphrase vaults, avoid reading passphrase from the same piped stdin already used for the secret.
    let store = ensure_unlocked_vault_for_write(paths, false)?;
    store
        .set(ns, &args.key, value)
        .context("failed to store secret in vault")?;
    store.lock();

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
        notify_reload_if_running(paths).await;
    }

    if is_daemon_running(paths).await {
        eprintln!(
            "Note: daemon is running; run `vaulty lock && vaulty unlock` (or `vaulty down && vaulty up`) so it reloads updated vault.enc."
        );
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
    let store = ensure_unlocked_vault_for_write(paths, false)?;
    let (removed_user, removed_infra) = match kind {
        Some(SecretKindArg::User) => (store.delete(SecretNamespace::User, key)?, false),
        Some(SecretKindArg::Infra) => (false, store.delete(SecretNamespace::Infra, key)?),
        None => {
            let u = store.delete(SecretNamespace::User, key)?;
            let i = store.delete(SecretNamespace::Infra, key)?;
            (u, i)
        }
    };
    store.lock();

    let mut cfg = load_or_default_config(paths)?;
    let removed_policy =
        matches!(kind, None | Some(SecretKindArg::User)) && cfg.user_secrets.remove(key).is_some();
    if removed_policy {
        save_config_validated(paths, &cfg)?;
        notify_reload_if_running(paths).await;
    }

    if !removed_user && !removed_infra && !removed_policy {
        bail!("secret '{key}' not found");
    }

    if is_daemon_running(paths).await {
        eprintln!(
            "Note: daemon is running; run `vaulty lock && vaulty unlock` (or `vaulty down && vaulty up`) so it reloads updated vault.enc."
        );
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
    let mut registered_token: Option<Zeroizing<String>> = None;
    let state_store = if transport == ClientTransportKind::Http {
        let store = StateStore::new(paths.state_file())
            .context("failed to open state.json for loopback token registration")?;
        let token = store
            .register_local_token(&args.client, &profile_name)
            .context("failed to register loopback bearer token")?;
        registered_token = Some(token);
        Some(store)
    } else {
        None
    };

    let plan_res = connector.plan_connect(
        existing_raw.as_deref(),
        &target_path,
        &binding,
        cfg.daemon.port,
        registered_token.as_deref().map(String::as_str),
        &vaulty_bin,
        &servers_list,
    );

    let plan = match plan_res {
        Ok(p) => p,
        Err(err) => {
            if let Some(store) = &state_store {
                let _ = store.revoke_local_tokens_for_client(&args.client);
            }
            return Err(err.into());
        }
    };

    let backup = match apply_connect_plan(&paths.backups_dir(), &plan) {
        Ok(b) => b,
        Err(err) => {
            if let Some(store) = &state_store {
                let _ = store.revoke_local_tokens_for_client(&args.client);
            }
            return Err(err.into());
        }
    };

    let mut updated_binding = binding;
    updated_binding.managed_entries = plan.managed_entries.clone();
    cfg.clients.insert(args.client.clone(), updated_binding);
    if let Err(err) = save_config_validated(paths, &cfg) {
        if let Some(store) = &state_store {
            let _ = store.revoke_local_tokens_for_client(&args.client);
        }
        return Err(err);
    }

    let safe_diff = match &registered_token {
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
    if transport == ClientTransportKind::Http && is_daemon_running(paths).await {
        eprintln!(
            "Note: daemon caches state.json at startup; run `vaulty down && vaulty up` to activate the new loopback bearer token."
        );
    }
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

    let mut revoked_tokens = 0usize;
    if paths.state_file().exists() {
        let store = StateStore::new(paths.state_file())
            .context("failed to open state.json to revoke loopback tokens")?;
        revoked_tokens = store.revoke_local_tokens_for_client(&args.client)?;
    }

    notify_reload_if_running(paths).await;
    if revoked_tokens > 0 && is_daemon_running(paths).await {
        eprintln!(
            "Note: daemon caches state.json at startup; run `vaulty down && vaulty up` so token revocation takes effect immediately."
        );
    }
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
        println!("{line}");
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Cursor;

    use clap::Parser;
    use tempfile::tempdir;

    use super::*;
    use crate::cli::Cli;

    fn test_paths(dir: &tempfile::TempDir) -> VaultyPaths {
        let home = dir.path().to_string_lossy().to_string();
        VaultyPaths::resolve_with(Platform::current(), |k| match k {
            "VAULTY_HOME" => Some(home.clone()),
            "USER" => Some("cli-tester".to_string()),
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
}
