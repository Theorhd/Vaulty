use std::env;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use vaulty_assets::{
    compute_asset_statuses, delete_asset_blob, import_discovered_assets, load_asset_blob,
    pull_asset, save_asset_blob, sync_assets, uninstall_asset, AssetBundle, AssetSyncState,
    AssetTargetStatus, BundleLayout, DriftStatus, ImportAssetsOptions, ImportAssetsReport,
    PullReport, SyncAction, SyncExecutionReport, SyncOptions, UninstallReport,
};
use vaulty_clients::find_client_asset_layout;
use vaulty_core::config::{is_valid_asset_id, AssetConfig, AssetKind, AssetScope, Config};
use vaulty_core::ipc::{DaemonEvent, IpcRequest, IpcResponse};
use vaulty_core::{Platform, VaultyPaths};
use vaulty_vault::SecretStore;

use crate::cli::{
    AssetAddArgs, AssetCommands, AssetImportArgs, AssetLsArgs, AssetPullArgs, AssetRmArgs,
    AssetShowArgs, AssetStatusArgs, AssetSyncArgs, AssetUninstallArgs,
};
use crate::commands::{
    confirm_action, ensure_unlocked_vault_for_write, load_or_default_config, print_json,
    save_config_validated, try_send_ipc,
};
use crate::daemon::DaemonState;

/// Summary row returned by `ListAssets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetListItem {
    pub id: String,
    pub kind: AssetKind,
    pub scope: AssetScope,
    pub enabled: bool,
    pub sensitive: bool,
    pub description: String,
    pub tags: Vec<String>,
    pub bundle_sha256: String,
    pub clients: Vec<String>,
    pub targets: Vec<String>,
    pub projects: Vec<String>,
}

/// File entry metadata returned by `ShowAsset` (never includes raw content).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetFileSummary {
    pub rel_path: String,
    pub executable: bool,
    pub sha256: String,
    pub size_bytes: usize,
}

/// Detailed view returned by `ShowAsset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetShowResponse {
    pub asset: AssetListItem,
    #[serde(default)]
    pub layout: Option<BundleLayout>,
    #[serde(default)]
    pub files: Vec<AssetFileSummary>,
    #[serde(default)]
    pub cat_content: Option<String>,
}

/// Result returned by `AddAsset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddAssetResponse {
    pub id: String,
    pub kind: AssetKind,
    pub scope: AssetScope,
    pub bundle_sha256: String,
    pub file_count: usize,
    pub overwritten: bool,
}

/// Result returned by `RemoveAsset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveAssetResponse {
    pub id: String,
    pub removed_blob: bool,
    #[serde(default)]
    pub uninstalled_targets: Vec<PathBuf>,
}

fn live_env(key: &str) -> Option<String> {
    env::var(key).ok()
}

fn absolutize_path(path: &Path) -> anyhow::Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = env::current_dir().context("failed to determine current working directory")?;
    Ok(cwd.join(path))
}

fn absolutize_if_not_client_id(raw: &str) -> anyhow::Result<String> {
    if find_client_asset_layout(raw).is_some()
        || raw.starts_with('~')
        || Path::new(raw).is_absolute()
    {
        return Ok(raw.to_string());
    }
    let abs = absolutize_path(Path::new(raw))?;
    Ok(abs.to_string_lossy().into_owned())
}

fn infer_asset_kind(source: &Path) -> AssetKind {
    if source.is_dir() && source.join("SKILL.md").is_file() {
        return AssetKind::Skill;
    }
    if source
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "SKILL.md")
    {
        return AssetKind::Skill;
    }
    if let Some(ext) = source.extension().and_then(|e| e.to_str()) {
        if matches!(ext, "mdc") {
            return AssetKind::Rule;
        }
    }
    AssetKind::File
}

fn asset_list_item(id: &str, cfg: &AssetConfig) -> AssetListItem {
    AssetListItem {
        id: id.to_string(),
        kind: cfg.kind,
        scope: cfg.scope,
        enabled: cfg.enabled,
        sensitive: cfg.sensitive,
        description: cfg.description.clone(),
        tags: cfg.tags.clone(),
        bundle_sha256: cfg.bundle_sha256.clone(),
        clients: cfg.clients.clone(),
        targets: cfg.targets.clone(),
        projects: cfg.projects.clone(),
    }
}

// ---------------------------------------------------------------------------
// Core asset operations (shared between standalone CLI and daemon IPC)
// ---------------------------------------------------------------------------

pub fn exec_list_assets(
    config: &Config,
    kind: Option<AssetKind>,
    scope: Option<AssetScope>,
    client: Option<&str>,
) -> Vec<AssetListItem> {
    config
        .assets
        .iter()
        .filter(|(_, cfg)| kind.is_none_or(|k| cfg.kind == k))
        .filter(|(_, cfg)| scope.is_none_or(|s| cfg.scope == s))
        .filter(|(_, cfg)| {
            client.is_none_or(|c| cfg.clients.is_empty() || cfg.clients.iter().any(|x| x == c))
        })
        .map(|(id, cfg)| asset_list_item(id, cfg))
        .collect()
}

pub fn exec_show_asset(
    paths: &VaultyPaths,
    config: &Config,
    store: Option<&dyn SecretStore>,
    id: &str,
    include_files: bool,
    cat_file: Option<&str>,
    reveal_sensitive: bool,
) -> anyhow::Result<AssetShowResponse> {
    let cfg = config
        .assets
        .get(id)
        .ok_or_else(|| anyhow::anyhow!("asset '{id}' not found"))?;
    let mut layout = None;
    let mut files = Vec::new();
    let mut cat_content = None;

    if include_files || cat_file.is_some() {
        let store = store.ok_or_else(|| {
            anyhow::anyhow!("vault must be unlocked to inspect bundle files or contents")
        })?;
        let bundle = load_asset_blob(paths, id, store)?;
        layout = Some(bundle.layout);
        if include_files {
            for e in &bundle.entries {
                let bytes = e.decode_bytes()?;
                files.push(AssetFileSummary {
                    rel_path: e.rel_path.clone(),
                    executable: e.executable,
                    sha256: e.sha256.clone(),
                    size_bytes: bytes.len(),
                });
            }
        }
        if let Some(wanted) = cat_file {
            if cfg.sensitive && !reveal_sensitive {
                bail!(
                    "asset '{id}' is marked sensitive; pass --reveal-sensitive to print file contents"
                );
            }
            let entry = bundle
                .entries
                .iter()
                .find(|e| e.rel_path == wanted)
                .ok_or_else(|| anyhow::anyhow!("file '{wanted}' not found inside asset '{id}'"))?;
            let bytes = entry.decode_bytes()?;
            let text = String::from_utf8(bytes.to_vec())
                .map_err(|_| anyhow::anyhow!("file '{wanted}' is binary and cannot be printed"))?;
            cat_content = Some(text);
        }
    }

    Ok(AssetShowResponse {
        asset: asset_list_item(id, cfg),
        layout,
        files,
        cat_content,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn exec_add_asset(
    paths: &VaultyPaths,
    config: &mut Config,
    store: &dyn SecretStore,
    id: &str,
    source_path: &Path,
    kind_opt: Option<AssetKind>,
    scope: AssetScope,
    clients: Vec<String>,
    targets: Vec<String>,
    projects: Vec<String>,
    description: String,
    tags: Vec<String>,
    sensitive: bool,
    allow_secrets: bool,
    overwrite: bool,
) -> anyhow::Result<AddAssetResponse> {
    if !is_valid_asset_id(id) {
        bail!("invalid asset id '{id}'");
    }
    let overwritten = config.assets.contains_key(id);
    if overwritten && !overwrite {
        bail!("asset '{id}' already exists (pass --overwrite to update)");
    }
    let kind = kind_opt.unwrap_or_else(|| infer_asset_kind(source_path));
    if kind == AssetKind::File && targets.is_empty() {
        bail!("assets of kind 'file' require at least one --target <path>");
    }

    let bundle = AssetBundle::from_path(source_path, kind, allow_secrets)?;

    let mut cfg_entry = AssetConfig::new(kind, scope, bundle.bundle_sha256.clone());
    cfg_entry.description = description;
    cfg_entry.tags = tags;
    cfg_entry.sensitive = sensitive;
    cfg_entry.clients = clients;
    cfg_entry.targets = targets;
    cfg_entry.projects = projects;

    let mut candidate_cfg = config.clone();
    candidate_cfg
        .assets
        .insert(id.to_string(), cfg_entry.clone());
    candidate_cfg.validate()?;

    save_asset_blob(paths, id, &bundle, store)?;
    *config = candidate_cfg;
    save_config_validated(paths, config)?;

    Ok(AddAssetResponse {
        id: id.to_string(),
        kind,
        scope,
        bundle_sha256: bundle.bundle_sha256.clone(),
        file_count: bundle.entries.len(),
        overwritten,
    })
}

pub fn exec_status(
    paths: &VaultyPaths,
    config: &Config,
    store: &dyn SecretStore,
    id: Option<&str>,
    kind: Option<AssetKind>,
    client: Option<&str>,
    project: Option<&Path>,
) -> anyhow::Result<Vec<AssetTargetStatus>> {
    let state = AssetSyncState::load_from(&paths.assets_state_file())?;
    let rows = compute_asset_statuses(
        paths,
        config,
        store,
        &state,
        id,
        kind,
        client,
        project,
        Platform::current(),
        &live_env,
    )?;
    Ok(rows)
}

pub fn exec_sync(
    paths: &VaultyPaths,
    config: &Config,
    store: &dyn SecretStore,
    opts: &SyncOptions,
) -> anyhow::Result<SyncExecutionReport> {
    let mut state = AssetSyncState::load_from(&paths.assets_state_file())?;
    let report = sync_assets(
        paths,
        config,
        store,
        &mut state,
        opts,
        Platform::current(),
        &live_env,
    )?;
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
pub fn exec_pull(
    paths: &VaultyPaths,
    config: &mut Config,
    store: &dyn SecretStore,
    id: &str,
    from: &str,
    project: Option<&Path>,
    dry_run: bool,
    allow_secrets: bool,
) -> anyhow::Result<PullReport> {
    let mut state = AssetSyncState::load_from(&paths.assets_state_file())?;
    let report = pull_asset(
        paths,
        config,
        store,
        &mut state,
        id,
        from,
        project,
        dry_run,
        allow_secrets,
        Platform::current(),
        &live_env,
    )?;
    if !dry_run && report.changed {
        save_config_validated(paths, config)?;
    }
    Ok(report)
}

pub fn exec_import(
    paths: &VaultyPaths,
    config: &mut Config,
    store: &dyn SecretStore,
    opts: &ImportAssetsOptions,
) -> anyhow::Result<ImportAssetsReport> {
    let mut state = AssetSyncState::load_from(&paths.assets_state_file())?;
    let report = import_discovered_assets(
        paths,
        config,
        store,
        &mut state,
        opts,
        Platform::current(),
        &live_env,
    )?;
    if !opts.dry_run && !report.imported.is_empty() {
        save_config_validated(paths, config)?;
    }
    Ok(report)
}

pub fn exec_uninstall(
    paths: &VaultyPaths,
    config: &Config,
    store: &dyn SecretStore,
    id: &str,
    clients: &[String],
    project: Option<&Path>,
    dry_run: bool,
) -> anyhow::Result<UninstallReport> {
    let mut state = AssetSyncState::load_from(&paths.assets_state_file())?;
    let report = uninstall_asset(
        paths,
        config,
        store,
        &mut state,
        id,
        clients,
        project,
        dry_run,
        Platform::current(),
        &live_env,
    )?;
    Ok(report)
}

pub fn exec_remove(
    paths: &VaultyPaths,
    config: &mut Config,
    store: Option<&dyn SecretStore>,
    id: &str,
    uninstall: bool,
) -> anyhow::Result<RemoveAssetResponse> {
    if !config.assets.contains_key(id) {
        bail!("asset '{id}' not found");
    }
    let mut state = AssetSyncState::load_from(&paths.assets_state_file())?;
    let mut uninstalled_targets = Vec::new();
    if uninstall {
        let store = store.ok_or_else(|| {
            anyhow::anyhow!("vault must be unlocked to uninstall asset '{id}' before removal")
        })?;
        let un = uninstall_asset(
            paths,
            config,
            store,
            &mut state,
            id,
            &[],
            None,
            false,
            Platform::current(),
            &live_env,
        )?;
        uninstalled_targets = un.removed_targets;
    }

    config.assets.remove(id);
    for profile in config.profiles.values_mut() {
        profile.assets.retain(|a| a != id);
    }
    save_config_validated(paths, config)?;
    let removed_blob = delete_asset_blob(paths, id)?;
    state.remove_all_for_asset(id);
    state.save_to(&paths.assets_state_file())?;

    Ok(RemoveAssetResponse {
        id: id.to_string(),
        removed_blob,
        uninstalled_targets,
    })
}

pub fn exec_toggle(
    paths: &VaultyPaths,
    config: &mut Config,
    id: &str,
    enabled: bool,
) -> anyhow::Result<()> {
    let entry = config
        .assets
        .get_mut(id)
        .ok_or_else(|| anyhow::anyhow!("asset '{id}' not found"))?;
    entry.enabled = enabled;
    save_config_validated(paths, config)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Daemon IPC handler (keeps asset_master_key strictly inside daemon process)
// ---------------------------------------------------------------------------

fn ok_json<T: Serialize>(value: &T) -> IpcResponse {
    match IpcResponse::ok(value) {
        Ok(resp) => resp,
        Err(err) => IpcResponse::error("internal_error", err.to_string()),
    }
}

pub async fn handle_asset_control_request(state: &DaemonState, request: IpcRequest) -> IpcResponse {
    match request {
        IpcRequest::ListAssets {
            kind,
            scope,
            client,
        } => {
            let cfg = state.config.read().await.clone();
            let items = exec_list_assets(&cfg, kind, scope, client.as_deref());
            ok_json(&items)
        }
        IpcRequest::ShowAsset {
            id,
            include_files,
            cat_file,
            reveal_sensitive,
        } => {
            let cfg = state.config.read().await.clone();
            let paths = state.paths.clone();
            let store = Arc::clone(&state.store);
            let res = tokio::task::spawn_blocking(move || {
                let store_opt = store
                    .is_unlocked()
                    .then_some(store.as_ref() as &dyn SecretStore);
                exec_show_asset(
                    &paths,
                    &cfg,
                    store_opt,
                    &id,
                    include_files,
                    cat_file.as_deref(),
                    reveal_sensitive,
                )
            })
            .await;
            match res {
                Ok(Ok(data)) => ok_json(&data),
                Ok(Err(e)) => IpcResponse::error("asset_error", e.to_string()),
                Err(e) => IpcResponse::error("internal_error", e.to_string()),
            }
        }
        IpcRequest::AssetStatus {
            id,
            kind,
            client,
            project,
        } => {
            if !state.store.is_unlocked() {
                return IpcResponse::error("vault_locked", "vault is locked; unlock first");
            }
            let cfg = state.config.read().await.clone();
            let paths = state.paths.clone();
            let store = Arc::clone(&state.store);
            let res = tokio::task::spawn_blocking(move || {
                let proj_pb = project.map(PathBuf::from);
                exec_status(
                    &paths,
                    &cfg,
                    store.as_ref(),
                    id.as_deref(),
                    kind,
                    client.as_deref(),
                    proj_pb.as_deref(),
                )
            })
            .await;
            match res {
                Ok(Ok(rows)) => ok_json(&rows),
                Ok(Err(e)) => IpcResponse::error("asset_error", e.to_string()),
                Err(e) => IpcResponse::error("internal_error", e.to_string()),
            }
        }
        IpcRequest::AddAsset {
            id,
            source_path,
            kind,
            scope,
            clients,
            targets,
            projects,
            description,
            tags,
            sensitive,
            allow_secrets,
            overwrite,
        } => {
            if !state.store.is_unlocked() {
                return IpcResponse::error("vault_locked", "vault is locked; unlock first");
            }
            let _guard = state.config_mutation_lock.lock().await;
            let mut cfg = state.config.read().await.clone();
            let paths = state.paths.clone();
            let store = Arc::clone(&state.store);
            let res = tokio::task::spawn_blocking(move || {
                let out = exec_add_asset(
                    &paths,
                    &mut cfg,
                    store.as_ref(),
                    &id,
                    Path::new(&source_path),
                    kind,
                    scope,
                    clients,
                    targets,
                    projects,
                    description,
                    tags,
                    sensitive,
                    allow_secrets,
                    overwrite,
                )?;
                Ok::<_, anyhow::Error>((out, cfg))
            })
            .await;
            match res {
                Ok(Ok((out, new_cfg))) => {
                    *state.config.write().await = new_cfg;
                    let _ = state.events_tx.send(DaemonEvent::AssetsChanged);
                    ok_json(&out)
                }
                Ok(Err(e)) => IpcResponse::error("asset_error", e.to_string()),
                Err(e) => IpcResponse::error("internal_error", e.to_string()),
            }
        }
        IpcRequest::ImportAssets {
            clients,
            kinds,
            project,
            prefer,
            dry_run,
            allow_secrets,
        } => {
            if !state.store.is_unlocked() {
                return IpcResponse::error("vault_locked", "vault is locked; unlock first");
            }
            let _guard = state.config_mutation_lock.lock().await;
            let mut cfg = state.config.read().await.clone();
            let paths = state.paths.clone();
            let store = Arc::clone(&state.store);
            let opts = ImportAssetsOptions {
                clients,
                kinds,
                project: project.map(PathBuf::from),
                prefer,
                dry_run,
                allow_secrets,
            };
            let res = tokio::task::spawn_blocking(move || {
                let out = exec_import(&paths, &mut cfg, store.as_ref(), &opts)?;
                Ok::<_, anyhow::Error>((out, cfg))
            })
            .await;
            match res {
                Ok(Ok((out, new_cfg))) => {
                    if !dry_run && !out.imported.is_empty() {
                        *state.config.write().await = new_cfg;
                        let _ = state.events_tx.send(DaemonEvent::AssetsChanged);
                    }
                    ok_json(&out)
                }
                Ok(Err(e)) => IpcResponse::error("asset_error", e.to_string()),
                Err(e) => IpcResponse::error("internal_error", e.to_string()),
            }
        }
        IpcRequest::SyncAssets {
            id,
            kind,
            clients,
            project,
            all_projects,
            dry_run,
            force,
            prune,
        } => {
            if !state.store.is_unlocked() {
                return IpcResponse::error("vault_locked", "vault is locked; unlock first");
            }
            let _guard = state.config_mutation_lock.lock().await;
            let cfg = state.config.read().await.clone();
            let paths = state.paths.clone();
            let store = Arc::clone(&state.store);
            let opts = SyncOptions {
                asset_id: id,
                kind,
                clients,
                project: project.map(PathBuf::from),
                all_projects,
                dry_run,
                force,
                prune,
            };
            let res =
                tokio::task::spawn_blocking(move || exec_sync(&paths, &cfg, store.as_ref(), &opts))
                    .await;
            match res {
                Ok(Ok(report)) => {
                    if !dry_run && (report.created > 0 || report.updated > 0) {
                        let _ = state.events_tx.send(DaemonEvent::AssetsChanged);
                    }
                    ok_json(&report)
                }
                Ok(Err(e)) => IpcResponse::error("asset_error", e.to_string()),
                Err(e) => IpcResponse::error("internal_error", e.to_string()),
            }
        }
        IpcRequest::PullAsset {
            id,
            from,
            project,
            dry_run,
            allow_secrets,
        } => {
            if !state.store.is_unlocked() {
                return IpcResponse::error("vault_locked", "vault is locked; unlock first");
            }
            let _guard = state.config_mutation_lock.lock().await;
            let mut cfg = state.config.read().await.clone();
            let paths = state.paths.clone();
            let store = Arc::clone(&state.store);
            let res = tokio::task::spawn_blocking(move || {
                let proj_pb = project.map(PathBuf::from);
                let report = exec_pull(
                    &paths,
                    &mut cfg,
                    store.as_ref(),
                    &id,
                    &from,
                    proj_pb.as_deref(),
                    dry_run,
                    allow_secrets,
                )?;
                Ok::<_, anyhow::Error>((report, cfg))
            })
            .await;
            match res {
                Ok(Ok((report, new_cfg))) => {
                    if !dry_run && report.changed {
                        *state.config.write().await = new_cfg;
                        let _ = state.events_tx.send(DaemonEvent::AssetsChanged);
                    }
                    ok_json(&report)
                }
                Ok(Err(e)) => IpcResponse::error("asset_error", e.to_string()),
                Err(e) => IpcResponse::error("internal_error", e.to_string()),
            }
        }
        IpcRequest::UninstallAsset {
            id,
            clients,
            project,
            dry_run,
        } => {
            if !state.store.is_unlocked() {
                return IpcResponse::error("vault_locked", "vault is locked; unlock first");
            }
            let _guard = state.config_mutation_lock.lock().await;
            let cfg = state.config.read().await.clone();
            let paths = state.paths.clone();
            let store = Arc::clone(&state.store);
            let res = tokio::task::spawn_blocking(move || {
                let proj_pb = project.map(PathBuf::from);
                exec_uninstall(
                    &paths,
                    &cfg,
                    store.as_ref(),
                    &id,
                    &clients,
                    proj_pb.as_deref(),
                    dry_run,
                )
            })
            .await;
            match res {
                Ok(Ok(report)) => {
                    if !dry_run && !report.removed_targets.is_empty() {
                        let _ = state.events_tx.send(DaemonEvent::AssetsChanged);
                    }
                    ok_json(&report)
                }
                Ok(Err(e)) => IpcResponse::error("asset_error", e.to_string()),
                Err(e) => IpcResponse::error("internal_error", e.to_string()),
            }
        }
        IpcRequest::RemoveAsset { id, uninstall } => {
            let _guard = state.config_mutation_lock.lock().await;
            let mut cfg = state.config.read().await.clone();
            let paths = state.paths.clone();
            let store = Arc::clone(&state.store);
            let res = tokio::task::spawn_blocking(move || {
                let store_opt = store
                    .is_unlocked()
                    .then_some(store.as_ref() as &dyn SecretStore);
                let out = exec_remove(&paths, &mut cfg, store_opt, &id, uninstall)?;
                Ok::<_, anyhow::Error>((out, cfg))
            })
            .await;
            match res {
                Ok(Ok((out, new_cfg))) => {
                    *state.config.write().await = new_cfg;
                    let _ = state.events_tx.send(DaemonEvent::AssetsChanged);
                    ok_json(&out)
                }
                Ok(Err(e)) => IpcResponse::error("asset_error", e.to_string()),
                Err(e) => IpcResponse::error("internal_error", e.to_string()),
            }
        }
        IpcRequest::ToggleAsset { id, enabled } => {
            let _guard = state.config_mutation_lock.lock().await;
            let mut cfg = state.config.read().await.clone();
            let paths = state.paths.clone();
            let id_for_task = id.clone();
            let res = tokio::task::spawn_blocking(move || {
                exec_toggle(&paths, &mut cfg, &id_for_task, enabled)?;
                Ok::<_, anyhow::Error>(cfg)
            })
            .await;
            match res {
                Ok(Ok(new_cfg)) => {
                    *state.config.write().await = new_cfg;
                    let _ = state.events_tx.send(DaemonEvent::AssetsChanged);
                    ok_json(&serde_json::json!({ "id": id, "enabled": enabled }))
                }
                Ok(Err(e)) => IpcResponse::error("asset_error", e.to_string()),
                Err(e) => IpcResponse::error("internal_error", e.to_string()),
            }
        }
        _ => IpcResponse::error("invalid_request", "not an asset IPC request"),
    }
}

// ---------------------------------------------------------------------------
// CLI dispatcher (IPC-first with standalone fallback)
// ---------------------------------------------------------------------------

async fn try_ipc_typed<T: for<'de> Deserialize<'de>>(
    paths: &VaultyPaths,
    req: &IpcRequest,
) -> anyhow::Result<Option<T>> {
    let Some(resp) = try_send_ipc(paths, req).await? else {
        return Ok(None);
    };
    match resp {
        IpcResponse::Ok { data } => {
            let parsed =
                serde_json::from_value(data).context("failed to decode daemon asset response")?;
            Ok(Some(parsed))
        }
        IpcResponse::Error { code, message } => bail!("daemon error ({code}): {message}"),
    }
}

pub async fn dispatch_asset_command(
    paths: &VaultyPaths,
    action: AssetCommands,
    default_kind: Option<AssetKind>,
    json_output: bool,
) -> anyhow::Result<()> {
    match action {
        AssetCommands::Add(args) => handle_asset_add(paths, args, default_kind, json_output).await,
        AssetCommands::Import(args) => {
            handle_asset_import(paths, args, default_kind, json_output).await
        }
        AssetCommands::Ls(args) => handle_asset_ls(paths, args, default_kind, json_output).await,
        AssetCommands::Show(args) => handle_asset_show(paths, args, json_output).await,
        AssetCommands::Status(args) => {
            handle_asset_status(paths, args, default_kind, json_output).await
        }
        AssetCommands::Sync(args) => {
            handle_asset_sync(paths, args, default_kind, json_output).await
        }
        AssetCommands::Pull(args) => handle_asset_pull(paths, args, json_output).await,
        AssetCommands::Uninstall(args) => handle_asset_uninstall(paths, args, json_output).await,
        AssetCommands::Rm(args) => handle_asset_rm(paths, args, json_output).await,
        AssetCommands::Enable { id } => handle_asset_toggle(paths, &id, true, json_output).await,
        AssetCommands::Disable { id } => handle_asset_toggle(paths, &id, false, json_output).await,
    }
}

async fn handle_asset_add(
    paths: &VaultyPaths,
    args: AssetAddArgs,
    default_kind: Option<AssetKind>,
    json_output: bool,
) -> anyhow::Result<()> {
    let abs_source = absolutize_path(&args.path)?;
    let kind = args.kind.map(AssetKind::from).or(default_kind);
    let scope = AssetScope::from(args.scope);
    let abs_projects: Vec<String> = args
        .projects
        .iter()
        .map(|p| absolutize_path(p).map(|pb| pb.to_string_lossy().into_owned()))
        .collect::<anyhow::Result<Vec<_>>>()?;

    let req = IpcRequest::AddAsset {
        id: args.id.clone(),
        source_path: abs_source.to_string_lossy().into_owned(),
        kind,
        scope,
        clients: args.clients.clone(),
        targets: args.targets.clone(),
        projects: abs_projects.clone(),
        description: args.description.clone(),
        tags: args.tags.clone(),
        sensitive: args.sensitive,
        allow_secrets: args.allow_secrets,
        overwrite: args.overwrite,
    };

    let out: AddAssetResponse = if let Some(resp) = try_ipc_typed(paths, &req).await? {
        resp
    } else {
        let store = ensure_unlocked_vault_for_write(paths, false)?;
        let mut cfg = load_or_default_config(paths)?;
        exec_add_asset(
            paths,
            &mut cfg,
            store.as_ref(),
            &args.id,
            &abs_source,
            kind,
            scope,
            args.clients,
            args.targets,
            abs_projects,
            args.description,
            args.tags,
            args.sensitive,
            args.allow_secrets,
            args.overwrite,
        )?
    };

    if json_output {
        print_json(&out)?;
    } else {
        let verb = if out.overwritten { "Updated" } else { "Stored" };
        println!(
            "{verb} {} asset '{}' ({} file(s), sha256: {})",
            out.kind.as_str(),
            out.id,
            out.file_count,
            &out.bundle_sha256[..12.min(out.bundle_sha256.len())]
        );
    }
    Ok(())
}

async fn handle_asset_import(
    paths: &VaultyPaths,
    args: AssetImportArgs,
    default_kind: Option<AssetKind>,
    json_output: bool,
) -> anyhow::Result<()> {
    let mut kinds: Vec<AssetKind> = args.kinds.into_iter().map(AssetKind::from).collect();
    if kinds.is_empty() {
        if let Some(dk) = default_kind {
            kinds.push(dk);
        }
    }
    let abs_project = args.project.as_deref().map(absolutize_path).transpose()?;

    if !args.dry_run
        && !args.yes
        && !confirm_action(
            "Import discovered assets into encrypted Vaulty storage?",
            false,
        )?
    {
        println!("Aborted.");
        return Ok(());
    }

    let req = IpcRequest::ImportAssets {
        clients: args.clients.clone(),
        kinds: kinds.clone(),
        project: abs_project
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        prefer: args.prefer.clone(),
        dry_run: args.dry_run,
        allow_secrets: args.allow_secrets,
    };

    let report: ImportAssetsReport = if let Some(resp) = try_ipc_typed(paths, &req).await? {
        resp
    } else {
        let store = ensure_unlocked_vault_for_write(paths, false)?;
        let mut cfg = load_or_default_config(paths)?;
        let opts = ImportAssetsOptions {
            clients: args.clients,
            kinds,
            project: abs_project,
            prefer: args.prefer,
            dry_run: args.dry_run,
            allow_secrets: args.allow_secrets,
        };
        exec_import(paths, &mut cfg, store.as_ref(), &opts)?
    };

    if json_output {
        print_json(&report)?;
    } else {
        let prefix = if report.dry_run { "[dry-run] " } else { "" };
        println!(
            "{prefix}Imported: {} | Skipped existing: {} | Conflicts: {} | Errors: {}",
            report.imported.len(),
            report.skipped_existing.len(),
            report.conflicts.len(),
            report.errors.len()
        );
        for item in &report.imported {
            println!(
                "  + {} ({}, {}) from [{}]",
                item.asset_id,
                item.kind.as_str(),
                item.scope.as_str(),
                item.clients.join(", ")
            );
        }
        for c in &report.conflicts {
            println!(
                "  ! {} ({}) conflict across [{}]: {}",
                c.asset_id,
                c.kind.as_str(),
                c.clients.join(", "),
                c.reason
            );
        }
        for err in &report.errors {
            println!("  x {err}");
        }
    }
    Ok(())
}

async fn handle_asset_ls(
    paths: &VaultyPaths,
    args: AssetLsArgs,
    default_kind: Option<AssetKind>,
    json_output: bool,
) -> anyhow::Result<()> {
    let kind = args.kind.map(AssetKind::from).or(default_kind);
    let scope = args.scope.map(AssetScope::from);
    let req = IpcRequest::ListAssets {
        kind,
        scope,
        client: args.client.clone(),
    };

    let items: Vec<AssetListItem> = if let Some(resp) = try_ipc_typed(paths, &req).await? {
        resp
    } else {
        let cfg = load_or_default_config(paths)?;
        exec_list_assets(&cfg, kind, scope, args.client.as_deref())
    };

    if json_output {
        print_json(&items)?;
    } else if items.is_empty() {
        println!("No assets stored.");
    } else {
        println!(
            "{:<24} {:<9} {:<8} {:<8} {:<12} DESCRIPTION",
            "ID", "KIND", "SCOPE", "ENABLED", "SHA256"
        );
        for item in &items {
            let short_sha = &item.bundle_sha256[..12.min(item.bundle_sha256.len())];
            println!(
                "{:<24} {:<9} {:<8} {:<8} {:<12} {}",
                item.id,
                item.kind.as_str(),
                item.scope.as_str(),
                if item.enabled { "yes" } else { "no" },
                short_sha,
                item.description
            );
        }
    }
    Ok(())
}

async fn handle_asset_show(
    paths: &VaultyPaths,
    args: AssetShowArgs,
    json_output: bool,
) -> anyhow::Result<()> {
    let req = IpcRequest::ShowAsset {
        id: args.id.clone(),
        include_files: args.files,
        cat_file: args.cat.clone(),
        reveal_sensitive: args.reveal_sensitive,
    };

    let resp: AssetShowResponse = if let Some(r) = try_ipc_typed(paths, &req).await? {
        r
    } else {
        let cfg = load_or_default_config(paths)?;
        let store_opt = if args.files || args.cat.is_some() {
            Some(ensure_unlocked_vault_for_write(paths, false)?)
        } else {
            None
        };
        exec_show_asset(
            paths,
            &cfg,
            store_opt.as_deref().map(|s| s as &dyn SecretStore),
            &args.id,
            args.files,
            args.cat.as_deref(),
            args.reveal_sensitive,
        )?
    };

    if json_output {
        print_json(&resp)?;
    } else if let Some(content) = resp.cat_content {
        print!("{content}");
    } else {
        let a = &resp.asset;
        println!("Asset:       {}", a.id);
        println!("Kind:        {}", a.kind.as_str());
        println!("Scope:       {}", a.scope.as_str());
        println!("Enabled:     {}", a.enabled);
        println!("Sensitive:   {}", a.sensitive);
        println!("SHA-256:     {}", a.bundle_sha256);
        if !a.description.is_empty() {
            println!("Description: {}", a.description);
        }
        if !a.tags.is_empty() {
            println!("Tags:        {}", a.tags.join(", "));
        }
        if !a.clients.is_empty() {
            println!("Clients:     {}", a.clients.join(", "));
        }
        if !a.targets.is_empty() {
            println!("Targets:     {}", a.targets.join(", "));
        }
        if !resp.files.is_empty() {
            println!("Files ({}):", resp.files.len());
            for f in &resp.files {
                let exec = if f.executable { " +x" } else { "" };
                println!(
                    "  - {} ({} bytes{exec}, {})",
                    f.rel_path,
                    f.size_bytes,
                    &f.sha256[..12.min(f.sha256.len())]
                );
            }
        }
    }
    Ok(())
}

async fn handle_asset_status(
    paths: &VaultyPaths,
    args: AssetStatusArgs,
    default_kind: Option<AssetKind>,
    json_output: bool,
) -> anyhow::Result<()> {
    let kind = args.kind.map(AssetKind::from).or(default_kind);
    let abs_project = args.project.as_deref().map(absolutize_path).transpose()?;

    let req = IpcRequest::AssetStatus {
        id: args.id.clone(),
        kind,
        client: args.client.clone(),
        project: abs_project
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    };

    let rows: Vec<AssetTargetStatus> = if let Some(r) = try_ipc_typed(paths, &req).await? {
        r
    } else {
        let store = ensure_unlocked_vault_for_write(paths, false)?;
        let cfg = load_or_default_config(paths)?;
        exec_status(
            paths,
            &cfg,
            store.as_ref(),
            args.id.as_deref(),
            kind,
            args.client.as_deref(),
            abs_project.as_deref(),
        )?
    };

    if json_output {
        print_json(&rows)?;
    } else if rows.is_empty() {
        println!("No asset destinations matched.");
    } else {
        println!("{:<20} {:<14} {:<15} PATH", "ASSET", "CLIENT", "STATUS");
        for row in &rows {
            println!(
                "{:<20} {:<14} {:<15} {}",
                row.asset_id,
                row.client_id,
                row.drift.as_str(),
                row.path.display()
            );
        }
    }
    Ok(())
}

async fn handle_asset_sync(
    paths: &VaultyPaths,
    args: AssetSyncArgs,
    default_kind: Option<AssetKind>,
    json_output: bool,
) -> anyhow::Result<()> {
    let kind = args.kind.map(AssetKind::from).or(default_kind);
    let abs_project = args.project.as_deref().map(absolutize_path).transpose()?;

    let req = IpcRequest::SyncAssets {
        id: args.id.clone(),
        kind,
        clients: args.clients.clone(),
        project: abs_project
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        all_projects: args.all_projects,
        dry_run: args.dry_run,
        force: args.force,
        prune: args.prune,
    };

    let report: SyncExecutionReport = if let Some(r) = try_ipc_typed(paths, &req).await? {
        r
    } else {
        let store = ensure_unlocked_vault_for_write(paths, false)?;
        let cfg = load_or_default_config(paths)?;
        let opts = SyncOptions {
            asset_id: args.id,
            kind,
            clients: args.clients,
            project: abs_project,
            all_projects: args.all_projects,
            dry_run: args.dry_run,
            force: args.force,
            prune: args.prune,
        };
        exec_sync(paths, &cfg, store.as_ref(), &opts)?
    };

    if json_output {
        print_json(&report)?;
    } else {
        let prefix = if report.dry_run { "[dry-run] " } else { "" };
        println!(
            "{prefix}Sync summary: {} created, {} updated, {} in-sync, {} local-modified, {} conflicts",
            report.created,
            report.updated,
            report.skipped_in_sync,
            report.skipped_local_modified,
            report.conflicts
        );
        for item in &report.items {
            let tag = match item.action {
                SyncAction::Create => "+",
                SyncAction::Update => "~",
                SyncAction::SkipInSync => "=",
                SyncAction::SkipLocalModified => "M",
                SyncAction::BlockedConflict => "!",
            };
            println!(
                "  [{tag}] {} -> {} ({}) [{}]",
                item.asset_id,
                item.client_id,
                item.path.display(),
                item.drift.as_str()
            );
            if args.dry_run && !item.diff_preview.is_empty() {
                for line in item.diff_preview.lines().take(40) {
                    println!("      {line}");
                }
            }
        }
        for err in &report.errors {
            println!("  [x] {err}");
        }
    }

    if !args.dry_run && (report.conflicts > 0 || !report.errors.is_empty()) {
        bail!(
            "sync completed with {} conflict(s) and {} error(s); use --force or `vaulty asset pull` to resolve",
            report.conflicts,
            report.errors.len()
        );
    }
    Ok(())
}

async fn handle_asset_pull(
    paths: &VaultyPaths,
    args: AssetPullArgs,
    json_output: bool,
) -> anyhow::Result<()> {
    let from = absolutize_if_not_client_id(&args.from)?;
    let abs_project = args.project.as_deref().map(absolutize_path).transpose()?;

    let req = IpcRequest::PullAsset {
        id: args.id.clone(),
        from: from.clone(),
        project: abs_project
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        dry_run: args.dry_run,
        allow_secrets: args.allow_secrets,
    };

    let report: PullReport = if let Some(r) = try_ipc_typed(paths, &req).await? {
        r
    } else {
        let store = ensure_unlocked_vault_for_write(paths, false)?;
        let mut cfg = load_or_default_config(paths)?;
        exec_pull(
            paths,
            &mut cfg,
            store.as_ref(),
            &args.id,
            &from,
            abs_project.as_deref(),
            args.dry_run,
            args.allow_secrets,
        )?
    };

    if json_output {
        print_json(&report)?;
    } else {
        let prefix = if report.dry_run { "[dry-run] " } else { "" };
        if !report.changed {
            println!(
                "{prefix}Asset '{}' is already identical to '{}'.",
                report.asset_id, report.from
            );
        } else {
            println!(
                "{prefix}Pulled '{}' from '{}' ({} -> {})",
                report.asset_id,
                report.from,
                &report.old_sha256[..12.min(report.old_sha256.len())],
                &report.new_sha256[..12.min(report.new_sha256.len())]
            );
            if !report.diff_preview.is_empty() {
                println!("{}", report.diff_preview);
            }
        }
    }
    Ok(())
}

async fn handle_asset_uninstall(
    paths: &VaultyPaths,
    args: AssetUninstallArgs,
    json_output: bool,
) -> anyhow::Result<()> {
    let abs_project = args.project.as_deref().map(absolutize_path).transpose()?;

    let req = IpcRequest::UninstallAsset {
        id: args.id.clone(),
        clients: args.clients.clone(),
        project: abs_project
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        dry_run: args.dry_run,
    };

    let report: UninstallReport = if let Some(r) = try_ipc_typed(paths, &req).await? {
        r
    } else {
        let store = ensure_unlocked_vault_for_write(paths, false)?;
        let cfg = load_or_default_config(paths)?;
        exec_uninstall(
            paths,
            &cfg,
            store.as_ref(),
            &args.id,
            &args.clients,
            abs_project.as_deref(),
            args.dry_run,
        )?
    };

    if json_output {
        print_json(&report)?;
    } else {
        let prefix = if report.dry_run { "[dry-run] " } else { "" };
        println!(
            "{prefix}Uninstalled '{}' from {} target(s).",
            report.asset_id,
            report.removed_targets.len()
        );
        for p in &report.removed_targets {
            println!("  - {}", p.display());
        }
    }
    Ok(())
}

async fn handle_asset_rm(
    paths: &VaultyPaths,
    args: AssetRmArgs,
    json_output: bool,
) -> anyhow::Result<()> {
    if !confirm_action(
        &format!("Permanently remove asset '{}' from Vaulty?", args.id),
        args.yes,
    )? {
        println!("Aborted.");
        return Ok(());
    }

    let req = IpcRequest::RemoveAsset {
        id: args.id.clone(),
        uninstall: args.uninstall,
    };

    let out: RemoveAssetResponse = if let Some(r) = try_ipc_typed(paths, &req).await? {
        r
    } else {
        let store_opt = if args.uninstall {
            Some(ensure_unlocked_vault_for_write(paths, false)?)
        } else {
            None
        };
        let mut cfg = load_or_default_config(paths)?;
        exec_remove(
            paths,
            &mut cfg,
            store_opt.as_deref().map(|s| s as &dyn SecretStore),
            &args.id,
            args.uninstall,
        )?
    };

    if json_output {
        print_json(&out)?;
    } else {
        println!(
            "Removed asset '{}' (uninstalled from {} target(s)).",
            out.id,
            out.uninstalled_targets.len()
        );
    }
    Ok(())
}

async fn handle_asset_toggle(
    paths: &VaultyPaths,
    id: &str,
    enabled: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    let req = IpcRequest::ToggleAsset {
        id: id.to_string(),
        enabled,
    };

    if try_ipc_typed::<serde_json::Value>(paths, &req)
        .await?
        .is_none()
    {
        let mut cfg = load_or_default_config(paths)?;
        exec_toggle(paths, &mut cfg, id, enabled)?;
    }

    if json_output {
        print_json(&serde_json::json!({ "id": id, "enabled": enabled }))?;
    } else {
        println!(
            "Asset '{}' {}.",
            id,
            if enabled { "enabled" } else { "disabled" }
        );
    }
    Ok(())
}

/// Computes an aggregated drift label for an asset across its target rows (used by TUI).
#[must_use]
pub fn aggregate_asset_drift(statuses: &[AssetTargetStatus]) -> DriftStatus {
    if statuses.is_empty() {
        return DriftStatus::NotInstalled;
    }
    if statuses.iter().any(|s| s.drift == DriftStatus::Conflict) {
        return DriftStatus::Conflict;
    }
    if statuses
        .iter()
        .any(|s| s.drift == DriftStatus::LocalModified)
    {
        return DriftStatus::LocalModified;
    }
    if statuses.iter().any(|s| s.drift == DriftStatus::Outdated) {
        return DriftStatus::Outdated;
    }
    if statuses
        .iter()
        .any(|s| s.drift == DriftStatus::NotInstalled)
    {
        return DriftStatus::NotInstalled;
    }
    DriftStatus::InSync
}
