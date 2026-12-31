use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use vaulty_clients::{
    all_client_asset_layouts, compute_simple_diff, detect_clients_for_assets, expand_user_path,
    find_client_asset_layout, scan_client_assets, DiscoveredClientAsset, InstallStrategy,
};
use vaulty_core::config::{is_valid_asset_id, AssetConfig, AssetKind, AssetScope, Config};
use vaulty_core::paths::create_dir_secure;
use vaulty_core::{Platform, VaultyPaths};
use vaulty_vault::SecretStore;

use crate::envelope::{
    load_asset_blob, save_asset_blob, sha256_hex, validate_rel_path, AssetBundle, BundleLayout,
};
use crate::error::AssetError;
use crate::managed_section::{
    extract_managed_section, remove_managed_section, upsert_managed_section,
};
use crate::state::{AssetSyncState, DeploymentRecord};

/// 3-way drift state comparing Vaulty (`V`), last synced state (`S`), and disk (`D`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftStatus {
    InSync,
    NotInstalled,
    Outdated,
    LocalModified,
    Conflict,
}

impl DriftStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InSync => "in_sync",
            Self::NotInstalled => "not_installed",
            Self::Outdated => "outdated",
            Self::LocalModified => "local_modified",
            Self::Conflict => "conflict",
        }
    }
}

/// Planned action for a single `(asset, destination)` during `sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncAction {
    Create,
    Update,
    SkipInSync,
    SkipLocalModified,
    BlockedConflict,
}

/// Concrete resolved destination for an asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedTarget {
    pub target_key: String,
    pub client_id: String,
    pub display_name: String,
    pub scope: AssetScope,
    #[serde(default)]
    pub project_root: Option<PathBuf>,
    pub path: PathBuf,
    pub strategy: InstallStrategy,
}

/// Status snapshot for one `(asset_id, target)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetTargetStatus {
    pub asset_id: String,
    pub kind: AssetKind,
    pub target_key: String,
    pub client_id: String,
    pub display_name: String,
    pub scope: AssetScope,
    #[serde(default)]
    pub project_root: Option<PathBuf>,
    pub path: PathBuf,
    pub strategy: InstallStrategy,
    pub drift: DriftStatus,
    pub vault_sha256: String,
    #[serde(default)]
    pub state_sha256: Option<String>,
    #[serde(default)]
    pub disk_sha256: Option<String>,
}

/// Planned sync item with optional unified diff preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPlanItem {
    pub asset_id: String,
    pub target_key: String,
    pub client_id: String,
    pub path: PathBuf,
    pub strategy: InstallStrategy,
    pub drift: DriftStatus,
    pub action: SyncAction,
    #[serde(default)]
    pub diff_preview: String,
    #[serde(default)]
    pub backup_path: Option<PathBuf>,
}

/// Result of planning or executing a sync operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncExecutionReport {
    pub dry_run: bool,
    pub created: usize,
    pub updated: usize,
    pub skipped_in_sync: usize,
    pub skipped_local_modified: usize,
    pub conflicts: usize,
    pub errors: Vec<String>,
    pub items: Vec<SyncPlanItem>,
}

/// Options controlling `sync` execution.
#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    pub asset_id: Option<String>,
    pub kind: Option<AssetKind>,
    pub clients: Vec<String>,
    pub project: Option<PathBuf>,
    pub all_projects: bool,
    pub dry_run: bool,
    pub force: bool,
    pub prune: bool,
}

/// Result of `pull_asset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullReport {
    pub dry_run: bool,
    pub asset_id: String,
    pub from: String,
    pub source_path: PathBuf,
    pub old_sha256: String,
    pub new_sha256: String,
    pub changed: bool,
    pub diff_preview: String,
}

/// Result of `uninstall_asset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallReport {
    pub dry_run: bool,
    pub asset_id: String,
    pub removed_targets: Vec<PathBuf>,
    pub backups: Vec<PathBuf>,
}

/// Summary of an imported asset entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedAssetItem {
    pub asset_id: String,
    pub kind: AssetKind,
    pub scope: AssetScope,
    pub clients: Vec<String>,
    pub bundle_sha256: String,
}

/// Divergence encountered during multi-client `import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportConflictItem {
    pub asset_id: String,
    pub kind: AssetKind,
    pub clients: Vec<String>,
    pub reason: String,
}

/// Result of `import_discovered_assets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportAssetsReport {
    pub dry_run: bool,
    pub imported: Vec<ImportedAssetItem>,
    pub skipped_existing: Vec<String>,
    pub conflicts: Vec<ImportConflictItem>,
    pub errors: Vec<String>,
}

/// Options controlling `import_discovered_assets`.
#[derive(Debug, Clone, Default)]
pub struct ImportAssetsOptions {
    pub clients: Vec<String>,
    pub kinds: Vec<AssetKind>,
    pub project: Option<PathBuf>,
    pub prefer: Option<String>,
    pub dry_run: bool,
    pub allow_secrets: bool,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn normalize_managed_body(content: &str) -> String {
    let trimmed = content.trim_end_matches('\n');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}\n")
    }
}

/// Computes the canonical comparison hash of `bundle` under `strategy`.
///
/// - `DirectoryTree`: full `bundle.bundle_sha256` (includes relative paths + executable bits).
/// - `SingleFile`: SHA-256 of the single entry's raw content bytes (filename-independent so a
///   rule syncs cleanly across `.md`, `.mdc`, and `.instructions.md`).
/// - `ManagedSection`: SHA-256 of the normalized UTF-8 body placed inside managed markers.
pub fn effective_comparison_sha256(
    bundle: &AssetBundle,
    strategy: InstallStrategy,
) -> Result<String, AssetError> {
    match strategy {
        InstallStrategy::DirectoryTree => Ok(bundle.bundle_sha256.clone()),
        InstallStrategy::SingleFile => {
            let entry = bundle
                .entries
                .first()
                .ok_or_else(|| AssetError::InvalidEnvelope("bundle has no entries".into()))?;
            let bytes = entry.decode_bytes()?;
            Ok(sha256_hex(&bytes))
        }
        InstallStrategy::ManagedSection => {
            let text = bundle.single_entry_utf8()?;
            let normalized = normalize_managed_body(&text);
            Ok(sha256_hex(normalized.as_bytes()))
        }
    }
}

/// Evaluates the 3-way drift status given Vaulty hash `V`, last synced hash `S`, and disk hash `D`.
#[must_use]
pub fn evaluate_drift(
    vault_sha: &str,
    state_sha: Option<&str>,
    disk_sha: Option<&str>,
) -> DriftStatus {
    let Some(disk) = disk_sha else {
        return DriftStatus::NotInstalled;
    };
    match state_sha {
        Some(state) if state == vault_sha && disk == vault_sha => DriftStatus::InSync,
        Some(state) if state == vault_sha && disk != state => DriftStatus::LocalModified,
        Some(state) if disk == state && state != vault_sha => DriftStatus::Outdated,
        None if disk == vault_sha => DriftStatus::InSync,
        _ => DriftStatus::Conflict,
    }
}

/// Reads the current installed content on disk and computes its comparison SHA-256 (or `None` if absent).
pub fn read_disk_comparison_sha256(
    path: &Path,
    strategy: InstallStrategy,
    asset_id: &str,
) -> Result<Option<String>, AssetError> {
    match strategy {
        InstallStrategy::DirectoryTree => {
            if !path.exists() {
                return Ok(None);
            }
            if !path.is_dir() {
                return Ok(Some(sha256_hex(b"<non-directory>")));
            }
            match AssetBundle::from_path(path, AssetKind::File, true) {
                Ok(b) => Ok(Some(b.bundle_sha256.clone())),
                Err(AssetError::InvalidEnvelope(_)) => {
                    // Empty directory on disk
                    Ok(Some(sha256_hex(b"<empty-directory>")))
                }
                Err(e) => Err(e),
            }
        }
        InstallStrategy::SingleFile => {
            if !path.exists() {
                return Ok(None);
            }
            if !path.is_file() {
                return Ok(Some(sha256_hex(b"<non-file>")));
            }
            let bytes = fs::read(path)?;
            Ok(Some(sha256_hex(&bytes)))
        }
        InstallStrategy::ManagedSection => {
            if !path.exists() {
                return Ok(None);
            }
            let raw = fs::read_to_string(path)?;
            let Some(extracted) = extract_managed_section(&raw, asset_id, path)? else {
                return Ok(None);
            };
            let normalized = normalize_managed_body(&extracted);
            Ok(Some(sha256_hex(normalized.as_bytes())))
        }
    }
}

fn canonicalize_project_label(project: &Path) -> String {
    fs::canonicalize(project)
        .unwrap_or_else(|_| project.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// Resolves all target destinations for an asset according to its config and optional filters.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_targets_for_asset(
    asset_id: &str,
    asset_cfg: &AssetConfig,
    bundle_layout: Option<BundleLayout>,
    filter_clients: &[String],
    filter_project: Option<&Path>,
    all_projects: bool,
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
) -> Vec<ResolvedTarget> {
    let mut targets = Vec::new();
    let mut seen_keys = BTreeSet::new();

    // 1. Explicit custom targets (required for AssetKind::File, optional override for other kinds)
    if filter_clients.is_empty() && filter_project.is_none() {
        for raw in &asset_cfg.targets {
            if let Some(expanded) = expand_user_path(raw, platform, env_get) {
                let key = format!("custom::{}", expanded.to_string_lossy());
                if seen_keys.insert(key.clone()) {
                    let strategy = match bundle_layout {
                        Some(BundleLayout::Directory) => InstallStrategy::DirectoryTree,
                        _ => InstallStrategy::SingleFile,
                    };
                    targets.push(ResolvedTarget {
                        target_key: key,
                        client_id: "custom".to_string(),
                        display_name: "Custom Path".to_string(),
                        scope: asset_cfg.scope,
                        project_root: None,
                        path: expanded,
                        strategy,
                    });
                }
            }
        }
    }

    if asset_cfg.kind == AssetKind::File {
        return targets;
    }

    // 2. Client-backed targets
    let effective_scope = if filter_project.is_some() {
        AssetScope::Project
    } else {
        asset_cfg.scope
    };

    let project_roots: Vec<Option<PathBuf>> = match effective_scope {
        AssetScope::Global => vec![None],
        AssetScope::Project => {
            if let Some(proj) = filter_project {
                vec![Some(proj.to_path_buf())]
            } else if all_projects || !asset_cfg.projects.is_empty() {
                asset_cfg
                    .projects
                    .iter()
                    .filter_map(|p| expand_user_path(p, platform, env_get))
                    .map(Some)
                    .collect()
            } else {
                Vec::new()
            }
        }
    };

    let detected_global = detect_clients_for_assets(platform, env_get);

    for proj_opt in &project_roots {
        let candidate_clients: Vec<String> = if !filter_clients.is_empty() {
            filter_clients.to_vec()
        } else if !asset_cfg.clients.is_empty() {
            asset_cfg.clients.clone()
        } else if let Some(proj) = proj_opt {
            let marked: Vec<String> = all_client_asset_layouts()
                .into_iter()
                .filter(|l| l.supports(asset_cfg.kind) && l.has_project_marker(proj))
                .map(|l| l.client_id.to_string())
                .collect();
            if marked.is_empty() {
                detected_global.clone()
            } else {
                marked
            }
        } else {
            detected_global.clone()
        };

        for client_id in candidate_clients {
            let Some(layout) = find_client_asset_layout(&client_id) else {
                continue;
            };
            let Some(dest) = layout.resolve_destination(
                asset_cfg.kind,
                effective_scope,
                asset_id,
                proj_opt.as_deref(),
                platform,
                env_get,
            ) else {
                continue;
            };
            let key = match proj_opt {
                None => format!("global::{client_id}"),
                Some(proj) => format!("project::{}::{client_id}", canonicalize_project_label(proj)),
            };
            if seen_keys.insert(key.clone()) {
                targets.push(ResolvedTarget {
                    target_key: key,
                    client_id: dest.client_id,
                    display_name: dest.display_name,
                    scope: dest.scope,
                    project_root: dest.project_root,
                    path: dest.path,
                    strategy: dest.strategy,
                });
            }
        }
    }

    targets
}

/// Computes drift status for all matching assets across their resolved destinations.
#[allow(clippy::too_many_arguments)]
pub fn compute_asset_statuses(
    paths: &VaultyPaths,
    config: &Config,
    store: &dyn SecretStore,
    state: &AssetSyncState,
    asset_id: Option<&str>,
    kind_filter: Option<AssetKind>,
    client_filter: Option<&str>,
    project_filter: Option<&Path>,
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<AssetTargetStatus>, AssetError> {
    let filter_clients: Vec<String> = client_filter
        .map(|c| vec![c.to_string()])
        .unwrap_or_default();
    let mut rows = Vec::new();

    for (id, cfg) in &config.assets {
        if let Some(wanted) = asset_id {
            if id != wanted {
                continue;
            }
        }
        if let Some(k) = kind_filter {
            if cfg.kind != k {
                continue;
            }
        }
        let bundle = load_asset_blob(paths, id, store)?;
        let targets = resolve_targets_for_asset(
            id,
            cfg,
            Some(bundle.layout),
            &filter_clients,
            project_filter,
            true,
            platform,
            env_get,
        );
        for target in targets {
            let vault_sha = effective_comparison_sha256(&bundle, target.strategy)?;
            let record = state.get(id, &target.target_key);
            let state_sha = record.map(|r| r.bundle_sha256.as_str());
            let disk_sha = read_disk_comparison_sha256(&target.path, target.strategy, id)?;
            let drift = evaluate_drift(&vault_sha, state_sha, disk_sha.as_deref());
            rows.push(AssetTargetStatus {
                asset_id: id.clone(),
                kind: cfg.kind,
                target_key: target.target_key,
                client_id: target.client_id,
                display_name: target.display_name,
                scope: target.scope,
                project_root: target.project_root,
                path: target.path,
                strategy: target.strategy,
                drift,
                vault_sha256: vault_sha,
                state_sha256: state_sha.map(ToString::to_string),
                disk_sha256: disk_sha,
            });
        }
    }

    Ok(rows)
}

fn compute_target_diff_preview(
    asset_id: &str,
    bundle: &AssetBundle,
    target: &ResolvedTarget,
) -> Result<String, AssetError> {
    match target.strategy {
        InstallStrategy::SingleFile => {
            let entry = &bundle.entries[0];
            let new_bytes = entry.decode_bytes()?;
            let old_bytes = if target.path.is_file() {
                fs::read(&target.path)?
            } else {
                Vec::new()
            };
            match (
                std::str::from_utf8(&old_bytes),
                std::str::from_utf8(&new_bytes),
            ) {
                (Ok(old_s), Ok(new_s)) => Ok(compute_simple_diff(old_s, new_s)),
                _ => Ok(format!(
                    "[binary] {} bytes -> {} bytes (sha256: {})",
                    old_bytes.len(),
                    new_bytes.len(),
                    &entry.sha256[..12.min(entry.sha256.len())]
                )),
            }
        }
        InstallStrategy::ManagedSection => {
            let new_body = bundle.single_entry_utf8()?;
            let old_raw = if target.path.is_file() {
                fs::read_to_string(&target.path)?
            } else {
                String::new()
            };
            let sha = effective_comparison_sha256(bundle, InstallStrategy::ManagedSection)?;
            let patched =
                upsert_managed_section(&old_raw, asset_id, &sha, &new_body, &target.path)?;
            Ok(compute_simple_diff(&old_raw, &patched))
        }
        InstallStrategy::DirectoryTree => {
            let mut parts = Vec::new();
            for entry in &bundle.entries {
                let dest_file = target.path.join(&entry.rel_path);
                let new_bytes = entry.decode_bytes()?;
                if !dest_file.is_file() {
                    parts.push(format!("+ {} ({} bytes)", entry.rel_path, new_bytes.len()));
                } else {
                    let old_bytes = fs::read(&dest_file)?;
                    if old_bytes != new_bytes.as_slice() {
                        match (
                            std::str::from_utf8(&old_bytes),
                            std::str::from_utf8(&new_bytes),
                        ) {
                            (Ok(old_s), Ok(new_s)) => {
                                parts.push(format!(
                                    "--- {}\n+++ {}\n{}",
                                    entry.rel_path,
                                    entry.rel_path,
                                    compute_simple_diff(old_s, new_s)
                                ));
                            }
                            _ => {
                                parts.push(format!(
                                    "~ {} [binary {} -> {} bytes]",
                                    entry.rel_path,
                                    old_bytes.len(),
                                    new_bytes.len()
                                ));
                            }
                        }
                    }
                }
            }
            Ok(parts.join("\n"))
        }
    }
}

fn sanitize_slug(raw: &str) -> String {
    let slug: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if slug.is_empty() {
        "target".to_string()
    } else {
        slug
    }
}

fn copy_path_recursive(src: &Path, dst: &Path, _sensitive: bool) -> Result<(), AssetError> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        // Never follow symlinks into backups.
        return Ok(());
    }
    // Backups may contain private material: always use restrictive permissions.
    let sensitive = true;
    if meta.is_dir() {
        create_dir_secure(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            copy_path_recursive(&child_src, &child_dst, sensitive)?;
        }
    } else if meta.is_file() {
        let bytes = fs::read(src)?;
        write_file_atomic_with_perms(dst, &bytes, false, sensitive)?;
    }
    Ok(())
}

/// Creates a timestamped backup of an existing file or directory under `<config_dir>/backups/assets/`.
pub fn backup_asset_target(
    paths: &VaultyPaths,
    asset_id: &str,
    client_id: &str,
    target_path: &Path,
    sensitive: bool,
) -> Result<Option<PathBuf>, AssetError> {
    if !target_path.exists() {
        return Ok(None);
    }
    create_dir_secure(&paths.asset_backups_dir())?;
    let ts = unix_now_millis();
    let dir_name = format!(
        "{ts}-{}-{}",
        sanitize_slug(asset_id),
        sanitize_slug(client_id)
    );
    let backup_root = paths.asset_backups_dir().join(dir_name);
    create_dir_secure(&backup_root)?;
    let leaf_name = target_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "backup".into());
    let backup_dest = backup_root.join(leaf_name);
    copy_path_recursive(target_path, &backup_dest, sensitive)?;
    Ok(Some(backup_dest))
}

fn ensure_parent_dir(path: &Path, sensitive: bool) -> Result<&Path, AssetError> {
    let parent = path.parent().ok_or_else(|| {
        AssetError::InvalidInput(format!("path has no parent: {}", path.display()))
    })?;
    if !parent.exists() {
        if sensitive {
            create_dir_secure(parent)?;
        } else {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(parent)
}

fn write_file_atomic_with_perms(
    path: &Path,
    bytes: &[u8],
    executable: bool,
    sensitive: bool,
) -> Result<(), AssetError> {
    let parent = ensure_parent_dir(path, sensitive)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = match (sensitive, executable) {
            (true, true) => 0o700,
            (true, false) => 0o600,
            (false, true) => 0o755,
            (false, false) => 0o644,
        };
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
    }

    #[cfg(not(unix))]
    let _ = executable;

    tmp.persist(path).map_err(|e| AssetError::Io(e.error))?;
    Ok(())
}

fn deploy_bundle_to_target(
    asset_id: &str,
    bundle: &AssetBundle,
    target: &ResolvedTarget,
    sensitive: bool,
    previous_record: Option<&DeploymentRecord>,
    prune: bool,
) -> Result<BTreeMap<String, String>, AssetError> {
    let mut managed_files = BTreeMap::new();
    match target.strategy {
        InstallStrategy::SingleFile => {
            let entry = &bundle.entries[0];
            let bytes = entry.decode_bytes()?;
            write_file_atomic_with_perms(&target.path, &bytes, entry.executable, sensitive)?;
            managed_files.insert(entry.rel_path.clone(), entry.sha256.clone());
        }
        InstallStrategy::ManagedSection => {
            let body = bundle.single_entry_utf8()?;
            let existing = if target.path.is_file() {
                fs::read_to_string(&target.path)?
            } else {
                String::new()
            };
            let sha = effective_comparison_sha256(bundle, InstallStrategy::ManagedSection)?;
            let patched = upsert_managed_section(&existing, asset_id, &sha, &body, &target.path)?;
            write_file_atomic_with_perms(&target.path, patched.as_bytes(), false, sensitive)?;
            managed_files.insert(asset_id.to_string(), sha);
        }
        InstallStrategy::DirectoryTree => {
            if !target.path.exists() {
                if sensitive {
                    create_dir_secure(&target.path)?;
                } else {
                    fs::create_dir_all(&target.path)?;
                }
            }
            let mut new_rel_paths = BTreeSet::new();
            for entry in &bundle.entries {
                validate_rel_path(&entry.rel_path)?;
                let dest = target.path.join(&entry.rel_path);
                ensure_no_symlink_between(&target.path, &dest)?;
                let bytes = entry.decode_bytes()?;
                write_file_atomic_with_perms(&dest, &bytes, entry.executable, sensitive)?;
                managed_files.insert(entry.rel_path.clone(), entry.sha256.clone());
                new_rel_paths.insert(entry.rel_path.clone());
            }

            // Remove previously managed files that are no longer in the bundle
            if let Some(prev) = previous_record {
                for old_rel in prev.managed_files.keys() {
                    if !new_rel_paths.contains(old_rel) && validate_rel_path(old_rel).is_ok() {
                        let old_path = target.path.join(old_rel);
                        if old_path.is_file() {
                            let _ = fs::remove_file(&old_path);
                        }
                    }
                }
            }

            // If --prune is explicitly requested, remove any unmanaged files inside target.path
            if prune {
                prune_unmanaged_files(&target.path, &target.path, &new_rel_paths)?;
            }
        }
    }
    Ok(managed_files)
}

/// Rejects `dest` if any existing component between `root` and `dest` is a symlink.
fn ensure_no_symlink_between(root: &Path, dest: &Path) -> Result<(), AssetError> {
    let rel = dest
        .strip_prefix(root)
        .map_err(|_| AssetError::PathTraversal(dest.display().to_string()))?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(AssetError::SymlinkEscape(cur));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(AssetError::Io(e)),
        }
    }
    Ok(())
}

fn prune_unmanaged_files(
    root: &Path,
    current: &Path,
    keep: &BTreeSet<String>,
) -> Result<(), AssetError> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            // Never traverse symlinks; remove the link itself only if unmanaged.
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_posix = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                if !keep.contains(&rel_posix) {
                    let _ = fs::remove_file(&path);
                }
            }
        } else if ft.is_dir() {
            prune_unmanaged_files(root, &path, keep)?;
            if fs::read_dir(&path)?.next().is_none() {
                let _ = fs::remove_dir(&path);
            }
        } else if ft.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_posix = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                if !keep.contains(&rel_posix) {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
    Ok(())
}

/// Plans and optionally executes synchronization of Vaulty assets to their target destinations.
pub fn sync_assets(
    paths: &VaultyPaths,
    config: &Config,
    store: &dyn SecretStore,
    state: &mut AssetSyncState,
    opts: &SyncOptions,
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
) -> Result<SyncExecutionReport, AssetError> {
    if let Some(wanted) = &opts.asset_id {
        if !config.assets.contains_key(wanted) {
            return Err(AssetError::AssetNotFound(wanted.clone()));
        }
    }

    let mut state_dirty = false;
    let mut report = SyncExecutionReport {
        dry_run: opts.dry_run,
        created: 0,
        updated: 0,
        skipped_in_sync: 0,
        skipped_local_modified: 0,
        conflicts: 0,
        errors: Vec::new(),
        items: Vec::new(),
    };

    for (asset_id, asset_cfg) in &config.assets {
        if let Some(wanted) = &opts.asset_id {
            if asset_id != wanted {
                continue;
            }
        }
        if !asset_cfg.enabled {
            continue;
        }
        if let Some(k) = opts.kind {
            if asset_cfg.kind != k {
                continue;
            }
        }

        let bundle = load_asset_blob(paths, asset_id, store)?;
        let targets = resolve_targets_for_asset(
            asset_id,
            asset_cfg,
            Some(bundle.layout),
            &opts.clients,
            opts.project.as_deref(),
            opts.all_projects,
            platform,
            env_get,
        );

        for target in targets {
            let vault_sha = effective_comparison_sha256(&bundle, target.strategy)?;
            let prev_record = state.get(asset_id, &target.target_key).cloned();
            let state_sha = prev_record.as_ref().map(|r| r.bundle_sha256.as_str());
            let disk_sha = read_disk_comparison_sha256(&target.path, target.strategy, asset_id)?;
            let drift = evaluate_drift(&vault_sha, state_sha, disk_sha.as_deref());

            let action = match drift {
                DriftStatus::InSync => SyncAction::SkipInSync,
                DriftStatus::NotInstalled => SyncAction::Create,
                DriftStatus::Outdated => SyncAction::Update,
                DriftStatus::LocalModified => {
                    if opts.force {
                        SyncAction::Update
                    } else {
                        SyncAction::SkipLocalModified
                    }
                }
                DriftStatus::Conflict => {
                    if opts.force {
                        SyncAction::Update
                    } else {
                        SyncAction::BlockedConflict
                    }
                }
            };

            let diff_preview =
                if matches!(action, SyncAction::Create | SyncAction::Update) || opts.dry_run {
                    compute_target_diff_preview(asset_id, &bundle, &target).unwrap_or_default()
                } else {
                    String::new()
                };

            let mut backup_path = None;
            match action {
                SyncAction::SkipInSync => report.skipped_in_sync += 1,
                SyncAction::SkipLocalModified => report.skipped_local_modified += 1,
                SyncAction::BlockedConflict => report.conflicts += 1,
                SyncAction::Create | SyncAction::Update => {
                    if opts.dry_run {
                        if action == SyncAction::Create {
                            report.created += 1;
                        } else {
                            report.updated += 1;
                        }
                    } else {
                        match backup_asset_target(
                            paths,
                            asset_id,
                            &target.client_id,
                            &target.path,
                            asset_cfg.sensitive,
                        )
                        .and_then(|bak| {
                            backup_path = bak;
                            deploy_bundle_to_target(
                                asset_id,
                                &bundle,
                                &target,
                                asset_cfg.sensitive,
                                prev_record.as_ref(),
                                opts.prune,
                            )
                        }) {
                            Ok(managed_files) => {
                                state.upsert(DeploymentRecord {
                                    asset_id: asset_id.clone(),
                                    target_key: target.target_key.clone(),
                                    client_id: target.client_id.clone(),
                                    scope: target.scope,
                                    project_root: target.project_root.clone(),
                                    installed_path: target.path.clone(),
                                    strategy: target.strategy,
                                    bundle_sha256: vault_sha,
                                    managed_files,
                                    synced_at_unix: unix_now_secs(),
                                });
                                state_dirty = true;
                                if action == SyncAction::Create {
                                    report.created += 1;
                                } else {
                                    report.updated += 1;
                                }
                            }
                            Err(e) => {
                                report
                                    .errors
                                    .push(format!("{asset_id} ({}): {e}", target.client_id));
                            }
                        }
                    }
                }
            }

            report.items.push(SyncPlanItem {
                asset_id: asset_id.clone(),
                target_key: target.target_key,
                client_id: target.client_id,
                path: target.path,
                strategy: target.strategy,
                drift,
                action,
                diff_preview,
                backup_path,
            });
        }
    }

    if state_dirty {
        if let Err(e) = state.save_to(&paths.assets_state_file()) {
            report
                .errors
                .push(format!("failed to save sync state: {e}"));
        }
    }

    Ok(report)
}

/// Pulls local changes from a client destination (or arbitrary path) back into Vaulty.
#[allow(clippy::too_many_arguments)]
pub fn pull_asset(
    paths: &VaultyPaths,
    config: &mut Config,
    store: &dyn SecretStore,
    state: &mut AssetSyncState,
    asset_id: &str,
    from: &str,
    project: Option<&Path>,
    dry_run: bool,
    allow_secrets: bool,
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
) -> Result<PullReport, AssetError> {
    let asset_cfg = config
        .assets
        .get(asset_id)
        .cloned()
        .ok_or_else(|| AssetError::AssetNotFound(asset_id.to_string()))?;
    let current_bundle = load_asset_blob(paths, asset_id, store)?;

    // Determine whether `from` is a known client ID or a direct filesystem path
    let (source_path, strategy, target_key_opt, client_id, scope) =
        if let Some(layout) = find_client_asset_layout(from) {
            let eff_scope = if project.is_some() {
                AssetScope::Project
            } else {
                asset_cfg.scope
            };
            let dest = layout
                .resolve_destination(
                    asset_cfg.kind,
                    eff_scope,
                    asset_id,
                    project,
                    platform,
                    env_get,
                )
                .ok_or_else(|| {
                    AssetError::InvalidInput(format!(
                        "client '{from}' does not support asset kind '{}'",
                        asset_cfg.kind.as_str()
                    ))
                })?;
            let tk = match project {
                None => format!("global::{from}"),
                Some(p) => format!("project::{}::{from}", canonicalize_project_label(p)),
            };
            (
                dest.path,
                dest.strategy,
                Some(tk),
                from.to_string(),
                eff_scope,
            )
        } else {
            let expanded = expand_user_path(from, platform, env_get)
                .ok_or_else(|| AssetError::InvalidInput(format!("invalid source path '{from}'")))?;
            let strat = match current_bundle.layout {
                BundleLayout::Directory => InstallStrategy::DirectoryTree,
                BundleLayout::SingleFile => InstallStrategy::SingleFile,
            };
            let tk = format!("custom::{}", expanded.to_string_lossy());
            (
                expanded,
                strat,
                Some(tk),
                "custom".to_string(),
                asset_cfg.scope,
            )
        };

    if !source_path.exists() {
        return Err(AssetError::InvalidInput(format!(
            "source '{}' does not exist at {}",
            from,
            source_path.display()
        )));
    }

    let new_bundle = match strategy {
        InstallStrategy::ManagedSection => {
            let raw = fs::read_to_string(&source_path)?;
            let extracted =
                extract_managed_section(&raw, asset_id, &source_path)?.ok_or_else(|| {
                    AssetError::InvalidInput(format!(
                        "managed section for '{asset_id}' not found in {}",
                        source_path.display()
                    ))
                })?;
            let filename = current_bundle
                .entries
                .first()
                .map(|e| e.rel_path.clone())
                .unwrap_or_else(|| format!("{asset_id}.md"));
            let b = AssetBundle::from_single_bytes(&filename, extracted.as_bytes(), false)?;
            if !allow_secrets {
                let findings = b.scan_for_secrets()?;
                if !findings.is_empty() {
                    return Err(AssetError::SecretsDetected { findings });
                }
            }
            b
        }
        InstallStrategy::SingleFile => {
            let raw_bundle = AssetBundle::from_path(&source_path, asset_cfg.kind, allow_secrets)?;
            // Preserve the canonical entry filename stored in Vaulty so single-file pulls
            // from `.mdc` or `.instructions.md` keep stable metadata.
            let canonical_name = current_bundle
                .entries
                .first()
                .map(|e| e.rel_path.clone())
                .unwrap_or_else(|| raw_bundle.entries[0].rel_path.clone());
            let bytes = raw_bundle.entries[0].decode_bytes()?;
            AssetBundle::from_single_bytes(
                &canonical_name,
                &bytes,
                raw_bundle.entries[0].executable,
            )?
        }
        InstallStrategy::DirectoryTree => {
            AssetBundle::from_path(&source_path, asset_cfg.kind, allow_secrets)?
        }
    };

    let old_cmp = effective_comparison_sha256(&current_bundle, strategy)?;
    let new_cmp = effective_comparison_sha256(&new_bundle, strategy)?;
    let changed = old_cmp != new_cmp;

    let diff_preview = if changed {
        match (
            current_bundle.single_entry_utf8(),
            new_bundle.single_entry_utf8(),
        ) {
            (Ok(old_s), Ok(new_s)) => compute_simple_diff(&old_s, &new_s),
            _ => format!(
                "bundle {} -> {} ({} file(s))",
                &current_bundle.bundle_sha256[..12.min(current_bundle.bundle_sha256.len())],
                &new_bundle.bundle_sha256[..12.min(new_bundle.bundle_sha256.len())],
                new_bundle.entries.len()
            ),
        }
    } else {
        String::new()
    };

    if !dry_run && changed {
        save_asset_blob(paths, asset_id, &new_bundle, store)?;
        if let Some(cfg_entry) = config.assets.get_mut(asset_id) {
            cfg_entry.bundle_sha256 = new_bundle.bundle_sha256.clone();
        }
        if let Some(tk) = target_key_opt {
            let mut managed_files = BTreeMap::new();
            for e in &new_bundle.entries {
                managed_files.insert(e.rel_path.clone(), e.sha256.clone());
            }
            state.upsert(DeploymentRecord {
                asset_id: asset_id.to_string(),
                target_key: tk,
                client_id,
                scope,
                project_root: project.map(Path::to_path_buf),
                installed_path: source_path.clone(),
                strategy,
                bundle_sha256: new_cmp.clone(),
                managed_files,
                synced_at_unix: unix_now_secs(),
            });
            state.save_to(&paths.assets_state_file())?;
        }
    }

    Ok(PullReport {
        dry_run,
        asset_id: asset_id.to_string(),
        from: from.to_string(),
        source_path,
        old_sha256: current_bundle.bundle_sha256.clone(),
        new_sha256: new_bundle.bundle_sha256.clone(),
        changed,
        diff_preview,
    })
}

/// Uninstalls an asset from matching client/custom destinations while keeping it encrypted in Vaulty.
#[allow(clippy::too_many_arguments)]
pub fn uninstall_asset(
    paths: &VaultyPaths,
    config: &Config,
    store: &dyn SecretStore,
    state: &mut AssetSyncState,
    asset_id: &str,
    filter_clients: &[String],
    filter_project: Option<&Path>,
    dry_run: bool,
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
) -> Result<UninstallReport, AssetError> {
    let asset_cfg = config
        .assets
        .get(asset_id)
        .ok_or_else(|| AssetError::AssetNotFound(asset_id.to_string()))?;
    let bundle_layout = load_asset_blob(paths, asset_id, store)
        .ok()
        .map(|b| b.layout);

    let targets = resolve_targets_for_asset(
        asset_id,
        asset_cfg,
        bundle_layout,
        filter_clients,
        filter_project,
        true,
        platform,
        env_get,
    );

    let mut removed_targets = Vec::new();
    let mut backups = Vec::new();

    for target in targets {
        if !target.path.exists() {
            if !dry_run {
                state.remove(asset_id, &target.target_key);
            }
            continue;
        }

        match target.strategy {
            InstallStrategy::ManagedSection => {
                let raw = fs::read_to_string(&target.path)?;
                if extract_managed_section(&raw, asset_id, &target.path)?.is_none() {
                    continue;
                }
                if !dry_run {
                    if let Some(bak) = backup_asset_target(
                        paths,
                        asset_id,
                        &target.client_id,
                        &target.path,
                        asset_cfg.sensitive,
                    )? {
                        backups.push(bak);
                    }
                    match remove_managed_section(&raw, asset_id, &target.path)? {
                        Some(updated) => {
                            write_file_atomic_with_perms(
                                &target.path,
                                updated.as_bytes(),
                                false,
                                asset_cfg.sensitive,
                            )?;
                        }
                        None => {
                            fs::remove_file(&target.path)?;
                        }
                    }
                    state.remove(asset_id, &target.target_key);
                }
                removed_targets.push(target.path);
            }
            InstallStrategy::SingleFile => {
                if !dry_run {
                    if let Some(bak) = backup_asset_target(
                        paths,
                        asset_id,
                        &target.client_id,
                        &target.path,
                        asset_cfg.sensitive,
                    )? {
                        backups.push(bak);
                    }
                    fs::remove_file(&target.path)?;
                    state.remove(asset_id, &target.target_key);
                }
                removed_targets.push(target.path);
            }
            InstallStrategy::DirectoryTree => {
                if !dry_run {
                    if let Some(bak) = backup_asset_target(
                        paths,
                        asset_id,
                        &target.client_id,
                        &target.path,
                        asset_cfg.sensitive,
                    )? {
                        backups.push(bak);
                    }
                    fs::remove_dir_all(&target.path)?;
                    state.remove(asset_id, &target.target_key);
                }
                removed_targets.push(target.path);
            }
        }
    }

    if !dry_run {
        state.save_to(&paths.assets_state_file())?;
    }

    Ok(UninstallReport {
        dry_run,
        asset_id: asset_id.to_string(),
        removed_targets,
        backups,
    })
}

/// Discovers existing assets across local clients (or a project directory), deduplicates identical
/// content across clients, and imports them encrypted into Vaulty.
pub fn import_discovered_assets(
    paths: &VaultyPaths,
    config: &mut Config,
    store: &dyn SecretStore,
    state: &mut AssetSyncState,
    opts: &ImportAssetsOptions,
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
) -> Result<ImportAssetsReport, AssetError> {
    let discovered = scan_client_assets(
        &opts.clients,
        &opts.kinds,
        opts.project.as_deref(),
        platform,
        env_get,
    );

    let mut report = ImportAssetsReport {
        dry_run: opts.dry_run,
        imported: Vec::new(),
        skipped_existing: Vec::new(),
        conflicts: Vec::new(),
        errors: Vec::new(),
    };

    // Group by (kind, suggested_id)
    let mut grouped: BTreeMap<(AssetKind, String), Vec<DiscoveredClientAsset>> = BTreeMap::new();
    for item in discovered {
        grouped
            .entry((item.kind, item.suggested_id.clone()))
            .or_default()
            .push(item);
    }

    for ((kind, id), items) in grouped {
        if !is_valid_asset_id(&id) {
            continue;
        }
        if config.assets.contains_key(&id) {
            report.skipped_existing.push(id);
            continue;
        }

        // Load each discovered copy and compute its strategy-independent comparison hash
        let mut loaded: Vec<(DiscoveredClientAsset, AssetBundle, String)> = Vec::new();
        for item in items {
            match AssetBundle::from_path(&item.path, kind, opts.allow_secrets) {
                Ok(bundle) => {
                    let cmp_strat = match item.strategy {
                        InstallStrategy::DirectoryTree => InstallStrategy::DirectoryTree,
                        InstallStrategy::SingleFile | InstallStrategy::ManagedSection => {
                            InstallStrategy::SingleFile
                        }
                    };
                    match effective_comparison_sha256(&bundle, cmp_strat) {
                        Ok(cmp) => loaded.push((item, bundle, cmp)),
                        Err(e) => report
                            .errors
                            .push(format!("{id} ({}): {e}", item.client_id)),
                    }
                }
                Err(e) => {
                    report
                        .errors
                        .push(format!("{id} ({}): {e}", item.client_id));
                }
            }
        }

        if loaded.is_empty() {
            continue;
        }

        let unique_hashes: BTreeSet<&str> = loaded.iter().map(|(_, _, h)| h.as_str()).collect();
        let chosen_idx = if unique_hashes.len() == 1 {
            Some(0)
        } else if let Some(preferred) = &opts.prefer {
            loaded
                .iter()
                .position(|(i, _, _)| i.client_id == *preferred)
        } else {
            None
        };

        let Some(idx) = chosen_idx else {
            let clients: Vec<String> = loaded.iter().map(|(i, _, _)| i.client_id.clone()).collect();
            report.conflicts.push(ImportConflictItem {
                asset_id: id,
                kind,
                clients,
                reason: "divergent content across clients (pass --prefer <client>)".into(),
            });
            continue;
        };

        let chosen_hash = loaded[idx].2.clone();
        let chosen_bundle = loaded[idx].1.clone();
        let scope = loaded[idx].0.scope;
        let matching_clients: Vec<String> = loaded
            .iter()
            .filter(|(_, _, h)| *h == chosen_hash)
            .map(|(i, _, _)| i.client_id.clone())
            .collect();

        if !opts.dry_run {
            save_asset_blob(paths, &id, &chosen_bundle, store)?;
            let mut asset_cfg = AssetConfig::new(kind, scope, chosen_bundle.bundle_sha256.clone());
            if let Some(proj) = &opts.project {
                asset_cfg.projects.push(canonicalize_project_label(proj));
            }
            config.assets.insert(id.clone(), asset_cfg);

            for (item, b, cmp) in &loaded {
                if *cmp != chosen_hash {
                    continue;
                }
                // ManagedSection files read raw do not yet contain managed markers until synced.
                if item.strategy == InstallStrategy::ManagedSection {
                    continue;
                }
                let tk = match &item.project_root {
                    None => format!("global::{}", item.client_id),
                    Some(p) => format!(
                        "project::{}::{}",
                        canonicalize_project_label(p),
                        item.client_id
                    ),
                };
                let mut managed_files = BTreeMap::new();
                for e in &b.entries {
                    managed_files.insert(e.rel_path.clone(), e.sha256.clone());
                }
                state.upsert(DeploymentRecord {
                    asset_id: id.clone(),
                    target_key: tk,
                    client_id: item.client_id.clone(),
                    scope: item.scope,
                    project_root: item.project_root.clone(),
                    installed_path: item.path.clone(),
                    strategy: item.strategy,
                    bundle_sha256: cmp.clone(),
                    managed_files,
                    synced_at_unix: unix_now_secs(),
                });
            }
        }

        report.imported.push(ImportedAssetItem {
            asset_id: id,
            kind,
            scope,
            clients: matching_clients,
            bundle_sha256: chosen_bundle.bundle_sha256.clone(),
        });
    }

    if !opts.dry_run {
        state.save_to(&paths.assets_state_file())?;
    }

    Ok(report)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashMap;

    use vaulty_vault::InMemorySecretStore;

    use super::*;

    fn test_paths_and_home() -> (tempfile::TempDir, VaultyPaths, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let vaulty_home = dir.path().join("vaulty_home");
        let fake_home = dir.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();
        let vh = vaulty_home.to_string_lossy().into_owned();
        let paths = VaultyPaths::resolve_with(Platform::MacOs, move |k| {
            if k == "VAULTY_HOME" {
                Some(vh.clone())
            } else {
                None
            }
        })
        .unwrap();
        paths.ensure_dirs().unwrap();
        (dir, paths, fake_home)
    }

    fn home_env(home: &Path) -> impl Fn(&str) -> Option<String> {
        let h = home.to_string_lossy().into_owned();
        let mut map = HashMap::new();
        map.insert("HOME".to_string(), h);
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn full_three_way_drift_sync_pull_propagate_and_conflict_force_backup() {
        let (_tmp, paths, home) = test_paths_and_home();
        // Mark claude_code and cursor as installed on this machine
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".cursor")).unwrap();
        let env = home_env(&home);

        let store = InMemorySecretStore::unlocked();
        let mut config = Config::default();
        let mut state = AssetSyncState::default();

        // Create source skill with executable script
        let src_skill = _tmp.path().join("src-rust-pro");
        fs::create_dir_all(src_skill.join("scripts")).unwrap();
        fs::write(src_skill.join("SKILL.md"), "# Rust Pro v1\n").unwrap();
        let script_path = src_skill.join("scripts/check.sh");
        fs::write(&script_path, "#!/bin/sh\necho v1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let bundle = AssetBundle::from_path(&src_skill, AssetKind::Skill, false).unwrap();
        save_asset_blob(&paths, "rust-pro", &bundle, &store).unwrap();
        config.assets.insert(
            "rust-pro".into(),
            AssetConfig::new(
                AssetKind::Skill,
                AssetScope::Global,
                bundle.bundle_sha256.clone(),
            ),
        );

        // 1. Initial status: NotInstalled in both clients
        let statuses = compute_asset_statuses(
            &paths,
            &config,
            &store,
            &state,
            Some("rust-pro"),
            None,
            None,
            None,
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(statuses.len(), 2);
        assert!(statuses
            .iter()
            .all(|s| s.drift == DriftStatus::NotInstalled));

        // 2. Dry-run does not touch disk
        let dry = sync_assets(
            &paths,
            &config,
            &store,
            &mut state,
            &SyncOptions {
                dry_run: true,
                ..Default::default()
            },
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(dry.created, 2);
        assert!(!home.join(".claude/skills/rust-pro").exists());

        // 3. Real sync installs into both claude_code and cursor, preserving +x
        let res = sync_assets(
            &paths,
            &config,
            &store,
            &mut state,
            &SyncOptions::default(),
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(res.created, 2);
        assert_eq!(res.conflicts, 0);
        assert_eq!(
            fs::read_to_string(home.join(".claude/skills/rust-pro/SKILL.md")).unwrap(),
            "# Rust Pro v1\n"
        );
        assert_eq!(
            fs::read_to_string(home.join(".cursor/skills/rust-pro/SKILL.md")).unwrap(),
            "# Rust Pro v1\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(home.join(".claude/skills/rust-pro/scripts/check.sh"))
                .unwrap()
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0, "executable bit must be preserved");
        }

        // 4. Local edit in claude_code -> LocalModified, protected from sync overwrite
        fs::write(
            home.join(".claude/skills/rust-pro/SKILL.md"),
            "# Rust Pro v2 (local edit)\n",
        )
        .unwrap();
        let after_edit = sync_assets(
            &paths,
            &config,
            &store,
            &mut state,
            &SyncOptions::default(),
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(after_edit.skipped_local_modified, 1);
        assert_eq!(after_edit.skipped_in_sync, 1);

        // 5. Pull from claude_code updates Vaulty, then sync propagates to cursor!
        let pull = pull_asset(
            &paths,
            &mut config,
            &store,
            &mut state,
            "rust-pro",
            "claude_code",
            None,
            false,
            false,
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert!(pull.changed);

        let propagate = sync_assets(
            &paths,
            &config,
            &store,
            &mut state,
            &SyncOptions::default(),
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(propagate.updated, 1);
        assert_eq!(propagate.skipped_in_sync, 1);
        assert_eq!(
            fs::read_to_string(home.join(".cursor/skills/rust-pro/SKILL.md")).unwrap(),
            "# Rust Pro v2 (local edit)\n"
        );

        // 6. Divergent conflict: edit Vaulty AND cursor -> BlockedConflict -> --force creates backup
        use crate::envelope::BundleFileEntry;
        let v3 = AssetBundle::build(
            BundleLayout::Directory,
            vec![BundleFileEntry::from_bytes("SKILL.md", b"# Rust Pro v3\n", false).unwrap()],
        )
        .unwrap();
        save_asset_blob(&paths, "rust-pro", &v3, &store).unwrap();
        config.assets.get_mut("rust-pro").unwrap().bundle_sha256 = v3.bundle_sha256.clone();
        fs::write(
            home.join(".cursor/skills/rust-pro/SKILL.md"),
            "# Conflicting edit\n",
        )
        .unwrap();

        let blocked = sync_assets(
            &paths,
            &config,
            &store,
            &mut state,
            &SyncOptions::default(),
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(blocked.conflicts, 1);
        assert_eq!(blocked.updated, 1); // claude_code updated cleanly

        let forced = sync_assets(
            &paths,
            &config,
            &store,
            &mut state,
            &SyncOptions {
                force: true,
                ..Default::default()
            },
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(forced.conflicts, 0);
        assert_eq!(forced.updated, 1);
        assert_eq!(
            fs::read_to_string(home.join(".cursor/skills/rust-pro/SKILL.md")).unwrap(),
            "# Rust Pro v3\n"
        );
        let forced_item = forced
            .items
            .iter()
            .find(|i| i.client_id == "cursor")
            .unwrap();
        assert!(forced_item.backup_path.as_ref().unwrap().exists());
    }

    #[test]
    fn cross_client_rule_sync_across_single_file_and_managed_section_and_sensitive_file() {
        let (_tmp, paths, home) = test_paths_and_home();
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(home.join(".codex/AGENTS.md"), "# User Manual Notes\n").unwrap();
        let env = home_env(&home);

        let store = InMemorySecretStore::unlocked();
        let mut config = Config::default();
        let mut state = AssetSyncState::default();

        let rule_bundle =
            AssetBundle::from_single_bytes("rust-style.md", b"Always forbid unsafe.\n", false)
                .unwrap();
        save_asset_blob(&paths, "rust-style", &rule_bundle, &store).unwrap();
        config.assets.insert(
            "rust-style".into(),
            AssetConfig::new(
                AssetKind::Rule,
                AssetScope::Global,
                rule_bundle.bundle_sha256.clone(),
            ),
        );

        let secret_file =
            AssetBundle::from_single_bytes("app.env", b"APP_MODE=production\n", false).unwrap();
        save_asset_blob(&paths, "app-env", &secret_file, &store).unwrap();
        let mut file_cfg = AssetConfig::new(
            AssetKind::File,
            AssetScope::Global,
            secret_file.bundle_sha256.clone(),
        );
        file_cfg.sensitive = true;
        file_cfg.targets = vec!["~/.config/demo/app.env".into()];
        config.assets.insert("app-env".into(), file_cfg);

        let res = sync_assets(
            &paths,
            &config,
            &store,
            &mut state,
            &SyncOptions::default(),
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(res.created, 4); // claude_code, cursor, codex, custom file
        assert!(home.join(".claude/rules/rust-style.md").is_file());
        assert!(home.join(".cursor/rules/rust-style.mdc").is_file());
        let agents_md = fs::read_to_string(home.join(".codex/AGENTS.md")).unwrap();
        assert!(agents_md.contains("# User Manual Notes"));
        assert!(agents_md.contains("Always forbid unsafe."));

        // Second status check must report 100% InSync across all different extensions & ManagedSection!
        let statuses = compute_asset_statuses(
            &paths,
            &config,
            &store,
            &state,
            None,
            None,
            None,
            None,
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(statuses.len(), 4);
        assert!(
            statuses.iter().all(|s| s.drift == DriftStatus::InSync),
            "expected all InSync, got {statuses:?}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(home.join(".config/demo/app.env"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Uninstall rust-style must remove managed block while preserving manual AGENTS.md content
        let un = uninstall_asset(
            &paths,
            &config,
            &store,
            &mut state,
            "rust-style",
            &[],
            None,
            false,
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(un.removed_targets.len(), 3);
        assert!(!home.join(".claude/rules/rust-style.md").exists());
        assert!(!home.join(".cursor/rules/rust-style.mdc").exists());
        let remaining = fs::read_to_string(home.join(".codex/AGENTS.md")).unwrap();
        assert!(remaining.contains("# User Manual Notes"));
        assert!(!remaining.contains("Always forbid unsafe."));
    }

    #[test]
    fn import_deduplicates_identical_skills_and_resolves_divergences_with_prefer() {
        let (_tmp, paths, home) = test_paths_and_home();
        // Identical skill "shared" in claude_code and cursor
        fs::create_dir_all(home.join(".claude/skills/shared")).unwrap();
        fs::write(home.join(".claude/skills/shared/SKILL.md"), "# Shared\n").unwrap();
        fs::create_dir_all(home.join(".cursor/skills/shared")).unwrap();
        fs::write(home.join(".cursor/skills/shared/SKILL.md"), "# Shared\n").unwrap();

        // Divergent skill "diverged"
        fs::create_dir_all(home.join(".claude/skills/diverged")).unwrap();
        fs::write(
            home.join(".claude/skills/diverged/SKILL.md"),
            "# Claude version\n",
        )
        .unwrap();
        fs::create_dir_all(home.join(".cursor/skills/diverged")).unwrap();
        fs::write(
            home.join(".cursor/skills/diverged/SKILL.md"),
            "# Cursor version\n",
        )
        .unwrap();

        let env = home_env(&home);
        let store = InMemorySecretStore::unlocked();
        let mut config = Config::default();
        let mut state = AssetSyncState::default();

        let first = import_discovered_assets(
            &paths,
            &mut config,
            &store,
            &mut state,
            &ImportAssetsOptions::default(),
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(first.imported.len(), 1);
        assert_eq!(first.imported[0].asset_id, "shared");
        assert_eq!(first.imported[0].clients.len(), 2);
        assert_eq!(first.conflicts.len(), 1);
        assert_eq!(first.conflicts[0].asset_id, "diverged");

        // Second import with --prefer claude_code resolves the divergent skill
        let second = import_discovered_assets(
            &paths,
            &mut config,
            &store,
            &mut state,
            &ImportAssetsOptions {
                prefer: Some("claude_code".into()),
                ..Default::default()
            },
            Platform::MacOs,
            &env,
        )
        .unwrap();
        assert_eq!(second.imported.len(), 1);
        assert_eq!(second.imported[0].asset_id, "diverged");
        assert_eq!(second.skipped_existing, vec!["shared".to_string()]);
    }
}
