pub mod envelope;
pub mod error;
pub mod managed_section;
pub mod state;
pub mod sync;

pub use envelope::{
    compute_bundle_sha256, delete_asset_blob, load_asset_blob, open_asset_bundle, save_asset_blob,
    seal_asset_bundle, sha256_hex, validate_asset_envelope_header, validate_rel_path, AssetBundle,
    BundleFileEntry, BundleLayout, ASSET_BUNDLE_FORMAT_VERSION, ASSET_ENVELOPE_MAGIC,
    ASSET_ENVELOPE_VERSION, ASSET_HEADER_LEN, MAX_BUNDLE_BYTES, MAX_BUNDLE_FILES,
};
pub use error::{AssetError, SecretFinding};
pub use managed_section::{
    extract_managed_section, remove_managed_section, upsert_managed_section,
};
pub use state::{AssetSyncState, DeploymentRecord, ASSET_STATE_VERSION};
pub use sync::{
    backup_asset_target, compute_asset_statuses, effective_comparison_sha256, evaluate_drift,
    import_discovered_assets, pull_asset, read_disk_comparison_sha256, resolve_targets_for_asset,
    sync_assets, uninstall_asset, AssetTargetStatus, DriftStatus, ImportAssetsOptions,
    ImportAssetsReport, ImportConflictItem, ImportedAssetItem, PullReport, ResolvedTarget,
    SyncAction, SyncExecutionReport, SyncOptions, SyncPlanItem, UninstallReport,
};
