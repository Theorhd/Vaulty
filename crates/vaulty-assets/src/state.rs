use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vaulty_clients::InstallStrategy;
use vaulty_core::config::AssetScope;
use vaulty_core::paths::write_atomic_secure;

use crate::error::AssetError;

pub const ASSET_STATE_VERSION: u32 = 1;

/// Last-known synchronized state for a single `(asset_id, target_key)` deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentRecord {
    pub asset_id: String,
    pub target_key: String,
    pub client_id: String,
    pub scope: AssetScope,
    #[serde(default)]
    pub project_root: Option<PathBuf>,
    pub installed_path: PathBuf,
    pub strategy: InstallStrategy,
    pub bundle_sha256: String,
    #[serde(default)]
    pub managed_files: BTreeMap<String, String>,
    pub synced_at_unix: u64,
}

/// Persisted synchronization state stored in `<state_dir>/assets-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetSyncState {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub deployments: BTreeMap<String, DeploymentRecord>,
}

const fn default_version() -> u32 {
    ASSET_STATE_VERSION
}

impl Default for AssetSyncState {
    fn default() -> Self {
        Self {
            version: ASSET_STATE_VERSION,
            deployments: BTreeMap::new(),
        }
    }
}

impl AssetSyncState {
    #[must_use]
    pub fn record_key(asset_id: &str, target_key: &str) -> String {
        format!("{asset_id}::{target_key}")
    }

    #[must_use]
    pub fn get(&self, asset_id: &str, target_key: &str) -> Option<&DeploymentRecord> {
        self.deployments
            .get(&Self::record_key(asset_id, target_key))
    }

    pub fn upsert(&mut self, record: DeploymentRecord) {
        let key = Self::record_key(&record.asset_id, &record.target_key);
        self.deployments.insert(key, record);
    }

    pub fn remove(&mut self, asset_id: &str, target_key: &str) -> Option<DeploymentRecord> {
        self.deployments
            .remove(&Self::record_key(asset_id, target_key))
    }

    pub fn remove_all_for_asset(&mut self, asset_id: &str) {
        let prefix = format!("{asset_id}::");
        self.deployments.retain(|k, _| !k.starts_with(&prefix));
    }

    /// Loads `assets-state.json` from `path`, returning an empty state if the file does not exist.
    pub fn load_from(path: &Path) -> Result<Self, AssetError> {
        match fs::read_to_string(path) {
            Ok(raw) => {
                let state: Self = serde_json::from_str(&raw).map_err(|e| {
                    AssetError::InvalidEnvelope(format!("assets-state.json parse failed: {e}"))
                })?;
                if state.version != ASSET_STATE_VERSION {
                    return Err(AssetError::InvalidEnvelope(format!(
                        "unsupported assets-state.json version {}",
                        state.version
                    )));
                }
                Ok(state)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(AssetError::Io(e)),
        }
    }

    /// Atomically persists `assets-state.json` with strict `0600` permissions.
    pub fn save_to(&self, path: &Path) -> Result<(), AssetError> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| {
            AssetError::InvalidEnvelope(format!("assets-state.json serialize failed: {e}"))
        })?;
        write_atomic_secure(path, &bytes)?;
        Ok(())
    }
}
