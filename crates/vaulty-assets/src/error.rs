use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use vaulty_clients::ClientError;
use vaulty_core::config::AssetKind;
use vaulty_core::CoreError;
use vaulty_vault::VaultError;

/// Non-secret metadata for a potential plaintext credential detected inside an asset file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub file: String,
    pub line: usize,
    pub rule: String,
}

#[derive(Debug, Error)]
pub enum AssetError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("vault error: {0}")]
    Vault(#[from] VaultError),

    #[error("client error: {0}")]
    Client(#[from] ClientError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid asset id '{0}'")]
    InvalidAssetId(String),

    #[error("asset '{0}' not found")]
    AssetNotFound(String),

    #[error("asset '{0}' already exists (pass --overwrite to update)")]
    AssetAlreadyExists(String),

    #[error("invalid asset envelope: {0}")]
    InvalidEnvelope(String),

    #[error("asset decryption failed (wrong key, wrong asset id, or corrupted blob)")]
    DecryptionFailed,

    #[error("unsafe relative path rejected: '{0}'")]
    PathTraversal(String),

    #[error("symlink escapes asset root: {}", .0.display())]
    SymlinkEscape(PathBuf),

    #[error("asset bundle exceeds size limit ({actual_bytes} bytes > {limit_bytes} bytes)")]
    BundleTooLarge {
        limit_bytes: usize,
        actual_bytes: usize,
    },

    #[error("asset bundle exceeds file count limit ({actual} files > {limit} files)")]
    TooManyFiles { limit: usize, actual: usize },

    #[error("invalid bundle layout for kind '{kind:?}': {expected}")]
    InvalidLayoutForKind {
        kind: AssetKind,
        expected: &'static str,
    },

    #[error(
        "potential plaintext secrets detected in {} location(s) (pass --allow-secrets to override): {}",
        findings.len(),
        format_findings(findings)
    )]
    SecretsDetected { findings: Vec<SecretFinding> },

    #[error("malformed vaulty managed section for '{asset_id}' in {}", path.display())]
    MalformedManagedSection { path: PathBuf, asset_id: String },

    #[error("sync conflict for '{asset_id}' at {} ({target_key})", path.display())]
    SyncConflict {
        asset_id: String,
        target_key: String,
        path: PathBuf,
    },

    #[error("invalid target or argument: {0}")]
    InvalidInput(String),
}

fn format_findings(findings: &[SecretFinding]) -> String {
    findings
        .iter()
        .take(5)
        .map(|f| format!("{}:{} ({})", f.file, f.line, f.rule))
        .collect::<Vec<_>>()
        .join(", ")
}
