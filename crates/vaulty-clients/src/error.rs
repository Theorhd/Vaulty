use std::path::PathBuf;

use thiserror::Error;
use vaulty_core::CoreError;
use vaulty_vault::VaultError;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error("unsupported client '{0}'")]
    UnsupportedClient(String),

    #[error("failed to parse client config at {path}: {message}")]
    ConfigParse { path: PathBuf, message: String },

    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid target: {0}")]
    InvalidTarget(String),
}
