use thiserror::Error;
use vaulty_core::CoreError;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error("vault is locked; run `vaulty unlock` or unlock in the TUI")]
    Locked,

    #[error("vault file not initialized at {0}")]
    NotInitialized(String),

    #[error("invalid vault envelope: {0}")]
    InvalidEnvelope(String),

    #[error("vault decryption failed (wrong key/passphrase or corrupted file)")]
    DecryptionFailed,

    #[error("key derivation failed: {0}")]
    Kdf(String),

    #[error("OS keyring error: {0}")]
    Keyring(String),

    #[error("secret '{namespace}:{key}' not found")]
    NotFound {
        namespace: &'static str,
        key: String,
    },

    #[error(
        "forbidden secret reference '{0}': only secret://infra/<key> is allowed in server configs"
    )]
    ForbiddenReference(String),

    #[error("invalid secret reference '{0}'")]
    InvalidReference(String),

    #[error("vault payload serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}
