use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("unable to resolve Vaulty directories: {0}")]
    PathResolution(String),

    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse config TOML: {0}")]
    ConfigParse(String),

    #[error("failed to serialize config TOML: {0}")]
    ConfigSerialize(#[from] toml::ser::Error),

    #[error("invalid configuration: {0}")]
    ConfigValidation(String),

    #[error("unsupported config version {found} (supported: {supported})")]
    UnsupportedConfigVersion { found: u32, supported: u32 },
}

impl From<toml::de::Error> for CoreError {
    /// Keeps only the parser message: the full `Display` of `toml::de::Error`
    /// echoes the offending source line, which may contain secrets.
    fn from(err: toml::de::Error) -> Self {
        Self::ConfigParse(err.message().to_string())
    }
}
