pub mod assets;
mod common;
pub mod connector;
pub mod error;
pub mod importer;
pub mod json_connector;
pub mod registry;
pub mod toml_connector;

pub use assets::{
    all_client_asset_layouts, detect_clients_for_assets, expand_user_path,
    find_client_asset_layout, sanitize_asset_id, scan_client_assets, AssetDestination,
    ClientAssetLayout, DiscoveredClientAsset, InstallStrategy,
};
pub use connector::{
    compute_simple_diff, ClientConnector, ClientKind, ConnectPlan, DetectedClient, ImportedServer,
};
pub use error::ClientError;
pub use importer::{
    apply_connect_plan, backup_client_file, extract_secrets_from_server,
    extract_secrets_from_server_with_used, is_sensitive_key, sanitize_secret_key,
    scan_text_for_secrets, SecretTextFinding,
};
pub use json_connector::JsonConnector;
pub use registry::{
    all_builtin_connectors, detect_installed_clients, find_connector, generic_connector,
    import_from_clients, sanitize_server_name, ConfigFormat, ImportSummary,
};
pub use toml_connector::TomlConnector;
