use std::path::{Path, PathBuf};
use std::sync::Arc;

use vaulty_core::config::{ClientBinding, ClientTransportKind, ExposureMode, TransportKind};
use vaulty_core::Platform;

use crate::ClientError;

pub(crate) type PathResolver =
    Arc<dyn Fn(Platform, &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> + Send + Sync>;

pub(crate) fn resolve_server_transport(
    name: &str,
    transport_str: Option<&str>,
    has_url: bool,
    has_command: bool,
    path: &Path,
) -> Result<TransportKind, ClientError> {
    match transport_str.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("sse") => Ok(TransportKind::Sse),
        Some("http" | "streamable-http" | "streamablehttp") => Ok(TransportKind::Http),
        Some("stdio") => Ok(TransportKind::Stdio),
        Some(other) => Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("server '{name}' has unsupported transport type '{other}'"),
        }),
        None if has_url => Ok(TransportKind::Http),
        None if has_command => Ok(TransportKind::Stdio),
        None => Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("server '{name}' requires either 'command' or 'url'"),
        }),
    }
}

pub(crate) enum ManagedEntrySpec {
    Http {
        name: String,
        url: String,
        bearer_token: Option<String>,
    },
    Stdio {
        name: String,
        command: String,
        args: Vec<String>,
    },
}

impl ManagedEntrySpec {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Http { name, .. } | Self::Stdio { name, .. } => name,
        }
    }
}

pub(crate) fn build_managed_entries(
    client_id: &str,
    binding: &ClientBinding,
    daemon_port: u16,
    loopback_token: Option<&str>,
    vaulty_bin: &str,
    servers: &[String],
) -> Vec<ManagedEntrySpec> {
    let token = loopback_token
        .filter(|t| !t.is_empty())
        .map(ToString::to_string);

    match binding.mode {
        ExposureMode::Hub => {
            let entry = match binding.transport {
                ClientTransportKind::Http => {
                    let url = if binding.profile == "default" {
                        format!("http://127.0.0.1:{daemon_port}/mcp")
                    } else {
                        format!("http://127.0.0.1:{daemon_port}/p/{}/mcp", binding.profile)
                    };
                    ManagedEntrySpec::Http {
                        name: "vaulty".to_string(),
                        url,
                        bearer_token: token,
                    }
                }
                ClientTransportKind::Stdio => ManagedEntrySpec::Stdio {
                    name: "vaulty".to_string(),
                    command: vaulty_bin.to_string(),
                    args: vec![
                        "bridge".to_string(),
                        "--profile".to_string(),
                        binding.profile.clone(),
                        "--client".to_string(),
                        client_id.to_string(),
                    ],
                },
            };
            vec![entry]
        }
        ExposureMode::PerServer => servers
            .iter()
            .map(|server| {
                let name = format!("vaulty-{server}");
                match binding.transport {
                    ClientTransportKind::Http => ManagedEntrySpec::Http {
                        name,
                        url: format!("http://127.0.0.1:{daemon_port}/s/{server}/mcp"),
                        bearer_token: token.clone(),
                    },
                    ClientTransportKind::Stdio => ManagedEntrySpec::Stdio {
                        name,
                        command: vaulty_bin.to_string(),
                        args: vec![
                            "bridge".to_string(),
                            "--server".to_string(),
                            server.clone(),
                            "--client".to_string(),
                            client_id.to_string(),
                        ],
                    },
                }
            })
            .collect(),
    }
}
