use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Map, Value};
use vaulty_core::config::{ClientBinding, ClientTransportKind, LifecycleMode, ServerConfig};
use vaulty_core::Platform;

use crate::common::{
    build_managed_entries, resolve_server_transport, ManagedEntrySpec, PathResolver,
};
use crate::{compute_simple_diff, ClientConnector, ClientError, ClientKind, ConnectPlan};

/// Generic JSON-preserving MCP client configuration connector.
pub struct JsonConnector {
    kind: ClientKind,
    id: String,
    display_name: String,
    root_key: String,
    preferred_transport: ClientTransportKind,
    path_resolver: PathResolver,
}

impl fmt::Debug for JsonConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonConnector")
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("root_key", &self.root_key)
            .field("preferred_transport", &self.preferred_transport)
            .finish()
    }
}

impl JsonConnector {
    /// Creates a new JSON client connector with the given metadata, root server-map key,
    /// preferred transport, and platform path resolver.
    pub fn new<F>(
        kind: ClientKind,
        id: impl Into<String>,
        display_name: impl Into<String>,
        root_key: impl Into<String>,
        preferred_transport: ClientTransportKind,
        path_resolver: F,
    ) -> Self
    where
        F: Fn(Platform, &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> + Send + Sync + 'static,
    {
        Self {
            kind,
            id: id.into(),
            display_name: display_name.into(),
            root_key: root_key.into(),
            preferred_transport,
            path_resolver: Arc::new(path_resolver),
        }
    }
}

fn parse_json_object(raw: &str, path: &Path) -> Result<Map<String, Value>, ClientError> {
    let value: Value = serde_json::from_str(raw).map_err(|err| ClientError::ConfigParse {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: "expected top-level JSON object".to_string(),
        }),
    }
}

fn json_scalar_to_string(value: &Value, field: &str, path: &Path) -> Result<String, ClientError> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("expected string or scalar value in '{field}'"),
        }),
    }
}

fn parse_string_map(
    obj: &Map<String, Value>,
    field: &str,
    path: &Path,
) -> Result<BTreeMap<String, String>, ClientError> {
    let Some(val) = obj.get(field) else {
        return Ok(BTreeMap::new());
    };
    if val.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(map) = val.as_object() else {
        return Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("expected JSON object for '{field}'"),
        });
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), json_scalar_to_string(v, field, path)?);
    }
    Ok(out)
}

fn parse_string_array(
    obj: &Map<String, Value>,
    field: &str,
    path: &Path,
) -> Result<Vec<String>, ClientError> {
    let Some(val) = obj.get(field) else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = val.as_array() else {
        return Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("expected JSON array for '{field}'"),
        });
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(ClientError::ConfigParse {
                path: path.to_path_buf(),
                message: format!("expected string elements in '{field}'"),
            });
        };
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_json_server(name: &str, value: &Value, path: &Path) -> Result<ServerConfig, ClientError> {
    let Some(obj) = value.as_object() else {
        return Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("server entry '{name}' must be a JSON object"),
        });
    };

    let command = match obj.get("command") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(ClientError::ConfigParse {
                path: path.to_path_buf(),
                message: format!("server '{name}' field 'command' must be a string"),
            })
        }
    };

    let mut url = None;
    for field in ["url", "serverUrl", "httpUrl"] {
        match obj.get(field) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => {
                url = Some(s.clone());
                break;
            }
            Some(_) => {
                return Err(ClientError::ConfigParse {
                    path: path.to_path_buf(),
                    message: format!("server '{name}' field '{field}' must be a string"),
                })
            }
        }
    }

    let args = parse_string_array(obj, "args", path)?;
    let env = parse_string_map(obj, "env", path)?;
    let headers = parse_string_map(obj, "headers", path)?;

    let enabled = if let Some(disabled) = obj.get("disabled").and_then(Value::as_bool) {
        !disabled
    } else {
        obj.get("enabled").and_then(Value::as_bool).unwrap_or(true)
    };

    let transport_str = obj
        .get("type")
        .or_else(|| obj.get("transport"))
        .and_then(Value::as_str);
    let transport =
        resolve_server_transport(name, transport_str, url.is_some(), command.is_some(), path)?;

    Ok(ServerConfig {
        enabled,
        transport,
        command,
        args,
        env,
        url,
        headers,
        lifecycle: LifecycleMode::Shared,
        idle_timeout_secs: 300,
        managed_npm: None,
    })
}

fn entry_spec_to_json(spec: &ManagedEntrySpec) -> Value {
    let mut obj = Map::new();
    match spec {
        ManagedEntrySpec::Http {
            url, bearer_token, ..
        } => {
            obj.insert("type".to_string(), Value::String("http".to_string()));
            obj.insert("url".to_string(), Value::String(url.clone()));
            if let Some(tok) = bearer_token {
                let mut headers = Map::new();
                headers.insert(
                    "Authorization".to_string(),
                    Value::String(format!("Bearer {tok}")),
                );
                obj.insert("headers".to_string(), Value::Object(headers));
            }
        }
        ManagedEntrySpec::Stdio { command, args, .. } => {
            obj.insert("command".to_string(), Value::String(command.clone()));
            obj.insert(
                "args".to_string(),
                Value::Array(args.iter().cloned().map(Value::String).collect()),
            );
        }
    }
    Value::Object(obj)
}

fn render_pretty_json(root: &Map<String, Value>, path: &Path) -> Result<String, ClientError> {
    let mut out = serde_json::to_string_pretty(&Value::Object(root.clone())).map_err(|err| {
        ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("failed to serialize JSON: {err}"),
        }
    })?;
    out.push('\n');
    Ok(out)
}

impl ClientConnector for JsonConnector {
    fn kind(&self) -> ClientKind {
        self.kind
    }

    fn id(&self) -> &str {
        &self.id
    }

    fn display_name(&self) -> &str {
        &self.display_name
    }

    fn config_path(
        &self,
        platform: Platform,
        env_get: &dyn Fn(&str) -> Option<String>,
    ) -> Option<PathBuf> {
        (self.path_resolver)(platform, env_get)
    }

    fn preferred_transport(&self) -> ClientTransportKind {
        self.preferred_transport
    }

    fn read_servers(
        &self,
        raw: &str,
        path: &Path,
    ) -> Result<Vec<(String, ServerConfig)>, ClientError> {
        let root = parse_json_object(raw, path)?;
        let Some(servers_val) = root.get(&self.root_key) else {
            return Ok(Vec::new());
        };
        if servers_val.is_null() {
            return Ok(Vec::new());
        }
        let Some(servers_map) = servers_val.as_object() else {
            return Err(ClientError::ConfigParse {
                path: path.to_path_buf(),
                message: format!("expected JSON object for '{}'", self.root_key),
            });
        };

        let mut out = Vec::with_capacity(servers_map.len());
        for (name, val) in servers_map {
            let cfg = parse_json_server(name, val, path)?;
            out.push((name.clone(), cfg));
        }
        Ok(out)
    }

    fn plan_connect(
        &self,
        existing_raw: Option<&str>,
        config_path: &Path,
        binding: &ClientBinding,
        daemon_port: u16,
        loopback_token: Option<&str>,
        vaulty_bin: &str,
        servers: &[String],
    ) -> Result<ConnectPlan, ClientError> {
        let mut root = match existing_raw {
            Some(raw) if !raw.trim().is_empty() => parse_json_object(raw, config_path)?,
            _ => Map::new(),
        };

        let mut servers_map = match root.remove(&self.root_key) {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(map)) => map,
            Some(_) => {
                return Err(ClientError::ConfigParse {
                    path: config_path.to_path_buf(),
                    message: format!("expected JSON object for '{}'", self.root_key),
                })
            }
        };

        for old_entry in &binding.managed_entries {
            servers_map.remove(old_entry);
        }

        let specs = build_managed_entries(
            &self.id,
            binding,
            daemon_port,
            loopback_token,
            vaulty_bin,
            servers,
        );
        let mut managed_entries = Vec::with_capacity(specs.len());
        for spec in &specs {
            let name = spec.name().to_string();
            servers_map.insert(name.clone(), entry_spec_to_json(spec));
            managed_entries.push(name);
        }

        root.insert(self.root_key.clone(), Value::Object(servers_map));

        let patched_contents = render_pretty_json(&root, config_path)?;
        let diff_preview = compute_simple_diff(existing_raw.unwrap_or(""), &patched_contents);

        Ok(ConnectPlan {
            client_id: self.id.clone(),
            config_path: config_path.to_path_buf(),
            diff_preview,
            patched_contents,
            managed_entries,
            generated_loopback_token: None,
        })
    }

    fn plan_disconnect(
        &self,
        existing_raw: &str,
        config_path: &Path,
        managed_entries: &[String],
    ) -> Result<ConnectPlan, ClientError> {
        let mut root = parse_json_object(existing_raw, config_path)?;

        match root.get_mut(&self.root_key) {
            None | Some(Value::Null) => {}
            Some(Value::Object(servers_map)) => {
                for entry in managed_entries {
                    servers_map.remove(entry);
                }
            }
            Some(_) => {
                return Err(ClientError::ConfigParse {
                    path: config_path.to_path_buf(),
                    message: format!("expected JSON object for '{}'", self.root_key),
                })
            }
        }

        let patched_contents = render_pretty_json(&root, config_path)?;
        let diff_preview = compute_simple_diff(existing_raw, &patched_contents);

        Ok(ConnectPlan {
            client_id: self.id.clone(),
            config_path: config_path.to_path_buf(),
            diff_preview,
            patched_contents,
            managed_entries: Vec::new(),
            generated_loopback_token: None,
        })
    }
}
