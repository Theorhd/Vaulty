use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, TableLike, Value};
use vaulty_core::config::{ClientBinding, ClientTransportKind, LifecycleMode, ServerConfig};
use vaulty_core::Platform;

use crate::common::{
    build_managed_entries, resolve_server_transport, ManagedEntrySpec, PathResolver,
};
use crate::{compute_simple_diff, ClientConnector, ClientError, ClientKind, ConnectPlan};

/// `toml_edit`-based MCP client configuration connector that preserves comments,
/// formatting, ordering, and unrelated tables.
pub struct TomlConnector {
    kind: ClientKind,
    id: String,
    display_name: String,
    root_key: String,
    preferred_transport: ClientTransportKind,
    path_resolver: PathResolver,
}

impl fmt::Debug for TomlConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TomlConnector")
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("root_key", &self.root_key)
            .field("preferred_transport", &self.preferred_transport)
            .finish()
    }
}

impl TomlConnector {
    /// Creates a new TOML client connector with the given metadata, root table key,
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

fn parse_toml_doc(raw: &str, path: &Path) -> Result<DocumentMut, ClientError> {
    raw.parse::<DocumentMut>()
        .map_err(|err| ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: err.to_string(),
        })
}

fn toml_value_to_string(val: &Value, field: &str, path: &Path) -> Result<String, ClientError> {
    match val {
        Value::String(s) => Ok(s.value().clone()),
        Value::Integer(i) => Ok(i.value().to_string()),
        Value::Float(f) => Ok(f.value().to_string()),
        Value::Boolean(b) => Ok(b.value().to_string()),
        _ => Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("expected string or scalar value in '{field}'"),
        }),
    }
}

fn parse_toml_string_map(
    tbl: &dyn TableLike,
    field: &str,
    path: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<(), ClientError> {
    let Some(item) = tbl.get(field) else {
        return Ok(());
    };
    let Some(map) = item.as_table_like() else {
        return Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("expected TOML table for '{field}'"),
        });
    };
    for (k, v) in map.iter() {
        let Some(val) = v.as_value() else {
            return Err(ClientError::ConfigParse {
                path: path.to_path_buf(),
                message: format!("expected scalar value for '{field}.{k}'"),
            });
        };
        out.insert(k.to_string(), toml_value_to_string(val, field, path)?);
    }
    Ok(())
}

fn parse_toml_string_array(
    tbl: &dyn TableLike,
    field: &str,
    path: &Path,
) -> Result<Vec<String>, ClientError> {
    let Some(item) = tbl.get(field) else {
        return Ok(Vec::new());
    };
    let Some(arr) = item.as_array() else {
        return Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("expected TOML array for '{field}'"),
        });
    };
    let mut out = Vec::with_capacity(arr.len());
    for v in arr.iter() {
        let Some(s) = v.as_str() else {
            return Err(ClientError::ConfigParse {
                path: path.to_path_buf(),
                message: format!("expected string elements in '{field}'"),
            });
        };
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_toml_server(name: &str, item: &Item, path: &Path) -> Result<ServerConfig, ClientError> {
    let Some(tbl) = item.as_table_like() else {
        return Err(ClientError::ConfigParse {
            path: path.to_path_buf(),
            message: format!("server entry '{name}' must be a TOML table"),
        });
    };

    let command = match tbl.get("command") {
        None => None,
        Some(v) => {
            let Some(s) = v.as_str() else {
                return Err(ClientError::ConfigParse {
                    path: path.to_path_buf(),
                    message: format!("server '{name}' field 'command' must be a string"),
                });
            };
            Some(s.to_string())
        }
    };

    let url = match tbl.get("url") {
        None => None,
        Some(v) => {
            let Some(s) = v.as_str() else {
                return Err(ClientError::ConfigParse {
                    path: path.to_path_buf(),
                    message: format!("server '{name}' field 'url' must be a string"),
                });
            };
            Some(s.to_string())
        }
    };

    let args = parse_toml_string_array(tbl, "args", path)?;
    let mut env = BTreeMap::new();
    parse_toml_string_map(tbl, "env", path, &mut env)?;

    let mut headers = BTreeMap::new();
    parse_toml_string_map(tbl, "http_headers", path, &mut headers)?;
    parse_toml_string_map(tbl, "headers", path, &mut headers)?;

    let enabled = if let Some(disabled) = tbl.get("disabled").and_then(Item::as_bool) {
        !disabled
    } else {
        tbl.get("enabled").and_then(Item::as_bool).unwrap_or(true)
    };

    let transport_str = tbl
        .get("type")
        .or_else(|| tbl.get("transport"))
        .and_then(Item::as_str);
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

fn entry_spec_to_toml(spec: &ManagedEntrySpec) -> Table {
    let mut table = Table::new();
    match spec {
        ManagedEntrySpec::Http {
            url, bearer_token, ..
        } => {
            table.insert("url", toml_edit::value(url.as_str()));
            if let Some(tok) = bearer_token {
                let mut headers = InlineTable::new();
                headers.insert("Authorization", format!("Bearer {tok}").into());
                table.insert("http_headers", Item::Value(Value::InlineTable(headers)));
            }
        }
        ManagedEntrySpec::Stdio { command, args, .. } => {
            table.insert("command", toml_edit::value(command.as_str()));
            let mut arr = Array::new();
            for arg in args {
                arr.push(arg.as_str());
            }
            table.insert("args", toml_edit::value(arr));
        }
    }
    table
}

fn ensure_trailing_newline(mut s: String) -> String {
    if !s.is_empty() && !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

impl ClientConnector for TomlConnector {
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
        let doc = parse_toml_doc(raw, path)?;
        let Some(root_item) = doc.get(&self.root_key) else {
            return Ok(Vec::new());
        };
        let Some(servers_tbl) = root_item.as_table_like() else {
            return Err(ClientError::ConfigParse {
                path: path.to_path_buf(),
                message: format!("expected TOML table for '{}'", self.root_key),
            });
        };

        let mut out = Vec::with_capacity(servers_tbl.len());
        for (name, item) in servers_tbl.iter() {
            let cfg = parse_toml_server(name, item, path)?;
            out.push((name.to_string(), cfg));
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
        let mut doc = match existing_raw {
            Some(raw) => parse_toml_doc(raw, config_path)?,
            None => DocumentMut::new(),
        };

        if doc.get(&self.root_key).is_none() {
            let mut tbl = Table::new();
            tbl.set_implicit(true);
            doc.insert(&self.root_key, Item::Table(tbl));
        } else if let Some(item) = doc.get_mut(&self.root_key) {
            if item.as_inline_table().is_some_and(InlineTable::is_empty) {
                let mut tbl = Table::new();
                tbl.set_implicit(true);
                *item = Item::Table(tbl);
            } else if !item.is_table() {
                return Err(ClientError::ConfigParse {
                    path: config_path.to_path_buf(),
                    message: format!("expected TOML table for '{}'", self.root_key),
                });
            }
        }

        let Some(servers_tbl) = doc.get_mut(&self.root_key).and_then(Item::as_table_mut) else {
            return Err(ClientError::ConfigParse {
                path: config_path.to_path_buf(),
                message: format!("expected TOML table for '{}'", self.root_key),
            });
        };

        for old_entry in &binding.managed_entries {
            servers_tbl.remove(old_entry);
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
            servers_tbl.insert(&name, Item::Table(entry_spec_to_toml(spec)));
            managed_entries.push(name);
        }

        let patched_contents = ensure_trailing_newline(doc.to_string());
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
        let mut doc = parse_toml_doc(existing_raw, config_path)?;

        if let Some(item) = doc.get_mut(&self.root_key) {
            if let Some(servers_tbl) = item.as_table_mut() {
                for entry in managed_entries {
                    servers_tbl.remove(entry);
                }
            } else {
                return Err(ClientError::ConfigParse {
                    path: config_path.to_path_buf(),
                    message: format!("expected TOML table for '{}'", self.root_key),
                });
            }
        }

        let patched_contents = ensure_trailing_newline(doc.to_string());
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
