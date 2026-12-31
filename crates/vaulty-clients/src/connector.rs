use std::fmt;
use std::path::{Path, PathBuf};

use vaulty_core::config::{ClientBinding, ClientTransportKind, ServerConfig};
use vaulty_core::Platform;
use zeroize::Zeroizing;

use crate::ClientError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientKind {
    ClaudeDesktop,
    ClaudeCode,
    Codex,
    Antigravity,
    GeminiCli,
    Cursor,
    Windsurf,
    VsCode,
    Generic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedClient {
    pub kind: ClientKind,
    pub id: String,
    pub display_name: String,
    pub config_path: PathBuf,
    pub exists: bool,
    pub preferred_transport: ClientTransportKind,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ImportedServer {
    pub name: String,
    pub config: ServerConfig,
    pub extracted_secrets: Vec<(String, Zeroizing<String>)>,
    pub source_client: String,
}

impl fmt::Debug for ImportedServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret_keys: Vec<&str> = self
            .extracted_secrets
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        f.debug_struct("ImportedServer")
            .field("name", &self.name)
            .field("config", &self.config)
            .field("extracted_secret_keys", &secret_keys)
            .field("source_client", &self.source_client)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ConnectPlan {
    pub client_id: String,
    pub config_path: PathBuf,
    pub diff_preview: String,
    pub patched_contents: String,
    pub managed_entries: Vec<String>,
    pub generated_loopback_token: Option<Zeroizing<String>>,
}

impl fmt::Debug for ConnectPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectPlan")
            .field("client_id", &self.client_id)
            .field("config_path", &self.config_path)
            .field("diff_preview_len", &self.diff_preview.len())
            .field("patched_contents_len", &self.patched_contents.len())
            .field("managed_entries", &self.managed_entries)
            .field(
                "generated_loopback_token",
                &self.generated_loopback_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

pub trait ClientConnector: Send + Sync + fmt::Debug {
    fn kind(&self) -> ClientKind;
    fn id(&self) -> &str;
    fn display_name(&self) -> &str;
    fn config_path(
        &self,
        platform: Platform,
        env_get: &dyn Fn(&str) -> Option<String>,
    ) -> Option<PathBuf>;
    fn preferred_transport(&self) -> ClientTransportKind;
    fn read_servers(
        &self,
        raw: &str,
        path: &Path,
    ) -> Result<Vec<(String, ServerConfig)>, ClientError>;

    #[allow(clippy::too_many_arguments)]
    fn plan_connect(
        &self,
        existing_raw: Option<&str>,
        config_path: &Path,
        binding: &ClientBinding,
        daemon_port: u16,
        loopback_token: Option<&str>,
        vaulty_bin: &str,
        servers: &[String],
    ) -> Result<ConnectPlan, ClientError>;

    fn plan_disconnect(
        &self,
        existing_raw: &str,
        config_path: &Path,
        managed_entries: &[String],
    ) -> Result<ConnectPlan, ClientError>;
}

#[derive(Clone, Copy)]
enum DiffOp<'a> {
    Context(&'a str),
    Remove(&'a str),
    Add(&'a str),
}

/// Computes a clean unified-style line diff between `before` and `after` for CLI previews.
#[must_use]
pub fn compute_simple_diff(before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }

    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    let ops = compute_line_ops(&old_lines, &new_lines);
    render_unified_hunks(&ops, 3)
}

fn compute_line_ops<'a>(old_lines: &[&'a str], new_lines: &[&'a str]) -> Vec<DiffOp<'a>> {
    const MAX_LCS_CELLS: usize = 400_000;
    let n = old_lines.len();
    let m = new_lines.len();

    if n.saturating_mul(m) > MAX_LCS_CELLS {
        return compute_prefix_suffix_ops(old_lines, new_lines);
    }

    let cols = m + 1;
    let mut dp = vec![0usize; (n + 1) * cols];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * cols + j] = if old_lines[i] == new_lines[j] {
                dp[(i + 1) * cols + (j + 1)] + 1
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
            };
        }
    }

    let mut ops = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            ops.push(DiffOp::Context(old_lines[i]));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
            ops.push(DiffOp::Remove(old_lines[i]));
            i += 1;
        } else {
            ops.push(DiffOp::Add(new_lines[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(DiffOp::Remove(old_lines[i]));
        i += 1;
    }
    while j < m {
        ops.push(DiffOp::Add(new_lines[j]));
        j += 1;
    }
    ops
}

fn compute_prefix_suffix_ops<'a>(old_lines: &[&'a str], new_lines: &[&'a str]) -> Vec<DiffOp<'a>> {
    let prefix = old_lines
        .iter()
        .zip(new_lines.iter())
        .take_while(|(a, b)| a == b)
        .count();

    let mut suffix = 0usize;
    while suffix < old_lines.len() - prefix
        && suffix < new_lines.len() - prefix
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut ops = Vec::with_capacity(old_lines.len() + new_lines.len());
    for line in &old_lines[..prefix] {
        ops.push(DiffOp::Context(line));
    }
    for line in &old_lines[prefix..old_lines.len() - suffix] {
        ops.push(DiffOp::Remove(line));
    }
    for line in &new_lines[prefix..new_lines.len() - suffix] {
        ops.push(DiffOp::Add(line));
    }
    for line in &old_lines[old_lines.len() - suffix..] {
        ops.push(DiffOp::Context(line));
    }
    ops
}

fn render_unified_hunks(ops: &[DiffOp<'_>], context_lines: usize) -> String {
    let changed_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Context(_))).then_some(idx))
        .collect();
    if changed_indices.is_empty() {
        return String::new();
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in changed_indices {
        let start = idx.saturating_sub(context_lines);
        let end = (idx + context_lines + 1).min(ops.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }

    // Track 1-based line numbers before each op index
    let mut old_pos = Vec::with_capacity(ops.len() + 1);
    let mut new_pos = Vec::with_capacity(ops.len() + 1);
    let (mut cur_old, mut cur_new) = (1usize, 1usize);
    for op in ops {
        old_pos.push(cur_old);
        new_pos.push(cur_new);
        match op {
            DiffOp::Context(_) => {
                cur_old += 1;
                cur_new += 1;
            }
            DiffOp::Remove(_) => cur_old += 1,
            DiffOp::Add(_) => cur_new += 1,
        }
    }

    let mut out = String::new();
    for (hunk_idx, (start, end)) in ranges.into_iter().enumerate() {
        if hunk_idx > 0 {
            out.push('\n');
        }
        let slice = &ops[start..end];
        let old_count = slice
            .iter()
            .filter(|op| matches!(op, DiffOp::Context(_) | DiffOp::Remove(_)))
            .count();
        let new_count = slice
            .iter()
            .filter(|op| matches!(op, DiffOp::Context(_) | DiffOp::Add(_)))
            .count();
        let old_start = if old_count == 0 {
            old_pos[start].saturating_sub(1)
        } else {
            old_pos[start]
        };
        let new_start = if new_count == 0 {
            new_pos[start].saturating_sub(1)
        } else {
            new_pos[start]
        };

        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in slice {
            match op {
                DiffOp::Context(line) => {
                    out.push(' ');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Remove(line) => {
                    out.push('-');
                    out.push_str(line);
                    out.push('\n');
                }
                DiffOp::Add(line) => {
                    out.push('+');
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;

    use vaulty_core::config::{LifecycleMode, TransportKind};

    use super::*;

    #[test]
    fn connect_plan_and_imported_server_debug_redact_secrets() {
        let plan = ConnectPlan {
            client_id: "claude_desktop".into(),
            config_path: PathBuf::from("/tmp/config.json"),
            diff_preview: "@@ -1,1 +1,1 @@\n-a\n+b\n".into(),
            patched_contents: r#"{"token":"vlty_super_secret_token"}"#.into(),
            managed_entries: vec!["vaulty".into()],
            generated_loopback_token: Some(Zeroizing::new("vlty_super_secret_token".into())),
        };
        let plan_dbg = format!("{plan:?}");
        assert!(!plan_dbg.contains("vlty_super_secret_token"));
        assert!(plan_dbg.contains("[REDACTED]"));

        let srv = ImportedServer {
            name: "github".into(),
            config: ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("npx".into()),
                args: vec![],
                env: BTreeMap::new(),
                url: None,
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 300,
                managed_npm: None,
            },
            extracted_secrets: vec![(
                "github_token".into(),
                Zeroizing::new("ghp_very_secret_abc".into()),
            )],
            source_client: "claude_code".into(),
        };
        let srv_dbg = format!("{srv:?}");
        assert!(!srv_dbg.contains("ghp_very_secret_abc"));
        assert!(srv_dbg.contains("github_token"));
    }

    #[test]
    fn compute_simple_diff_renders_empty_on_identical_and_unified_hunks_on_changes() {
        assert_eq!(compute_simple_diff("a\nb\n", "a\nb\n"), "");

        let before = "{\n  \"mcpServers\": {\n    \"old\": {}\n  }\n}\n";
        let after = "{\n  \"mcpServers\": {\n    \"old\": {},\n    \"vaulty\": {}\n  }\n}\n";
        let diff = compute_simple_diff(before, after);
        assert!(diff.contains("@@ -1,5 +1,6 @@"));
        assert!(diff.contains("-    \"old\": {}"));
        assert!(diff.contains("+    \"old\": {},"));
        assert!(diff.contains("+    \"vaulty\": {}"));
    }
}
