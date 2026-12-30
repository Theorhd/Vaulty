use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vaulty_core::config::{is_valid_asset_id, AssetKind, AssetScope};
use vaulty_core::Platform;

use crate::registry::{
    appdata_or_home_config, detect_installed_clients, home_relative, join_segments, non_empty_env,
};

/// How an asset is materialized on disk for a given destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallStrategy {
    /// Writes a directory tree containing all bundle entries under `<dest>/<asset_id>/`.
    DirectoryTree,
    /// Writes a single file atomically to `<dest>`.
    SingleFile,
    /// Upserts a delimited `<!-- vaulty:managed ... -->` block inside a shared instructions file.
    ManagedSection,
}

/// Concrete resolved destination for an asset on a local client or project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetDestination {
    pub client_id: String,
    pub display_name: String,
    pub scope: AssetScope,
    pub project_root: Option<PathBuf>,
    pub path: PathBuf,
    pub strategy: InstallStrategy,
}

/// An existing asset discovered on disk when scanning local clients or a project directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredClientAsset {
    pub client_id: String,
    pub kind: AssetKind,
    pub scope: AssetScope,
    pub project_root: Option<PathBuf>,
    pub suggested_id: String,
    pub path: PathBuf,
    pub strategy: InstallStrategy,
}

#[derive(Debug, Clone, Copy)]
enum GlobalPathRule {
    Home(&'static [&'static str]),
    AppData {
        mac: &'static [&'static str],
        linux: &'static [&'static str],
        windows: &'static [&'static str],
    },
}

impl GlobalPathRule {
    fn resolve(
        self,
        platform: Platform,
        env_get: &dyn Fn(&str) -> Option<String>,
    ) -> Option<PathBuf> {
        match self {
            Self::Home(segs) => home_relative(platform, env_get, segs, segs),
            Self::AppData {
                mac,
                linux,
                windows,
            } => appdata_or_home_config(platform, env_get, mac, linux, windows),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct KindRule {
    strategy: InstallStrategy,
    global_base: GlobalPathRule,
    project_rel: &'static [&'static str],
    /// File suffix appended to `<asset_id>` for `SingleFile` strategy (e.g. `.md`, `.mdc`, `.instructions.md`).
    file_suffix: Option<&'static str>,
    /// Fixed filename for `ManagedSection` strategy (e.g. `AGENTS.md`).
    managed_filename: Option<&'static str>,
    /// Optional different strategy when installed at project scope (e.g. Windsurf rules).
    project_strategy: Option<InstallStrategy>,
    project_file_suffix: Option<&'static str>,
}

/// Declarative per-client layout describing where skills, rules, commands, and agents live.
#[derive(Debug, Clone)]
pub struct ClientAssetLayout {
    pub client_id: &'static str,
    pub display_name: &'static str,
    detect_dirs: &'static [GlobalPathRule],
    project_markers: &'static [&'static [&'static str]],
    skill: Option<KindRule>,
    rule: Option<KindRule>,
    command: Option<KindRule>,
    agent: Option<KindRule>,
}

impl ClientAssetLayout {
    fn rule_for(&self, kind: AssetKind) -> Option<KindRule> {
        match kind {
            AssetKind::Skill => self.skill,
            AssetKind::Rule => self.rule,
            AssetKind::Command => self.command,
            AssetKind::Agent => self.agent,
            AssetKind::File => None,
        }
    }

    #[must_use]
    pub fn supports(&self, kind: AssetKind) -> bool {
        self.rule_for(kind).is_some()
    }

    /// Returns `true` if any known root directory for this client exists on disk.
    #[must_use]
    pub fn has_global_root(
        &self,
        platform: Platform,
        env_get: &dyn Fn(&str) -> Option<String>,
    ) -> bool {
        self.detect_dirs
            .iter()
            .filter_map(|r| r.resolve(platform, env_get))
            .any(|p| p.exists())
    }

    /// Returns `true` if any project marker directory/file for this client exists in `project_root`.
    #[must_use]
    pub fn has_project_marker(&self, project_root: &Path) -> bool {
        self.project_markers
            .iter()
            .any(|segs| join_segments(project_root.to_path_buf(), segs).exists())
    }

    /// Resolves the destination path and install strategy for `asset_id`.
    #[must_use]
    pub fn resolve_destination(
        &self,
        kind: AssetKind,
        scope: AssetScope,
        asset_id: &str,
        project_root: Option<&Path>,
        platform: Platform,
        env_get: &dyn Fn(&str) -> Option<String>,
    ) -> Option<AssetDestination> {
        let rule = self.rule_for(kind)?;
        match scope {
            AssetScope::Global => {
                let base = rule.global_base.resolve(platform, env_get)?;
                let path = match rule.strategy {
                    InstallStrategy::DirectoryTree => base.join(asset_id),
                    InstallStrategy::SingleFile => {
                        let suffix = rule.file_suffix.unwrap_or(".md");
                        base.join(format!("{asset_id}{suffix}"))
                    }
                    InstallStrategy::ManagedSection => {
                        let filename = rule.managed_filename.unwrap_or("AGENTS.md");
                        base.join(filename)
                    }
                };
                Some(AssetDestination {
                    client_id: self.client_id.to_string(),
                    display_name: self.display_name.to_string(),
                    scope,
                    project_root: None,
                    path,
                    strategy: rule.strategy,
                })
            }
            AssetScope::Project => {
                let root = project_root?;
                let strategy = rule.project_strategy.unwrap_or(rule.strategy);
                let base = join_segments(root.to_path_buf(), rule.project_rel);
                let path = match strategy {
                    InstallStrategy::DirectoryTree => base.join(asset_id),
                    InstallStrategy::SingleFile => {
                        let suffix = rule
                            .project_file_suffix
                            .or(rule.file_suffix)
                            .unwrap_or(".md");
                        base.join(format!("{asset_id}{suffix}"))
                    }
                    InstallStrategy::ManagedSection => {
                        let filename = rule.managed_filename.unwrap_or("AGENTS.md");
                        base.join(filename)
                    }
                };
                Some(AssetDestination {
                    client_id: self.client_id.to_string(),
                    display_name: self.display_name.to_string(),
                    scope,
                    project_root: Some(root.to_path_buf()),
                    path,
                    strategy,
                })
            }
        }
    }

    /// Scans existing assets for `(kind, scope)` on disk under this client's layout.
    #[must_use]
    pub fn scan_kind(
        &self,
        kind: AssetKind,
        scope: AssetScope,
        project_root: Option<&Path>,
        platform: Platform,
        env_get: &dyn Fn(&str) -> Option<String>,
    ) -> Vec<DiscoveredClientAsset> {
        let Some(rule) = self.rule_for(kind) else {
            return Vec::new();
        };
        let (base, strategy, suffix, managed_filename) = match scope {
            AssetScope::Global => {
                let Some(b) = rule.global_base.resolve(platform, env_get) else {
                    return Vec::new();
                };
                (b, rule.strategy, rule.file_suffix, rule.managed_filename)
            }
            AssetScope::Project => {
                let Some(root) = project_root else {
                    return Vec::new();
                };
                let b = join_segments(root.to_path_buf(), rule.project_rel);
                let s = rule.project_strategy.unwrap_or(rule.strategy);
                let suf = rule.project_file_suffix.or(rule.file_suffix);
                (b, s, suf, rule.managed_filename)
            }
        };

        let mut out = Vec::new();
        match strategy {
            InstallStrategy::DirectoryTree => {
                let Ok(entries) = fs::read_dir(&base) else {
                    return out;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') {
                        continue;
                    }
                    if kind == AssetKind::Skill && !path.join("SKILL.md").is_file() {
                        continue;
                    }
                    let suggested_id = sanitize_asset_id(name);
                    if !is_valid_asset_id(&suggested_id) {
                        continue;
                    }
                    out.push(DiscoveredClientAsset {
                        client_id: self.client_id.to_string(),
                        kind,
                        scope,
                        project_root: project_root.map(Path::to_path_buf),
                        suggested_id,
                        path,
                        strategy,
                    });
                }
            }
            InstallStrategy::SingleFile => {
                let Ok(entries) = fs::read_dir(&base) else {
                    return out;
                };
                let expected_suffix = suffix.unwrap_or(".md");
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') {
                        continue;
                    }
                    let stem = if let Some(s) = name.strip_suffix(expected_suffix) {
                        s
                    } else if let Some(s) = name.strip_suffix(".md") {
                        s
                    } else {
                        continue;
                    };
                    let suggested_id = sanitize_asset_id(stem);
                    if !is_valid_asset_id(&suggested_id) {
                        continue;
                    }
                    out.push(DiscoveredClientAsset {
                        client_id: self.client_id.to_string(),
                        kind,
                        scope,
                        project_root: project_root.map(Path::to_path_buf),
                        suggested_id,
                        path,
                        strategy,
                    });
                }
            }
            InstallStrategy::ManagedSection => {
                let filename = managed_filename.unwrap_or("AGENTS.md");
                let file_path = base.join(filename);
                if file_path.is_file() {
                    let stem = Path::new(filename)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("rules");
                    let suggested_id = sanitize_asset_id(&format!("{}-{stem}", self.client_id));
                    if is_valid_asset_id(&suggested_id) {
                        out.push(DiscoveredClientAsset {
                            client_id: self.client_id.to_string(),
                            kind,
                            scope,
                            project_root: project_root.map(Path::to_path_buf),
                            suggested_id,
                            path: file_path,
                            strategy,
                        });
                    }
                }
            }
        }
        out.sort_by(|a, b| {
            a.suggested_id
                .cmp(&b.suggested_id)
                .then(a.path.cmp(&b.path))
        });
        out
    }
}

/// Sanitizes a directory or file stem into a valid Vaulty asset ID (`[a-zA-Z0-9._-]`, <= 64 chars).
#[must_use]
pub fn sanitize_asset_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut prev_sep = false;
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if matches!(ch, '-' | '_' | '.') {
            if out.is_empty() {
                continue;
            }
            if ch == '.' && out.ends_with('.') {
                continue;
            }
            out.push(ch);
            prev_sep = false;
        } else if !out.is_empty() && !prev_sep {
            out.push('-');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches(|c| matches!(c, '-' | '.')).to_string();
    if trimmed.is_empty() {
        "asset".to_string()
    } else {
        trimmed
    }
}

/// Expands a user-supplied target path (supporting leading `~` or `~/...`) cross-platform.
#[must_use]
pub fn expand_user_path(
    raw: &str,
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        let home = match platform {
            Platform::MacOs | Platform::Linux => non_empty_env(env_get, "HOME")?,
            Platform::Windows => non_empty_env(env_get, "USERPROFILE")?,
        };
        if trimmed == "~" {
            return Some(home);
        }
        let rest = &trimmed[2..];
        let mut p = home;
        for part in rest.split(['/', '\\']).filter(|s| !s.is_empty()) {
            p.push(part);
        }
        return Some(p);
    }
    Some(PathBuf::from(trimmed))
}

/// Returns asset layouts for all 8 built-in clients in canonical order.
#[must_use]
pub fn all_client_asset_layouts() -> Vec<ClientAssetLayout> {
    vec![
        ClientAssetLayout {
            client_id: "claude_code",
            display_name: "Claude Code",
            detect_dirs: &[
                GlobalPathRule::Home(&[".claude"]),
                GlobalPathRule::Home(&[".claude.json"]),
            ],
            project_markers: &[&[".claude"], &["CLAUDE.md"]],
            skill: Some(KindRule {
                strategy: InstallStrategy::DirectoryTree,
                global_base: GlobalPathRule::Home(&[".claude", "skills"]),
                project_rel: &[".claude", "skills"],
                file_suffix: None,
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            rule: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".claude", "rules"]),
                project_rel: &[".claude", "rules"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            command: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".claude", "commands"]),
                project_rel: &[".claude", "commands"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            agent: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".claude", "agents"]),
                project_rel: &[".claude", "agents"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
        },
        ClientAssetLayout {
            client_id: "codex",
            display_name: "Codex",
            detect_dirs: &[GlobalPathRule::Home(&[".codex"])],
            project_markers: &[&[".agents"], &[".codex"], &["AGENTS.md"]],
            skill: Some(KindRule {
                strategy: InstallStrategy::DirectoryTree,
                global_base: GlobalPathRule::Home(&[".codex", "skills"]),
                project_rel: &[".agents", "skills"],
                file_suffix: None,
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            rule: Some(KindRule {
                strategy: InstallStrategy::ManagedSection,
                global_base: GlobalPathRule::Home(&[".codex"]),
                project_rel: &[],
                file_suffix: None,
                managed_filename: Some("AGENTS.md"),
                project_strategy: None,
                project_file_suffix: None,
            }),
            command: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".codex", "prompts"]),
                project_rel: &[".codex", "prompts"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            agent: None,
        },
        ClientAssetLayout {
            client_id: "antigravity",
            display_name: "Antigravity",
            detect_dirs: &[
                GlobalPathRule::Home(&[".gemini", "antigravity"]),
                GlobalPathRule::Home(&[".gemini", "config"]),
            ],
            project_markers: &[&[".agent"]],
            skill: Some(KindRule {
                strategy: InstallStrategy::DirectoryTree,
                global_base: GlobalPathRule::Home(&[".gemini", "config", "skills"]),
                project_rel: &[".agent", "skills"],
                file_suffix: None,
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            rule: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".gemini", "config", "rules"]),
                project_rel: &[".agent", "rules"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            command: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".gemini", "config", "workflows"]),
                project_rel: &[".agent", "workflows"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            agent: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".gemini", "config", "agents"]),
                project_rel: &[".agent", "agents"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
        },
        ClientAssetLayout {
            client_id: "gemini_cli",
            display_name: "Gemini CLI",
            detect_dirs: &[
                GlobalPathRule::Home(&[".gemini", "settings.json"]),
                GlobalPathRule::Home(&[".gemini", "skills"]),
            ],
            project_markers: &[&[".gemini"], &["GEMINI.md"]],
            skill: Some(KindRule {
                strategy: InstallStrategy::DirectoryTree,
                global_base: GlobalPathRule::Home(&[".gemini", "skills"]),
                project_rel: &[".gemini", "skills"],
                file_suffix: None,
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            rule: Some(KindRule {
                strategy: InstallStrategy::ManagedSection,
                global_base: GlobalPathRule::Home(&[".gemini"]),
                project_rel: &[],
                file_suffix: None,
                managed_filename: Some("GEMINI.md"),
                project_strategy: None,
                project_file_suffix: None,
            }),
            command: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".gemini", "commands"]),
                project_rel: &[".gemini", "commands"],
                file_suffix: Some(".toml"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            agent: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".gemini", "agents"]),
                project_rel: &[".gemini", "agents"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
        },
        ClientAssetLayout {
            client_id: "cursor",
            display_name: "Cursor",
            detect_dirs: &[GlobalPathRule::Home(&[".cursor"])],
            project_markers: &[&[".cursor"]],
            skill: Some(KindRule {
                strategy: InstallStrategy::DirectoryTree,
                global_base: GlobalPathRule::Home(&[".cursor", "skills"]),
                project_rel: &[".cursor", "skills"],
                file_suffix: None,
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            rule: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".cursor", "rules"]),
                project_rel: &[".cursor", "rules"],
                file_suffix: Some(".mdc"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            command: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".cursor", "commands"]),
                project_rel: &[".cursor", "commands"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            agent: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".cursor", "agents"]),
                project_rel: &[".cursor", "agents"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
        },
        ClientAssetLayout {
            client_id: "windsurf",
            display_name: "Windsurf",
            detect_dirs: &[GlobalPathRule::Home(&[".codeium", "windsurf"])],
            project_markers: &[&[".windsurf"]],
            skill: Some(KindRule {
                strategy: InstallStrategy::DirectoryTree,
                global_base: GlobalPathRule::Home(&[".codeium", "windsurf", "skills"]),
                project_rel: &[".windsurf", "skills"],
                file_suffix: None,
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            rule: Some(KindRule {
                strategy: InstallStrategy::ManagedSection,
                global_base: GlobalPathRule::Home(&[".codeium", "windsurf", "memories"]),
                project_rel: &[".windsurf", "rules"],
                file_suffix: None,
                managed_filename: Some("global_rules.md"),
                project_strategy: Some(InstallStrategy::SingleFile),
                project_file_suffix: Some(".md"),
            }),
            command: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::Home(&[".codeium", "windsurf", "global_workflows"]),
                project_rel: &[".windsurf", "workflows"],
                file_suffix: Some(".md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            agent: None,
        },
        ClientAssetLayout {
            client_id: "vscode",
            display_name: "VS Code",
            detect_dirs: &[
                GlobalPathRule::AppData {
                    mac: &["Library", "Application Support", "Code", "User"],
                    linux: &[".config", "Code", "User"],
                    windows: &["Code", "User"],
                },
                GlobalPathRule::Home(&[".copilot"]),
            ],
            project_markers: &[&[".github"], &[".vscode"]],
            skill: Some(KindRule {
                strategy: InstallStrategy::DirectoryTree,
                global_base: GlobalPathRule::Home(&[".copilot", "skills"]),
                project_rel: &[".github", "skills"],
                file_suffix: None,
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            rule: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::AppData {
                    mac: &["Library", "Application Support", "Code", "User", "prompts"],
                    linux: &[".config", "Code", "User", "prompts"],
                    windows: &["Code", "User", "prompts"],
                },
                project_rel: &[".github", "instructions"],
                file_suffix: Some(".instructions.md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            command: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::AppData {
                    mac: &["Library", "Application Support", "Code", "User", "prompts"],
                    linux: &[".config", "Code", "User", "prompts"],
                    windows: &["Code", "User", "prompts"],
                },
                project_rel: &[".github", "prompts"],
                file_suffix: Some(".prompt.md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
            agent: Some(KindRule {
                strategy: InstallStrategy::SingleFile,
                global_base: GlobalPathRule::AppData {
                    mac: &["Library", "Application Support", "Code", "User", "prompts"],
                    linux: &[".config", "Code", "User", "prompts"],
                    windows: &["Code", "User", "prompts"],
                },
                project_rel: &[".github", "agents"],
                file_suffix: Some(".agent.md"),
                managed_filename: None,
                project_strategy: None,
                project_file_suffix: None,
            }),
        },
        ClientAssetLayout {
            client_id: "claude_desktop",
            display_name: "Claude Desktop",
            detect_dirs: &[GlobalPathRule::AppData {
                mac: &["Library", "Application Support", "Claude"],
                linux: &[".config", "Claude"],
                windows: &["Claude"],
            }],
            project_markers: &[],
            skill: None,
            rule: None,
            command: None,
            agent: None,
        },
    ]
}

/// Finds a built-in client asset layout by its canonical ID.
#[must_use]
pub fn find_client_asset_layout(client_id: &str) -> Option<ClientAssetLayout> {
    all_client_asset_layouts()
        .into_iter()
        .find(|layout| layout.client_id == client_id)
}

/// Returns IDs of local clients detected on the host (via either their asset root directory
/// or their MCP configuration file).
#[must_use]
pub fn detect_clients_for_assets(
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mcp_detected = detect_installed_clients(platform, env_get);
    let mut ids = Vec::new();
    for layout in all_client_asset_layouts() {
        let mcp_exists = mcp_detected
            .iter()
            .any(|c| c.id == layout.client_id && c.exists);
        if mcp_exists || layout.has_global_root(platform, env_get) {
            ids.push(layout.client_id.to_string());
        }
    }
    ids
}

/// Scans all selected clients (or detected clients if `clients` is empty) for existing assets.
#[must_use]
pub fn scan_client_assets(
    clients: &[String],
    kinds: &[AssetKind],
    project_root: Option<&Path>,
    platform: Platform,
    env_get: &dyn Fn(&str) -> Option<String>,
) -> Vec<DiscoveredClientAsset> {
    let scope = if project_root.is_some() {
        AssetScope::Project
    } else {
        AssetScope::Global
    };
    let effective_kinds: Vec<AssetKind> = if kinds.is_empty() {
        vec![
            AssetKind::Skill,
            AssetKind::Rule,
            AssetKind::Command,
            AssetKind::Agent,
        ]
    } else {
        kinds.to_vec()
    };

    let layouts: Vec<ClientAssetLayout> = if clients.is_empty() {
        if let Some(root) = project_root {
            all_client_asset_layouts()
                .into_iter()
                .filter(|l| l.has_project_marker(root))
                .collect()
        } else {
            let detected = detect_clients_for_assets(platform, env_get);
            all_client_asset_layouts()
                .into_iter()
                .filter(|l| detected.iter().any(|id| id == l.client_id))
                .collect()
        }
    } else {
        clients
            .iter()
            .filter_map(|id| find_client_asset_layout(id))
            .collect()
    };

    let mut discovered = Vec::new();
    for layout in &layouts {
        for &kind in &effective_kinds {
            discovered.extend(layout.scan_kind(kind, scope, project_root, platform, env_get));
        }
    }
    discovered
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn env_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |k| map.get(k).map(|v| (*v).to_string())
    }

    #[test]
    fn golden_resolves_global_and_project_paths_across_all_platforms() {
        let unix_env = env_from(&[("HOME", "/home/alice")]);
        let win_env = env_from(&[
            ("USERPROFILE", r"C:\Users\alice"),
            ("APPDATA", r"C:\Users\alice\AppData\Roaming"),
        ]);
        let proj = Path::new("/work/app");

        let claude = find_client_asset_layout("claude_code").unwrap();
        let d = claude
            .resolve_destination(
                AssetKind::Skill,
                AssetScope::Global,
                "rust-pro",
                None,
                Platform::MacOs,
                &unix_env,
            )
            .unwrap();
        assert_eq!(d.path, PathBuf::from("/home/alice/.claude/skills/rust-pro"));
        assert_eq!(d.strategy, InstallStrategy::DirectoryTree);

        let d_proj = claude
            .resolve_destination(
                AssetKind::Rule,
                AssetScope::Project,
                "rust-rules",
                Some(proj),
                Platform::Linux,
                &unix_env,
            )
            .unwrap();
        assert_eq!(
            d_proj.path,
            PathBuf::from("/work/app/.claude/rules/rust-rules.md")
        );
        assert_eq!(d_proj.strategy, InstallStrategy::SingleFile);

        let codex = find_client_asset_layout("codex").unwrap();
        let codex_rule = codex
            .resolve_destination(
                AssetKind::Rule,
                AssetScope::Global,
                "style",
                None,
                Platform::Linux,
                &unix_env,
            )
            .unwrap();
        assert_eq!(
            codex_rule.path,
            PathBuf::from("/home/alice/.codex/AGENTS.md")
        );
        assert_eq!(codex_rule.strategy, InstallStrategy::ManagedSection);
        let codex_proj_skill = codex
            .resolve_destination(
                AssetKind::Skill,
                AssetScope::Project,
                "rust-pro",
                Some(proj),
                Platform::Linux,
                &unix_env,
            )
            .unwrap();
        assert_eq!(
            codex_proj_skill.path,
            PathBuf::from("/work/app/.agents/skills/rust-pro")
        );

        let ag = find_client_asset_layout("antigravity").unwrap();
        let ag_skill = ag
            .resolve_destination(
                AssetKind::Skill,
                AssetScope::Global,
                "rust-pro",
                None,
                Platform::MacOs,
                &unix_env,
            )
            .unwrap();
        assert_eq!(
            ag_skill.path,
            PathBuf::from("/home/alice/.gemini/config/skills/rust-pro")
        );

        let gemini = find_client_asset_layout("gemini_cli").unwrap();
        let gem_cmd = gemini
            .resolve_destination(
                AssetKind::Command,
                AssetScope::Global,
                "deploy",
                None,
                Platform::MacOs,
                &unix_env,
            )
            .unwrap();
        assert_eq!(
            gem_cmd.path,
            PathBuf::from("/home/alice/.gemini/commands/deploy.toml")
        );

        let cursor = find_client_asset_layout("cursor").unwrap();
        let cur_rule = cursor
            .resolve_destination(
                AssetKind::Rule,
                AssetScope::Global,
                "strict-ts",
                None,
                Platform::MacOs,
                &unix_env,
            )
            .unwrap();
        assert_eq!(
            cur_rule.path,
            PathBuf::from("/home/alice/.cursor/rules/strict-ts.mdc")
        );

        let windsurf = find_client_asset_layout("windsurf").unwrap();
        let ws_global = windsurf
            .resolve_destination(
                AssetKind::Rule,
                AssetScope::Global,
                "r1",
                None,
                Platform::MacOs,
                &unix_env,
            )
            .unwrap();
        assert_eq!(ws_global.strategy, InstallStrategy::ManagedSection);
        let ws_proj = windsurf
            .resolve_destination(
                AssetKind::Rule,
                AssetScope::Project,
                "r1",
                Some(proj),
                Platform::MacOs,
                &unix_env,
            )
            .unwrap();
        assert_eq!(ws_proj.strategy, InstallStrategy::SingleFile);
        assert_eq!(
            ws_proj.path,
            PathBuf::from("/work/app/.windsurf/rules/r1.md")
        );

        let vscode = find_client_asset_layout("vscode").unwrap();
        let vs_win = vscode
            .resolve_destination(
                AssetKind::Rule,
                AssetScope::Global,
                "guide",
                None,
                Platform::Windows,
                &win_env,
            )
            .unwrap();
        assert_eq!(
            vs_win.path,
            PathBuf::from(r"C:\Users\alice\AppData\Roaming")
                .join("Code")
                .join("User")
                .join("prompts")
                .join("guide.instructions.md")
        );
        let vs_mac = vscode
            .resolve_destination(
                AssetKind::Agent,
                AssetScope::Global,
                "reviewer",
                None,
                Platform::MacOs,
                &unix_env,
            )
            .unwrap();
        assert_eq!(
            vs_mac.path,
            PathBuf::from(
                "/home/alice/Library/Application Support/Code/User/prompts/reviewer.agent.md"
            )
        );

        let desktop = find_client_asset_layout("claude_desktop").unwrap();
        assert!(desktop
            .resolve_destination(
                AssetKind::Skill,
                AssetScope::Global,
                "rust-pro",
                None,
                Platform::MacOs,
                &unix_env
            )
            .is_none());
    }

    #[test]
    fn scans_client_skills_and_rules_on_disk() {
        let home = tempfile::tempdir().unwrap();
        let skill_dir = home.path().join(".claude/skills/my-skill");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(skill_dir.join("SKILL.md"), "# My Skill\n").unwrap();

        // Directory without SKILL.md must be ignored for AssetKind::Skill
        fs::create_dir_all(home.path().join(".claude/skills/not-a-skill")).unwrap();

        let rule_dir = home.path().join(".cursor/rules");
        fs::create_dir_all(&rule_dir).unwrap();
        fs::write(rule_dir.join("rust.mdc"), "Always run cargo test").unwrap();

        let home_str = home.path().to_string_lossy().into_owned();
        let env_get = move |k: &str| {
            if k == "HOME" {
                Some(home_str.clone())
            } else {
                None
            }
        };

        let found = scan_client_assets(&[], &[], None, Platform::MacOs, &env_get);
        assert!(found.iter().any(|a| a.client_id == "claude_code"
            && a.kind == AssetKind::Skill
            && a.suggested_id == "my-skill"));
        assert!(!found.iter().any(|a| a.suggested_id == "not-a-skill"));
        assert!(found.iter().any(|a| a.client_id == "cursor"
            && a.kind == AssetKind::Rule
            && a.suggested_id == "rust"));
    }

    #[test]
    fn expands_tilde_paths_and_sanitizes_ids() {
        let env = env_from(&[("HOME", "/Users/alice")]);
        assert_eq!(
            expand_user_path("~/.config/app/env", Platform::MacOs, &env),
            Some(PathBuf::from("/Users/alice/.config/app/env"))
        );
        assert_eq!(sanitize_asset_id("My Cool Skill!"), "my-cool-skill");
        assert_eq!(sanitize_asset_id("..bad..name.."), "bad.name");
    }
}
