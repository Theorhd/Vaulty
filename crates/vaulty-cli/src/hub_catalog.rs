use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use vaulty_clients::sanitize_secret_key;
use vaulty_core::config::{LifecycleMode, ServerConfig, TransportKind};
use vaulty_core::paths::write_atomic_secure;
use vaulty_core::VaultyPaths;

pub const OFFICIAL_MCP_REGISTRY_URL: &str = "https://registry.modelcontextprotocol.io/v0.1/servers";
pub const HUB_CACHE_TTL_SECS: u64 = 24 * 60 * 60;
const REGISTRY_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const REGISTRY_PAGE_LIMIT: usize = 100;
const REGISTRY_MAX_PAGES: usize = 3;

const CURATED_CATALOG_JSON: &str = include_str!("../data/top_trends.json");

/// Category assigned to a [`HubEntry`] for browsing and filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubCategory {
    Dev,
    Search,
    Browser,
    Database,
    Productivity,
    Cloud,
    Filesystem,
    Memory,
    Design,
    Docs,
    Skills,
    Other,
}

impl HubCategory {
    pub const ALL: [Self; 12] = [
        Self::Dev,
        Self::Skills,
        Self::Search,
        Self::Browser,
        Self::Database,
        Self::Productivity,
        Self::Cloud,
        Self::Filesystem,
        Self::Memory,
        Self::Design,
        Self::Docs,
        Self::Other,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Search => "search",
            Self::Browser => "browser",
            Self::Database => "database",
            Self::Productivity => "productivity",
            Self::Cloud => "cloud",
            Self::Filesystem => "filesystem",
            Self::Memory => "memory",
            Self::Design => "design",
            Self::Docs => "docs",
            Self::Skills => "skills",
            Self::Other => "other",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dev => "Dev",
            Self::Search => "Search",
            Self::Browser => "Browser",
            Self::Database => "Database",
            Self::Productivity => "Productivity",
            Self::Cloud => "Cloud",
            Self::Filesystem => "Filesystem",
            Self::Memory => "Memory",
            Self::Design => "Design",
            Self::Docs => "Docs",
            Self::Skills => "Skills",
            Self::Other => "Other",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dev" => Some(Self::Dev),
            "search" => Some(Self::Search),
            "browser" => Some(Self::Browser),
            "database" | "db" => Some(Self::Database),
            "productivity" => Some(Self::Productivity),
            "cloud" | "devops" => Some(Self::Cloud),
            "filesystem" | "fs" => Some(Self::Filesystem),
            "memory" => Some(Self::Memory),
            "design" => Some(Self::Design),
            "docs" | "documentation" => Some(Self::Docs),
            "skills" | "skill" => Some(Self::Skills),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

/// Origin of a [`HubEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubSource {
    Curated,
    Registry,
    Both,
}

impl HubSource {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Curated => "curated",
            Self::Registry => "registry",
            Self::Both => "curated+registry",
        }
    }
}

/// Installation method described by a [`HubEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubInstallSpec {
    Npm {
        package: String,
        #[serde(default)]
        args: Vec<String>,
    },
    Command {
        command: String,
        #[serde(default)]
        args: Vec<String>,
    },
    RemoteHttp {
        url: String,
    },
    RemoteSse {
        url: String,
    },
    Skill {
        repo: String,
        #[serde(default)]
        skill: Option<String>,
    },
}

impl HubInstallSpec {
    #[must_use]
    pub const fn mode_label(&self) -> &'static str {
        match self {
            Self::Npm { .. } => "npm",
            Self::Command { .. } => "cmd",
            Self::RemoteHttp { .. } => "http",
            Self::RemoteSse { .. } => "sse",
            Self::Skill { .. } => "skill",
        }
    }

    #[must_use]
    pub const fn is_skill(&self) -> bool {
        matches!(self, Self::Skill { .. })
    }

    /// Converts this spec into an initial [`ServerConfig`] (before local npm installation).
    #[must_use]
    pub fn to_server_config(&self, enabled: bool) -> ServerConfig {
        match self {
            Self::Npm { package, args } => {
                let mut full_args = vec!["-y".to_string(), package.clone()];
                full_args.extend(args.iter().cloned());
                ServerConfig {
                    enabled,
                    transport: TransportKind::Stdio,
                    command: Some("npx".to_string()),
                    args: full_args,
                    env: BTreeMap::new(),
                    url: None,
                    headers: BTreeMap::new(),
                    lifecycle: LifecycleMode::Shared,
                    idle_timeout_secs: 300,
                    managed_npm: None,
                }
            }
            Self::Command { command, args } => ServerConfig {
                enabled,
                transport: TransportKind::Stdio,
                command: Some(command.clone()),
                args: args.clone(),
                env: BTreeMap::new(),
                url: None,
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 300,
                managed_npm: None,
            },
            Self::RemoteHttp { url } => ServerConfig {
                enabled,
                transport: TransportKind::Http,
                command: None,
                args: Vec::new(),
                env: BTreeMap::new(),
                url: Some(url.clone()),
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 300,
                managed_npm: None,
            },
            Self::RemoteSse { url } => ServerConfig {
                enabled,
                transport: TransportKind::Sse,
                command: None,
                args: Vec::new(),
                env: BTreeMap::new(),
                url: Some(url.clone()),
                headers: BTreeMap::new(),
                lifecycle: LifecycleMode::Shared,
                idle_timeout_secs: 300,
                managed_npm: None,
            },
            Self::Skill { repo, skill } => {
                let mut args = vec![
                    "-y".to_string(),
                    "skills".to_string(),
                    "add".to_string(),
                    repo.clone(),
                ];
                if let Some(s) = skill.as_deref().filter(|s| !s.trim().is_empty()) {
                    args.push("--skill".to_string());
                    args.push(s.to_string());
                }
                args.push("-y".to_string());
                ServerConfig {
                    enabled,
                    transport: TransportKind::Stdio,
                    command: Some("npx".to_string()),
                    args,
                    env: BTreeMap::new(),
                    url: None,
                    headers: BTreeMap::new(),
                    lifecycle: LifecycleMode::Shared,
                    idle_timeout_secs: 300,
                    managed_npm: None,
                }
            }
        }
    }
}

/// Environment variable requested by a [`HubEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubEnvVar {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub is_secret: bool,
    #[serde(default)]
    pub default_value: Option<String>,
    #[serde(default)]
    pub secret_key_hint: Option<String>,
}

/// HTTP header requested by a remote [`HubEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubHeader {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub is_secret: bool,
    #[serde(default)]
    pub secret_key_hint: Option<String>,
}

/// Unified catalog entry representing either a curated Top Trend or an official registry server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubEntry {
    pub id: String,
    #[serde(default)]
    pub registry_name: Option<String>,
    pub name: String,
    #[serde(default)]
    pub publisher: String,
    #[serde(default = "default_category")]
    pub category: HubCategory,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default = "default_source")]
    pub source: HubSource,
    #[serde(default)]
    pub featured: bool,
    #[serde(default)]
    pub trend_rank: Option<u32>,
    pub install: HubInstallSpec,
    #[serde(default)]
    pub env_vars: Vec<HubEnvVar>,
    #[serde(default)]
    pub headers: Vec<HubHeader>,
}

fn default_category() -> HubCategory {
    HubCategory::Other
}

fn default_source() -> HubSource {
    HubSource::Registry
}

impl HubEntry {
    /// Returns `true` if installing this entry requires prompting for any env var or header.
    #[must_use]
    pub fn has_inputs(&self) -> bool {
        !self.env_vars.is_empty() || !self.headers.is_empty()
    }

    /// Returns `true` if this entry requires at least one mandatory input (env var or header).
    #[must_use]
    pub fn has_required_inputs(&self) -> bool {
        self.env_vars.iter().any(|e| e.required) || self.headers.iter().any(|h| h.required)
    }

    /// Returns the vault `infra` key name suggested for `var_name`.
    #[must_use]
    pub fn infra_key_for(&self, var_name: &str, hint: Option<&str>) -> String {
        if let Some(h) = hint.filter(|s| !s.trim().is_empty()) {
            sanitize_secret_key(h)
        } else {
            sanitize_secret_key(&format!("{}_{}", self.id, var_name))
        }
    }
}

/// Persistent local cache of normalized entries fetched from the official MCP Registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubCache {
    pub fetched_at_unix: u64,
    pub entries: Vec<HubEntry>,
}

impl HubCache {
    #[must_use]
    pub fn is_fresh(&self, now_unix: u64, ttl_secs: u64) -> bool {
        now_unix.saturating_sub(self.fetched_at_unix) < ttl_secs
    }

    pub fn load(paths: &VaultyPaths) -> Option<Self> {
        let raw = fs::read_to_string(paths.hub_cache_file()).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn save(&self, paths: &VaultyPaths) -> anyhow::Result<()> {
        let json = serde_json::to_string_pretty(self).context("failed to serialize hub cache")?;
        write_atomic_secure(&paths.hub_cache_file(), json.as_bytes())
            .context("failed to write hub cache")
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Loads the built-in curated Top Trends catalog embedded in the binary (parsed once).
#[must_use]
pub fn load_curated_catalog() -> Vec<HubEntry> {
    static CURATED: std::sync::OnceLock<Vec<HubEntry>> = std::sync::OnceLock::new();
    CURATED
        .get_or_init(|| serde_json::from_str(CURATED_CATALOG_JSON).unwrap_or_default())
        .clone()
}

/// Returns `true` if `id` is a conservative npm / PyPI package identifier
/// (optionally scoped and/or versioned) that cannot be mistaken for a CLI flag
/// or contain shell metacharacters.
#[must_use]
pub fn is_safe_package_identifier(id: &str) -> bool {
    let id = id.trim();
    !id.is_empty()
        && id.len() <= 214
        && !id.starts_with('-')
        && !id.starts_with('.')
        && !id.contains("..")
        && id.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '@' | '/' | '.' | '_' | '-' | '~' | '+')
        })
}

/// Returns `true` if `repo` looks like `owner/repo` (GitHub-style) with safe characters only.
#[must_use]
pub fn is_safe_skill_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && !s.starts_with('-')
            && !s.starts_with('.')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    ok(owner) && ok(name)
}

/// Merges curated entries with cached/live registry entries (curated metadata wins on match).
#[must_use]
pub fn merge_catalogs(curated: Vec<HubEntry>, registry: Vec<HubEntry>) -> Vec<HubEntry> {
    let mut by_registry_name: HashMap<String, usize> = HashMap::new();
    let mut by_id: HashMap<String, usize> = HashMap::new();
    let mut merged: Vec<HubEntry> = Vec::with_capacity(curated.len() + registry.len());

    for entry in curated {
        let idx = merged.len();
        if let Some(ref rn) = entry.registry_name {
            by_registry_name.insert(rn.to_ascii_lowercase(), idx);
        }
        by_id.insert(entry.id.to_ascii_lowercase(), idx);
        merged.push(entry);
    }

    for entry in registry {
        let rn_match = entry
            .registry_name
            .as_deref()
            .and_then(|rn| by_registry_name.get(&rn.to_ascii_lowercase()).copied());
        let id_match = by_id.get(&entry.id.to_ascii_lowercase()).copied();

        if let Some(idx) = rn_match.or(id_match) {
            let existing = &mut merged[idx];
            if existing.source == HubSource::Curated {
                existing.source = HubSource::Both;
            }
            if existing.version.is_none() {
                existing.version = entry.version;
            }
            if existing.homepage.is_none() {
                existing.homepage = entry.homepage;
            }
            continue;
        }

        let idx = merged.len();
        if let Some(ref rn) = entry.registry_name {
            by_registry_name.insert(rn.to_ascii_lowercase(), idx);
        }
        by_id.insert(entry.id.to_ascii_lowercase(), idx);
        merged.push(entry);
    }

    sort_entries(&mut merged);
    merged
}

/// Loads the merged catalog from embedded curated entries plus local cache (no network call).
#[must_use]
pub fn load_local_catalog(paths: &VaultyPaths) -> Vec<HubEntry> {
    let curated = load_curated_catalog();
    let cached = HubCache::load(paths).map(|c| c.entries).unwrap_or_default();
    merge_catalogs(curated, cached)
}

/// Filters catalog entries by query, category, and featured flag.
#[must_use]
pub fn filter_catalog<'a>(
    entries: &'a [HubEntry],
    query: &str,
    category: Option<HubCategory>,
    featured_only: bool,
) -> Vec<&'a HubEntry> {
    let q = query.trim().to_ascii_lowercase();
    entries
        .iter()
        .filter(|e| {
            if featured_only && !e.featured {
                return false;
            }
            if let Some(cat) = category {
                if e.category != cat {
                    return false;
                }
            }
            if q.is_empty() {
                return true;
            }
            e.id.to_ascii_lowercase().contains(&q)
                || e.name.to_ascii_lowercase().contains(&q)
                || e.description.to_ascii_lowercase().contains(&q)
                || e.publisher.to_ascii_lowercase().contains(&q)
                || e.category.as_str().contains(&q)
                || e.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
        })
        .collect()
}

fn sort_entries(entries: &mut [HubEntry]) {
    entries.sort_by(|a, b| {
        let rank_a = a.trend_rank.unwrap_or(u32::MAX);
        let rank_b = b.trend_rank.unwrap_or(u32::MAX);
        b.featured
            .cmp(&a.featured)
            .then_with(|| rank_a.cmp(&rank_b))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });
}

/// Sanitizes an arbitrary registry server name into a valid Vaulty server identifier.
#[must_use]
pub fn sanitize_server_id(raw: &str) -> String {
    let short = raw.rsplit('/').next().unwrap_or(raw);
    let mut out = String::with_capacity(short.len());
    let mut prev_dash = false;
    for ch in short.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch == '.') && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').replace("__", "-");
    if trimmed.is_empty() || trimmed == "vaulty" {
        "mcp-server".to_string()
    } else {
        trimmed
    }
}

fn infer_category(name: &str, description: &str) -> HubCategory {
    let text = format!("{name} {description}").to_ascii_lowercase();
    if text.contains("postgres")
        || text.contains("sqlite")
        || text.contains("mysql")
        || text.contains("redis")
        || text.contains("mongo")
        || text.contains("database")
        || text.contains("sql")
    {
        HubCategory::Database
    } else if text.contains("browser")
        || text.contains("playwright")
        || text.contains("puppeteer")
        || text.contains("chrome")
        || text.contains("crawl")
        || text.contains("scrape")
    {
        HubCategory::Browser
    } else if text.contains("search")
        || text.contains("brave")
        || text.contains("tavily")
        || text.contains("exa")
        || text.contains("fetch")
    {
        HubCategory::Search
    } else if text.contains("github")
        || text.contains("gitlab")
        || text.contains("git")
        || text.contains("code")
        || text.contains("lint")
        || text.contains("debug")
    {
        HubCategory::Dev
    } else if text.contains("slack")
        || text.contains("notion")
        || text.contains("linear")
        || text.contains("jira")
        || text.contains("calendar")
        || text.contains("gmail")
        || text.contains("email")
    {
        HubCategory::Productivity
    } else if text.contains("cloudflare")
        || text.contains("aws")
        || text.contains("azure")
        || text.contains("gcp")
        || text.contains("kubernetes")
        || text.contains("docker")
        || text.contains("sentry")
        || text.contains("stripe")
    {
        HubCategory::Cloud
    } else if text.contains("filesystem") || text.contains("file ") {
        HubCategory::Filesystem
    } else if text.contains("memory") || text.contains("thinking") || text.contains("knowledge") {
        HubCategory::Memory
    } else if text.contains("figma") || text.contains("design") {
        HubCategory::Design
    } else if text.contains("doc") || text.contains("context7") {
        HubCategory::Docs
    } else {
        HubCategory::Other
    }
}

// ---------------------------------------------------------------------------
// Official MCP Registry v0.1 client & parser
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RegistryListResponse {
    #[serde(default)]
    servers: Vec<RegistryServerEnvelope>,
    #[serde(default)]
    metadata: Option<RegistryMetadata>,
}

#[derive(Debug, Deserialize)]
struct RegistryMetadata {
    #[serde(rename = "nextCursor", default)]
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RegistryServerEnvelope {
    server: RegistryServer,
}

#[derive(Debug, Deserialize)]
struct RegistryServer {
    name: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    website_url: Option<String>,
    #[serde(default)]
    repository: Option<RegistryRepository>,
    #[serde(default)]
    packages: Vec<RegistryPackage>,
    #[serde(default)]
    remotes: Vec<RegistryRemote>,
}

#[derive(Debug, Deserialize)]
struct RegistryRepository {
    #[serde(default)]
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RegistryPackage {
    #[serde(rename = "registryType", default)]
    registry_type: String,
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(rename = "environmentVariables", default)]
    environment_variables: Vec<RegistryEnvVar>,
}

#[derive(Debug, Deserialize)]
struct RegistryEnvVar {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(rename = "isRequired", default)]
    is_required: bool,
    #[serde(rename = "isSecret", default)]
    is_secret: bool,
    #[serde(default)]
    default: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RegistryRemote {
    #[serde(rename = "type", default)]
    remote_type: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    headers: Vec<RegistryEnvVar>,
}

/// Parses a `GET /v0.1/servers` JSON payload into normalized [`HubEntry`] items and optional cursor.
pub fn parse_registry_response(raw_json: &str) -> anyhow::Result<(Vec<HubEntry>, Option<String>)> {
    let resp: RegistryListResponse =
        serde_json::from_str(raw_json).context("invalid MCP registry response JSON")?;
    let next_cursor = resp.metadata.and_then(|m| m.next_cursor);
    let mut entries = Vec::new();
    for env in resp.servers {
        if let Some(entry) = normalize_registry_server(env.server) {
            entries.push(entry);
        }
    }
    Ok((entries, next_cursor))
}

fn normalize_registry_server(srv: RegistryServer) -> Option<HubEntry> {
    let (install, env_vars, headers, pkg_version) = if let Some(pkg) =
        srv.packages.iter().find(|p| {
            p.registry_type.eq_ignore_ascii_case("npm") && is_safe_package_identifier(&p.identifier)
        }) {
        let envs = pkg
            .environment_variables
            .iter()
            .map(|e| HubEnvVar {
                name: e.name.clone(),
                description: e.description.clone().unwrap_or_default(),
                required: e.is_required,
                is_secret: e.is_secret,
                default_value: e.default.clone(),
                secret_key_hint: None,
            })
            .collect();
        (
            HubInstallSpec::Npm {
                package: pkg.identifier.clone(),
                args: Vec::new(),
            },
            envs,
            Vec::new(),
            pkg.version.clone(),
        )
    } else if let Some(pkg) = srv.packages.iter().find(|p| {
        p.registry_type.eq_ignore_ascii_case("pypi") && is_safe_package_identifier(&p.identifier)
    }) {
        let envs = pkg
            .environment_variables
            .iter()
            .map(|e| HubEnvVar {
                name: e.name.clone(),
                description: e.description.clone().unwrap_or_default(),
                required: e.is_required,
                is_secret: e.is_secret,
                default_value: e.default.clone(),
                secret_key_hint: None,
            })
            .collect();
        (
            HubInstallSpec::Command {
                command: "uvx".to_string(),
                args: vec![pkg.identifier.clone()],
            },
            envs,
            Vec::new(),
            pkg.version.clone(),
        )
    } else {
        let remote = srv.remotes.iter().find(|r| {
            let url = r.url.trim();
            url.starts_with("https://") && !url.chars().any(|c| c.is_whitespace() || c.is_control())
        })?;
        let is_sse = remote.remote_type.eq_ignore_ascii_case("sse");
        let spec = if is_sse {
            HubInstallSpec::RemoteSse {
                url: remote.url.clone(),
            }
        } else {
            HubInstallSpec::RemoteHttp {
                url: remote.url.clone(),
            }
        };
        let hdrs = remote
            .headers
            .iter()
            .map(|h| HubHeader {
                name: h.name.clone(),
                description: h.description.clone().unwrap_or_default(),
                required: h.is_required,
                is_secret: h.is_secret,
                secret_key_hint: None,
            })
            .collect();
        (spec, Vec::new(), hdrs, None)
    };

    let publisher = srv.name.split('/').next().unwrap_or("registry").to_string();
    let display_name = srv
        .title
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| srv.name.rsplit('/').next().unwrap_or(&srv.name).to_string());
    let description = srv.description.unwrap_or_default();
    let category = infer_category(&srv.name, &description);
    let homepage = srv
        .website_url
        .or_else(|| srv.repository.and_then(|r| r.url));

    Some(HubEntry {
        id: sanitize_server_id(&srv.name),
        registry_name: Some(srv.name),
        name: display_name,
        publisher,
        category,
        description,
        tags: Vec::new(),
        homepage,
        version: srv.version.or(pkg_version),
        source: HubSource::Registry,
        featured: false,
        trend_rank: None,
        install,
        env_vars,
        headers,
    })
}

/// Fetches normalized entries from the official MCP Registry (`v0.1/servers`).
pub async fn fetch_registry_entries(search: Option<&str>) -> anyhow::Result<Vec<HubEntry>> {
    let client = reqwest::Client::builder()
        .timeout(REGISTRY_HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.url().scheme() == "https" && attempt.previous().len() < 3 {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .user_agent(concat!("vaulty/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("failed to build HTTP client for MCP registry")?;

    let mut all_entries = Vec::new();
    let mut cursor: Option<String> = None;

    for _page in 0..REGISTRY_MAX_PAGES {
        let mut req = client
            .get(OFFICIAL_MCP_REGISTRY_URL)
            .query(&[("limit", REGISTRY_PAGE_LIMIT.to_string())]);
        if let Some(q) = search.filter(|s| s.trim().len() >= 3) {
            req = req.query(&[("search", q.trim())]);
        }
        if let Some(ref c) = cursor {
            req = req.query(&[("cursor", c.as_str())]);
        }

        let resp = req
            .send()
            .await
            .context("failed to reach official MCP registry")?;
        if !resp.status().is_success() {
            bail!("MCP registry returned HTTP {}", resp.status());
        }
        const MAX_REGISTRY_BODY: usize = 4 * 1024 * 1024;
        let mut resp = resp;
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .context("failed to read MCP registry response body")?
        {
            if buf.len() + chunk.len() > MAX_REGISTRY_BODY {
                bail!("MCP registry response exceeds {MAX_REGISTRY_BODY} bytes");
            }
            buf.extend_from_slice(&chunk);
        }
        let body = String::from_utf8(buf).context("MCP registry response is not valid UTF-8")?;
        let (entries, next_cursor) = parse_registry_response(&body)?;
        let count = entries.len();
        all_entries.extend(entries);

        if search.is_some() || count == 0 {
            break;
        }
        cursor = next_cursor.filter(|c| !c.trim().is_empty());
        if cursor.is_none() {
            break;
        }
    }

    Ok(all_entries)
}

/// Refreshes `<state_dir>/hub-cache.json` from the official MCP Registry.
pub async fn refresh_hub_cache(paths: &VaultyPaths) -> anyhow::Result<HubCache> {
    let entries = fetch_registry_entries(None).await?;
    let cache = HubCache {
        fetched_at_unix: now_unix_secs(),
        entries,
    };
    cache.save(paths)?;
    Ok(cache)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use vaulty_core::config::Config;

    #[test]
    fn curated_top_trends_catalog_is_valid_and_unique() {
        let entries = load_curated_catalog();
        assert!(entries.len() >= 20, "expected rich curated catalog");

        let mut ids = HashSet::new();
        let mut skills_count = 0usize;
        for entry in &entries {
            assert!(
                ids.insert(entry.id.clone()),
                "duplicate hub id: {}",
                entry.id
            );
            if let HubInstallSpec::Skill { ref repo, .. } = entry.install {
                skills_count += 1;
                assert!(
                    !repo.trim().is_empty() && repo.contains('/'),
                    "curated skill '{}' has invalid repo '{}'",
                    entry.id,
                    repo
                );
            } else {
                let mut cfg = Config::default();
                cfg.servers
                    .insert(entry.id.clone(), entry.install.to_server_config(true));
                assert!(
                    cfg.validate().is_ok(),
                    "curated entry '{}' produced invalid ServerConfig: {:?}",
                    entry.id,
                    cfg.validate()
                );
            }
            assert!(!entry.name.trim().is_empty());
            assert!(!entry.description.trim().is_empty());
        }
        assert!(
            skills_count >= 10,
            "expected curated skills category entries"
        );
    }

    #[test]
    fn parses_official_registry_v01_payload_and_sanitizes_ids() {
        let sample = r#"{
          "servers": [
            {
              "server": {
                "name": "io.github.acme/cool_mcp",
                "title": "Cool MCP",
                "description": "Search Postgres databases fast",
                "version": "1.2.3",
                "packages": [
                  {
                    "registryType": "npm",
                    "identifier": "@acme/cool-mcp",
                    "version": "1.2.3",
                    "environmentVariables": [
                      {
                        "name": "DB_TOKEN",
                        "description": "Database API token",
                        "isRequired": true,
                        "isSecret": true
                      }
                    ]
                  }
                ]
              }
            },
            {
              "server": {
                "name": "com.example/remote-sse",
                "description": "Remote stream",
                "remotes": [
                  {
                    "type": "sse",
                    "url": "https://mcp.example.com/sse",
                    "headers": [
                      { "name": "Authorization", "isRequired": true, "isSecret": true }
                    ]
                  }
                ]
              }
            },
            {
              "server": {
                "name": "org.py/fetcher",
                "description": "Fetch web pages",
                "packages": [
                  { "registryType": "pypi", "identifier": "mcp-fetcher" }
                ]
              }
            }
          ],
          "metadata": { "nextCursor": "abc123" }
        }"#;

        let (entries, cursor) = parse_registry_response(sample).unwrap();
        assert_eq!(cursor.as_deref(), Some("abc123"));
        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].id, "cool-mcp");
        assert_eq!(entries[0].category, HubCategory::Database);
        assert!(matches!(
            entries[0].install,
            HubInstallSpec::Npm { ref package, .. } if package == "@acme/cool-mcp"
        ));
        assert!(entries[0].env_vars[0].is_secret);
        assert!(entries[0].env_vars[0].required);

        assert!(matches!(
            entries[1].install,
            HubInstallSpec::RemoteSse { ref url } if url == "https://mcp.example.com/sse"
        ));
        assert_eq!(entries[1].headers.len(), 1);

        assert!(matches!(
            entries[2].install,
            HubInstallSpec::Command { ref command, ref args }
                if command == "uvx" && args == &vec!["mcp-fetcher".to_string()]
        ));
    }

    #[test]
    fn merges_filters_and_caches_catalog() {
        let curated = load_curated_catalog();
        let reg_github = HubEntry {
            id: "github-mcp-server".into(),
            registry_name: Some("io.github.github/github-mcp-server".into()),
            name: "GitHub Official".into(),
            publisher: "GitHub".into(),
            category: HubCategory::Dev,
            description: "registry desc".into(),
            tags: vec![],
            homepage: None,
            version: Some("9.9.9".into()),
            source: HubSource::Registry,
            featured: false,
            trend_rank: None,
            install: HubInstallSpec::RemoteHttp {
                url: "https://api.githubcopilot.com/mcp".into(),
            },
            env_vars: vec![],
            headers: vec![],
        };

        let dup_reg_a = HubEntry {
            id: "dup-srv".into(),
            registry_name: Some("io.dup/dup-srv".into()),
            name: "Dup".into(),
            publisher: "dup".into(),
            category: HubCategory::Other,
            description: "v1".into(),
            tags: vec![],
            homepage: None,
            version: Some("1.0.0".into()),
            source: HubSource::Registry,
            featured: false,
            trend_rank: None,
            install: HubInstallSpec::RemoteHttp {
                url: "https://dup.example.com/mcp".into(),
            },
            env_vars: vec![],
            headers: vec![],
        };
        let dup_reg_b = dup_reg_a.clone();

        let merged = merge_catalogs(curated, vec![reg_github, dup_reg_a, dup_reg_b]);
        let gh = merged.iter().find(|e| e.id == "github").unwrap();
        assert_eq!(gh.source, HubSource::Both);
        assert_eq!(gh.version.as_deref(), Some("9.9.9"));
        assert!(gh.featured);
        let dup = merged.iter().find(|e| e.id == "dup-srv").unwrap();
        assert_eq!(dup.source, HubSource::Registry);

        let browser = filter_catalog(&merged, "", Some(HubCategory::Browser), false);
        assert!(browser.iter().any(|e| e.id == "playwright"));
        assert!(!browser.iter().any(|e| e.id == "postgres"));

        let search = filter_catalog(&merged, "context7", None, true);
        assert_eq!(search.len(), 1);
        assert_eq!(search[0].id, "context7");

        // Cache roundtrip
        let tmp = tempfile::tempdir().unwrap();
        let paths = VaultyPaths {
            config_dir: tmp.path().join("cfg"),
            state_dir: tmp.path().join("state"),
            platform: vaulty_core::Platform::current(),
            user_id: "hub-test".into(),
        };
        paths.ensure_dirs().unwrap();
        let cache = HubCache {
            fetched_at_unix: 1000,
            entries: vec![],
        };
        cache.save(&paths).unwrap();
        let loaded = HubCache::load(&paths).unwrap();
        assert_eq!(loaded, cache);
        assert!(loaded.is_fresh(1500, 600));
        assert!(!loaded.is_fresh(2000, 600));
    }
}
