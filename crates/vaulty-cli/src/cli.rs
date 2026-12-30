use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use vaulty_core::config::{
    ApprovalMode, AssetKind, AssetScope, ExposureMode, LifecycleMode, TransportKind,
};
use vaulty_core::ipc::ApprovalDecision;
use vaulty_vault::SecretNamespace;

/// Vaulty MCP Hub & Blind Secret Proxy.
#[derive(Debug, Parser)]
#[command(name = "vaulty", version, about = "Vaulty MCP Hub & Secret Proxy")]
pub struct Cli {
    /// Emit machine-readable JSON output for read commands
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    // --- Servers ---
    /// Add a new upstream MCP server
    Add(AddServerArgs),
    /// List configured MCP servers
    Ls,
    /// Edit an existing MCP server configuration
    Edit(EditServerArgs),
    /// Remove a configured MCP server
    Rm {
        /// Server name to remove
        name: String,
        /// Skip confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },
    /// Enable a configured MCP server
    Enable {
        /// Server name to enable
        name: String,
    },
    /// Disable a configured MCP server
    Disable {
        /// Server name to disable
        name: String,
    },
    /// Restart a running upstream MCP server
    Restart {
        /// Server name to restart
        name: String,
    },
    /// Import MCP servers from detected local clients (migrating secrets into the vault)
    Import(ImportArgs),
    /// Migrate or update locally installed npm MCP packages
    Npm {
        #[command(subcommand)]
        action: NpmCommands,
    },
    /// Discover and 1-click install trending MCP servers from the Hub & official registry
    Hub {
        #[command(subcommand)]
        action: HubCommands,
    },

    // --- Secrets ---
    /// Manage encrypted infra and user secrets (values are never passed as CLI args)
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },
    /// Lock the Vaulty secret vault in the running daemon
    Lock,
    /// Unlock the Vaulty secret vault (prompts securely via TTY/stdin for passphrase vaults)
    Unlock,

    // --- Profiles ---
    /// Manage exposure profiles and tool allow/deny filters
    Profile {
        #[command(subcommand)]
        action: ProfileCommands,
    },

    // --- Clients ---
    /// Connect a local MCP client to Vaulty
    Connect(ConnectArgs),
    /// Disconnect a local MCP client from Vaulty and revoke loopback tokens
    Disconnect(DisconnectArgs),
    /// List detected local MCP clients and their connection status
    Clients,

    // --- Daemon & Runtime ---
    /// Start the Vaulty daemon (detached unless --foreground is set)
    Up {
        /// Run the daemon in the foreground instead of detaching
        #[arg(long)]
        foreground: bool,
    },
    /// Stop the running Vaulty daemon
    Down,
    /// Query the running Vaulty daemon status
    Status,
    /// View recent daemon logs (DLP-redacted)
    Logs {
        /// Number of recent log lines to display
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
        /// Follow new log entries as they arrive
        #[arg(short, long)]
        follow: bool,
    },
    /// Run the Vaulty background daemon in the foreground
    Daemon,
    /// Bridge stdio MCP JSON-RPC traffic to the running Vaulty daemon (auto-spawning if needed)
    Bridge {
        /// Profile name to expose (defaults to "default" when neither --profile nor --server is set)
        #[arg(long, conflicts_with = "server")]
        profile: Option<String>,
        /// Expose a single configured upstream server without tool name prefixing
        #[arg(long, conflicts_with = "profile")]
        server: Option<String>,
        /// Logical client name recorded in approvals and audit logs
        #[arg(long, default_value = "mcp-stdio")]
        client: String,
    },

    // --- Cloud & Pairing ---
    /// Start a temporary OAuth pairing session and print a 6-digit PIN
    Pair {
        /// Profile exposed to the paired cloud client
        #[arg(long, default_value = "cloud-safe")]
        profile: String,
        /// Pairing window TTL in seconds
        #[arg(long, default_value_t = 300)]
        ttl: u64,
    },
    /// Manage paired cloud OAuth clients
    Cloud {
        #[command(subcommand)]
        action: CloudCommands,
    },

    // --- Approvals ---
    /// List or resolve pending blind secret injection approval requests
    Approve(ApproveArgs),

    // --- Assets & Skills ---
    /// Manage encrypted skills, rules, commands, agents, and files across clients
    Asset {
        #[command(subcommand)]
        action: AssetCommands,
    },
    /// Shorthand for `vaulty asset` pre-filtered to skills (--kind skill)
    Skill {
        #[command(subcommand)]
        action: AssetCommands,
    },

    // --- Diagnostics ---
    /// Run Vaulty configuration, vault, daemon, client, assets, and tunnel diagnostics
    Doctor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TransportArg {
    Stdio,
    Http,
    Sse,
}

impl From<TransportArg> for TransportKind {
    fn from(value: TransportArg) -> Self {
        match value {
            TransportArg::Stdio => Self::Stdio,
            TransportArg::Http => Self::Http,
            TransportArg::Sse => Self::Sse,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LifecycleArg {
    Shared,
    PerSession,
}

impl From<LifecycleArg> for LifecycleMode {
    fn from(value: LifecycleArg) -> Self {
        match value {
            LifecycleArg::Shared => Self::Shared,
            LifecycleArg::PerSession => Self::PerSession,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SecretKindArg {
    User,
    Infra,
}

impl From<SecretKindArg> for SecretNamespace {
    fn from(value: SecretKindArg) -> Self {
        match value {
            SecretKindArg::User => Self::User,
            SecretKindArg::Infra => Self::Infra,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ApprovalArg {
    Always,
    Session,
    Auto,
}

impl From<ApprovalArg> for ApprovalMode {
    fn from(value: ApprovalArg) -> Self {
        match value {
            ApprovalArg::Always => Self::Always,
            ApprovalArg::Session => Self::Session,
            ApprovalArg::Auto => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConnectMode {
    Bridge,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExposureArg {
    Hub,
    PerServer,
}

impl From<ExposureArg> for ExposureMode {
    fn from(value: ExposureArg) -> Self {
        match value {
            ExposureArg::Hub => Self::Hub,
            ExposureArg::PerServer => Self::PerServer,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ApprovalDecisionArg {
    Once,
    Session,
    Deny,
}

impl From<ApprovalDecisionArg> for ApprovalDecision {
    fn from(value: ApprovalDecisionArg) -> Self {
        match value {
            ApprovalDecisionArg::Once => Self::ApproveOnce,
            ApprovalDecisionArg::Session => Self::ApproveSession,
            ApprovalDecisionArg::Deny => Self::Deny,
        }
    }
}

#[derive(Debug, Args)]
pub struct AddServerArgs {
    /// Unique server name (cannot be "vaulty" or contain ':', '__', '/', '\', or whitespace)
    pub name: String,
    /// Executable command for stdio transport
    #[arg(long, conflicts_with = "url")]
    pub command: Option<String>,
    /// Endpoint URL for http/sse transport
    #[arg(long, conflicts_with = "command")]
    pub url: Option<String>,
    /// Argument passed to stdio command (repeatable)
    #[arg(long = "arg")]
    pub args: Vec<String>,
    /// Environment variable entry in KEY=VALUE form (repeatable; use secret://infra/... for secrets)
    #[arg(long = "env")]
    pub env: Vec<String>,
    /// Transport type (inferred from --command/--url if omitted)
    #[arg(long, value_enum)]
    pub transport: Option<TransportArg>,
    /// Upstream lifecycle mode
    #[arg(long, value_enum, default_value_t = LifecycleArg::Shared)]
    pub mode: LifecycleArg,
    /// HTTP header entry in KEY=VALUE form (repeatable; use secret://infra/... for secrets)
    #[arg(long = "header")]
    pub header: Vec<String>,
    /// Working directory for stdio transport (reserved; validated against config schema)
    #[arg(long)]
    pub cwd: Option<PathBuf>,
    /// Idle shutdown timeout in seconds (0 disables idle shutdown)
    #[arg(long, default_value_t = 300)]
    pub idle_timeout: u64,
    /// Profile to add the server to (defaults to "default" if present)
    #[arg(long)]
    pub profile: Option<String>,
    /// Add the server in disabled state
    #[arg(long)]
    pub disabled: bool,
    /// Keep npx command without installing the MCP package locally
    #[arg(long)]
    pub npx: bool,
}

#[derive(Debug, Args)]
pub struct EditServerArgs {
    /// Existing server name to edit
    pub name: String,
    /// Updated executable command for stdio transport
    #[arg(long, conflicts_with = "url")]
    pub command: Option<String>,
    /// Updated endpoint URL for http/sse transport
    #[arg(long, conflicts_with = "command")]
    pub url: Option<String>,
    /// Replacement arguments list for stdio command (repeatable)
    #[arg(long = "arg")]
    pub args: Vec<String>,
    /// Environment variable entries to set/override in KEY=VALUE form (repeatable)
    #[arg(long = "env")]
    pub env: Vec<String>,
    /// Updated transport type
    #[arg(long, value_enum)]
    pub transport: Option<TransportArg>,
    /// Updated upstream lifecycle mode
    #[arg(long, value_enum)]
    pub mode: Option<LifecycleArg>,
    /// HTTP header entries to set/override in KEY=VALUE form (repeatable)
    #[arg(long = "header")]
    pub header: Vec<String>,
    /// Working directory for stdio transport (reserved; validated against config schema)
    #[arg(long)]
    pub cwd: Option<PathBuf>,
    /// Updated idle shutdown timeout in seconds (0 disables idle shutdown)
    #[arg(long)]
    pub idle_timeout: Option<u64>,
    /// Keep npx command without installing locally (or convert a local npm server back to npx)
    #[arg(long)]
    pub npx: bool,
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Specific local client ID to import from (repeatable)
    #[arg(long = "client")]
    pub clients: Vec<String>,
    /// Import from all detected installed local clients
    #[arg(long)]
    pub all: bool,
    /// Preview servers to import without writing config or migrating secrets
    #[arg(long)]
    pub dry_run: bool,
    /// Proceed without interactive confirmation
    #[arg(short, long)]
    pub yes: bool,
    /// Keep npx commands without installing imported MCP packages locally
    #[arg(long)]
    pub npx: bool,
}

#[derive(Debug, Subcommand)]
pub enum NpmCommands {
    /// Migrate existing npx MCP servers to local Vaulty-managed npm installs
    Migrate {
        /// Optional server name (migrates all npx servers when omitted)
        name: Option<String>,
        /// Preview eligible servers without running npm
        #[arg(long)]
        dry_run: bool,
    },
    /// Update locally installed npm MCP packages
    Update {
        /// Optional server name (updates all managed npm servers when omitted)
        name: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum HubSourceArg {
    #[default]
    All,
    Curated,
    Registry,
}

#[derive(Debug, Subcommand)]
pub enum HubCommands {
    /// List trending and cached MCP servers
    List {
        /// Filter by category (dev, search, browser, database, productivity, cloud, filesystem, memory, design, docs, other)
        #[arg(long)]
        category: Option<String>,
        /// Show only featured Top Trends entries
        #[arg(long)]
        featured: bool,
        /// Filter by catalog source
        #[arg(long, value_enum, default_value_t = HubSourceArg::All)]
        source: HubSourceArg,
    },
    /// Search MCP servers locally (or live against the official MCP Registry with --live)
    Search {
        /// Search query (matched against id, name, description, publisher, category, tags)
        query: String,
        /// Also query registry.modelcontextprotocol.io/v0.1/servers live
        #[arg(long)]
        live: bool,
    },
    /// Show detailed metadata for a single Hub entry
    Show {
        /// Hub entry ID
        id: String,
    },
    /// Refresh the local cache from the official MCP Registry
    Refresh,
    /// Install and configure a Hub MCP server in 1 click (local npm by default)
    Install(HubInstallArgs),
}

#[derive(Debug, Args)]
pub struct HubInstallArgs {
    /// Hub entry ID to install
    pub id: String,
    /// Override server name in config.toml (defaults to entry ID)
    #[arg(long)]
    pub name: Option<String>,
    /// Profile to add the server to (defaults to "default")
    #[arg(long)]
    pub profile: Option<String>,
    /// Keep npx command without installing npm package locally
    #[arg(long)]
    pub npx: bool,
    /// Non-secret environment variable override in KEY=VALUE form (repeatable)
    #[arg(long = "env")]
    pub env: Vec<String>,
    /// Non-secret HTTP header override in KEY=VALUE form (repeatable)
    #[arg(long = "header")]
    pub header: Vec<String>,
    /// Install the server in disabled state
    #[arg(long)]
    pub disabled: bool,
}

#[derive(Debug, Subcommand)]
pub enum SecretCommands {
    /// Store a secret value read securely from TTY prompt or stdin (NEVER pass value as a CLI arg)
    Set(SecretSetArgs),
    /// List stored secret keys and policy metadata (never displays values)
    Ls {
        /// Filter by secret namespace
        #[arg(long, value_enum)]
        kind: Option<SecretKindArg>,
    },
    /// Delete a secret from the vault (and policy metadata for user secrets)
    Rm {
        /// Secret key to delete
        key: String,
        /// Secret namespace (defaults to checking user, or explicit infra/user)
        #[arg(long, value_enum)]
        kind: Option<SecretKindArg>,
    },
}

#[derive(Debug, Args)]
pub struct SecretSetArgs {
    /// Secret key identifier (values are ALWAYS read from prompt/stdin, never CLI args)
    pub key: String,
    /// Secret namespace: user (blind injection) or infra (MCP API keys)
    #[arg(long, value_enum, default_value_t = SecretKindArg::User)]
    pub kind: SecretKindArg,
    /// Human-readable description/label (for user secrets)
    #[arg(long)]
    pub label: Option<String>,
    /// Tag attached to a user secret (repeatable)
    #[arg(long = "tag")]
    pub tags: Vec<String>,
    /// Canonical <server>:<tool> glob rule allowed to receive this user secret (repeatable)
    #[arg(long = "allow-tool")]
    pub allowed_tools: Vec<String>,
    /// Human approval mode for user secrets
    #[arg(long, value_enum)]
    pub approval: Option<ApprovalArg>,
    /// Whether to block image content blocks in responses when this user secret is injected
    #[arg(long, action = clap::ArgAction::Set)]
    pub block_images: Option<bool>,
    /// Read the secret value from stdin instead of prompting interactively
    #[arg(long)]
    pub value_stdin: bool,
}

#[derive(Debug, Subcommand)]
pub enum ProfileCommands {
    /// List all configured profiles
    Ls,
    /// Create a new exposure profile
    Create {
        /// Profile name
        name: String,
        /// Whether this profile exposes user secrets for blind injection
        #[arg(long, action = clap::ArgAction::Set)]
        expose_user_secrets: Option<bool>,
        /// Server name to include in the profile (repeatable)
        #[arg(long = "server")]
        servers: Vec<String>,
    },
    /// Show detailed configuration for a single profile
    Show {
        /// Profile name
        name: String,
    },
    /// Add a configured server to a profile
    AddServer {
        /// Profile name
        profile: String,
        /// Server name
        server: String,
    },
    /// Remove a server from a profile
    RmServer {
        /// Profile name
        profile: String,
        /// Server name
        server: String,
    },
    /// Configure allow/deny tool glob rules for a server inside a profile
    SetToolRule {
        /// Profile name
        profile: String,
        /// Server name
        server: String,
        /// Tool glob pattern to allow (repeatable)
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// Tool glob pattern to deny (repeatable)
        #[arg(long = "deny")]
        deny: Vec<String>,
    },
    /// Enable or disable user secret exposure on a profile
    SetSecrets {
        /// Profile name
        profile: String,
        /// Expose user secrets for blind injection (true/false)
        #[arg(long, action = clap::ArgAction::Set)]
        expose: bool,
    },
    /// Delete a profile
    Rm {
        /// Profile name
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct ConnectArgs {
    /// Target client ID (claude_desktop, claude_code, codex, antigravity, gemini_cli, cursor, windsurf, vscode, generic)
    pub client: String,
    /// Profile to expose (defaults to "default" when neither --profile nor --server is set)
    #[arg(long, conflicts_with = "server")]
    pub profile: Option<String>,
    /// Expose a single configured server instead of a profile
    #[arg(long, conflicts_with = "profile")]
    pub server: Option<String>,
    /// Connection transport mode (defaults to client's preferred mode)
    #[arg(long, value_enum)]
    pub mode: Option<ConnectMode>,
    /// Exposure style (hub or per-server)
    #[arg(long, value_enum, default_value_t = ExposureArg::Hub)]
    pub exposure: ExposureArg,
    /// Custom configuration file path (required for `generic`, optional override otherwise)
    #[arg(long)]
    pub config_path: Option<PathBuf>,
    /// Preview the configuration diff without modifying disk or registering tokens
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct DisconnectArgs {
    /// Target client ID to disconnect
    pub client: String,
    /// Custom configuration file path override
    #[arg(long)]
    pub config_path: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum CloudCommands {
    /// List registered cloud OAuth clients
    Clients,
    /// Revoke a cloud OAuth client and invalidate its tokens
    Revoke {
        /// OAuth client ID to revoke
        client_id: String,
    },
}

#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// Pending approval request ID to resolve
    pub request_id: Option<String>,
    /// List pending approval requests instead of resolving one
    #[arg(long)]
    pub list: bool,
    /// Resolution decision (defaults to once)
    #[arg(long, value_enum, default_value_t = ApprovalDecisionArg::Once, conflicts_with_all = ["once", "session", "deny"])]
    pub decision: ApprovalDecisionArg,
    /// Approve this request once
    #[arg(long, conflicts_with_all = ["session", "deny"])]
    pub once: bool,
    /// Approve this secret for the remainder of the session
    #[arg(long, conflicts_with_all = ["once", "deny"])]
    pub session: bool,
    /// Deny this approval request
    #[arg(long, conflicts_with_all = ["once", "session"])]
    pub deny: bool,
}

impl ApproveArgs {
    /// Returns the resolved [`ApprovalDecision`] from flags.
    #[must_use]
    pub fn resolved_decision(&self) -> ApprovalDecision {
        if self.deny {
            ApprovalDecision::Deny
        } else if self.session {
            ApprovalDecision::ApproveSession
        } else if self.once {
            ApprovalDecision::ApproveOnce
        } else {
            self.decision.into()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AssetKindArg {
    Skill,
    Rule,
    Command,
    Agent,
    File,
}

impl From<AssetKindArg> for AssetKind {
    fn from(value: AssetKindArg) -> Self {
        match value {
            AssetKindArg::Skill => Self::Skill,
            AssetKindArg::Rule => Self::Rule,
            AssetKindArg::Command => Self::Command,
            AssetKindArg::Agent => Self::Agent,
            AssetKindArg::File => Self::File,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum AssetScopeArg {
    #[default]
    Global,
    Project,
}

impl From<AssetScopeArg> for AssetScope {
    fn from(value: AssetScopeArg) -> Self {
        match value {
            AssetScopeArg::Global => Self::Global,
            AssetScopeArg::Project => Self::Project,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum AssetCommands {
    /// Encrypt and store a file or directory (such as a skill folder) in Vaulty
    Add(AssetAddArgs),
    /// Discover and import existing skills, rules, commands, and agents from local clients
    Import(AssetImportArgs),
    /// List assets stored in Vaulty
    Ls(AssetLsArgs),
    /// Inspect an asset's metadata, file tree, or file contents
    Show(AssetShowArgs),
    /// Check 3-way drift status across clients and projects
    Status(AssetStatusArgs),
    /// Deploy and synchronize assets to target clients and projects
    Sync(AssetSyncArgs),
    /// Pull local edits from a client or path back into Vaulty
    Pull(AssetPullArgs),
    /// Remove deployed asset files from clients while keeping the asset encrypted in Vaulty
    Uninstall(AssetUninstallArgs),
    /// Permanently delete an asset from Vaulty (optionally uninstalling it from clients first)
    Rm(AssetRmArgs),
    /// Enable an asset for synchronization
    Enable {
        /// Asset ID to enable
        id: String,
    },
    /// Disable an asset (excluded from `sync`)
    Disable {
        /// Asset ID to disable
        id: String,
    },
}

#[derive(Debug, Args)]
pub struct AssetAddArgs {
    /// Unique asset identifier ([a-zA-Z0-9._-])
    pub id: String,
    /// Path to source file or directory
    pub path: PathBuf,
    /// Asset category (auto-detected if omitted)
    #[arg(long, value_enum)]
    pub kind: Option<AssetKindArg>,
    /// Deployment scope (global or project)
    #[arg(long, value_enum, default_value_t = AssetScopeArg::Global)]
    pub scope: AssetScopeArg,
    /// Restrict synchronization to specific client IDs (repeatable)
    #[arg(long = "client")]
    pub clients: Vec<String>,
    /// Explicit destination file/directory paths (required for --kind file; repeatable)
    #[arg(long = "target")]
    pub targets: Vec<String>,
    /// Registered project directories when --scope project (repeatable)
    #[arg(long = "project")]
    pub projects: Vec<PathBuf>,
    /// Human-readable description
    #[arg(long, default_value = "")]
    pub description: String,
    /// Freeform tags (repeatable)
    #[arg(long = "tag")]
    pub tags: Vec<String>,
    /// Enforce 0600/0700 permissions on deployed files
    #[arg(long)]
    pub sensitive: bool,
    /// Allow storing files containing potential plaintext secrets
    #[arg(long)]
    pub allow_secrets: bool,
    /// Overwrite an existing asset with the same ID
    #[arg(long)]
    pub overwrite: bool,
}

#[derive(Debug, Args)]
pub struct AssetImportArgs {
    /// Specific client IDs to scan (defaults to detected clients)
    #[arg(long = "client")]
    pub clients: Vec<String>,
    /// Filter discovery to specific asset kinds (repeatable)
    #[arg(long = "kind", value_enum)]
    pub kinds: Vec<AssetKindArg>,
    /// Scan a specific project directory instead of global client paths
    #[arg(long)]
    pub project: Option<PathBuf>,
    /// Preferred client ID when multiple clients hold divergent copies of the same asset
    #[arg(long)]
    pub prefer: Option<String>,
    /// Preview discovered assets without modifying Vaulty
    #[arg(long)]
    pub dry_run: bool,
    /// Skip confirmation prompt
    #[arg(short, long)]
    pub yes: bool,
    /// Allow importing files containing potential plaintext secrets
    #[arg(long)]
    pub allow_secrets: bool,
}

#[derive(Debug, Args)]
pub struct AssetLsArgs {
    /// Filter by asset kind
    #[arg(long, value_enum)]
    pub kind: Option<AssetKindArg>,
    /// Filter by scope
    #[arg(long, value_enum)]
    pub scope: Option<AssetScopeArg>,
    /// Filter by client ID
    #[arg(long)]
    pub client: Option<String>,
}

#[derive(Debug, Args)]
pub struct AssetShowArgs {
    /// Asset ID to inspect
    pub id: String,
    /// Include the full list of files stored in the encrypted bundle
    #[arg(long)]
    pub files: bool,
    /// Print the UTF-8 contents of a specific relative file path from the bundle
    #[arg(long)]
    pub cat: Option<String>,
    /// Explicitly allow printing contents of a `sensitive = true` asset with --cat
    #[arg(long)]
    pub reveal_sensitive: bool,
}

#[derive(Debug, Args)]
pub struct AssetStatusArgs {
    /// Optional single asset ID to inspect
    pub id: Option<String>,
    /// Filter by asset kind
    #[arg(long, value_enum)]
    pub kind: Option<AssetKindArg>,
    /// Filter by client ID
    #[arg(long)]
    pub client: Option<String>,
    /// Inspect drift for a specific project directory
    #[arg(long)]
    pub project: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AssetSyncArgs {
    /// Optional single asset ID to synchronize (syncs all enabled assets if omitted)
    pub id: Option<String>,
    /// Filter by asset kind
    #[arg(long, value_enum)]
    pub kind: Option<AssetKindArg>,
    /// Restrict sync to specific client IDs (repeatable)
    #[arg(long = "client")]
    pub clients: Vec<String>,
    /// Synchronize into a specific project directory
    #[arg(long)]
    pub project: Option<PathBuf>,
    /// Synchronize across all registered projects in config.toml
    #[arg(long)]
    pub all_projects: bool,
    /// Preview planned changes and diffs without modifying disk
    #[arg(long)]
    pub dry_run: bool,
    /// Overwrite LocalModified and Conflict destinations (after creating a backup)
    #[arg(long)]
    pub force: bool,
    /// Remove unmanaged files inside deployed DirectoryTree destinations
    #[arg(long)]
    pub prune: bool,
}

#[derive(Debug, Args)]
pub struct AssetPullArgs {
    /// Asset ID to update from local disk
    pub id: String,
    /// Source client ID (e.g. `claude_code`) or local file/directory path
    #[arg(long)]
    pub from: String,
    /// Project directory when pulling a project-scoped asset from a client
    #[arg(long)]
    pub project: Option<PathBuf>,
    /// Preview diff without updating Vaulty
    #[arg(long)]
    pub dry_run: bool,
    /// Allow pulling files containing potential plaintext secrets
    #[arg(long)]
    pub allow_secrets: bool,
}

#[derive(Debug, Args)]
pub struct AssetUninstallArgs {
    /// Asset ID to uninstall from clients
    pub id: String,
    /// Restrict uninstall to specific client IDs (repeatable)
    #[arg(long = "client")]
    pub clients: Vec<String>,
    /// Uninstall from a specific project directory
    #[arg(long)]
    pub project: Option<PathBuf>,
    /// Preview targets to remove without modifying disk
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct AssetRmArgs {
    /// Asset ID to remove from Vaulty
    pub id: String,
    /// Also uninstall deployed copies from clients before deleting from Vaulty
    #[arg(long)]
    pub uninstall: bool,
    /// Skip confirmation prompt
    #[arg(short, long)]
    pub yes: bool,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_definition_passes_debug_assert() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_no_args_for_tui_placeholder() {
        let cli = Cli::try_parse_from(["vaulty"]).unwrap();
        assert!(cli.command.is_none());
        assert!(!cli.json);
    }

    #[test]
    fn parses_add_server_command() {
        let cli = Cli::try_parse_from([
            "vaulty",
            "add",
            "github",
            "--command",
            "npx",
            "--arg=-y",
            "--arg=@modelcontextprotocol/server-github",
            "--env",
            "GITHUB_TOKEN=secret://infra/github_token",
            "--transport",
            "stdio",
            "--mode",
            "per-session",
            "--profile",
            "work",
            "--disabled",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Add(args)) => {
                assert_eq!(args.name, "github");
                assert_eq!(args.command.as_deref(), Some("npx"));
                assert_eq!(args.args.len(), 2);
                assert_eq!(args.env, vec!["GITHUB_TOKEN=secret://infra/github_token"]);
                assert_eq!(args.transport, Some(TransportArg::Stdio));
                assert_eq!(args.mode, LifecycleArg::PerSession);
                assert_eq!(args.profile.as_deref(), Some("work"));
                assert!(args.disabled);
            }
            other => panic!("expected Add command, got {other:?}"),
        }
    }

    #[test]
    fn parses_secret_set_and_rejects_secret_value_as_cli_arg() {
        let ok = Cli::try_parse_from([
            "vaulty",
            "secret",
            "set",
            "NUMEROS_CB_1",
            "--kind",
            "user",
            "--label",
            "Main card",
            "--allow-tool",
            "playwright:fill",
            "--approval",
            "always",
            "--block-images",
            "true",
            "--value-stdin",
        ])
        .unwrap();
        match ok.command {
            Some(Commands::Secret {
                action: SecretCommands::Set(args),
            }) => {
                assert_eq!(args.key, "NUMEROS_CB_1");
                assert_eq!(args.kind, SecretKindArg::User);
                assert_eq!(args.label.as_deref(), Some("Main card"));
                assert_eq!(args.allowed_tools, vec!["playwright:fill"]);
                assert_eq!(args.approval, Some(ApprovalArg::Always));
                assert_eq!(args.block_images, Some(true));
                assert!(args.value_stdin);
            }
            other => panic!("expected Secret Set command, got {other:?}"),
        }

        // Security invariant: secret value MUST NEVER be accepted as a positional arg or flag.
        assert!(Cli::try_parse_from(["vaulty", "secret", "set", "MY_KEY", "mysecret"]).is_err());
        assert!(
            Cli::try_parse_from(["vaulty", "secret", "set", "MY_KEY", "--value", "mysecret"])
                .is_err()
        );
    }

    #[test]
    fn parses_connect_and_disconnect() {
        let connect = Cli::try_parse_from([
            "vaulty",
            "connect",
            "cursor",
            "--profile",
            "cloud-safe",
            "--mode",
            "http",
            "--dry-run",
        ])
        .unwrap();
        match connect.command {
            Some(Commands::Connect(args)) => {
                assert_eq!(args.client, "cursor");
                assert_eq!(args.profile.as_deref(), Some("cloud-safe"));
                assert!(args.server.is_none());
                assert_eq!(args.mode, Some(ConnectMode::Http));
                assert!(args.dry_run);
            }
            other => panic!("expected Connect command, got {other:?}"),
        }

        let connect_srv =
            Cli::try_parse_from(["vaulty", "connect", "claude_desktop", "--server", "github"])
                .unwrap();
        match connect_srv.command {
            Some(Commands::Connect(args)) => {
                assert_eq!(args.server.as_deref(), Some("github"));
                assert!(args.profile.is_none());
            }
            other => panic!("expected Connect command, got {other:?}"),
        }

        let disconnect = Cli::try_parse_from([
            "vaulty",
            "disconnect",
            "cursor",
            "--config-path",
            "/tmp/mcp.json",
        ])
        .unwrap();
        match disconnect.command {
            Some(Commands::Disconnect(args)) => {
                assert_eq!(args.client, "cursor");
                assert_eq!(args.config_path, Some(PathBuf::from("/tmp/mcp.json")));
            }
            other => panic!("expected Disconnect command, got {other:?}"),
        }
    }

    #[test]
    fn parses_pair_cloud_revoke_approve_bridge_daemon_and_status_json() {
        let pair =
            Cli::try_parse_from(["vaulty", "pair", "--profile", "work", "--ttl", "120"]).unwrap();
        assert!(matches!(
            pair.command,
            Some(Commands::Pair { profile, ttl: 120 }) if profile == "work"
        ));

        let revoke = Cli::try_parse_from(["vaulty", "cloud", "revoke", "client_abc"]).unwrap();
        assert!(matches!(
            revoke.command,
            Some(Commands::Cloud {
                action: CloudCommands::Revoke { client_id }
            }) if client_id == "client_abc"
        ));

        let approve = Cli::try_parse_from(["vaulty", "approve", "req-1", "--session"]).unwrap();
        match approve.command {
            Some(Commands::Approve(args)) => {
                assert_eq!(args.request_id.as_deref(), Some("req-1"));
                assert_eq!(args.resolved_decision(), ApprovalDecision::ApproveSession);
            }
            other => panic!("expected Approve command, got {other:?}"),
        }

        let bridge =
            Cli::try_parse_from(["vaulty", "bridge", "--client", "cli-auto-spawn"]).unwrap();
        assert!(matches!(
            bridge.command,
            Some(Commands::Bridge {
                profile: None,
                server: None,
                client,
            }) if client == "cli-auto-spawn"
        ));

        let daemon = Cli::try_parse_from(["vaulty", "daemon"]).unwrap();
        assert!(matches!(daemon.command, Some(Commands::Daemon)));

        let status = Cli::try_parse_from(["vaulty", "status", "--json"]).unwrap();
        assert!(status.json);
        assert!(matches!(status.command, Some(Commands::Status)));
    }

    #[test]
    fn parses_asset_and_skill_subcommands() {
        let skill_add = Cli::try_parse_from([
            "vaulty",
            "skill",
            "add",
            "rust-pro",
            "./skills/rust-pro",
            "--client",
            "claude_code",
            "--client",
            "cursor",
            "--overwrite",
        ])
        .unwrap();
        match skill_add.command {
            Some(Commands::Skill {
                action: AssetCommands::Add(args),
            }) => {
                assert_eq!(args.id, "rust-pro");
                assert_eq!(args.clients, vec!["claude_code", "cursor"]);
                assert!(args.overwrite);
            }
            other => panic!("expected Skill Add, got {other:?}"),
        }

        let asset_sync =
            Cli::try_parse_from(["vaulty", "asset", "sync", "--dry-run", "--force", "--json"])
                .unwrap();
        assert!(asset_sync.json);
        assert!(matches!(
            asset_sync.command,
            Some(Commands::Asset {
                action: AssetCommands::Sync(AssetSyncArgs {
                    dry_run: true,
                    force: true,
                    ..
                })
            })
        ));
    }
}
