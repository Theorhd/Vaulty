use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use vaulty_assets::{AssetTargetStatus, DriftStatus};
use vaulty_core::config::{
    ApprovalMode, AssetKind, AssetScope, Config, LifecycleMode, TransportKind, UserSecretPolicy,
};
use vaulty_core::ipc::{
    ApprovalDecision, ApprovalRequestDto, CloudClientSummary, DaemonEvent, DaemonStatusSnapshot,
    LogEntryDto, PairingSessionDto, ServerStatusSnapshot,
};
use vaulty_core::policy::is_valid_secret_key;
use vaulty_mcp::secret_proxy::{AuditOutcome, AuditRecord};
use zeroize::{Zeroize, Zeroizing};

use crate::asset_commands::{aggregate_asset_drift, AssetListItem, AssetShowResponse};
use crate::cli::{
    AddServerArgs, AssetKindArg, AssetScopeArg, ConnectArgs, ConnectMode, EditServerArgs,
    ExposureArg, LifecycleArg, TransportArg,
};
use crate::daemon::SecretsListResponse;
use crate::doctor::DoctorReport;
use crate::hub_catalog::{filter_catalog, load_curated_catalog, HubCategory, HubEntry};
use crate::npm_installer::is_npx_command;

use super::forms::{
    parse_arg_list, AssetInspectModal, ConfirmKind, ConfirmModal, FormField, FormKeyResult,
    FormKind, FormModal, FormValue, HelpModal, SelectKind, SelectModal, SelectOption,
};

pub const MAX_TUI_LOGS: usize = 500;
pub const DEFAULT_PAIRING_TTL_SECS: u64 = 300;
const TOAST_DURATION_SECS: u64 = 5;

/// Returns the current Unix timestamp in seconds.
#[must_use]
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Top-level tabs displayed in the interactive TUI (8 tabs covering all Vaulty areas).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuiTab {
    #[default]
    Servers,
    Clients,
    Secrets,
    Profiles,
    Assets,
    Logs,
    System,
    Hub,
}

impl TuiTab {
    pub const ALL: [Self; 8] = [
        Self::Servers,
        Self::Clients,
        Self::Secrets,
        Self::Profiles,
        Self::Assets,
        Self::Logs,
        Self::System,
        Self::Hub,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Servers => "Servers",
            Self::Clients => "Clients",
            Self::Secrets => "Secrets",
            Self::Profiles => "Profiles",
            Self::Assets => "Assets",
            Self::Logs => "Logs",
            Self::System => "System",
            Self::Hub => "Hub",
        }
    }

    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Servers => 0,
            Self::Clients => 1,
            Self::Secrets => 2,
            Self::Profiles => 3,
            Self::Assets => 4,
            Self::Logs => 5,
            Self::System => 6,
            Self::Hub => 7,
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Servers => Self::Clients,
            Self::Clients => Self::Secrets,
            Self::Secrets => Self::Profiles,
            Self::Profiles => Self::Assets,
            Self::Assets => Self::Logs,
            Self::Logs => Self::System,
            Self::System => Self::Hub,
            Self::Hub => Self::Servers,
        }
    }

    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Servers => Self::Hub,
            Self::Clients => Self::Servers,
            Self::Secrets => Self::Clients,
            Self::Profiles => Self::Secrets,
            Self::Assets => Self::Profiles,
            Self::Logs => Self::Assets,
            Self::System => Self::Logs,
            Self::Hub => Self::System,
        }
    }
}

/// Focused panel inside the Clients tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientsFocus {
    #[default]
    Local,
    Cloud,
}

impl ClientsFocus {
    pub fn toggle(&mut self) {
        *self = match *self {
            Self::Local => Self::Cloud,
            Self::Cloud => Self::Local,
        };
    }
}

/// Log severity filter inside the Logs tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFilter {
    #[default]
    All,
    Audit,
    Warn,
    Error,
    Info,
}

impl LogFilter {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Audit => "audit",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Info => "info",
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Audit,
            Self::Audit => Self::Warn,
            Self::Warn => Self::Error,
            Self::Error => Self::Info,
            Self::Info => Self::All,
        }
    }

    #[must_use]
    pub fn matches(self, level: &str) -> bool {
        match self {
            Self::All => true,
            Self::Audit => level.eq_ignore_ascii_case("audit"),
            Self::Warn => level.eq_ignore_ascii_case("warn"),
            Self::Error => level.eq_ignore_ascii_case("error"),
            Self::Info => level.eq_ignore_ascii_case("info"),
        }
    }
}

/// Secret namespace choice inside the Secrets table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecretKindChoice {
    #[default]
    User,
    Infra,
}

impl SecretKindChoice {
    #[must_use]
    pub const fn as_namespace(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Infra => "infra",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        self.as_namespace()
    }
}

/// Modal state for unlocking the vault with a masked, zeroizing passphrase buffer.
pub struct UnlockModal {
    pub passphrase: Zeroizing<String>,
    pub error: Option<String>,
}

impl Default for UnlockModal {
    fn default() -> Self {
        Self::new()
    }
}

impl UnlockModal {
    #[must_use]
    pub fn new() -> Self {
        Self {
            passphrase: Zeroizing::new(String::new()),
            error: None,
        }
    }

    pub fn clear_sensitive(&mut self) {
        self.passphrase.zeroize();
    }

    #[must_use]
    pub fn masked_passphrase(&self) -> String {
        "*".repeat(self.passphrase.chars().count())
    }
}

impl Drop for UnlockModal {
    fn drop(&mut self) {
        self.passphrase.zeroize();
    }
}

impl fmt::Debug for UnlockModal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockModal")
            .field("passphrase", &"[REDACTED]")
            .field("passphrase_len", &self.passphrase.len())
            .field("error", &self.error)
            .finish()
    }
}

/// Modal state displaying an ephemeral 6-digit pairing PIN (zeroized on close/drop).
pub struct PairingModal {
    pub pin: Zeroizing<String>,
    pub profile: String,
    pub public_mcp_url: Option<String>,
    pub expires_at_unix: u64,
}

impl PairingModal {
    #[must_use]
    pub fn from_dto(dto: PairingSessionDto) -> Self {
        let pin = Zeroizing::new(dto.pin.expose().to_string());
        Self {
            pin,
            profile: dto.profile,
            public_mcp_url: dto.public_mcp_url,
            expires_at_unix: dto.expires_at_unix,
        }
    }

    #[must_use]
    pub fn remaining_secs(&self, now_unix: u64) -> u64 {
        self.expires_at_unix.saturating_sub(now_unix)
    }

    pub fn clear_sensitive(&mut self) {
        self.pin.zeroize();
    }
}

impl Drop for PairingModal {
    fn drop(&mut self) {
        self.pin.zeroize();
    }
}

impl fmt::Debug for PairingModal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingModal")
            .field("pin", &"[REDACTED]")
            .field("profile", &self.profile)
            .field("public_mcp_url", &self.public_mcp_url)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// Non-approval modal currently open (priority approval modal always overrides these).
#[derive(Debug)]
pub enum ActiveModal {
    Form(FormModal),
    Confirm(ConfirmModal),
    Select(SelectModal),
    Unlock(UnlockModal),
    Pairing(PairingModal),
    AssetInspect(AssetInspectModal),
    Help(HelpModal),
}

impl ActiveModal {
    pub fn clear_sensitive(&mut self) {
        match self {
            Self::Form(m) => m.clear_sensitive(),
            Self::Unlock(m) => m.clear_sensitive(),
            Self::Pairing(m) => m.clear_sensitive(),
            Self::Confirm(_) | Self::Select(_) | Self::AssetInspect(_) | Self::Help(_) => {}
        }
    }
}

/// Display row for a detected local MCP client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalClientRow {
    pub id: String,
    pub display_name: String,
    pub config_path: String,
    pub installed: bool,
    pub connected: bool,
    pub profile: Option<String>,
}

/// Metadata-only display row for a secret (never stores plaintext secret values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRow {
    pub namespace: SecretKindChoice,
    pub key: String,
    pub label: String,
    pub tags: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub approval: ApprovalMode,
    pub block_images: bool,
    pub has_value: bool,
}

/// Log entry rendered in the Logs tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRow {
    pub timestamp_unix: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

impl LogRow {
    #[must_use]
    pub fn from_log_dto(dto: LogEntryDto) -> Self {
        Self {
            timestamp_unix: dto.timestamp_unix,
            level: dto.level,
            source: dto.source,
            message: dto.message,
        }
    }

    #[must_use]
    pub fn from_audit_record(record: AuditRecord) -> Self {
        let (level, outcome_label) = match record.outcome {
            AuditOutcome::Approved => ("audit", "APPROVED"),
            AuditOutcome::DeniedPolicy => ("warn", "DENIED_POLICY"),
            AuditOutcome::DeniedUser => ("warn", "DENIED_USER"),
            AuditOutcome::TimedOut => ("warn", "TIMED_OUT"),
        };
        let keys = if record.secret_keys.is_empty() {
            "-".to_string()
        } else {
            record.secret_keys.join(", ")
        };
        Self {
            timestamp_unix: record.timestamp_unix,
            level: level.to_string(),
            source: format!("audit/{}", record.profile),
            message: format!(
                "{outcome_label} client={} target={}:{} secrets=[{keys}]",
                record.client_name, record.server_id, record.tool_name
            ),
        }
    }
}

/// Transient toast message shown in the bottom status bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastMessage {
    pub message: String,
    pub is_error: bool,
    pub expires_at_unix: u64,
}

/// Refresh scope requested after a backend action completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshScope {
    All,
    LocalOnly,
    Servers,
    Clients,
    Secrets,
    Approvals,
    Logs,
    Assets,
}

/// Messages sent from the async backend worker to the UI event loop.
#[derive(Debug)]
pub enum BackendMessage {
    Connected(bool),
    Status(DaemonStatusSnapshot),
    Servers(Vec<ServerStatusSnapshot>),
    CloudClients(Vec<CloudClientSummary>),
    Secrets(SecretsListResponse),
    PendingApprovals(Vec<ApprovalRequestDto>),
    AuditLogs(Vec<AuditRecord>),
    PairingStarted(PairingSessionDto),
    Assets {
        items: Vec<AssetListItem>,
        statuses: Vec<AssetTargetStatus>,
    },
    AssetInspectLoaded(AssetShowResponse),
    AssetInspectError {
        asset_id: String,
        message: String,
    },
    DoctorReport(DoctorReport),
    HubCatalog(Vec<HubEntry>),
    HubRefreshFinished {
        entries: Vec<HubEntry>,
        message: String,
        is_error: bool,
    },
    Event(DaemonEvent),
    LocalData {
        config: Config,
        local_clients: Vec<LocalClientRow>,
    },
    Toast {
        message: String,
        is_error: bool,
    },
}

/// User-initiated actions returned by [`AppState::handle_key`] for async execution.
pub enum TuiAction {
    Quit,
    RefreshAll,
    RefreshLogs,
    RefreshAssets,

    // Servers
    ToggleServer {
        name: String,
        enabled: bool,
    },
    RestartServer {
        name: String,
    },
    AddServer(AddServerArgs),
    EditServer(EditServerArgs),
    RemoveServer {
        name: String,
    },
    ImportServers {
        clients: Vec<String>,
        dry_run: bool,
        npx: bool,
    },
    NpmMigrate {
        name: Option<String>,
    },
    NpmUpdate {
        name: Option<String>,
    },

    // Clients
    ConnectClient(ConnectArgs),
    DisconnectClient {
        client_id: String,
    },
    StartPairing {
        profile: String,
        ttl_secs: u64,
    },
    RevokeCloudClient {
        client_id: String,
    },

    // Approvals
    ResolveApproval {
        request_id: String,
        decision: ApprovalDecision,
    },

    // Secrets
    SetSecret {
        namespace: String,
        key: String,
        value: Option<Zeroizing<String>>,
        policy: Option<UserSecretPolicy>,
    },
    DeleteSecret {
        namespace: String,
        key: String,
    },
    LockVault,
    UnlockVault {
        passphrase: Option<Zeroizing<String>>,
    },

    // Profiles
    CreateProfile {
        name: String,
        expose_user_secrets: bool,
        servers: Vec<String>,
    },
    RemoveProfile {
        name: String,
    },
    SetProfileExposeSecrets {
        name: String,
        expose: bool,
    },
    ToggleProfileServer {
        profile: String,
        server: String,
    },
    SetProfileToolRule {
        profile: String,
        server: String,
        allow: Vec<String>,
        deny: Vec<String>,
    },
    ToggleProfileAsset {
        profile: String,
        asset_id: String,
    },

    // Assets
    AddAsset {
        id: String,
        source_path: String,
        kind: Option<AssetKind>,
        scope: AssetScope,
        clients: Vec<String>,
        targets: Vec<String>,
        projects: Vec<String>,
        description: String,
        tags: Vec<String>,
        sensitive: bool,
        allow_secrets: bool,
        overwrite: bool,
    },
    InspectAsset {
        id: String,
        cat_file: Option<String>,
        reveal_sensitive: bool,
    },
    SyncAssets {
        id: Option<String>,
        kind: Option<AssetKind>,
        clients: Vec<String>,
        project: Option<String>,
        all_projects: bool,
        dry_run: bool,
        force: bool,
        prune: bool,
    },
    PullAsset {
        id: String,
        from: String,
    },
    ImportAssets {
        clients: Vec<String>,
        kinds: Vec<AssetKind>,
        project: Option<String>,
        prefer: Option<String>,
        dry_run: bool,
        allow_secrets: bool,
    },
    ToggleAsset {
        id: String,
        enabled: bool,
    },
    UninstallAsset {
        id: String,
    },
    RemoveAsset {
        id: String,
        uninstall: bool,
    },

    // System
    StartDaemon,
    StopDaemon,
    ReloadConfig,
    RunDoctor,

    // Hub / Discover
    RefreshHub,
    InstallHub {
        entry_id: String,
        name: Option<String>,
        profile: Option<String>,
        npx: bool,
        env_values: BTreeMap<String, String>,
        secret_env_values: BTreeMap<String, Zeroizing<String>>,
        header_values: BTreeMap<String, String>,
        secret_header_values: BTreeMap<String, Zeroizing<String>>,
    },
}

impl fmt::Debug for TuiAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Quit => f.write_str("Quit"),
            Self::RefreshAll => f.write_str("RefreshAll"),
            Self::RefreshLogs => f.write_str("RefreshLogs"),
            Self::RefreshAssets => f.write_str("RefreshAssets"),
            Self::ToggleServer { name, enabled } => f
                .debug_struct("ToggleServer")
                .field("name", name)
                .field("enabled", enabled)
                .finish(),
            Self::RestartServer { name } => {
                f.debug_struct("RestartServer").field("name", name).finish()
            }
            Self::AddServer(a) => f.debug_struct("AddServer").field("name", &a.name).finish(),
            Self::EditServer(a) => f.debug_struct("EditServer").field("name", &a.name).finish(),
            Self::RemoveServer { name } => {
                f.debug_struct("RemoveServer").field("name", name).finish()
            }
            Self::ImportServers {
                clients,
                dry_run,
                npx,
            } => f
                .debug_struct("ImportServers")
                .field("clients", clients)
                .field("dry_run", dry_run)
                .field("npx", npx)
                .finish(),
            Self::NpmMigrate { name } => f.debug_struct("NpmMigrate").field("name", name).finish(),
            Self::NpmUpdate { name } => f.debug_struct("NpmUpdate").field("name", name).finish(),
            Self::ConnectClient(a) => f
                .debug_struct("ConnectClient")
                .field("client", &a.client)
                .finish(),
            Self::DisconnectClient { client_id } => f
                .debug_struct("DisconnectClient")
                .field("client_id", client_id)
                .finish(),
            Self::StartPairing { profile, ttl_secs } => f
                .debug_struct("StartPairing")
                .field("profile", profile)
                .field("ttl_secs", ttl_secs)
                .finish(),
            Self::RevokeCloudClient { client_id } => f
                .debug_struct("RevokeCloudClient")
                .field("client_id", client_id)
                .finish(),
            Self::ResolveApproval {
                request_id,
                decision,
            } => f
                .debug_struct("ResolveApproval")
                .field("request_id", request_id)
                .field("decision", decision)
                .finish(),
            Self::SetSecret {
                namespace,
                key,
                value,
                policy,
            } => f
                .debug_struct("SetSecret")
                .field("namespace", namespace)
                .field("key", key)
                .field("value", &value.as_ref().map(|_| "[REDACTED]"))
                .field("policy", policy)
                .finish(),
            Self::DeleteSecret { namespace, key } => f
                .debug_struct("DeleteSecret")
                .field("namespace", namespace)
                .field("key", key)
                .finish(),
            Self::LockVault => f.write_str("LockVault"),
            Self::UnlockVault { passphrase } => f
                .debug_struct("UnlockVault")
                .field("passphrase", &passphrase.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::CreateProfile { name, .. } => {
                f.debug_struct("CreateProfile").field("name", name).finish()
            }
            Self::RemoveProfile { name } => {
                f.debug_struct("RemoveProfile").field("name", name).finish()
            }
            Self::SetProfileExposeSecrets { name, expose } => f
                .debug_struct("SetProfileExposeSecrets")
                .field("name", name)
                .field("expose", expose)
                .finish(),
            Self::ToggleProfileServer { profile, server } => f
                .debug_struct("ToggleProfileServer")
                .field("profile", profile)
                .field("server", server)
                .finish(),
            Self::SetProfileToolRule {
                profile,
                server,
                allow,
                deny,
            } => f
                .debug_struct("SetProfileToolRule")
                .field("profile", profile)
                .field("server", server)
                .field("allow", allow)
                .field("deny", deny)
                .finish(),
            Self::ToggleProfileAsset { profile, asset_id } => f
                .debug_struct("ToggleProfileAsset")
                .field("profile", profile)
                .field("asset_id", asset_id)
                .finish(),
            Self::AddAsset { id, .. } => f.debug_struct("AddAsset").field("id", id).finish(),
            Self::InspectAsset {
                id,
                cat_file,
                reveal_sensitive,
            } => f
                .debug_struct("InspectAsset")
                .field("id", id)
                .field("cat_file", cat_file)
                .field("reveal_sensitive", reveal_sensitive)
                .finish(),
            Self::SyncAssets { id, .. } => f.debug_struct("SyncAssets").field("id", id).finish(),
            Self::PullAsset { id, from } => f
                .debug_struct("PullAsset")
                .field("id", id)
                .field("from", from)
                .finish(),
            Self::ImportAssets { dry_run, .. } => f
                .debug_struct("ImportAssets")
                .field("dry_run", dry_run)
                .finish(),
            Self::ToggleAsset { id, enabled } => f
                .debug_struct("ToggleAsset")
                .field("id", id)
                .field("enabled", enabled)
                .finish(),
            Self::UninstallAsset { id } => {
                f.debug_struct("UninstallAsset").field("id", id).finish()
            }
            Self::RemoveAsset { id, uninstall } => f
                .debug_struct("RemoveAsset")
                .field("id", id)
                .field("uninstall", uninstall)
                .finish(),
            Self::StartDaemon => f.write_str("StartDaemon"),
            Self::StopDaemon => f.write_str("StopDaemon"),
            Self::ReloadConfig => f.write_str("ReloadConfig"),
            Self::RunDoctor => f.write_str("RunDoctor"),
            Self::RefreshHub => f.write_str("RefreshHub"),
            Self::InstallHub {
                entry_id,
                name,
                profile,
                npx,
                secret_env_values,
                secret_header_values,
                ..
            } => f
                .debug_struct("InstallHub")
                .field("entry_id", entry_id)
                .field("name", name)
                .field("profile", profile)
                .field("npx", npx)
                .field("secret_env_count", &secret_env_values.len())
                .field("secret_header_count", &secret_header_values.len())
                .finish(),
        }
    }
}

/// Complete, pure, terminal-independent state for the Vaulty TUI.
pub struct AppState {
    pub active_tab: TuiTab,
    pub should_quit: bool,
    pub connected: bool,
    pub daemon_status: Option<DaemonStatusSnapshot>,
    pub servers: Vec<ServerStatusSnapshot>,
    pub selected_server: usize,
    pub local_clients: Vec<LocalClientRow>,
    pub selected_local_client: usize,
    pub cloud_clients: Vec<CloudClientSummary>,
    pub selected_cloud_client: usize,
    pub clients_focus: ClientsFocus,
    pub secrets: Vec<SecretRow>,
    pub selected_secret: usize,
    pub vault_unlocked: bool,
    pub config: Config,
    pub selected_profile: usize,
    pub logs: VecDeque<LogRow>,
    pub log_scroll: usize,
    pub log_follow: bool,
    pub log_filter: LogFilter,
    pub assets: Vec<AssetListItem>,
    pub asset_statuses: Vec<AssetTargetStatus>,
    pub selected_asset: usize,
    pub doctor_report: Option<DoctorReport>,
    pub doctor_running: bool,
    pub hub_entries: Vec<HubEntry>,
    pub selected_hub: usize,
    pub hub_search: String,
    pub hub_search_active: bool,
    pub hub_category: Option<HubCategory>,
    pub hub_featured_only: bool,
    pub hub_refreshing: bool,
    pub pending_approvals: Vec<ApprovalRequestDto>,
    pub modal: Option<ActiveModal>,
    pub toast: Option<ToastMessage>,
    pub now_unix: u64,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            active_tab: TuiTab::Servers,
            should_quit: false,
            connected: false,
            daemon_status: None,
            servers: Vec::new(),
            selected_server: 0,
            local_clients: Vec::new(),
            selected_local_client: 0,
            cloud_clients: Vec::new(),
            selected_cloud_client: 0,
            clients_focus: ClientsFocus::Local,
            secrets: Vec::new(),
            selected_secret: 0,
            vault_unlocked: false,
            config: Config::default(),
            selected_profile: 0,
            logs: VecDeque::new(),
            log_scroll: 0,
            log_follow: true,
            log_filter: LogFilter::All,
            assets: Vec::new(),
            asset_statuses: Vec::new(),
            selected_asset: 0,
            doctor_report: None,
            doctor_running: false,
            hub_entries: load_curated_catalog(),
            selected_hub: 0,
            hub_search: String::new(),
            hub_search_active: false,
            hub_category: None,
            hub_featured_only: false,
            hub_refreshing: false,
            pending_approvals: Vec::new(),
            modal: None,
            toast: None,
            now_unix: current_unix_secs(),
        }
    }

    pub fn clear_sensitive(&mut self) {
        if let Some(mut modal) = self.modal.take() {
            modal.clear_sensitive();
        }
    }

    pub fn set_toast(&mut self, message: impl Into<String>, is_error: bool) {
        self.toast = Some(ToastMessage {
            message: message.into(),
            is_error,
            expires_at_unix: self.now_unix.saturating_add(TOAST_DURATION_SECS),
        });
    }

    pub fn tick(&mut self, now_unix: u64) {
        self.now_unix = now_unix;
        if let Some(ref toast) = self.toast {
            if now_unix >= toast.expires_at_unix {
                self.toast = None;
            }
        }
    }

    /// Returns the sorted union of configured and daemon-reported server names.
    #[must_use]
    pub fn server_names(&self) -> Vec<String> {
        let mut names: std::collections::BTreeSet<String> =
            self.config.servers.keys().cloned().collect();
        for s in &self.servers {
            names.insert(s.name.clone());
        }
        names.into_iter().collect()
    }

    /// Looks up live daemon status for `name`, if connected.
    #[must_use]
    pub fn server_status(&self, name: &str) -> Option<&ServerStatusSnapshot> {
        self.servers.iter().find(|s| s.name == name)
    }

    /// Returns the currently selected server name.
    #[must_use]
    pub fn selected_server_name(&self) -> Option<String> {
        let names = self.server_names();
        names.get(self.selected_server).cloned()
    }

    /// Returns the default profile used when initiating cloud pairing.
    #[must_use]
    pub fn default_pairing_profile(&self) -> String {
        if self.config.profiles.contains_key("cloud-safe") {
            "cloud-safe".to_string()
        } else if !self.config.tunnel.profile.is_empty()
            && self
                .config
                .profiles
                .contains_key(&self.config.tunnel.profile)
            && self.config.tunnel.profile != "default"
        {
            self.config.tunnel.profile.clone()
        } else {
            "default".to_string()
        }
    }

    /// Returns sorted profile names from the loaded config.
    #[must_use]
    pub fn profile_names(&self) -> Vec<&str> {
        self.config.profiles.keys().map(String::as_str).collect()
    }

    /// Returns Hub catalog entries matching the active search, category, and featured filters.
    #[must_use]
    pub fn filtered_hub_entries(&self) -> Vec<&HubEntry> {
        filter_catalog(
            &self.hub_entries,
            &self.hub_search,
            self.hub_category,
            self.hub_featured_only,
        )
    }

    /// Returns logs matching the current [`LogFilter`].
    #[must_use]
    pub fn filtered_logs(&self) -> Vec<&LogRow> {
        self.logs
            .iter()
            .filter(|r| self.log_filter.matches(&r.level))
            .collect()
    }

    /// Returns all drift status rows belonging to `asset_id`.
    #[must_use]
    pub fn statuses_for_asset(&self, asset_id: &str) -> Vec<&AssetTargetStatus> {
        self.asset_statuses
            .iter()
            .filter(|s| s.asset_id == asset_id)
            .collect()
    }

    /// Returns the aggregated drift status for `asset_id`.
    #[must_use]
    pub fn drift_for_asset(&self, asset_id: &str) -> DriftStatus {
        let rows: Vec<AssetTargetStatus> = self
            .asset_statuses
            .iter()
            .filter(|s| s.asset_id == asset_id)
            .cloned()
            .collect();
        aggregate_asset_drift(&rows)
    }

    /// Applies a single message from the async backend worker.
    pub fn apply_message(&mut self, msg: BackendMessage) {
        match msg {
            BackendMessage::Connected(connected) => {
                self.connected = connected;
                if !connected {
                    self.daemon_status = None;
                }
            }
            BackendMessage::Status(status) => {
                self.connected = true;
                self.vault_unlocked = status.vault_unlocked;
                self.servers = sorted_servers(status.servers.clone());
                self.daemon_status = Some(status);
                self.clamp_selections();
            }
            BackendMessage::Servers(servers) => {
                self.servers = sorted_servers(servers);
                self.clamp_selections();
            }
            BackendMessage::CloudClients(clients) => {
                self.cloud_clients = clients;
                self.clamp_selections();
            }
            BackendMessage::Secrets(resp) => {
                self.vault_unlocked = resp.vault_unlocked;
                self.secrets = build_secret_rows(&resp);
                self.clamp_selections();
            }
            BackendMessage::PendingApprovals(approvals) => {
                self.pending_approvals = approvals;
            }
            BackendMessage::AuditLogs(records) => {
                let mut merged: VecDeque<LogRow> =
                    records.into_iter().map(LogRow::from_audit_record).collect();
                for existing in &self.logs {
                    if !existing.source.starts_with("audit/") {
                        merged.push_back(existing.clone());
                    }
                }
                while merged.len() > MAX_TUI_LOGS {
                    merged.pop_front();
                }
                self.logs = merged;
                self.maybe_follow_logs();
                self.clamp_selections();
            }
            BackendMessage::PairingStarted(dto) => {
                self.modal = Some(ActiveModal::Pairing(PairingModal::from_dto(dto)));
            }
            BackendMessage::Assets { items, statuses } => {
                self.assets = items;
                self.asset_statuses = statuses;
                self.clamp_selections();
            }
            BackendMessage::AssetInspectLoaded(resp) => {
                if let Some(ActiveModal::AssetInspect(ref mut inspect)) = self.modal {
                    if inspect.asset_id == resp.asset.id {
                        inspect.loading = false;
                        inspect.error = None;
                        inspect.sensitive = resp.asset.sensitive;
                        if !resp.files.is_empty() {
                            inspect.files = resp.files;
                            inspect.selected = clamp_index(inspect.selected, inspect.files.len());
                        }
                        if let Some(content) = resp.cat_content {
                            inspect.preview_content = Some(content);
                            inspect.preview_scroll = 0;
                        }
                    }
                }
            }
            BackendMessage::AssetInspectError { asset_id, message } => {
                if let Some(ActiveModal::AssetInspect(ref mut inspect)) = self.modal {
                    if inspect.asset_id == asset_id {
                        inspect.loading = false;
                        inspect.error = Some(message);
                    }
                }
            }
            BackendMessage::DoctorReport(report) => {
                self.doctor_running = false;
                let summary = format!(
                    "Doctor: {} ok, {} warn, {} error",
                    report.summary.ok, report.summary.warn, report.summary.error
                );
                let is_err = !report.healthy;
                self.doctor_report = Some(report);
                self.set_toast(summary, is_err);
            }
            BackendMessage::HubCatalog(entries) => {
                self.hub_entries = entries;
                self.clamp_selections();
            }
            BackendMessage::HubRefreshFinished {
                entries,
                message,
                is_error,
            } => {
                self.hub_refreshing = false;
                if !entries.is_empty() {
                    self.hub_entries = entries;
                    self.clamp_selections();
                }
                self.set_toast(message, is_error);
            }
            BackendMessage::Event(event) => self.apply_event(event),
            BackendMessage::LocalData {
                config,
                local_clients,
            } => {
                self.config = config;
                self.local_clients = local_clients;
                self.clamp_selections();
            }
            BackendMessage::Toast { message, is_error } => {
                self.set_toast(message, is_error);
            }
        }
    }

    /// Applies a live [`DaemonEvent`] pushed over `SubscribeEvents`.
    pub fn apply_event(&mut self, event: DaemonEvent) {
        self.connected = true;
        match event {
            DaemonEvent::ServerStateChanged(snapshot) => {
                if let Some(existing) = self.servers.iter_mut().find(|s| s.name == snapshot.name) {
                    *existing = snapshot;
                } else {
                    self.servers.push(snapshot);
                    self.servers.sort_by(|a, b| a.name.cmp(&b.name));
                }
                self.clamp_selections();
            }
            DaemonEvent::ApprovalRequested(req) => {
                if let Some(existing) = self
                    .pending_approvals
                    .iter_mut()
                    .find(|r| r.request_id == req.request_id)
                {
                    *existing = req;
                } else {
                    self.pending_approvals.push(req);
                }
                if let Some(ref mut status) = self.daemon_status {
                    status.pending_approvals = self.pending_approvals.len();
                }
            }
            DaemonEvent::ApprovalResolved { request_id, .. }
            | DaemonEvent::ApprovalCancelled { request_id, .. } => {
                self.pending_approvals
                    .retain(|r| r.request_id != request_id);
                if let Some(ref mut status) = self.daemon_status {
                    status.pending_approvals = self.pending_approvals.len();
                }
            }
            DaemonEvent::TunnelStateChanged(tunnel) => {
                if let Some(ref mut status) = self.daemon_status {
                    status.tunnel = tunnel;
                }
            }
            DaemonEvent::AssetsChanged => {}
            DaemonEvent::Log(log) => {
                self.logs.push_back(LogRow::from_log_dto(log));
                while self.logs.len() > MAX_TUI_LOGS {
                    self.logs.pop_front();
                }
                self.maybe_follow_logs();
                self.clamp_selections();
            }
        }
    }

    fn maybe_follow_logs(&mut self) {
        if self.log_follow {
            let count = self.filtered_logs().len();
            self.log_scroll = count.saturating_sub(1);
        }
    }

    /// Handles a keyboard event and returns an optional async action to dispatch.
    ///
    /// Strictly filters on `KeyEventKind::Press` to prevent double handling on Windows.
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        if key.kind != KeyEventKind::Press {
            return None;
        }

        // Ctrl+C always quits immediately and zeroizes any sensitive modal buffers.
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.clear_sensitive();
            self.should_quit = true;
            return Some(TuiAction::Quit);
        }

        // Priority 1: Global Approval Modal overrides every tab and non-critical modal.
        if !self.pending_approvals.is_empty() {
            return self.handle_approval_key(key);
        }

        // Priority 2: Active modal.
        if self.modal.is_some() {
            return self.handle_modal_key(key);
        }

        // Priority 2.5: Live search input mode on the Hub tab.
        if self.active_tab == TuiTab::Hub && self.hub_search_active {
            match key.code {
                KeyCode::Esc => {
                    self.hub_search_active = false;
                    self.hub_search.clear();
                    self.selected_hub = 0;
                }
                KeyCode::Enter => {
                    self.hub_search_active = false;
                }
                KeyCode::Backspace => {
                    self.hub_search.pop();
                    self.selected_hub = 0;
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    self.hub_search.push(c);
                    self.selected_hub = 0;
                }
                _ => {}
            }
            return None;
        }

        // Priority 3: Global navigation and tab-specific actions.
        match key.code {
            KeyCode::Char('q') => {
                self.clear_sensitive();
                self.should_quit = true;
                Some(TuiAction::Quit)
            }
            KeyCode::Char('1') => {
                self.active_tab = TuiTab::Servers;
                None
            }
            KeyCode::Char('2') => {
                self.active_tab = TuiTab::Clients;
                None
            }
            KeyCode::Char('3') => {
                self.active_tab = TuiTab::Secrets;
                None
            }
            KeyCode::Char('4') => {
                self.active_tab = TuiTab::Profiles;
                None
            }
            KeyCode::Char('5') => {
                self.active_tab = TuiTab::Assets;
                None
            }
            KeyCode::Char('6') => {
                self.active_tab = TuiTab::Logs;
                None
            }
            KeyCode::Char('7') => {
                self.active_tab = TuiTab::System;
                None
            }
            KeyCode::Char('8') => {
                self.active_tab = TuiTab::Hub;
                None
            }
            KeyCode::Tab => {
                self.active_tab = self.active_tab.next();
                None
            }
            KeyCode::BackTab => {
                self.active_tab = self.active_tab.prev();
                None
            }
            KeyCode::Char('?') => {
                self.modal = Some(ActiveModal::Help(HelpModal::default()));
                None
            }
            KeyCode::Char('R') => Some(TuiAction::RefreshAll),
            _ => self.handle_tab_key(key),
        }
    }

    fn handle_approval_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        let decision = match key.code {
            KeyCode::Char('y' | 'Y') => ApprovalDecision::ApproveOnce,
            KeyCode::Char('s' | 'S') => ApprovalDecision::ApproveSession,
            KeyCode::Char('n' | 'N') => ApprovalDecision::Deny,
            _ => return None,
        };

        if self.pending_approvals.is_empty() {
            return None;
        }
        let req = self.pending_approvals.remove(0);
        if let Some(ref mut status) = self.daemon_status {
            status.pending_approvals = self.pending_approvals.len();
        }
        let verb = match decision {
            ApprovalDecision::ApproveOnce => "Approved once",
            ApprovalDecision::ApproveSession => "Approved for session",
            ApprovalDecision::Deny => "Denied",
        };
        self.set_toast(format!("{verb}: {}", req.request_id), false);
        Some(TuiAction::ResolveApproval {
            request_id: req.request_id,
            decision,
        })
    }

    fn handle_modal_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        enum ModalOutcome {
            None,
            Close,
            Action(TuiAction),
            KeepWithError(String),
        }

        let outcome = match self.modal.as_mut()? {
            ActiveModal::Help(help) => match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | '?') => ModalOutcome::Close,
                KeyCode::Char('j') | KeyCode::Down => {
                    help.scroll = help.scroll.saturating_add(1);
                    ModalOutcome::None
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    help.scroll = help.scroll.saturating_sub(1);
                    ModalOutcome::None
                }
                _ => ModalOutcome::None,
            },
            ActiveModal::Pairing(_) => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    ModalOutcome::Close
                } else {
                    ModalOutcome::None
                }
            }
            ActiveModal::Unlock(unlock) => match key.code {
                KeyCode::Esc => ModalOutcome::Close,
                KeyCode::Enter => {
                    let raw = std::mem::take(&mut unlock.passphrase);
                    let passphrase = if raw.is_empty() { None } else { Some(raw) };
                    ModalOutcome::Action(TuiAction::UnlockVault { passphrase })
                }
                KeyCode::Backspace => {
                    unlock.passphrase.pop();
                    unlock.error = None;
                    ModalOutcome::None
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    unlock.passphrase.push(c);
                    unlock.error = None;
                    ModalOutcome::None
                }
                _ => ModalOutcome::None,
            },
            ActiveModal::Confirm(confirm) => match key.code {
                KeyCode::Esc | KeyCode::Char('n' | 'N') => ModalOutcome::Close,
                KeyCode::Char(' ') if confirm.option_label.is_some() => {
                    confirm.option_checked = !confirm.option_checked;
                    ModalOutcome::None
                }
                KeyCode::Enter | KeyCode::Char('y' | 'Y') => {
                    let action = match confirm.kind.clone() {
                        ConfirmKind::RemoveServer { name } => TuiAction::RemoveServer { name },
                        ConfirmKind::DisconnectClient { client_id } => {
                            TuiAction::DisconnectClient { client_id }
                        }
                        ConfirmKind::RevokeCloudClient { client_id } => {
                            TuiAction::RevokeCloudClient { client_id }
                        }
                        ConfirmKind::DeleteSecret { namespace, key } => {
                            TuiAction::DeleteSecret { namespace, key }
                        }
                        ConfirmKind::RemoveProfile { name } => TuiAction::RemoveProfile { name },
                        ConfirmKind::UninstallAsset { asset_id } => {
                            TuiAction::UninstallAsset { id: asset_id }
                        }
                        ConfirmKind::RemoveAsset { asset_id } => TuiAction::RemoveAsset {
                            id: asset_id,
                            uninstall: confirm.option_checked,
                        },
                        ConfirmKind::StopDaemon => TuiAction::StopDaemon,
                    };
                    ModalOutcome::Action(action)
                }
                _ => ModalOutcome::None,
            },
            ActiveModal::Select(sel) => match key.code {
                KeyCode::Esc => ModalOutcome::Close,
                KeyCode::Char('j') | KeyCode::Down => {
                    sel.selected = next_index(sel.selected, sel.options.len());
                    ModalOutcome::None
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    sel.selected = prev_index(sel.selected, sel.options.len());
                    ModalOutcome::None
                }
                KeyCode::Enter | KeyCode::Char(' ') => {
                    let opt = sel.options.get_mut(sel.selected)?;
                    match sel.kind.clone() {
                        SelectKind::PullAssetSource { asset_id } => {
                            ModalOutcome::Action(TuiAction::PullAsset {
                                id: asset_id,
                                from: opt.value.clone(),
                            })
                        }
                        SelectKind::ToggleProfileServer { profile_name } => {
                            opt.checked = !opt.checked;
                            ModalOutcome::Action(TuiAction::ToggleProfileServer {
                                profile: profile_name,
                                server: opt.value.clone(),
                            })
                        }
                        SelectKind::ToggleProfileAsset { profile_name } => {
                            opt.checked = !opt.checked;
                            ModalOutcome::Action(TuiAction::ToggleProfileAsset {
                                profile: profile_name,
                                asset_id: opt.value.clone(),
                            })
                        }
                    }
                }
                _ => ModalOutcome::None,
            },
            ActiveModal::AssetInspect(inspect) => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => ModalOutcome::Close,
                KeyCode::Char('j') | KeyCode::Down => {
                    if inspect.preview_content.is_some() {
                        inspect.preview_scroll = inspect.preview_scroll.saturating_add(1);
                    } else {
                        inspect.selected = next_index(inspect.selected, inspect.files.len());
                    }
                    ModalOutcome::None
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    if inspect.preview_content.is_some() {
                        inspect.preview_scroll = inspect.preview_scroll.saturating_sub(1);
                    } else {
                        inspect.selected = prev_index(inspect.selected, inspect.files.len());
                    }
                    ModalOutcome::None
                }
                KeyCode::Backspace => {
                    inspect.preview_content = None;
                    inspect.preview_rel_path = None;
                    inspect.preview_scroll = 0;
                    inspect.error = None;
                    ModalOutcome::None
                }
                KeyCode::Char('r') => {
                    inspect.reveal_sensitive = !inspect.reveal_sensitive;
                    inspect.error = None;
                    ModalOutcome::None
                }
                KeyCode::Enter => {
                    let file = inspect.files.get(inspect.selected)?;
                    if inspect.sensitive && !inspect.reveal_sensitive {
                        inspect.error = Some(
                            "Sensitive asset: press [r] to allow viewing file contents."
                                .to_string(),
                        );
                        ModalOutcome::None
                    } else {
                        let rel = file.rel_path.clone();
                        inspect.preview_rel_path = Some(rel.clone());
                        inspect.loading = true;
                        inspect.error = None;
                        return Some(TuiAction::InspectAsset {
                            id: inspect.asset_id.clone(),
                            cat_file: Some(rel),
                            reveal_sensitive: inspect.reveal_sensitive,
                        });
                    }
                }
                _ => ModalOutcome::None,
            },
            ActiveModal::Form(form) => match form.handle_key(key) {
                FormKeyResult::KeepOpen => ModalOutcome::None,
                FormKeyResult::Cancel => ModalOutcome::Close,
                FormKeyResult::Submit { kind, values } => {
                    let hub_ctx = match &kind {
                        FormKind::InstallHub { entry_id } => {
                            self.hub_entries.iter().find(|e| e.id == *entry_id).cloned()
                        }
                        _ => None,
                    };
                    match build_action_from_form(kind, values, hub_ctx.as_ref()) {
                        Ok(action) => ModalOutcome::Action(action),
                        Err(msg) => ModalOutcome::KeepWithError(msg),
                    }
                }
            },
        };

        match outcome {
            ModalOutcome::None => None,
            ModalOutcome::Close => {
                self.clear_sensitive();
                None
            }
            ModalOutcome::KeepWithError(err) => {
                if let Some(ActiveModal::Form(ref mut form)) = self.modal {
                    form.error = Some(err);
                }
                None
            }
            ModalOutcome::Action(action) => {
                let keep_select_open = matches!(
                    (&self.modal, &action),
                    (
                        Some(ActiveModal::Select(_)),
                        TuiAction::ToggleProfileServer { .. }
                            | TuiAction::ToggleProfileAsset { .. }
                    )
                );
                if !keep_select_open {
                    self.clear_sensitive();
                }
                Some(action)
            }
        }
    }

    fn handle_tab_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        match self.active_tab {
            TuiTab::Servers => self.handle_servers_key(key),
            TuiTab::Clients => self.handle_clients_key(key),
            TuiTab::Secrets => self.handle_secrets_key(key),
            TuiTab::Profiles => self.handle_profiles_key(key),
            TuiTab::Assets => self.handle_assets_key(key),
            TuiTab::Logs => self.handle_logs_key(key),
            TuiTab::System => self.handle_system_key(key),
            TuiTab::Hub => self.handle_hub_key(key),
        }
    }

    fn handle_hub_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        let len = self.filtered_hub_entries().len();
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.selected_hub = next_index(self.selected_hub, len);
                None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.selected_hub = prev_index(self.selected_hub, len);
                None
            }
            KeyCode::Char('/') => {
                self.hub_search_active = true;
                None
            }
            KeyCode::Char('c') => {
                self.hub_category = match self.hub_category {
                    None => Some(HubCategory::ALL[0]),
                    Some(cat) => HubCategory::ALL
                        .iter()
                        .position(|c| *c == cat)
                        .and_then(|idx| HubCategory::ALL.get(idx + 1).copied()),
                };
                self.selected_hub = 0;
                let label = self.hub_category.map(HubCategory::label).unwrap_or("All");
                self.set_toast(format!("Hub category: {label}"), false);
                None
            }
            KeyCode::Char('s') => {
                self.hub_category = if self.hub_category == Some(HubCategory::Skills) {
                    None
                } else {
                    Some(HubCategory::Skills)
                };
                self.selected_hub = 0;
                let label = self.hub_category.map(HubCategory::label).unwrap_or("All");
                self.set_toast(format!("Hub category: {label}"), false);
                None
            }
            KeyCode::Char('t') => {
                self.hub_featured_only = !self.hub_featured_only;
                self.selected_hub = 0;
                self.set_toast(
                    if self.hub_featured_only {
                        "Hub view: Top Trends (featured)"
                    } else {
                        "Hub view: All catalog entries"
                    },
                    false,
                );
                None
            }
            KeyCode::Char('r') => {
                self.hub_refreshing = true;
                Some(TuiAction::RefreshHub)
            }
            KeyCode::Enter | KeyCode::Char('i') => {
                let entry = self
                    .filtered_hub_entries()
                    .get(self.selected_hub)
                    .copied()?
                    .clone();
                if entry.has_inputs() {
                    self.modal = Some(ActiveModal::Form(build_install_hub_form(&entry)));
                    None
                } else {
                    Some(TuiAction::InstallHub {
                        entry_id: entry.id,
                        name: None,
                        profile: Some("default".to_string()),
                        npx: false,
                        env_values: BTreeMap::new(),
                        secret_env_values: BTreeMap::new(),
                        header_values: BTreeMap::new(),
                        secret_header_values: BTreeMap::new(),
                    })
                }
            }
            _ => None,
        }
    }

    fn handle_servers_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        let names = self.server_names();
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.selected_server = next_index(self.selected_server, names.len());
                None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.selected_server = prev_index(self.selected_server, names.len());
                None
            }
            KeyCode::Char(' ') => {
                let name = names.get(self.selected_server)?.clone();
                let current_enabled = self
                    .config
                    .servers
                    .get(&name)
                    .map(|s| s.enabled)
                    .or_else(|| self.server_status(&name).map(|s| s.enabled))
                    .unwrap_or(true);
                Some(TuiAction::ToggleServer {
                    name,
                    enabled: !current_enabled,
                })
            }
            KeyCode::Char('r') => {
                let name = names.get(self.selected_server)?.clone();
                Some(TuiAction::RestartServer { name })
            }
            KeyCode::Char('a') => {
                self.modal = Some(ActiveModal::Form(build_add_server_form()));
                None
            }
            KeyCode::Char('e') => {
                let name = names.get(self.selected_server)?.clone();
                let srv = self.config.servers.get(&name)?;
                self.modal = Some(ActiveModal::Form(build_edit_server_form(&name, srv)));
                None
            }
            KeyCode::Char('d') => {
                let name = names.get(self.selected_server)?.clone();
                self.modal = Some(ActiveModal::Confirm(ConfirmModal::simple(
                    "Remove Server",
                    format!("Remove server '{name}' (and any local npm package directory)?"),
                    ConfirmKind::RemoveServer { name },
                )));
                None
            }
            KeyCode::Char('i') => {
                self.modal = Some(ActiveModal::Form(build_import_servers_form()));
                None
            }
            KeyCode::Char('m') => {
                let name = names.get(self.selected_server)?.clone();
                Some(TuiAction::NpmMigrate { name: Some(name) })
            }
            KeyCode::Char('M') => Some(TuiAction::NpmMigrate { name: None }),
            KeyCode::Char('u') => {
                let name = names.get(self.selected_server)?.clone();
                Some(TuiAction::NpmUpdate { name: Some(name) })
            }
            KeyCode::Char('U') => Some(TuiAction::NpmUpdate { name: None }),
            _ => None,
        }
    }

    fn handle_clients_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        match key.code {
            KeyCode::Char('h' | 'l' | 'f') | KeyCode::Left | KeyCode::Right => {
                self.clients_focus.toggle();
                None
            }
            KeyCode::Char('j') | KeyCode::Down => {
                match self.clients_focus {
                    ClientsFocus::Local => {
                        self.selected_local_client =
                            next_index(self.selected_local_client, self.local_clients.len());
                    }
                    ClientsFocus::Cloud => {
                        self.selected_cloud_client =
                            next_index(self.selected_cloud_client, self.cloud_clients.len());
                    }
                }
                None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                match self.clients_focus {
                    ClientsFocus::Local => {
                        self.selected_local_client =
                            prev_index(self.selected_local_client, self.local_clients.len());
                    }
                    ClientsFocus::Cloud => {
                        self.selected_cloud_client =
                            prev_index(self.selected_cloud_client, self.cloud_clients.len());
                    }
                }
                None
            }
            KeyCode::Char('c') => {
                let client = self.local_clients.get(self.selected_local_client)?;
                let default_profile = client
                    .profile
                    .clone()
                    .unwrap_or_else(|| "default".to_string());
                self.modal = Some(ActiveModal::Form(build_connect_client_form(
                    &client.id,
                    &default_profile,
                )));
                None
            }
            KeyCode::Char('d') if self.clients_focus == ClientsFocus::Local => {
                let client = self.local_clients.get(self.selected_local_client)?;
                self.modal = Some(ActiveModal::Confirm(ConfirmModal::simple(
                    "Disconnect Client",
                    format!(
                        "Disconnect '{}' ({}) and revoke loopback tokens?",
                        client.display_name, client.id
                    ),
                    ConfirmKind::DisconnectClient {
                        client_id: client.id.clone(),
                    },
                )));
                None
            }
            KeyCode::Char('p') => {
                let profile = self.default_pairing_profile();
                self.modal = Some(ActiveModal::Form(build_pair_cloud_form(&profile)));
                None
            }
            KeyCode::Char('x') => {
                let c = self.cloud_clients.get(self.selected_cloud_client)?;
                self.modal = Some(ActiveModal::Confirm(ConfirmModal::simple(
                    "Revoke Cloud Client",
                    format!("Revoke OAuth client '{}' ({})?", c.client_name, c.client_id),
                    ConfirmKind::RevokeCloudClient {
                        client_id: c.client_id.clone(),
                    },
                )));
                None
            }
            _ => None,
        }
    }

    fn handle_secrets_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.selected_secret = next_index(self.selected_secret, self.secrets.len());
                None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.selected_secret = prev_index(self.selected_secret, self.secrets.len());
                None
            }
            KeyCode::Char('a') => {
                self.modal = Some(ActiveModal::Form(build_add_secret_form()));
                None
            }
            KeyCode::Char('e') => {
                let row = self.secrets.get(self.selected_secret)?;
                self.modal = Some(ActiveModal::Form(build_edit_secret_form(row)));
                None
            }
            KeyCode::Char('d') => {
                let row = self.secrets.get(self.selected_secret)?;
                self.modal = Some(ActiveModal::Confirm(ConfirmModal::simple(
                    "Delete Secret",
                    format!(
                        "Delete {} secret '{}' from the vault?",
                        row.namespace.label(),
                        row.key
                    ),
                    ConfirmKind::DeleteSecret {
                        namespace: row.namespace.as_namespace().to_string(),
                        key: row.key.clone(),
                    },
                )));
                None
            }
            KeyCode::Char('l') => Some(TuiAction::LockVault),
            KeyCode::Char('u') => {
                self.modal = Some(ActiveModal::Unlock(UnlockModal::new()));
                None
            }
            _ => None,
        }
    }

    fn handle_profiles_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        let profile_names: Vec<String> = self.config.profiles.keys().cloned().collect();
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.selected_profile = next_index(self.selected_profile, profile_names.len());
                None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.selected_profile = prev_index(self.selected_profile, profile_names.len());
                None
            }
            KeyCode::Char('a') => {
                self.modal = Some(ActiveModal::Form(build_create_profile_form()));
                None
            }
            KeyCode::Char('d') => {
                let name = profile_names.get(self.selected_profile)?.clone();
                self.modal = Some(ActiveModal::Confirm(ConfirmModal::simple(
                    "Remove Profile",
                    format!("Delete profile '{name}'?"),
                    ConfirmKind::RemoveProfile { name },
                )));
                None
            }
            KeyCode::Char('x') => {
                let name = profile_names.get(self.selected_profile)?.clone();
                let current = self
                    .config
                    .profiles
                    .get(&name)
                    .is_some_and(|p| p.expose_user_secrets);
                Some(TuiAction::SetProfileExposeSecrets {
                    name,
                    expose: !current,
                })
            }
            KeyCode::Char('s') => {
                let profile_name = profile_names.get(self.selected_profile)?.clone();
                let profile = self.config.profiles.get(&profile_name)?;
                let options: Vec<SelectOption> = self
                    .config
                    .servers
                    .keys()
                    .map(|srv| SelectOption {
                        value: srv.clone(),
                        label: srv.clone(),
                        checked: profile.servers.contains(srv),
                    })
                    .collect();
                if options.is_empty() {
                    self.set_toast("No servers configured yet.", false);
                    return None;
                }
                self.modal = Some(ActiveModal::Select(SelectModal::new(
                    format!("Servers in '{profile_name}' (Enter/Space to toggle)"),
                    SelectKind::ToggleProfileServer { profile_name },
                    options,
                )));
                None
            }
            KeyCode::Char('A') => {
                let profile_name = profile_names.get(self.selected_profile)?.clone();
                let profile = self.config.profiles.get(&profile_name)?;
                let options: Vec<SelectOption> = self
                    .config
                    .assets
                    .keys()
                    .map(|aid| SelectOption {
                        value: aid.clone(),
                        label: aid.clone(),
                        checked: profile.assets.contains(aid),
                    })
                    .collect();
                if options.is_empty() {
                    self.set_toast("No assets configured yet.", false);
                    return None;
                }
                self.modal = Some(ActiveModal::Select(SelectModal::new(
                    format!("Assets in '{profile_name}' (Enter/Space to toggle)"),
                    SelectKind::ToggleProfileAsset { profile_name },
                    options,
                )));
                None
            }
            KeyCode::Char('t') => {
                let profile_name = profile_names.get(self.selected_profile)?.clone();
                let server_hint = self
                    .config
                    .profiles
                    .get(&profile_name)
                    .and_then(|p| p.servers.first())
                    .cloned()
                    .unwrap_or_default();
                self.modal = Some(ActiveModal::Form(build_tool_rule_form(
                    &profile_name,
                    &server_hint,
                )));
                None
            }
            _ => None,
        }
    }

    fn handle_assets_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.selected_asset = next_index(self.selected_asset, self.assets.len());
                None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.selected_asset = prev_index(self.selected_asset, self.assets.len());
                None
            }
            KeyCode::Char('a') => {
                self.modal = Some(ActiveModal::Form(build_add_asset_form()));
                None
            }
            KeyCode::Char('v') => {
                let asset = self.assets.get(self.selected_asset)?;
                self.modal = Some(ActiveModal::AssetInspect(AssetInspectModal::new(
                    asset.id.clone(),
                    asset.sensitive,
                )));
                Some(TuiAction::InspectAsset {
                    id: asset.id.clone(),
                    cat_file: None,
                    reveal_sensitive: false,
                })
            }
            KeyCode::Char('s') => {
                self.assets
                    .get(self.selected_asset)
                    .map(|a| TuiAction::SyncAssets {
                        id: Some(a.id.clone()),
                        kind: None,
                        clients: Vec::new(),
                        project: None,
                        all_projects: true,
                        dry_run: false,
                        force: false,
                        prune: false,
                    })
            }
            KeyCode::Char('S') => Some(TuiAction::SyncAssets {
                id: None,
                kind: None,
                clients: Vec::new(),
                project: None,
                all_projects: true,
                dry_run: false,
                force: false,
                prune: false,
            }),
            KeyCode::Char('o') => {
                let default_id = self
                    .assets
                    .get(self.selected_asset)
                    .map(|a| a.id.as_str())
                    .unwrap_or("");
                self.modal = Some(ActiveModal::Form(build_sync_assets_form(default_id)));
                None
            }
            KeyCode::Char('p') => {
                let asset = self.assets.get(self.selected_asset)?;
                let asset_id = asset.id.clone();
                let modified_sources: Vec<String> = self
                    .asset_statuses
                    .iter()
                    .filter(|s| {
                        s.asset_id == asset_id
                            && matches!(s.drift, DriftStatus::LocalModified | DriftStatus::Conflict)
                    })
                    .map(|s| s.client_id.clone())
                    .collect();
                match modified_sources.as_slice() {
                    [] => {
                        self.set_toast(
                            format!("No locally modified client for '{asset_id}'"),
                            false,
                        );
                        None
                    }
                    [single] => Some(TuiAction::PullAsset {
                        id: asset_id,
                        from: single.clone(),
                    }),
                    _ => {
                        let options = modified_sources
                            .into_iter()
                            .map(|src| SelectOption {
                                value: src.clone(),
                                label: src,
                                checked: false,
                            })
                            .collect();
                        self.modal = Some(ActiveModal::Select(SelectModal::new(
                            format!("Pull '{asset_id}' From Client"),
                            SelectKind::PullAssetSource { asset_id },
                            options,
                        )));
                        None
                    }
                }
            }
            KeyCode::Char('i') => {
                self.modal = Some(ActiveModal::Form(build_import_assets_form()));
                None
            }
            KeyCode::Char('e') => {
                self.assets
                    .get(self.selected_asset)
                    .map(|a| TuiAction::ToggleAsset {
                        id: a.id.clone(),
                        enabled: !a.enabled,
                    })
            }
            KeyCode::Char('u') => {
                let asset = self.assets.get(self.selected_asset)?;
                self.modal = Some(ActiveModal::Confirm(ConfirmModal::simple(
                    "Uninstall Asset",
                    format!(
                        "Remove deployed copies of '{}' from clients (keeps encrypted asset)?",
                        asset.id
                    ),
                    ConfirmKind::UninstallAsset {
                        asset_id: asset.id.clone(),
                    },
                )));
                None
            }
            KeyCode::Char('d') => {
                let asset = self.assets.get(self.selected_asset)?;
                self.modal = Some(ActiveModal::Confirm(
                    ConfirmModal::simple(
                        "Remove Asset",
                        format!(
                            "Permanently delete encrypted asset '{}' from Vaulty?",
                            asset.id
                        ),
                        ConfirmKind::RemoveAsset {
                            asset_id: asset.id.clone(),
                        },
                    )
                    .with_option("Also uninstall deployed copies from clients", false),
                ));
                None
            }
            KeyCode::Char('r') => Some(TuiAction::RefreshAssets),
            _ => None,
        }
    }

    fn handle_logs_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        let max_scroll = self.filtered_logs().len().saturating_sub(1);
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.log_follow = false;
                self.log_scroll = self.log_scroll.saturating_add(1).min(max_scroll);
                None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.log_follow = false;
                self.log_scroll = self.log_scroll.saturating_sub(1);
                None
            }
            KeyCode::PageDown => {
                self.log_follow = false;
                self.log_scroll = self.log_scroll.saturating_add(10).min(max_scroll);
                None
            }
            KeyCode::PageUp => {
                self.log_follow = false;
                self.log_scroll = self.log_scroll.saturating_sub(10);
                None
            }
            KeyCode::Char('g') | KeyCode::Home => {
                self.log_follow = false;
                self.log_scroll = 0;
                None
            }
            KeyCode::Char('G') | KeyCode::End => {
                self.log_follow = true;
                self.log_scroll = max_scroll;
                None
            }
            KeyCode::Char('f') => {
                self.log_follow = !self.log_follow;
                if self.log_follow {
                    self.log_scroll = max_scroll;
                }
                self.set_toast(
                    format!("Log follow: {}", if self.log_follow { "on" } else { "off" }),
                    false,
                );
                None
            }
            KeyCode::Char('l') => {
                self.log_filter = self.log_filter.next();
                self.log_scroll = self.filtered_logs().len().saturating_sub(1);
                self.set_toast(format!("Log filter: {}", self.log_filter.label()), false);
                None
            }
            KeyCode::Char('r') => Some(TuiAction::RefreshLogs),
            _ => None,
        }
    }

    fn handle_system_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        match key.code {
            KeyCode::Char('s') => Some(TuiAction::StartDaemon),
            KeyCode::Char('x') => {
                self.modal = Some(ActiveModal::Confirm(ConfirmModal::simple(
                    "Stop Daemon",
                    "Shut down the running Vaulty daemon?",
                    ConfirmKind::StopDaemon,
                )));
                None
            }
            KeyCode::Char('c') => Some(TuiAction::ReloadConfig),
            KeyCode::Char('d') => {
                self.doctor_running = true;
                Some(TuiAction::RunDoctor)
            }
            KeyCode::Char('l') => Some(TuiAction::LockVault),
            KeyCode::Char('u') => {
                self.modal = Some(ActiveModal::Unlock(UnlockModal::new()));
                None
            }
            _ => None,
        }
    }

    fn clamp_selections(&mut self) {
        let server_count = self.server_names().len();
        self.selected_server = clamp_index(self.selected_server, server_count);
        self.selected_local_client =
            clamp_index(self.selected_local_client, self.local_clients.len());
        self.selected_cloud_client =
            clamp_index(self.selected_cloud_client, self.cloud_clients.len());
        self.selected_secret = clamp_index(self.selected_secret, self.secrets.len());
        self.selected_profile = clamp_index(self.selected_profile, self.config.profiles.len());
        let filtered_len = self.filtered_logs().len();
        self.log_scroll = clamp_index(self.log_scroll, filtered_len);
        self.selected_asset = clamp_index(self.selected_asset, self.assets.len());
        let hub_len = self.filtered_hub_entries().len();
        self.selected_hub = clamp_index(self.selected_hub, hub_len);
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.clear_sensitive();
    }
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("active_tab", &self.active_tab)
            .field("should_quit", &self.should_quit)
            .field("connected", &self.connected)
            .field("servers_count", &self.servers.len())
            .field("local_clients_count", &self.local_clients.len())
            .field("cloud_clients_count", &self.cloud_clients.len())
            .field("clients_focus", &self.clients_focus)
            .field("secrets_count", &self.secrets.len())
            .field("vault_unlocked", &self.vault_unlocked)
            .field("profiles_count", &self.config.profiles.len())
            .field("logs_count", &self.logs.len())
            .field("log_follow", &self.log_follow)
            .field("log_filter", &self.log_filter)
            .field("doctor_running", &self.doctor_running)
            .field("pending_approvals", &self.pending_approvals)
            .field("modal", &self.modal)
            .field("toast", &self.toast)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Form builders
// ---------------------------------------------------------------------------

fn build_add_server_form() -> FormModal {
    FormModal::new(
        "Add MCP Server",
        FormKind::AddServer,
        vec![
            FormField::text("name", "Name", "", true, "e.g. github"),
            FormField::select(
                "transport",
                "Transport",
                vec!["stdio".into(), "http".into(), "sse".into()],
                0,
                "Space/arrows",
            ),
            FormField::text(
                "target",
                "Command / URL",
                "",
                true,
                "e.g. npx or https://...",
            ),
            FormField::text(
                "args",
                "Args",
                "",
                false,
                "space-separated, e.g. -y @scope/pkg",
            ),
            FormField::csv("env", "Env (KEY=VAL)", "", false, "comma-separated"),
            FormField::csv("headers", "Headers (KEY=VAL)", "", false, "comma-separated"),
            FormField::select(
                "lifecycle",
                "Lifecycle",
                vec!["shared".into(), "per-session".into()],
                0,
                "",
            ),
            FormField::text(
                "idle_timeout",
                "Idle timeout (s)",
                "300",
                false,
                "0 disables",
            ),
            FormField::text("profile", "Profile", "default", false, "optional"),
            FormField::toggle("enabled", "Enabled", true, ""),
            FormField::toggle(
                "npx",
                "Keep npx (no local install)",
                false,
                "opt-out of local npm",
            ),
        ],
    )
}

fn build_edit_server_form(name: &str, srv: &vaulty_core::config::ServerConfig) -> FormModal {
    let transport_idx = match srv.transport {
        TransportKind::Stdio => 0,
        TransportKind::Http => 1,
        TransportKind::Sse => 2,
    };
    let (target, args_str) = match srv.transport {
        TransportKind::Stdio => {
            if let Some(ref npm) = srv.managed_npm {
                (format!("npx ({})", npm.package), npm.server_args.join(" "))
            } else {
                (srv.command.clone().unwrap_or_default(), srv.args.join(" "))
            }
        }
        TransportKind::Http | TransportKind::Sse => {
            (srv.url.clone().unwrap_or_default(), String::new())
        }
    };
    let env_csv = srv
        .env
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let headers_csv = srv
        .headers
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let lifecycle_idx = match srv.lifecycle {
        LifecycleMode::Shared => 0,
        LifecycleMode::PerSession => 1,
    };
    let default_npx = srv.managed_npm.is_none()
        && srv.transport == TransportKind::Stdio
        && srv.command.as_deref().is_some_and(is_npx_command);

    FormModal::new(
        format!("Edit Server: {name}"),
        FormKind::EditServer {
            server_name: name.to_string(),
        },
        vec![
            FormField::select(
                "transport",
                "Transport",
                vec!["stdio".into(), "http".into(), "sse".into()],
                transport_idx,
                "",
            ),
            FormField::text(
                "target",
                "Command / URL",
                target,
                true,
                "leave npx (...) to keep",
            ),
            FormField::text("args", "Args", args_str, false, "space-separated"),
            FormField::csv("env", "Env (KEY=VAL)", env_csv, false, "comma-separated"),
            FormField::csv(
                "headers",
                "Headers (KEY=VAL)",
                headers_csv,
                false,
                "comma-separated",
            ),
            FormField::select(
                "lifecycle",
                "Lifecycle",
                vec!["shared".into(), "per-session".into()],
                lifecycle_idx,
                "",
            ),
            FormField::text(
                "idle_timeout",
                "Idle timeout (s)",
                srv.idle_timeout_secs.to_string(),
                false,
                "",
            ),
            FormField::toggle(
                "npx",
                "Keep npx (no local install)",
                default_npx,
                "toggle on to revert local npm to npx",
            ),
        ],
    )
}

fn build_import_servers_form() -> FormModal {
    FormModal::new(
        "Import Servers from Local Clients",
        FormKind::ImportServers,
        vec![
            FormField::csv(
                "clients",
                "Client IDs",
                "",
                false,
                "empty = all detected clients",
            ),
            FormField::toggle("dry_run", "Dry run", false, "preview without saving"),
            FormField::toggle(
                "npx",
                "Keep npx (no local install)",
                false,
                "skip local npm install",
            ),
        ],
    )
}

fn build_connect_client_form(client_id: &str, default_profile: &str) -> FormModal {
    FormModal::new(
        format!("Connect Client: {client_id}"),
        FormKind::ConnectClient {
            client_id: client_id.to_string(),
        },
        vec![
            FormField::text(
                "profile",
                "Profile",
                default_profile,
                false,
                "or set Server below",
            ),
            FormField::text("server", "Single server", "", false, "optional override"),
            FormField::select(
                "mode",
                "Transport mode",
                vec!["auto".into(), "bridge".into(), "http".into()],
                0,
                "",
            ),
            FormField::select(
                "exposure",
                "Exposure",
                vec!["hub".into(), "per-server".into()],
                0,
                "",
            ),
            FormField::text("config_path", "Config path", "", false, "optional override"),
            FormField::toggle("dry_run", "Dry run", false, ""),
        ],
    )
}

fn build_pair_cloud_form(default_profile: &str) -> FormModal {
    FormModal::new(
        "Start Cloud Pairing PIN",
        FormKind::PairCloud,
        vec![
            FormField::text("profile", "Profile", default_profile, true, ""),
            FormField::text(
                "ttl",
                "TTL (seconds)",
                DEFAULT_PAIRING_TTL_SECS.to_string(),
                true,
                "",
            ),
        ],
    )
}

fn build_add_secret_form() -> FormModal {
    FormModal::new(
        "Add Secret",
        FormKind::AddSecret,
        vec![
            FormField::text("key", "Key", "", true, "no '{', '}', ':', whitespace"),
            FormField::select("kind", "Kind", vec!["user".into(), "infra".into()], 0, ""),
            FormField::secret("value", "Value", true, "masked & zeroized"),
            FormField::text("label", "Description", "", false, "user secrets"),
            FormField::csv("tags", "Tags", "", false, "comma-separated"),
            FormField::csv(
                "allowed_tools",
                "Allowed tools",
                "",
                false,
                "e.g. playwright:fill",
            ),
            FormField::select(
                "approval",
                "Approval mode",
                vec!["always".into(), "session".into(), "auto".into()],
                0,
                "",
            ),
            FormField::toggle("block_images", "Block images", true, "recommended"),
        ],
    )
}

fn build_edit_secret_form(row: &SecretRow) -> FormModal {
    let approval_idx = match row.approval {
        ApprovalMode::Always => 0,
        ApprovalMode::Session => 1,
        ApprovalMode::Auto => 2,
    };
    let desc = if row.label == "-" || row.label == "Infra secret" {
        String::new()
    } else {
        row.label.clone()
    };
    FormModal::new(
        format!("Edit {} Secret: {}", row.namespace.label(), row.key),
        FormKind::EditSecret {
            namespace: row.namespace.as_namespace().to_string(),
            key: row.key.clone(),
        },
        vec![
            FormField::secret("value", "New value", false, "leave empty to keep existing"),
            FormField::text("label", "Description", desc, false, "user secrets"),
            FormField::csv(
                "tags",
                "Tags",
                row.tags.join(", "),
                false,
                "comma-separated",
            ),
            FormField::csv(
                "allowed_tools",
                "Allowed tools",
                row.allowed_tools.join(", "),
                false,
                "server:tool globs",
            ),
            FormField::select(
                "approval",
                "Approval mode",
                vec!["always".into(), "session".into(), "auto".into()],
                approval_idx,
                "",
            ),
            FormField::toggle("block_images", "Block images", row.block_images, ""),
        ],
    )
}

fn build_create_profile_form() -> FormModal {
    FormModal::new(
        "Create Profile",
        FormKind::CreateProfile,
        vec![
            FormField::text("name", "Name", "", true, ""),
            FormField::toggle("expose", "Expose user secrets", true, ""),
            FormField::csv("servers", "Servers", "", false, "comma-separated"),
        ],
    )
}

fn build_tool_rule_form(profile_name: &str, default_server: &str) -> FormModal {
    FormModal::new(
        format!("Set Tool Rule in '{profile_name}'"),
        FormKind::SetToolRule {
            profile_name: profile_name.to_string(),
        },
        vec![
            FormField::text("server", "Server", default_server, true, ""),
            FormField::csv("allow", "Allow globs", "", false, "empty = allow all"),
            FormField::csv("deny", "Deny globs", "", false, "e.g. delete_*, push_*"),
        ],
    )
}

fn build_add_asset_form() -> FormModal {
    FormModal::new(
        "Add Encrypted Asset",
        FormKind::AddAsset,
        vec![
            FormField::text("id", "ID", "", true, "[a-zA-Z0-9._-]"),
            FormField::text("path", "Source path", "", true, "file or directory"),
            FormField::select(
                "kind",
                "Kind",
                vec![
                    "auto".into(),
                    "skill".into(),
                    "rule".into(),
                    "command".into(),
                    "agent".into(),
                    "file".into(),
                ],
                0,
                "",
            ),
            FormField::select(
                "scope",
                "Scope",
                vec!["global".into(), "project".into()],
                0,
                "",
            ),
            FormField::csv("clients", "Clients", "", false, "empty = all"),
            FormField::csv("targets", "Targets", "", false, "required for kind=file"),
            FormField::csv("projects", "Projects", "", false, "for scope=project"),
            FormField::text("description", "Description", "", false, ""),
            FormField::csv("tags", "Tags", "", false, ""),
            FormField::toggle("sensitive", "Sensitive (0600)", false, ""),
            FormField::toggle("allow_secrets", "Allow secrets", false, ""),
            FormField::toggle("overwrite", "Overwrite", false, ""),
        ],
    )
}

fn build_sync_assets_form(default_id: &str) -> FormModal {
    FormModal::new(
        "Sync Assets (Options)",
        FormKind::SyncAssets,
        vec![
            FormField::text("id", "Asset ID", default_id, false, "empty = all enabled"),
            FormField::select(
                "kind",
                "Kind filter",
                vec![
                    "all".into(),
                    "skill".into(),
                    "rule".into(),
                    "command".into(),
                    "agent".into(),
                    "file".into(),
                ],
                0,
                "",
            ),
            FormField::csv("clients", "Clients", "", false, "empty = all"),
            FormField::text("project", "Project dir", "", false, "optional"),
            FormField::toggle("all_projects", "All projects", true, ""),
            FormField::toggle("dry_run", "Dry run", false, ""),
            FormField::toggle("force", "Force overwrite", false, ""),
            FormField::toggle("prune", "Prune unmanaged", false, ""),
        ],
    )
}

fn build_import_assets_form() -> FormModal {
    FormModal::new(
        "Import Assets from Clients",
        FormKind::ImportAssets,
        vec![
            FormField::csv("clients", "Clients", "", false, "empty = detected"),
            FormField::csv("kinds", "Kinds", "", false, "skill,rule,command,agent"),
            FormField::text("project", "Project dir", "", false, "optional"),
            FormField::text("prefer", "Prefer client", "", false, "on conflicts"),
            FormField::toggle("dry_run", "Dry run", false, ""),
            FormField::toggle("allow_secrets", "Allow secrets", false, ""),
        ],
    )
}

fn build_install_hub_form(entry: &HubEntry) -> FormModal {
    let mut fields = vec![
        FormField::text(
            "name",
            "Server alias",
            entry.id.clone(),
            true,
            "name in config.toml",
        ),
        FormField::text("profile", "Profile", "default", true, ""),
        FormField::toggle(
            "npx",
            "Keep npx (no local install)",
            false,
            "npm MCPs install locally by default",
        ),
    ];

    for v in &entry.env_vars {
        let field_id = format!("env:{}", v.name);
        if v.is_secret {
            fields.push(FormField::secret(
                field_id,
                v.name.clone(),
                v.required,
                v.description.clone(),
            ));
        } else {
            fields.push(FormField::text(
                field_id,
                v.name.clone(),
                v.default_value.clone().unwrap_or_default(),
                v.required,
                v.description.clone(),
            ));
        }
    }
    for h in &entry.headers {
        let field_id = format!("hdr:{}", h.name);
        if h.is_secret {
            fields.push(FormField::secret(
                field_id,
                h.name.clone(),
                h.required,
                h.description.clone(),
            ));
        } else {
            fields.push(FormField::text(
                field_id,
                h.name.clone(),
                "",
                h.required,
                h.description.clone(),
            ));
        }
    }

    FormModal::new(
        format!("Install from Hub: {}", entry.name),
        FormKind::InstallHub {
            entry_id: entry.id.clone(),
        },
        fields,
    )
}

fn build_action_from_form(
    kind: FormKind,
    mut values: BTreeMap<String, FormValue>,
    hub_entry: Option<&HubEntry>,
) -> Result<TuiAction, String> {
    let text = |map: &BTreeMap<String, FormValue>, k: &str| {
        map.get(k)
            .and_then(FormValue::as_text)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let bool_val =
        |map: &BTreeMap<String, FormValue>, k: &str| map.get(k).is_some_and(FormValue::as_bool);
    let list_val = |map: &BTreeMap<String, FormValue>, k: &str| match map.get(k) {
        Some(FormValue::List(v)) => v.clone(),
        _ => Vec::new(),
    };

    match kind {
        FormKind::AddServer => {
            let name = text(&values, "name");
            let transport_str = text(&values, "transport");
            let target = text(&values, "target");
            let args = parse_arg_list(&text(&values, "args"));
            let env = list_val(&values, "env");
            let header = list_val(&values, "headers");
            let lifecycle = if text(&values, "lifecycle") == "per-session" {
                LifecycleArg::PerSession
            } else {
                LifecycleArg::Shared
            };
            let idle_timeout: u64 = text(&values, "idle_timeout")
                .parse()
                .map_err(|_| "Idle timeout must be a non-negative integer".to_string())?;
            let profile = {
                let p = text(&values, "profile");
                (!p.is_empty()).then_some(p)
            };
            let (transport, command, url) = match transport_str.as_str() {
                "http" => (TransportArg::Http, None, Some(target)),
                "sse" => (TransportArg::Sse, None, Some(target)),
                _ => (TransportArg::Stdio, Some(target), None),
            };
            Ok(TuiAction::AddServer(AddServerArgs {
                name,
                command,
                url,
                args,
                env,
                transport: Some(transport),
                mode: lifecycle,
                header,
                cwd: None,
                idle_timeout,
                profile,
                disabled: !bool_val(&values, "enabled"),
                npx: bool_val(&values, "npx"),
            }))
        }
        FormKind::EditServer { server_name } => {
            let transport_str = text(&values, "transport");
            let target = text(&values, "target");
            let args = parse_arg_list(&text(&values, "args"));
            let env = list_val(&values, "env");
            let header = list_val(&values, "headers");
            let lifecycle = if text(&values, "lifecycle") == "per-session" {
                LifecycleArg::PerSession
            } else {
                LifecycleArg::Shared
            };
            let idle_timeout: u64 = text(&values, "idle_timeout")
                .parse()
                .map_err(|_| "Idle timeout must be a non-negative integer".to_string())?;
            let keep_managed_placeholder = target.starts_with("npx (") && target.ends_with(')');
            let (transport, command, url) = match transport_str.as_str() {
                "http" => (TransportArg::Http, None, Some(target)),
                "sse" => (TransportArg::Sse, None, Some(target)),
                _ => (
                    TransportArg::Stdio,
                    (!keep_managed_placeholder && !target.is_empty()).then_some(target),
                    None,
                ),
            };
            Ok(TuiAction::EditServer(EditServerArgs {
                name: server_name,
                command,
                url,
                args,
                env,
                transport: Some(transport),
                mode: Some(lifecycle),
                header,
                cwd: None,
                idle_timeout: Some(idle_timeout),
                npx: bool_val(&values, "npx"),
            }))
        }
        FormKind::ImportServers => Ok(TuiAction::ImportServers {
            clients: list_val(&values, "clients"),
            dry_run: bool_val(&values, "dry_run"),
            npx: bool_val(&values, "npx"),
        }),
        FormKind::ConnectClient { client_id } => {
            let profile = {
                let p = text(&values, "profile");
                (!p.is_empty()).then_some(p)
            };
            let server = {
                let s = text(&values, "server");
                (!s.is_empty()).then_some(s)
            };
            let mode = match text(&values, "mode").as_str() {
                "bridge" => Some(ConnectMode::Bridge),
                "http" => Some(ConnectMode::Http),
                _ => None,
            };
            let exposure = if text(&values, "exposure") == "per-server" {
                ExposureArg::PerServer
            } else {
                ExposureArg::Hub
            };
            let config_path = {
                let cp = text(&values, "config_path");
                (!cp.is_empty()).then(|| PathBuf::from(cp))
            };
            Ok(TuiAction::ConnectClient(ConnectArgs {
                client: client_id,
                profile: if server.is_some() { None } else { profile },
                server,
                mode,
                exposure,
                config_path,
                dry_run: bool_val(&values, "dry_run"),
            }))
        }
        FormKind::PairCloud => {
            let profile = text(&values, "profile");
            let ttl_secs: u64 = text(&values, "ttl")
                .parse()
                .ok()
                .filter(|v: &u64| *v > 0)
                .ok_or_else(|| "TTL must be a positive integer".to_string())?;
            Ok(TuiAction::StartPairing { profile, ttl_secs })
        }
        FormKind::AddSecret => {
            let key = text(&values, "key");
            if !is_valid_secret_key(&key) {
                return Err("Invalid key (no '{', '}', ':', or whitespace allowed)".to_string());
            }
            let namespace = text(&values, "kind");
            let approval = parse_approval_mode(&text(&values, "approval"));
            let policy = (namespace == "user").then(|| UserSecretPolicy {
                description: text(&values, "label"),
                tags: list_val(&values, "tags"),
                allowed_tools: list_val(&values, "allowed_tools"),
                approval,
                block_images: bool_val(&values, "block_images"),
            });
            let value = match values.remove("value") {
                Some(FormValue::Secret(s)) if !s.is_empty() => s,
                _ => return Err("Secret value is required".to_string()),
            };
            Ok(TuiAction::SetSecret {
                namespace,
                key,
                value: Some(value),
                policy,
            })
        }
        FormKind::EditSecret { namespace, key } => {
            let approval = parse_approval_mode(&text(&values, "approval"));
            let policy = (namespace == "user").then(|| UserSecretPolicy {
                description: text(&values, "label"),
                tags: list_val(&values, "tags"),
                allowed_tools: list_val(&values, "allowed_tools"),
                approval,
                block_images: bool_val(&values, "block_images"),
            });
            let value = match values.remove("value") {
                Some(FormValue::Secret(s)) if !s.is_empty() => Some(s),
                _ => None,
            };
            Ok(TuiAction::SetSecret {
                namespace,
                key,
                value,
                policy,
            })
        }
        FormKind::CreateProfile => Ok(TuiAction::CreateProfile {
            name: text(&values, "name"),
            expose_user_secrets: bool_val(&values, "expose"),
            servers: list_val(&values, "servers"),
        }),
        FormKind::SetToolRule { profile_name } => Ok(TuiAction::SetProfileToolRule {
            profile: profile_name,
            server: text(&values, "server"),
            allow: list_val(&values, "allow"),
            deny: list_val(&values, "deny"),
        }),
        FormKind::AddAsset => {
            let kind = parse_optional_asset_kind(&text(&values, "kind"));
            let scope = if text(&values, "scope") == "project" {
                AssetScopeArg::Project.into()
            } else {
                AssetScopeArg::Global.into()
            };
            Ok(TuiAction::AddAsset {
                id: text(&values, "id"),
                source_path: text(&values, "path"),
                kind,
                scope,
                clients: list_val(&values, "clients"),
                targets: list_val(&values, "targets"),
                projects: list_val(&values, "projects"),
                description: text(&values, "description"),
                tags: list_val(&values, "tags"),
                sensitive: bool_val(&values, "sensitive"),
                allow_secrets: bool_val(&values, "allow_secrets"),
                overwrite: bool_val(&values, "overwrite"),
            })
        }
        FormKind::SyncAssets => {
            let id = {
                let raw = text(&values, "id");
                (!raw.is_empty()).then_some(raw)
            };
            let kind = parse_optional_asset_kind(&text(&values, "kind"));
            let project = {
                let p = text(&values, "project");
                (!p.is_empty()).then_some(p)
            };
            Ok(TuiAction::SyncAssets {
                id,
                kind,
                clients: list_val(&values, "clients"),
                project,
                all_projects: bool_val(&values, "all_projects"),
                dry_run: bool_val(&values, "dry_run"),
                force: bool_val(&values, "force"),
                prune: bool_val(&values, "prune"),
            })
        }
        FormKind::ImportAssets => {
            let mut kinds = Vec::new();
            for raw in list_val(&values, "kinds") {
                if let Some(k) = parse_optional_asset_kind(&raw) {
                    kinds.push(k);
                } else {
                    return Err(format!("Unknown asset kind '{raw}'"));
                }
            }
            let project = {
                let p = text(&values, "project");
                (!p.is_empty()).then_some(p)
            };
            let prefer = {
                let p = text(&values, "prefer");
                (!p.is_empty()).then_some(p)
            };
            Ok(TuiAction::ImportAssets {
                clients: list_val(&values, "clients"),
                kinds,
                project,
                prefer,
                dry_run: bool_val(&values, "dry_run"),
                allow_secrets: bool_val(&values, "allow_secrets"),
            })
        }
        FormKind::InstallHub { entry_id } => {
            let name = {
                let n = text(&values, "name");
                (!n.is_empty()).then_some(n)
            };
            let profile = {
                let p = text(&values, "profile");
                (!p.is_empty()).then_some(p)
            };
            let npx = bool_val(&values, "npx");
            let mut env_values = BTreeMap::new();
            let mut secret_env_values = BTreeMap::new();
            let mut header_values = BTreeMap::new();
            let mut secret_header_values = BTreeMap::new();
            if let Some(entry) = hub_entry {
                for v in &entry.env_vars {
                    let key = format!("env:{}", v.name);
                    if let Some(val) = values.remove(key.as_str()) {
                        match val {
                            FormValue::Secret(s) if !s.is_empty() => {
                                secret_env_values.insert(v.name.clone(), s);
                            }
                            FormValue::Text(s) if !s.trim().is_empty() => {
                                env_values.insert(v.name.clone(), s);
                            }
                            _ => {}
                        }
                    }
                }
                for h in &entry.headers {
                    let key = format!("hdr:{}", h.name);
                    if let Some(val) = values.remove(key.as_str()) {
                        match val {
                            FormValue::Secret(s) if !s.is_empty() => {
                                secret_header_values.insert(h.name.clone(), s);
                            }
                            FormValue::Text(s) if !s.trim().is_empty() => {
                                header_values.insert(h.name.clone(), s);
                            }
                            _ => {}
                        }
                    }
                }
            }
            Ok(TuiAction::InstallHub {
                entry_id,
                name,
                profile,
                npx,
                env_values,
                secret_env_values,
                header_values,
                secret_header_values,
            })
        }
    }
}

fn parse_approval_mode(raw: &str) -> ApprovalMode {
    match raw {
        "session" => ApprovalMode::Session,
        "auto" => ApprovalMode::Auto,
        _ => ApprovalMode::Always,
    }
}

fn parse_optional_asset_kind(raw: &str) -> Option<AssetKind> {
    match raw.to_ascii_lowercase().as_str() {
        "skill" => Some(AssetKindArg::Skill.into()),
        "rule" => Some(AssetKindArg::Rule.into()),
        "command" => Some(AssetKindArg::Command.into()),
        "agent" => Some(AssetKindArg::Agent.into()),
        "file" => Some(AssetKindArg::File.into()),
        _ => None,
    }
}

fn sorted_servers(mut servers: Vec<ServerStatusSnapshot>) -> Vec<ServerStatusSnapshot> {
    servers.sort_by(|a, b| a.name.cmp(&b.name));
    servers
}

fn build_secret_rows(resp: &SecretsListResponse) -> Vec<SecretRow> {
    let mut rows = Vec::with_capacity(resp.user_secrets.len() + resp.infra_keys.len());
    for meta in &resp.user_secrets {
        rows.push(SecretRow {
            namespace: SecretKindChoice::User,
            key: meta.key.clone(),
            label: if meta.description.is_empty() {
                "-".to_string()
            } else {
                meta.description.clone()
            },
            tags: meta.tags.clone(),
            allowed_tools: meta.allowed_tools.clone(),
            approval: meta.approval,
            block_images: meta.block_images,
            has_value: meta.has_value,
        });
    }
    let mut infra_keys = resp.infra_keys.clone();
    infra_keys.sort();
    for key in infra_keys {
        rows.push(SecretRow {
            namespace: SecretKindChoice::Infra,
            key,
            label: "Infra secret".to_string(),
            tags: Vec::new(),
            allowed_tools: Vec::new(),
            approval: ApprovalMode::Always,
            block_images: false,
            has_value: true,
        });
    }
    rows
}

/// Returns shortcut descriptions displayed inside the Help modal (`?`).
#[must_use]
pub fn help_lines_for(tab: TuiTab) -> Vec<String> {
    let mut lines = vec![
        "GLOBAL:".to_string(),
        "  1-8 / Tab / Shift+Tab   Switch tabs".to_string(),
        "  ?                       Toggle this help overlay".to_string(),
        "  R                       Refresh all local & daemon state".to_string(),
        "  q / Ctrl+C              Quit Vaulty TUI".to_string(),
        "".to_string(),
        "APPROVAL OVERLAY (always highest priority):".to_string(),
        "  y / s / n               Approve once / session / deny".to_string(),
        "".to_string(),
        format!("CURRENT TAB ({}):", tab.label()),
    ];
    match tab {
        TuiTab::Servers => lines.extend([
            "  j/k                     Select server".into(),
            "  Space                   Enable / disable server".into(),
            "  r                       Restart server (daemon)".into(),
            "  a / e / d               Add / Edit / Remove server (with --npx toggle)".into(),
            "  i                       Import servers from local clients".into(),
            "  m / M                   Migrate npx server / all npx servers locally".into(),
            "  u / U                   Update local npm server / all local npm servers".into(),
        ]),
        TuiTab::Clients => lines.extend([
            "  h/l / f                 Switch focus between Local & Cloud panels".into(),
            "  j/k                     Select client".into(),
            "  c / d                   Connect / Disconnect local client".into(),
            "  p                       Start cloud pairing PIN modal".into(),
            "  x                       Revoke selected cloud OAuth client".into(),
        ]),
        TuiTab::Secrets => lines.extend([
            "  j/k                     Select secret".into(),
            "  a / e / d               Add / Edit policy / Delete secret".into(),
            "  l / u                   Lock / Unlock vault".into(),
        ]),
        TuiTab::Profiles => lines.extend([
            "  j/k                     Select profile".into(),
            "  a / d                   Create / Remove profile".into(),
            "  x                       Toggle expose_user_secrets".into(),
            "  s / A                   Toggle servers / assets membership".into(),
            "  t                       Configure tool allow/deny rules".into(),
        ]),
        TuiTab::Assets => lines.extend([
            "  j/k                     Select asset".into(),
            "  a / v                   Add asset / Inspect files & content".into(),
            "  s / S / o               Sync one / Sync all / Sync with options".into(),
            "  p / i                   Pull local edits / Import from clients".into(),
            "  e / u / d               Toggle enable / Uninstall / Delete asset".into(),
            "  r                       Refresh asset drift status".into(),
        ]),
        TuiTab::Logs => lines.extend([
            "  j/k / PgUp/PgDn / g/G   Scroll logs".into(),
            "  f                       Toggle auto-scroll follow".into(),
            "  l                       Cycle severity filter".into(),
            "  r                       Reload audit logs".into(),
        ]),
        TuiTab::System => lines.extend([
            "  s / x                   Start / Stop daemon".into(),
            "  c                       Reload config".into(),
            "  d                       Run doctor diagnostics".into(),
            "  l / u                   Lock / Unlock vault".into(),
        ]),
        TuiTab::Hub => lines.extend([
            "  j/k                     Select trending MCP server".into(),
            "  Enter / i               1-click install (prompts securely if secrets needed)".into(),
            "  /                       Search Hub catalog live".into(),
            "  c                       Cycle category filter".into(),
            "  t                       Toggle Top Trends (featured) vs All".into(),
            "  r                       Refresh official MCP registry cache".into(),
        ]),
    }
    lines
}

fn next_index(current: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        (current + 1).min(len - 1)
    }
}

fn prev_index(current: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        current.saturating_sub(1)
    }
}

fn clamp_index(current: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        current.min(len - 1)
    }
}
