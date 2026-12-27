use std::collections::VecDeque;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use vaulty_core::config::Config;
use vaulty_core::ipc::{
    ApprovalDecision, ApprovalRequestDto, CloudClientSummary, DaemonEvent, DaemonStatusSnapshot,
    LogEntryDto, PairingSessionDto, ServerStatusSnapshot,
};
use vaulty_core::policy::is_valid_secret_key;
use vaulty_mcp::secret_proxy::{AuditOutcome, AuditRecord};
use zeroize::{Zeroize, Zeroizing};

use crate::daemon::SecretsListResponse;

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

/// Top-level tabs displayed in the interactive TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuiTab {
    #[default]
    Servers,
    Clients,
    Secrets,
    Profiles,
    Logs,
}

impl TuiTab {
    pub const ALL: [Self; 5] = [
        Self::Servers,
        Self::Clients,
        Self::Secrets,
        Self::Profiles,
        Self::Logs,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Servers => "Servers",
            Self::Clients => "Clients",
            Self::Secrets => "Secrets",
            Self::Profiles => "Profiles",
            Self::Logs => "Logs",
        }
    }

    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Servers => 0,
            Self::Clients => 1,
            Self::Secrets => 2,
            Self::Profiles => 3,
            Self::Logs => 4,
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Servers => Self::Clients,
            Self::Clients => Self::Secrets,
            Self::Secrets => Self::Profiles,
            Self::Profiles => Self::Logs,
            Self::Logs => Self::Servers,
        }
    }

    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Servers => Self::Logs,
            Self::Clients => Self::Servers,
            Self::Secrets => Self::Clients,
            Self::Profiles => Self::Secrets,
            Self::Logs => Self::Profiles,
        }
    }
}

/// Secret namespace choice inside the Add Secret modal and Secrets table.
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
        match self {
            Self::User => "user",
            Self::Infra => "infra",
        }
    }

    pub fn toggle(&mut self) {
        *self = match *self {
            Self::User => Self::Infra,
            Self::Infra => Self::User,
        };
    }
}

/// Focused field inside [`AddSecretModal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddSecretField {
    #[default]
    Key,
    Kind,
    Value,
}

impl AddSecretField {
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Key => Self::Kind,
            Self::Kind => Self::Value,
            Self::Value => Self::Key,
        }
    }

    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Key => Self::Value,
            Self::Kind => Self::Key,
            Self::Value => Self::Kind,
        }
    }
}

/// Modal state for adding a secret with a masked, zeroizing value buffer.
pub struct AddSecretModal {
    pub key: String,
    pub kind: SecretKindChoice,
    pub value: Zeroizing<String>,
    pub focus: AddSecretField,
    pub error: Option<String>,
}

impl Default for AddSecretModal {
    fn default() -> Self {
        Self::new()
    }
}

impl AddSecretModal {
    #[must_use]
    pub fn new() -> Self {
        Self {
            key: String::new(),
            kind: SecretKindChoice::User,
            value: Zeroizing::new(String::new()),
            focus: AddSecretField::Key,
            error: None,
        }
    }

    pub fn clear_sensitive(&mut self) {
        self.value.zeroize();
    }

    #[must_use]
    pub fn masked_value(&self) -> String {
        "*".repeat(self.value.chars().count())
    }
}

impl Drop for AddSecretModal {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl fmt::Debug for AddSecretModal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddSecretModal")
            .field("key", &self.key)
            .field("kind", &self.kind)
            .field("value", &"[REDACTED]")
            .field("value_len", &self.value.len())
            .field("focus", &self.focus)
            .field("error", &self.error)
            .finish()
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
    AddSecret(AddSecretModal),
    Unlock(UnlockModal),
    Pairing(PairingModal),
}

impl ActiveModal {
    pub fn clear_sensitive(&mut self) {
        match self {
            Self::AddSecret(m) => m.clear_sensitive(),
            Self::Unlock(m) => m.clear_sensitive(),
            Self::Pairing(m) => m.clear_sensitive(),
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
    pub allowed_tools: Vec<String>,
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
    Servers,
    Clients,
    Secrets,
    Approvals,
    Logs,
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
    ToggleServer {
        name: String,
        enabled: bool,
    },
    RestartServer {
        name: String,
    },
    StartPairing {
        profile: String,
        ttl_secs: u64,
    },
    RevokeCloudClient {
        client_id: String,
    },
    ResolveApproval {
        request_id: String,
        decision: ApprovalDecision,
    },
    SetSecret {
        namespace: String,
        key: String,
        value: Zeroizing<String>,
    },
    DeleteSecret {
        namespace: String,
        key: String,
    },
    LockVault,
    UnlockVault {
        passphrase: Option<Zeroizing<String>>,
    },
}

impl fmt::Debug for TuiAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Quit => f.write_str("Quit"),
            Self::RefreshAll => f.write_str("RefreshAll"),
            Self::ToggleServer { name, enabled } => f
                .debug_struct("ToggleServer")
                .field("name", name)
                .field("enabled", enabled)
                .finish(),
            Self::RestartServer { name } => {
                f.debug_struct("RestartServer").field("name", name).finish()
            }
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
                value: _,
            } => f
                .debug_struct("SetSecret")
                .field("namespace", namespace)
                .field("key", key)
                .field("value", &"[REDACTED]")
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
    pub cloud_clients: Vec<CloudClientSummary>,
    pub selected_cloud_client: usize,
    pub secrets: Vec<SecretRow>,
    pub selected_secret: usize,
    pub vault_unlocked: bool,
    pub config: Config,
    pub selected_profile: usize,
    pub logs: VecDeque<LogRow>,
    pub log_scroll: usize,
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
            cloud_clients: Vec::new(),
            selected_cloud_client: 0,
            secrets: Vec::new(),
            selected_secret: 0,
            vault_unlocked: false,
            config: Config::default(),
            selected_profile: 0,
            logs: VecDeque::new(),
            log_scroll: 0,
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
            "cloud-safe".to_string()
        }
    }

    /// Returns sorted profile names from the loaded config.
    #[must_use]
    pub fn profile_names(&self) -> Vec<&str> {
        self.config.profiles.keys().map(String::as_str).collect()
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
                self.clamp_selections();
                self.daemon_status = Some(status);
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
                // Keep any live log lines received while preserving audit history cleanly.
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
                self.clamp_selections();
            }
            BackendMessage::PairingStarted(dto) => {
                self.modal = Some(ActiveModal::Pairing(PairingModal::from_dto(dto)));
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
            DaemonEvent::Log(log) => {
                self.logs.push_back(LogRow::from_log_dto(log));
                while self.logs.len() > MAX_TUI_LOGS {
                    self.logs.pop_front();
                }
                self.clamp_selections();
            }
        }
    }

    /// Handles a keyboard event and returns an optional async action to dispatch.
    ///
    /// Strictly filters on `KeyEventKind::Press` to avoid double-handling on platforms
    /// (notably Windows) that emit `Repeat` and `Release` events.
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

        // Priority 2: Active modal (Add Secret / Unlock / Pairing PIN).
        if self.modal.is_some() {
            return self.handle_modal_key(key);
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
                self.active_tab = TuiTab::Logs;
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
        let modal = self.modal.as_mut()?;

        match modal {
            ActiveModal::Pairing(_) => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    self.clear_sensitive();
                }
                None
            }
            ActiveModal::Unlock(unlock) => match key.code {
                KeyCode::Esc => {
                    self.clear_sensitive();
                    None
                }
                KeyCode::Enter => {
                    let raw = std::mem::take(&mut unlock.passphrase);
                    let passphrase = if raw.is_empty() { None } else { Some(raw) };
                    self.clear_sensitive();
                    Some(TuiAction::UnlockVault { passphrase })
                }
                KeyCode::Backspace => {
                    unlock.passphrase.pop();
                    unlock.error = None;
                    None
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    unlock.passphrase.push(c);
                    unlock.error = None;
                    None
                }
                _ => None,
            },
            ActiveModal::AddSecret(add) => match key.code {
                KeyCode::Esc => {
                    self.clear_sensitive();
                    None
                }
                KeyCode::Tab | KeyCode::Down => {
                    add.focus = add.focus.next();
                    add.error = None;
                    None
                }
                KeyCode::BackTab | KeyCode::Up => {
                    add.focus = add.focus.prev();
                    add.error = None;
                    None
                }
                KeyCode::Enter => {
                    let key_trimmed = add.key.trim().to_string();
                    if key_trimmed.is_empty() {
                        add.error = Some("Secret key is required".to_string());
                        return None;
                    }
                    if !is_valid_secret_key(&key_trimmed) {
                        add.error = Some(
                            "Invalid key (no '{', '}', ':', or whitespace allowed)".to_string(),
                        );
                        return None;
                    }
                    if add.value.is_empty() {
                        add.error = Some("Secret value is required".to_string());
                        return None;
                    }
                    let namespace = add.kind.as_namespace().to_string();
                    let value = std::mem::take(&mut add.value);
                    self.clear_sensitive();
                    Some(TuiAction::SetSecret {
                        namespace,
                        key: key_trimmed,
                        value,
                    })
                }
                KeyCode::Backspace => {
                    match add.focus {
                        AddSecretField::Key => {
                            add.key.pop();
                        }
                        AddSecretField::Kind => {}
                        AddSecretField::Value => {
                            add.value.pop();
                        }
                    }
                    add.error = None;
                    None
                }
                KeyCode::Left | KeyCode::Right if add.focus == AddSecretField::Kind => {
                    add.kind.toggle();
                    None
                }
                KeyCode::Char(' ') if add.focus == AddSecretField::Kind => {
                    add.kind.toggle();
                    None
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    match add.focus {
                        AddSecretField::Key => {
                            if !c.is_whitespace() {
                                add.key.push(c);
                            }
                        }
                        AddSecretField::Kind => {
                            if matches!(c, 'u' | 'U') {
                                add.kind = SecretKindChoice::User;
                            } else if matches!(c, 'i' | 'I') {
                                add.kind = SecretKindChoice::Infra;
                            } else if matches!(c, 'h' | 'l') {
                                add.kind.toggle();
                            }
                        }
                        AddSecretField::Value => {
                            add.value.push(c);
                        }
                    }
                    add.error = None;
                    None
                }
                _ => None,
            },
        }
    }

    fn handle_tab_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        match self.active_tab {
            TuiTab::Servers => match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    self.selected_server = next_index(self.selected_server, self.servers.len());
                    None
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.selected_server = prev_index(self.selected_server, self.servers.len());
                    None
                }
                KeyCode::Char(' ') => {
                    self.servers
                        .get(self.selected_server)
                        .map(|srv| TuiAction::ToggleServer {
                            name: srv.name.clone(),
                            enabled: !srv.enabled,
                        })
                }
                KeyCode::Char('r') => {
                    self.servers
                        .get(self.selected_server)
                        .map(|srv| TuiAction::RestartServer {
                            name: srv.name.clone(),
                        })
                }
                _ => None,
            },
            TuiTab::Clients => match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    self.selected_cloud_client =
                        next_index(self.selected_cloud_client, self.cloud_clients.len());
                    None
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.selected_cloud_client =
                        prev_index(self.selected_cloud_client, self.cloud_clients.len());
                    None
                }
                KeyCode::Char('p') => Some(TuiAction::StartPairing {
                    profile: self.default_pairing_profile(),
                    ttl_secs: DEFAULT_PAIRING_TTL_SECS,
                }),
                KeyCode::Char('x') => self.cloud_clients.get(self.selected_cloud_client).map(|c| {
                    TuiAction::RevokeCloudClient {
                        client_id: c.client_id.clone(),
                    }
                }),
                _ => None,
            },
            TuiTab::Secrets => match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    self.selected_secret = next_index(self.selected_secret, self.secrets.len());
                    None
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.selected_secret = prev_index(self.selected_secret, self.secrets.len());
                    None
                }
                KeyCode::Char('a') => {
                    self.modal = Some(ActiveModal::AddSecret(AddSecretModal::new()));
                    None
                }
                KeyCode::Char('d') => {
                    self.secrets
                        .get(self.selected_secret)
                        .map(|row| TuiAction::DeleteSecret {
                            namespace: row.namespace.as_namespace().to_string(),
                            key: row.key.clone(),
                        })
                }
                KeyCode::Char('l') => Some(TuiAction::LockVault),
                KeyCode::Char('u') => {
                    self.modal = Some(ActiveModal::Unlock(UnlockModal::new()));
                    None
                }
                _ => None,
            },
            TuiTab::Profiles => match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    self.selected_profile =
                        next_index(self.selected_profile, self.config.profiles.len());
                    None
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.selected_profile =
                        prev_index(self.selected_profile, self.config.profiles.len());
                    None
                }
                _ => None,
            },
            TuiTab::Logs => {
                let max_scroll = self.logs.len().saturating_sub(1);
                match key.code {
                    KeyCode::Char('j') | KeyCode::Down => {
                        self.log_scroll = self.log_scroll.saturating_add(1).min(max_scroll);
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        self.log_scroll = self.log_scroll.saturating_sub(1);
                    }
                    KeyCode::PageDown => {
                        self.log_scroll = self.log_scroll.saturating_add(10).min(max_scroll);
                    }
                    KeyCode::PageUp => {
                        self.log_scroll = self.log_scroll.saturating_sub(10);
                    }
                    KeyCode::Char('g') | KeyCode::Home => {
                        self.log_scroll = 0;
                    }
                    KeyCode::Char('G') | KeyCode::End => {
                        self.log_scroll = max_scroll;
                    }
                    _ => {}
                }
                None
            }
        }
    }

    fn clamp_selections(&mut self) {
        self.selected_server = clamp_index(self.selected_server, self.servers.len());
        self.selected_cloud_client =
            clamp_index(self.selected_cloud_client, self.cloud_clients.len());
        self.selected_secret = clamp_index(self.selected_secret, self.secrets.len());
        self.selected_profile = clamp_index(self.selected_profile, self.config.profiles.len());
        self.log_scroll = clamp_index(self.log_scroll, self.logs.len());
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
            .field("daemon_status", &self.daemon_status)
            .field("servers_count", &self.servers.len())
            .field("selected_server", &self.selected_server)
            .field("local_clients_count", &self.local_clients.len())
            .field("cloud_clients_count", &self.cloud_clients.len())
            .field("selected_cloud_client", &self.selected_cloud_client)
            .field("secrets_count", &self.secrets.len())
            .field("selected_secret", &self.selected_secret)
            .field("vault_unlocked", &self.vault_unlocked)
            .field("profiles_count", &self.config.profiles.len())
            .field("selected_profile", &self.selected_profile)
            .field("logs_count", &self.logs.len())
            .field("log_scroll", &self.log_scroll)
            .field("pending_approvals", &self.pending_approvals)
            .field("modal", &self.modal)
            .field("toast", &self.toast)
            .field("now_unix", &self.now_unix)
            .finish()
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
            allowed_tools: meta.allowed_tools.clone(),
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
            allowed_tools: Vec::new(),
            has_value: true,
        });
    }
    rows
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
