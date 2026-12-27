pub mod app;
pub mod ui;

use std::env;
use std::io::{self, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use crossterm::event::{self, Event};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vaulty_clients::detect_installed_clients;
use vaulty_core::config::Config;
use vaulty_core::ipc::{
    ApprovalRequestDto, CloudClientSummary, DaemonEvent, DaemonStatusSnapshot, IpcRequest,
    IpcResponse, PairingSessionDto, RedactedString, ServerStatusSnapshot,
};
use vaulty_core::{Platform, VaultyPaths};
use vaulty_mcp::secret_proxy::AuditRecord;
use zeroize::Zeroizing;

use crate::daemon::SecretsListResponse;
use crate::ipc_transport::{parse_ndjson_line, read_ndjson_line, IpcClient};

use self::app::{
    current_unix_secs, AppState, BackendMessage, LocalClientRow, RefreshScope, TuiAction,
};

const IPC_TIMEOUT: Duration = Duration::from_secs(3);
const INPUT_POLL_INTERVAL: Duration = Duration::from_millis(80);
const UI_TICK_INTERVAL: Duration = Duration::from_millis(250);
const EVENT_RECONNECT_DELAY: Duration = Duration::from_secs(2);
const REFRESH_INTERVAL_CONNECTED: Duration = Duration::from_secs(5);
const REFRESH_INTERVAL_OFFLINE: Duration = Duration::from_secs(3);
const AUDIT_LOG_LIMIT: usize = 200;

/// RAII guard that guarantees `ratatui::restore()` runs on exit, error, or panic.
struct TerminalGuard {
    active: Arc<AtomicBool>,
}

impl TerminalGuard {
    fn enter() -> (Self, ratatui::DefaultTerminal) {
        let active = Arc::new(AtomicBool::new(true));
        let hook_flag = Arc::clone(&active);
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if hook_flag.swap(false, Ordering::AcqRel) {
                ratatui::restore();
            }
            prev_hook(info);
        }));

        let terminal = ratatui::init();
        (Self { active }, terminal)
    }

    fn restore(&mut self) {
        if self.active.swap(false, Ordering::AcqRel) {
            ratatui::restore();
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Runs the interactive Vaulty TUI until the user quits.
///
/// Fails cleanly without corrupting output if stdin or stdout is not a TTY.
pub async fn run_tui(paths: &VaultyPaths) -> anyhow::Result<()> {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        bail!(
            "Vaulty interactive TUI requires a TTY terminal. Run `vaulty --help` for CLI commands."
        );
    }

    let (mut guard, mut terminal) = TerminalGuard::enter();
    let result = run_tui_loop(paths, &mut terminal).await;
    guard.restore();
    result
}

async fn run_tui_loop(
    paths: &VaultyPaths,
    terminal: &mut ratatui::DefaultTerminal,
) -> anyhow::Result<()> {
    let mut app = AppState::new();
    let cancel = CancellationToken::new();
    let input_stop = Arc::new(AtomicBool::new(false));

    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Event>();
    let input_thread = spawn_input_thread(Arc::clone(&input_stop), input_tx);

    let (action_tx, action_rx) = mpsc::channel::<TuiAction>(64);
    let (msg_tx, mut msg_rx) = mpsc::channel::<BackendMessage>(256);

    let backend_task = tokio::spawn(run_backend_worker(
        paths.clone(),
        action_rx,
        msg_tx.clone(),
        cancel.clone(),
    ));
    let events_task = tokio::spawn(run_event_subscriber(
        paths.ipc_endpoint(),
        msg_tx,
        cancel.clone(),
    ));

    let mut tick = tokio::time::interval(UI_TICK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let loop_result: anyhow::Result<()> = loop {
        app.tick(current_unix_secs());
        if let Err(err) = terminal.draw(|frame| ui::render(frame, &app)) {
            break Err(err.into());
        }

        tokio::select! {
            maybe_ev = input_rx.recv() => {
                match maybe_ev {
                    Some(Event::Key(key)) => {
                        if let Some(action) = app.handle_key(key) {
                            if matches!(action, TuiAction::Quit) {
                                break Ok(());
                            }
                            let _ = action_tx.try_send(action);
                        }
                    }
                    Some(Event::Resize(_, _)) => {
                        // Next loop iteration redraws at the updated terminal size.
                    }
                    Some(_) => {}
                    None => break Ok(()),
                }
            }
            maybe_msg = msg_rx.recv() => {
                if let Some(msg) = maybe_msg {
                    app.apply_message(msg);
                } else {
                    break Ok(());
                }
            }
            _ = tick.tick() => {
                // Redraws countdown timers and clears expired toasts.
            }
        }

        if app.should_quit {
            break Ok(());
        }
    };

    app.clear_sensitive();
    input_stop.store(true, Ordering::Release);
    cancel.cancel();

    let _ = input_thread.join();
    let _ = tokio::time::timeout(Duration::from_millis(500), backend_task).await;
    let _ = tokio::time::timeout(Duration::from_millis(500), events_task).await;

    loop_result
}

fn spawn_input_thread(
    stop: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<Event>,
) -> std::thread::JoinHandle<()> {
    let builder = std::thread::Builder::new().name("vaulty-tui-input".to_string());
    match builder.spawn(move || input_reader_loop(&stop, &tx)) {
        Ok(handle) => handle,
        Err(_) => std::thread::spawn(|| {}),
    }
}

fn input_reader_loop(stop: &AtomicBool, tx: &mpsc::UnboundedSender<Event>) {
    while !stop.load(Ordering::Acquire) {
        match event::poll(INPUT_POLL_INTERVAL) {
            Ok(true) => match event::read() {
                Ok(ev) => {
                    if tx.send(ev).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            },
            Ok(false) => {}
            Err(_) => break,
        }
    }
}

async fn run_event_subscriber(
    endpoint: String,
    msg_tx: mpsc::Sender<BackendMessage>,
    cancel: CancellationToken,
) {
    loop {
        if cancel.is_cancelled() {
            break;
        }

        let connect_fut = tokio::time::timeout(IPC_TIMEOUT, IpcClient::subscribe_events(&endpoint));
        let mut reader = tokio::select! {
            _ = cancel.cancelled() => break,
            res = connect_fut => match res {
                Ok(Ok(reader)) => {
                    let _ = msg_tx.send(BackendMessage::Connected(true)).await;
                    reader
                }
                _ => {
                    let _ = msg_tx.send(BackendMessage::Connected(false)).await;
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(EVENT_RECONNECT_DELAY) => continue,
                    }
                }
            }
        };

        let mut line_buf = Zeroizing::new(Vec::new());
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                res = read_ndjson_line(&mut reader, &mut line_buf) => {
                    match res {
                        Ok(Some(line)) => {
                            if let Ok(ev) = parse_ndjson_line::<DaemonEvent>(&line) {
                                if msg_tx.send(BackendMessage::Event(ev)).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Ok(None) | Err(_) => {
                            let _ = msg_tx.send(BackendMessage::Connected(false)).await;
                            break;
                        }
                    }
                }
            }
        }

        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(EVENT_RECONNECT_DELAY) => {}
        }
    }
}

async fn run_backend_worker(
    paths: VaultyPaths,
    mut action_rx: mpsc::Receiver<TuiAction>,
    msg_tx: mpsc::Sender<BackendMessage>,
    cancel: CancellationToken,
) {
    let endpoint = paths.ipc_endpoint();

    // Load local config & detected MCP clients off the UI thread.
    load_local_data(&paths, &msg_tx).await;

    let mut online = refresh_scope(&endpoint, RefreshScope::All, &msg_tx).await;
    let mut next_refresh = tokio::time::Instant::now()
        + if online {
            REFRESH_INTERVAL_CONNECTED
        } else {
            REFRESH_INTERVAL_OFFLINE
        };

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            maybe_action = action_rx.recv() => {
                let Some(action) = maybe_action else {
                    break;
                };
                if matches!(action, TuiAction::Quit) {
                    break;
                }
                if let Some(scope) = handle_action(&endpoint, &paths, action, &msg_tx).await {
                    online = refresh_scope(&endpoint, scope, &msg_tx).await;
                    next_refresh = tokio::time::Instant::now()
                        + if online {
                            REFRESH_INTERVAL_CONNECTED
                        } else {
                            REFRESH_INTERVAL_OFFLINE
                        };
                }
            }
            _ = tokio::time::sleep_until(next_refresh) => {
                online = refresh_scope(&endpoint, RefreshScope::All, &msg_tx).await;
                next_refresh = tokio::time::Instant::now()
                    + if online {
                        REFRESH_INTERVAL_CONNECTED
                    } else {
                        REFRESH_INTERVAL_OFFLINE
                    };
            }
        }
    }
}

async fn load_local_data(paths: &VaultyPaths, msg_tx: &mpsc::Sender<BackendMessage>) {
    let cfg_path = paths.config_file();
    let result = tokio::task::spawn_blocking(move || {
        let config = if cfg_path.exists() {
            Config::load_from(&cfg_path).unwrap_or_default()
        } else {
            Config::default()
        };
        let detected = detect_installed_clients(Platform::current(), &|k| env::var(k).ok());
        let local_clients = detected
            .into_iter()
            .map(|c| {
                let binding = config.clients.get(&c.id);
                LocalClientRow {
                    id: c.id,
                    display_name: c.display_name,
                    config_path: c.config_path.display().to_string(),
                    installed: c.exists,
                    connected: binding.is_some(),
                    profile: binding.map(|b| b.profile.clone()),
                }
            })
            .collect::<Vec<_>>();
        (config, local_clients)
    })
    .await;

    if let Ok((config, local_clients)) = result {
        let _ = msg_tx
            .send(BackendMessage::LocalData {
                config,
                local_clients,
            })
            .await;
    }
}

async fn handle_action(
    endpoint: &str,
    paths: &VaultyPaths,
    action: TuiAction,
    msg_tx: &mpsc::Sender<BackendMessage>,
) -> Option<RefreshScope> {
    match action {
        TuiAction::Quit => None,
        TuiAction::RefreshAll => {
            load_local_data(paths, msg_tx).await;
            Some(RefreshScope::All)
        }
        TuiAction::ToggleServer { name, enabled } => {
            let verb = if enabled { "Enabled" } else { "Disabled" };
            send_toast_action(
                endpoint,
                &IpcRequest::ToggleServer {
                    name: name.clone(),
                    enabled,
                },
                format!("{verb} server '{name}'"),
                msg_tx,
                RefreshScope::Servers,
            )
            .await
        }
        TuiAction::RestartServer { name } => {
            send_toast_action(
                endpoint,
                &IpcRequest::RestartServer { name: name.clone() },
                format!("Restarted server '{name}'"),
                msg_tx,
                RefreshScope::Servers,
            )
            .await
        }
        TuiAction::StartPairing { profile, ttl_secs } => {
            match ipc_request(endpoint, &IpcRequest::StartPairing { profile, ttl_secs }).await {
                Ok(IpcResponse::Ok { data }) => {
                    match serde_json::from_value::<PairingSessionDto>(data) {
                        Ok(dto) => {
                            let _ = msg_tx.send(BackendMessage::PairingStarted(dto)).await;
                        }
                        Err(err) => {
                            send_toast(msg_tx, format!("Invalid pairing response: {err}"), true)
                                .await;
                        }
                    }
                }
                Ok(IpcResponse::Error { code, message }) => {
                    send_toast(msg_tx, format!("Pairing failed ({code}): {message}"), true).await;
                }
                Err(err) => {
                    send_toast(msg_tx, err, true).await;
                }
            }
            None
        }
        TuiAction::RevokeCloudClient { client_id } => {
            send_toast_action(
                endpoint,
                &IpcRequest::RevokeCloudClient {
                    client_id: client_id.clone(),
                },
                format!("Revoked cloud client '{client_id}'"),
                msg_tx,
                RefreshScope::Clients,
            )
            .await
        }
        TuiAction::ResolveApproval {
            request_id,
            decision,
        } => {
            send_toast_action(
                endpoint,
                &IpcRequest::ResolveApproval {
                    request_id: request_id.clone(),
                    decision,
                },
                format!("Resolved approval '{request_id}'"),
                msg_tx,
                RefreshScope::Approvals,
            )
            .await
        }
        TuiAction::SetSecret {
            namespace,
            key,
            value,
        } => {
            let req = IpcRequest::SetSecret {
                namespace: namespace.clone(),
                key: key.clone(),
                value: RedactedString::new(value.as_str()),
            };
            drop(value);
            send_toast_action(
                endpoint,
                &req,
                format!("Saved {namespace} secret '{key}'"),
                msg_tx,
                RefreshScope::Secrets,
            )
            .await
        }
        TuiAction::DeleteSecret { namespace, key } => {
            send_toast_action(
                endpoint,
                &IpcRequest::DeleteSecret {
                    namespace: namespace.clone(),
                    key: key.clone(),
                },
                format!("Deleted {namespace} secret '{key}'"),
                msg_tx,
                RefreshScope::Secrets,
            )
            .await
        }
        TuiAction::LockVault => {
            send_toast_action(
                endpoint,
                &IpcRequest::LockVault,
                "Vault locked".to_string(),
                msg_tx,
                RefreshScope::All,
            )
            .await
        }
        TuiAction::UnlockVault { passphrase } => {
            let req = IpcRequest::UnlockVault {
                passphrase: passphrase.map(|p| RedactedString::new(p.as_str())),
            };
            send_toast_action(
                endpoint,
                &req,
                "Vault unlocked".to_string(),
                msg_tx,
                RefreshScope::All,
            )
            .await
        }
    }
}

async fn send_toast_action(
    endpoint: &str,
    req: &IpcRequest,
    ok_message: String,
    msg_tx: &mpsc::Sender<BackendMessage>,
    refresh: RefreshScope,
) -> Option<RefreshScope> {
    match ipc_request(endpoint, req).await {
        Ok(IpcResponse::Ok { .. }) => {
            send_toast(msg_tx, ok_message, false).await;
            Some(refresh)
        }
        Ok(IpcResponse::Error { code, message }) => {
            send_toast(msg_tx, format!("{code}: {message}"), true).await;
            Some(refresh)
        }
        Err(err) => {
            send_toast(msg_tx, err, true).await;
            let _ = msg_tx.send(BackendMessage::Connected(false)).await;
            None
        }
    }
}

async fn send_toast(msg_tx: &mpsc::Sender<BackendMessage>, message: String, is_error: bool) {
    let _ = msg_tx
        .send(BackendMessage::Toast { message, is_error })
        .await;
}

async fn ipc_request(endpoint: &str, req: &IpcRequest) -> Result<IpcResponse, String> {
    tokio::time::timeout(IPC_TIMEOUT, IpcClient::request(endpoint, req))
        .await
        .map_err(|_| "IPC request timed out".to_string())?
        .map_err(|err| format!("Daemon unreachable: {err}"))
}

async fn refresh_scope(
    endpoint: &str,
    scope: RefreshScope,
    msg_tx: &mpsc::Sender<BackendMessage>,
) -> bool {
    match scope {
        RefreshScope::All => {
            let Ok(IpcResponse::Ok { data }) = ipc_request(endpoint, &IpcRequest::Status).await
            else {
                let _ = msg_tx.send(BackendMessage::Connected(false)).await;
                return false;
            };
            if let Ok(status) = serde_json::from_value::<DaemonStatusSnapshot>(data) {
                let _ = msg_tx.send(BackendMessage::Status(status)).await;
            }
            fetch_cloud_clients(endpoint, msg_tx).await;
            fetch_secrets(endpoint, msg_tx).await;
            fetch_pending_approvals(endpoint, msg_tx).await;
            fetch_audit_logs(endpoint, msg_tx).await;
            true
        }
        RefreshScope::Servers => fetch_servers(endpoint, msg_tx).await,
        RefreshScope::Clients => fetch_cloud_clients(endpoint, msg_tx).await,
        RefreshScope::Secrets => fetch_secrets(endpoint, msg_tx).await,
        RefreshScope::Approvals => fetch_pending_approvals(endpoint, msg_tx).await,
        RefreshScope::Logs => fetch_audit_logs(endpoint, msg_tx).await,
    }
}

async fn fetch_servers(endpoint: &str, msg_tx: &mpsc::Sender<BackendMessage>) -> bool {
    match ipc_request(endpoint, &IpcRequest::ListServers).await {
        Ok(IpcResponse::Ok { data }) => {
            if let Ok(servers) = serde_json::from_value::<Vec<ServerStatusSnapshot>>(data) {
                let _ = msg_tx.send(BackendMessage::Servers(servers)).await;
            }
            true
        }
        _ => false,
    }
}

async fn fetch_cloud_clients(endpoint: &str, msg_tx: &mpsc::Sender<BackendMessage>) -> bool {
    match ipc_request(endpoint, &IpcRequest::ListCloudClients).await {
        Ok(IpcResponse::Ok { data }) => {
            if let Ok(clients) = serde_json::from_value::<Vec<CloudClientSummary>>(data) {
                let _ = msg_tx.send(BackendMessage::CloudClients(clients)).await;
            }
            true
        }
        Ok(IpcResponse::Error { .. }) => true,
        Err(_) => false,
    }
}

async fn fetch_secrets(endpoint: &str, msg_tx: &mpsc::Sender<BackendMessage>) -> bool {
    match ipc_request(endpoint, &IpcRequest::ListSecrets).await {
        Ok(IpcResponse::Ok { data }) => {
            if let Ok(resp) = serde_json::from_value::<SecretsListResponse>(data) {
                let _ = msg_tx.send(BackendMessage::Secrets(resp)).await;
            }
            true
        }
        _ => false,
    }
}

async fn fetch_pending_approvals(endpoint: &str, msg_tx: &mpsc::Sender<BackendMessage>) -> bool {
    match ipc_request(endpoint, &IpcRequest::ListPendingApprovals).await {
        Ok(IpcResponse::Ok { data }) => {
            if let Ok(reqs) = serde_json::from_value::<Vec<ApprovalRequestDto>>(data) {
                let _ = msg_tx.send(BackendMessage::PendingApprovals(reqs)).await;
            }
            true
        }
        _ => false,
    }
}

async fn fetch_audit_logs(endpoint: &str, msg_tx: &mpsc::Sender<BackendMessage>) -> bool {
    match ipc_request(
        endpoint,
        &IpcRequest::GetAuditLog {
            limit: AUDIT_LOG_LIMIT,
        },
    )
    .await
    {
        Ok(IpcResponse::Ok { data }) => {
            if let Ok(records) = serde_json::from_value::<Vec<AuditRecord>>(data) {
                let _ = msg_tx.send(BackendMessage::AuditLogs(records)).await;
            }
            true
        }
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use vaulty_core::config::{ProfileConfig, ServerConfig, TransportKind};
    use vaulty_core::ipc::{
        ApprovalDecision, DaemonEvent, LogEntryDto, ServerRuntimeState, TunnelStatusSnapshot,
    };
    use vaulty_core::policy::ToolFilter;
    use vaulty_mcp::secret_proxy::AuditOutcome;

    use crate::daemon::UserSecretMetadata;
    use crate::tui::app::{ActiveModal, AddSecretField, LogRow, TuiTab};

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new_with_kind(code, KeyModifiers::NONE, KeyEventKind::Press)
    }

    fn press_ctrl(c: char) -> KeyEvent {
        KeyEvent::new_with_kind(KeyCode::Char(c), KeyModifiers::CONTROL, KeyEventKind::Press)
    }

    fn key_with_kind(code: KeyCode, kind: KeyEventKind) -> KeyEvent {
        KeyEvent::new_with_kind(code, KeyModifiers::NONE, kind)
    }

    fn buffer_to_string(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn sample_app() -> AppState {
        let mut app = AppState::new();
        app.now_unix = 1_800_000_000;
        app.connected = true;
        app.vault_unlocked = true;

        let server_gh = ServerStatusSnapshot {
            name: "github".to_string(),
            enabled: true,
            state: ServerRuntimeState::Ready,
            tool_count: 14,
            avg_latency_ms: Some(38),
            last_error: None,
        };
        let server_pw = ServerStatusSnapshot {
            name: "playwright".to_string(),
            enabled: false,
            state: ServerRuntimeState::Stopped,
            tool_count: 9,
            avg_latency_ms: None,
            last_error: Some("stopped by user".to_string()),
        };

        app.apply_message(BackendMessage::Status(DaemonStatusSnapshot {
            pid: 4242,
            vault_unlocked: true,
            http_bind: "127.0.0.1:4173".to_string(),
            tunnel: TunnelStatusSnapshot {
                active: true,
                driver: "tailscale".to_string(),
                public_url: Some("https://box.ts.net".to_string()),
                profile: "cloud-safe".to_string(),
                last_error: None,
            },
            pending_approvals: 0,
            servers: vec![server_pw, server_gh],
        }));

        let mut cfg = Config::default();
        cfg.servers.insert(
            "github".to_string(),
            ServerConfig {
                enabled: true,
                transport: TransportKind::Stdio,
                command: Some("npx".to_string()),
                args: vec!["-y".to_string(), "server-github".to_string()],
                env: Default::default(),
                url: None,
                headers: Default::default(),
                lifecycle: Default::default(),
                idle_timeout_secs: 300,
            },
        );
        let mut cloud_profile = ProfileConfig {
            servers: vec!["github".to_string()],
            expose_user_secrets: false,
            tools: Default::default(),
        };
        cloud_profile.tools.insert(
            "github".to_string(),
            ToolFilter {
                allow: vec!["list_*".to_string()],
                deny: vec!["delete_*".to_string()],
            },
        );
        cfg.profiles.insert("cloud-safe".to_string(), cloud_profile);

        app.apply_message(BackendMessage::LocalData {
            config: cfg,
            local_clients: vec![LocalClientRow {
                id: "claude_code".to_string(),
                display_name: "Claude Code".to_string(),
                config_path: "~/.claude.json".to_string(),
                installed: true,
                connected: true,
                profile: Some("default".to_string()),
            }],
        });

        app.apply_message(BackendMessage::CloudClients(vec![CloudClientSummary {
            client_id: "cloud-1".to_string(),
            client_name: "ChatGPT".to_string(),
            profile: "cloud-safe".to_string(),
            created_at_unix: 1_799_999_000,
            last_used_unix: Some(1_799_999_500),
        }]));

        app.apply_message(BackendMessage::Secrets(SecretsListResponse {
            vault_unlocked: true,
            infra_keys: vec!["GITHUB_TOKEN".to_string()],
            user_secrets: vec![UserSecretMetadata {
                key: "CARD_MAIN".to_string(),
                description: "Primary card".to_string(),
                tags: vec!["payment".to_string()],
                allowed_tools: vec!["playwright:fill".to_string()],
                approval: vaulty_core::config::ApprovalMode::Always,
                block_images: true,
                has_value: true,
            }],
        }));

        app.apply_message(BackendMessage::AuditLogs(vec![AuditRecord {
            timestamp_unix: 1_799_999_900,
            session_id: "sess-1".to_string(),
            client_name: "Claude Code".to_string(),
            profile: "default".to_string(),
            server_id: "playwright".to_string(),
            tool_name: "fill".to_string(),
            secret_keys: vec!["CARD_MAIN".to_string()],
            outcome: AuditOutcome::Approved,
        }]));
        app.apply_event(DaemonEvent::Log(LogEntryDto {
            timestamp_unix: 1_799_999_950,
            level: "info".to_string(),
            source: "daemon".to_string(),
            message: "listening on loopback".to_string(),
        }));

        app
    }

    fn sample_approval() -> ApprovalRequestDto {
        ApprovalRequestDto {
            request_id: "apr-99".to_string(),
            client_name: "ChatGPT".to_string(),
            profile: "cloud-safe".to_string(),
            server_id: "playwright".to_string(),
            tool_name: "fill".to_string(),
            arguments_preview: serde_json::json!({
                "selector": "#card-number",
                "value": "{{vault:CARD_MAIN}}"
            }),
            secret_keys: vec!["CARD_MAIN".to_string()],
            expires_at_unix: 1_800_000_090,
            approval_url: Some("http://127.0.0.1:4173/approve/secret-one-time-tok".to_string()),
        }
    }

    #[test]
    fn renders_all_five_tabs_at_100x30_and_narrow_60x20_and_40x12() {
        let mut app = sample_app();

        for (w, h) in [(100u16, 30u16), (60u16, 20u16), (40u16, 12u16)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            for tab in TuiTab::ALL {
                app.active_tab = tab;
                terminal.draw(|f| ui::render(f, &app)).unwrap();
                let rendered = buffer_to_string(&terminal);
                assert!(rendered.contains("Vaulty") || h <= 12);
                if h >= 20 {
                    match tab {
                        TuiTab::Servers => assert!(rendered.contains("github")),
                        TuiTab::Clients => {
                            assert!(
                                rendered.contains("Claude Code") || rendered.contains("ChatGPT")
                            );
                        }
                        TuiTab::Secrets => assert!(rendered.contains("CARD_MAIN")),
                        TuiTab::Profiles => assert!(rendered.contains("cloud-safe")),
                        TuiTab::Logs => {
                            assert!(rendered.contains("APPROVED") || rendered.contains("daemon"));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn masked_secret_input_never_renders_or_leaks_plaintext_and_zeroizes_on_cancel_and_submit() {
        let secret = "4111222233334444";
        let mut app = sample_app();
        app.active_tab = TuiTab::Secrets;
        assert!(app.handle_key(press(KeyCode::Char('a'))).is_none());

        // Type key
        for c in "CARD_TEST".chars() {
            app.handle_key(press(KeyCode::Char(c)));
        }
        // Move to Kind, toggle to infra and back to user
        app.handle_key(press(KeyCode::Tab));
        assert!(matches!(
            app.modal,
            Some(ActiveModal::AddSecret(ref m)) if m.focus == AddSecretField::Kind
        ));
        app.handle_key(press(KeyCode::Char(' ')));
        assert!(matches!(
            app.modal,
            Some(ActiveModal::AddSecret(ref m)) if m.kind == crate::tui::app::SecretKindChoice::Infra
        ));
        // Move to Value
        app.handle_key(press(KeyCode::Tab));
        assert!(matches!(
            app.modal,
            Some(ActiveModal::AddSecret(ref m)) if m.focus == AddSecretField::Value
        ));
        for c in secret.chars() {
            app.handle_key(press(KeyCode::Char(c)));
        }

        // Render via TestBackend and verify masking
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| ui::render(f, &app)).unwrap();
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("****************"));
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("4111"));
        assert!(!rendered.contains("4444"));

        // Verify Debug does not leak secret
        let dbg = format!("{app:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("[REDACTED]"));

        // Submit emits SetSecret with Zeroizing value and clears modal
        let action = app.handle_key(press(KeyCode::Enter)).unwrap();
        assert!(app.modal.is_none());
        let action_dbg = format!("{action:?}");
        assert!(!action_dbg.contains(secret));
        assert!(action_dbg.contains("[REDACTED]"));
        match action {
            TuiAction::SetSecret {
                namespace,
                key,
                value,
            } => {
                assert_eq!(namespace, "infra");
                assert_eq!(key, "CARD_TEST");
                assert_eq!(value.as_str(), secret);
            }
            other => panic!("expected SetSecret action, got {other:?}"),
        }

        // Open again, enter secret, cancel with Esc -> modal cleared
        app.handle_key(press(KeyCode::Char('a')));
        app.handle_key(press(KeyCode::Tab));
        app.handle_key(press(KeyCode::Tab));
        for c in secret.chars() {
            app.handle_key(press(KeyCode::Char(c)));
        }
        assert!(app.handle_key(press(KeyCode::Esc)).is_none());
        assert!(app.modal.is_none());
    }

    #[test]
    fn masked_unlock_passphrase_never_renders_or_leaks_plaintext() {
        let pass = "super-secret-passphrase-xyz";
        let mut app = sample_app();
        app.active_tab = TuiTab::Secrets;
        app.handle_key(press(KeyCode::Char('u')));
        for c in pass.chars() {
            app.handle_key(press(KeyCode::Char(c)));
        }

        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| ui::render(f, &app)).unwrap();
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains(&"*".repeat(pass.len())));
        assert!(!rendered.contains(pass));

        let dbg = format!("{app:?}");
        assert!(!dbg.contains(pass));
        assert!(dbg.contains("[REDACTED]"));

        let action = app.handle_key(press(KeyCode::Enter)).unwrap();
        assert!(app.modal.is_none());
        assert!(!format!("{action:?}").contains(pass));
        match action {
            TuiAction::UnlockVault { passphrase } => {
                assert_eq!(passphrase.unwrap().as_str(), pass);
            }
            other => panic!("expected UnlockVault action, got {other:?}"),
        }
    }

    #[test]
    fn filters_release_and_repeat_events_and_dispatches_press_actions() {
        let mut app = sample_app();
        assert_eq!(app.active_tab, TuiTab::Servers);

        // Release and Repeat must be completely ignored
        assert!(app
            .handle_key(key_with_kind(KeyCode::Char('2'), KeyEventKind::Release))
            .is_none());
        assert!(app
            .handle_key(key_with_kind(KeyCode::Char('3'), KeyEventKind::Repeat))
            .is_none());
        assert_eq!(app.active_tab, TuiTab::Servers);

        // Selection and server actions on Press
        assert_eq!(app.selected_server, 0);
        assert!(app
            .handle_key(key_with_kind(KeyCode::Char('j'), KeyEventKind::Release))
            .is_none());
        assert_eq!(app.selected_server, 0);

        let toggle = app.handle_key(press(KeyCode::Char(' '))).unwrap();
        assert!(matches!(
            toggle,
            TuiAction::ToggleServer { ref name, enabled: false } if name == "github"
        ));

        let restart = app.handle_key(press(KeyCode::Char('r'))).unwrap();
        assert!(matches!(
            restart,
            TuiAction::RestartServer { ref name } if name == "github"
        ));

        app.handle_key(press(KeyCode::Char('j')));
        assert_eq!(app.selected_server, 1);
        app.handle_key(press(KeyCode::Char('k')));
        assert_eq!(app.selected_server, 0);

        // Tab cycling & Clients actions
        app.handle_key(press(KeyCode::Tab));
        assert_eq!(app.active_tab, TuiTab::Clients);
        let pair = app.handle_key(press(KeyCode::Char('p'))).unwrap();
        assert!(matches!(
            pair,
            TuiAction::StartPairing { ref profile, ttl_secs: 300 } if profile == "cloud-safe"
        ));
        let revoke = app.handle_key(press(KeyCode::Char('x'))).unwrap();
        assert!(matches!(
            revoke,
            TuiAction::RevokeCloudClient { ref client_id } if client_id == "cloud-1"
        ));

        // Logs scrolling
        app.handle_key(press(KeyCode::Char('5')));
        assert_eq!(app.active_tab, TuiTab::Logs);
        app.logs.push_back(LogRow {
            timestamp_unix: 1_800_000_001,
            level: "info".to_string(),
            source: "hub".to_string(),
            message: "extra".to_string(),
        });
        app.handle_key(press(KeyCode::Char('j')));
        assert_eq!(app.log_scroll, 1);
        app.handle_key(press(KeyCode::Char('k')));
        assert_eq!(app.log_scroll, 0);

        // Secret delete & vault lock
        app.handle_key(press(KeyCode::Char('3')));
        assert_eq!(app.active_tab, TuiTab::Secrets);
        let del = app.handle_key(press(KeyCode::Char('d'))).unwrap();
        assert!(matches!(
            del,
            TuiAction::DeleteSecret { ref namespace, ref key } if namespace == "user" && key == "CARD_MAIN"
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('l'))),
            Some(TuiAction::LockVault)
        ));

        // Ctrl+C always quits & zeroizes
        app.handle_key(press(KeyCode::Char('a')));
        assert!(matches!(
            app.handle_key(press_ctrl('c')),
            Some(TuiAction::Quit)
        ));
        assert!(app.should_quit);
        assert!(app.modal.is_none());
    }

    #[test]
    fn global_approval_modal_overrides_all_tabs_and_dispatches_decisions() {
        let mut app = sample_app();
        app.active_tab = TuiTab::Secrets;
        app.handle_key(press(KeyCode::Char('a')));
        app.handle_key(press(KeyCode::Tab));
        app.handle_key(press(KeyCode::Tab));
        for c in "secret-val".chars() {
            app.handle_key(press(KeyCode::Char(c)));
        }

        // Approval arrives while AddSecret modal is open!
        app.apply_event(DaemonEvent::ApprovalRequested(sample_approval()));

        // Debug must redact approval_url and secret input
        let dbg = format!("{app:?}");
        assert!(!dbg.contains("secret-one-time-tok"));
        assert!(!dbg.contains("secret-val"));

        // Renders cleanly over every tab
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        for tab in TuiTab::ALL {
            app.active_tab = tab;
            terminal.draw(|f| ui::render(f, &app)).unwrap();
            let rendered = buffer_to_string(&terminal);
            assert!(rendered.contains("APPROVAL REQUIRED"));
            assert!(rendered.contains("apr-99"));
            assert!(rendered.contains("ChatGPT"));
            assert!(rendered.contains("playwright:fill"));
            assert!(rendered.contains("CARD_MAIN"));
            assert!(rendered.contains("90s remaining"));
            assert!(!rendered.contains("secret-val"));
        }

        // Tab switch keys are blocked while approval is pending
        assert!(app.handle_key(press(KeyCode::Char('1'))).is_none());
        assert_eq!(app.active_tab, TuiTab::Logs);

        // [y] ApproveOnce
        let a1 = app.handle_key(press(KeyCode::Char('y'))).unwrap();
        assert!(matches!(
            a1,
            TuiAction::ResolveApproval { ref request_id, decision: ApprovalDecision::ApproveOnce }
                if request_id == "apr-99"
        ));
        assert!(app.pending_approvals.is_empty());

        // [s] ApproveSession
        app.apply_event(DaemonEvent::ApprovalRequested(sample_approval()));
        let a2 = app.handle_key(press(KeyCode::Char('s'))).unwrap();
        assert!(matches!(
            a2,
            TuiAction::ResolveApproval {
                decision: ApprovalDecision::ApproveSession,
                ..
            }
        ));

        // [n] Deny
        app.apply_event(DaemonEvent::ApprovalRequested(sample_approval()));
        let a3 = app.handle_key(press(KeyCode::Char('n'))).unwrap();
        assert!(matches!(
            a3,
            TuiAction::ResolveApproval {
                decision: ApprovalDecision::Deny,
                ..
            }
        ));

        // ApprovalCancelled removes pending request immediately
        app.apply_event(DaemonEvent::ApprovalRequested(sample_approval()));
        app.apply_event(DaemonEvent::ApprovalCancelled {
            request_id: "apr-99".to_string(),
            reason: "timed_out".to_string(),
        });
        assert!(app.pending_approvals.is_empty());

        // ApprovalResolved removes pending request immediately
        app.apply_event(DaemonEvent::ApprovalRequested(sample_approval()));
        app.apply_event(DaemonEvent::ApprovalResolved {
            request_id: "apr-99".to_string(),
            decision: ApprovalDecision::Deny,
        });
        assert!(app.pending_approvals.is_empty());
    }

    #[test]
    fn pairing_pin_modal_renders_countdown_redacts_debug_and_clears_on_esc() {
        let mut app = sample_app();
        app.apply_message(BackendMessage::PairingStarted(PairingSessionDto {
            pin: RedactedString::new("482913"),
            public_mcp_url: Some("https://box.ts.net/p/cloud-safe/mcp".to_string()),
            profile: "cloud-safe".to_string(),
            expires_at_unix: 1_800_000_300,
        }));

        // Debug must redact the PIN
        let dbg = format!("{app:?}");
        assert!(!dbg.contains("482913"));
        assert!(dbg.contains("[REDACTED]"));

        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| ui::render(f, &app)).unwrap();
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("482913"));
        assert!(rendered.contains("300s remaining"));
        assert!(rendered.contains("https://box.ts.net/p/cloud-safe/mcp"));

        // Tick updates countdown
        app.tick(1_800_000_050);
        terminal.draw(|f| ui::render(f, &app)).unwrap();
        let updated = buffer_to_string(&terminal);
        assert!(updated.contains("250s remaining"));

        // Esc closes modal and clears PIN
        assert!(app.handle_key(press(KeyCode::Esc)).is_none());
        assert!(app.modal.is_none());
    }
}
