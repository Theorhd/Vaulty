pub mod app;
pub mod forms;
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
use vaulty_assets::{AssetTargetStatus, ImportAssetsReport, PullReport, SyncExecutionReport};
use vaulty_clients::detect_installed_clients;
use vaulty_core::config::{Config, ProfileConfig};
use vaulty_core::ipc::{
    ApprovalRequestDto, CloudClientSummary, DaemonEvent, DaemonStatusSnapshot, IpcRequest,
    IpcResponse, PairingSessionDto, RedactedString, ServerStatusSnapshot,
};
use vaulty_core::policy::ToolFilter;
use vaulty_core::{Platform, VaultyPaths};
use vaulty_mcp::secret_proxy::AuditRecord;
use zeroize::Zeroizing;

use crate::asset_commands::{AssetListItem, AssetShowResponse};
use crate::commands::{
    add_server_inner, connect_client_silent, daemon_down_silent, daemon_up_silent,
    disconnect_client_silent, edit_server_inner, handle_npm_migrate_silent,
    handle_npm_update_silent, import_servers_silent, install_hub_entry_silent,
    mutate_config_silent, notify_reload_silent, rm_server_silent, toggle_server_silent,
    HubInstallOptions,
};
use crate::daemon::SecretsListResponse;
use crate::doctor::run_doctor;
use crate::hub_catalog::{
    load_curated_catalog, load_local_catalog, merge_catalogs, refresh_hub_cache,
};
use crate::ipc_transport::{parse_ndjson_line, read_ndjson_line, IpcClient};

use self::app::{
    current_unix_secs, AppState, BackendMessage, LocalClientRow, RefreshScope, TuiAction,
};

const IPC_TIMEOUT: Duration = Duration::from_secs(3);
const IPC_LONG_TIMEOUT: Duration = Duration::from_secs(30);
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
                    Some(Event::Resize(_, _)) => {}
                    Some(_) => {}
                    None => break Ok(()),
                }
            }
            maybe_msg = msg_rx.recv() => {
                if let Some(msg) = maybe_msg {
                    let is_assets_changed = matches!(
                        msg,
                        BackendMessage::Event(DaemonEvent::AssetsChanged)
                    );
                    app.apply_message(msg);
                    if is_assets_changed {
                        let _ = action_tx.try_send(TuiAction::RefreshAssets);
                    }
                } else {
                    break Ok(());
                }
            }
            _ = tick.tick() => {}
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
    load_local_data(&paths, &msg_tx).await;

    let mut online = refresh_scope(&endpoint, &paths, RefreshScope::All, &msg_tx).await;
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
                    online = refresh_scope(&endpoint, &paths, scope, &msg_tx).await;
                    next_refresh = tokio::time::Instant::now()
                        + if online {
                            REFRESH_INTERVAL_CONNECTED
                        } else {
                            REFRESH_INTERVAL_OFFLINE
                        };
                }
            }
            _ = tokio::time::sleep_until(next_refresh) => {
                online = refresh_scope(&endpoint, &paths, RefreshScope::All, &msg_tx).await;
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

    let paths_clone = paths.clone();
    if let Ok(entries) = tokio::task::spawn_blocking(move || load_local_catalog(&paths_clone)).await
    {
        let _ = msg_tx.send(BackendMessage::HubCatalog(entries)).await;
    }
}

async fn finish_result(
    res: anyhow::Result<String>,
    msg_tx: &mpsc::Sender<BackendMessage>,
    refresh: RefreshScope,
) -> Option<RefreshScope> {
    match res {
        Ok(msg) => {
            send_toast(msg_tx, msg, false).await;
            Some(refresh)
        }
        Err(err) => {
            send_toast(msg_tx, err.to_string(), true).await;
            Some(refresh)
        }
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
        TuiAction::RefreshAll => Some(RefreshScope::All),
        TuiAction::RefreshLogs => Some(RefreshScope::Logs),
        TuiAction::RefreshAssets => Some(RefreshScope::Assets),

        // --- Servers ---
        TuiAction::ToggleServer { name, enabled } => {
            let res = toggle_server_silent(paths, &name, enabled).await;
            finish_result(res, msg_tx, RefreshScope::All).await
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
        TuiAction::AddServer(args) => {
            let res = add_server_inner(paths, args, true).await;
            finish_result(res, msg_tx, RefreshScope::All).await
        }
        TuiAction::EditServer(args) => {
            let res = edit_server_inner(paths, args, true).await;
            finish_result(res, msg_tx, RefreshScope::All).await
        }
        TuiAction::RemoveServer { name } => {
            let res = rm_server_silent(paths, &name).await;
            finish_result(res, msg_tx, RefreshScope::All).await
        }
        TuiAction::ImportServers {
            clients,
            dry_run,
            npx,
        } => {
            let res = import_servers_silent(paths, clients, dry_run, npx).await;
            finish_result(res, msg_tx, RefreshScope::All).await
        }
        TuiAction::NpmMigrate { name } => {
            let res = handle_npm_migrate_silent(paths, name.as_deref(), false).await;
            finish_result(res, msg_tx, RefreshScope::All).await
        }
        TuiAction::NpmUpdate { name } => {
            let res = handle_npm_update_silent(paths, name.as_deref()).await;
            finish_result(res, msg_tx, RefreshScope::All).await
        }

        // --- Clients ---
        TuiAction::ConnectClient(args) => {
            let res = connect_client_silent(paths, args).await;
            finish_result(res, msg_tx, RefreshScope::LocalOnly).await
        }
        TuiAction::DisconnectClient { client_id } => {
            let res = disconnect_client_silent(paths, &client_id, None).await;
            finish_result(res, msg_tx, RefreshScope::LocalOnly).await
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

        // --- Approvals ---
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

        // --- Secrets ---
        TuiAction::SetSecret {
            namespace,
            key,
            value,
            policy,
        } => {
            if let Some(val) = value {
                let req = IpcRequest::SetSecret {
                    namespace: namespace.clone(),
                    key: key.clone(),
                    value: RedactedString::new(val.as_str()),
                };
                drop(val);
                match ipc_request_with_timeout(endpoint, &req, IPC_LONG_TIMEOUT).await {
                    Ok(IpcResponse::Ok { .. }) => {}
                    Ok(IpcResponse::Error { code, message }) => {
                        send_toast(msg_tx, format!("{code}: {message}"), true).await;
                        return Some(RefreshScope::Secrets);
                    }
                    Err(err) => {
                        send_toast(msg_tx, err, true).await;
                        return None;
                    }
                }
            }
            if let Some(pol) = policy {
                let k_clone = key.clone();
                if let Err(err) = mutate_config_silent(paths, move |cfg| {
                    cfg.user_secrets.insert(k_clone, pol);
                    Ok(())
                })
                .await
                {
                    send_toast(msg_tx, format!("Policy save failed: {err}"), true).await;
                    return Some(RefreshScope::Secrets);
                }
            }
            send_toast(msg_tx, format!("Saved {namespace} secret '{key}'"), false).await;
            Some(RefreshScope::Secrets)
        }
        TuiAction::DeleteSecret { namespace, key } => {
            let req = IpcRequest::DeleteSecret {
                namespace: namespace.clone(),
                key: key.clone(),
            };
            match ipc_request_with_timeout(endpoint, &req, IPC_LONG_TIMEOUT).await {
                Ok(IpcResponse::Ok { .. }) => {
                    if namespace == "user" {
                        let k_clone = key.clone();
                        let _ = mutate_config_silent(paths, move |cfg| {
                            cfg.user_secrets.remove(&k_clone);
                            Ok(())
                        })
                        .await;
                    }
                    send_toast(msg_tx, format!("Deleted {namespace} secret '{key}'"), false).await;
                    Some(RefreshScope::Secrets)
                }
                Ok(IpcResponse::Error { code, message }) => {
                    send_toast(msg_tx, format!("{code}: {message}"), true).await;
                    Some(RefreshScope::Secrets)
                }
                Err(err) => {
                    send_toast(msg_tx, err, true).await;
                    None
                }
            }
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
            match ipc_request_with_timeout(endpoint, &req, IPC_LONG_TIMEOUT).await {
                Ok(IpcResponse::Ok { .. }) => {
                    send_toast(msg_tx, "Vault unlocked".to_string(), false).await;
                    Some(RefreshScope::All)
                }
                Ok(IpcResponse::Error { code, message }) => {
                    send_toast(msg_tx, format!("{code}: {message}"), true).await;
                    Some(RefreshScope::All)
                }
                Err(err) => {
                    send_toast(msg_tx, err, true).await;
                    None
                }
            }
        }

        // --- Profiles ---
        TuiAction::CreateProfile {
            name,
            expose_user_secrets,
            servers,
        } => {
            let label = name.clone();
            let res = mutate_config_silent(paths, move |cfg| {
                if cfg.profiles.contains_key(&name) {
                    bail!("profile '{name}' already exists");
                }
                cfg.profiles.insert(
                    name,
                    ProfileConfig {
                        servers,
                        expose_user_secrets,
                        tools: Default::default(),
                        assets: Vec::new(),
                    },
                );
                Ok(())
            })
            .await
            .map(|_| format!("Created profile '{label}'."));
            finish_result(res, msg_tx, RefreshScope::LocalOnly).await
        }
        TuiAction::RemoveProfile { name } => {
            let label = name.clone();
            let res = mutate_config_silent(paths, move |cfg| {
                if !cfg.profiles.contains_key(&name) {
                    bail!("unknown profile '{name}'");
                }
                if cfg.tunnel.profile == name {
                    bail!("cannot remove tunnel profile '{name}'");
                }
                if cfg.clients.values().any(|b| b.profile == name) {
                    bail!("profile '{name}' is still bound to a local client");
                }
                cfg.profiles.remove(&name);
                Ok(())
            })
            .await
            .map(|_| format!("Removed profile '{label}'."));
            finish_result(res, msg_tx, RefreshScope::LocalOnly).await
        }
        TuiAction::SetProfileExposeSecrets { name, expose } => {
            let label = name.clone();
            let res = mutate_config_silent(paths, move |cfg| {
                let Some(p) = cfg.profiles.get_mut(&name) else {
                    bail!("unknown profile '{name}'");
                };
                p.expose_user_secrets = expose;
                Ok(())
            })
            .await
            .map(|_| {
                format!(
                    "Profile '{label}' user secrets {}.",
                    if expose { "enabled" } else { "disabled" }
                )
            });
            finish_result(res, msg_tx, RefreshScope::LocalOnly).await
        }
        TuiAction::ToggleProfileServer { profile, server } => {
            let p_label = profile.clone();
            let s_label = server.clone();
            let res = mutate_config_silent(paths, move |cfg| {
                let Some(p) = cfg.profiles.get_mut(&profile) else {
                    bail!("unknown profile '{profile}'");
                };
                if let Some(pos) = p.servers.iter().position(|s| s == &server) {
                    p.servers.remove(pos);
                } else {
                    p.servers.push(server);
                }
                Ok(())
            })
            .await
            .map(|_| format!("Updated server '{s_label}' in profile '{p_label}'."));
            finish_result(res, msg_tx, RefreshScope::LocalOnly).await
        }
        TuiAction::SetProfileToolRule {
            profile,
            server,
            allow,
            deny,
        } => {
            let p_label = profile.clone();
            let s_label = server.clone();
            let res = mutate_config_silent(paths, move |cfg| {
                let Some(p) = cfg.profiles.get_mut(&profile) else {
                    bail!("unknown profile '{profile}'");
                };
                if allow.is_empty() && deny.is_empty() {
                    p.tools.remove(&server);
                } else {
                    p.tools.insert(server, ToolFilter { allow, deny });
                }
                Ok(())
            })
            .await
            .map(|_| format!("Updated tool rule for '{s_label}' in '{p_label}'."));
            finish_result(res, msg_tx, RefreshScope::LocalOnly).await
        }
        TuiAction::ToggleProfileAsset { profile, asset_id } => {
            let p_label = profile.clone();
            let a_label = asset_id.clone();
            let res = mutate_config_silent(paths, move |cfg| {
                let Some(p) = cfg.profiles.get_mut(&profile) else {
                    bail!("unknown profile '{profile}'");
                };
                if let Some(pos) = p.assets.iter().position(|a| a == &asset_id) {
                    p.assets.remove(pos);
                } else {
                    p.assets.push(asset_id);
                }
                Ok(())
            })
            .await
            .map(|_| format!("Updated asset '{a_label}' in profile '{p_label}'."));
            finish_result(res, msg_tx, RefreshScope::LocalOnly).await
        }

        // --- Assets ---
        TuiAction::AddAsset {
            id,
            source_path,
            kind,
            scope,
            clients,
            targets,
            projects,
            description,
            tags,
            sensitive,
            allow_secrets,
            overwrite,
        } => {
            let req = IpcRequest::AddAsset {
                id: id.clone(),
                source_path,
                kind,
                scope,
                clients,
                targets,
                projects,
                description,
                tags,
                sensitive,
                allow_secrets,
                overwrite,
            };
            send_toast_action_timeout(
                endpoint,
                &req,
                IPC_LONG_TIMEOUT,
                format!("Added asset '{id}'"),
                msg_tx,
                RefreshScope::Assets,
            )
            .await
        }
        TuiAction::InspectAsset {
            id,
            cat_file,
            reveal_sensitive,
        } => {
            let req = IpcRequest::ShowAsset {
                id: id.clone(),
                include_files: true,
                cat_file,
                reveal_sensitive,
            };
            match ipc_request_with_timeout(endpoint, &req, IPC_LONG_TIMEOUT).await {
                Ok(IpcResponse::Ok { data }) => {
                    match serde_json::from_value::<AssetShowResponse>(data) {
                        Ok(resp) => {
                            let _ = msg_tx.send(BackendMessage::AssetInspectLoaded(resp)).await;
                        }
                        Err(err) => {
                            let _ = msg_tx
                                .send(BackendMessage::AssetInspectError {
                                    asset_id: id,
                                    message: format!("Invalid inspect response: {err}"),
                                })
                                .await;
                        }
                    }
                }
                Ok(IpcResponse::Error { code, message }) => {
                    let _ = msg_tx
                        .send(BackendMessage::AssetInspectError {
                            asset_id: id,
                            message: format!("{code}: {message}"),
                        })
                        .await;
                }
                Err(err) => {
                    let _ = msg_tx
                        .send(BackendMessage::AssetInspectError {
                            asset_id: id,
                            message: err,
                        })
                        .await;
                }
            }
            None
        }
        TuiAction::SyncAssets {
            id,
            kind,
            clients,
            project,
            all_projects,
            dry_run,
            force,
            prune,
        } => {
            let req = IpcRequest::SyncAssets {
                id,
                kind,
                clients,
                project,
                all_projects,
                dry_run,
                force,
                prune,
            };
            match ipc_request_with_timeout(endpoint, &req, IPC_LONG_TIMEOUT).await {
                Ok(IpcResponse::Ok { data }) => {
                    if let Ok(rep) = serde_json::from_value::<SyncExecutionReport>(data) {
                        let prefix = if dry_run { "Dry-run sync" } else { "Synced" };
                        let msg = format!(
                            "{prefix}: {} created, {} updated, {} conflicts",
                            rep.created, rep.updated, rep.conflicts
                        );
                        send_toast(msg_tx, msg, rep.conflicts > 0 || !rep.errors.is_empty()).await;
                    } else {
                        send_toast(msg_tx, "Assets synchronized".to_string(), false).await;
                    }
                    Some(RefreshScope::Assets)
                }
                Ok(IpcResponse::Error { code, message }) => {
                    send_toast(msg_tx, format!("{code}: {message}"), true).await;
                    Some(RefreshScope::Assets)
                }
                Err(err) => {
                    send_toast(msg_tx, err, true).await;
                    None
                }
            }
        }
        TuiAction::PullAsset { id, from } => {
            let req = IpcRequest::PullAsset {
                id: id.clone(),
                from: from.clone(),
                project: None,
                dry_run: false,
                allow_secrets: false,
            };
            match ipc_request_with_timeout(endpoint, &req, IPC_LONG_TIMEOUT).await {
                Ok(IpcResponse::Ok { data }) => {
                    let msg = match serde_json::from_value::<PullReport>(data) {
                        Ok(rep) if rep.changed => {
                            format!("Pulled '{}' from '{}'", rep.asset_id, rep.from)
                        }
                        Ok(rep) => {
                            format!("Asset '{}' already matches '{}'", rep.asset_id, rep.from)
                        }
                        Err(_) => format!("Pulled '{id}' from '{from}'"),
                    };
                    send_toast(msg_tx, msg, false).await;
                    Some(RefreshScope::Assets)
                }
                Ok(IpcResponse::Error { code, message }) => {
                    send_toast(msg_tx, format!("{code}: {message}"), true).await;
                    Some(RefreshScope::Assets)
                }
                Err(err) => {
                    send_toast(msg_tx, err, true).await;
                    None
                }
            }
        }
        TuiAction::ImportAssets {
            clients,
            kinds,
            project,
            prefer,
            dry_run,
            allow_secrets,
        } => {
            let req = IpcRequest::ImportAssets {
                clients,
                kinds,
                project,
                prefer,
                dry_run,
                allow_secrets,
            };
            match ipc_request_with_timeout(endpoint, &req, IPC_LONG_TIMEOUT).await {
                Ok(IpcResponse::Ok { data }) => {
                    if let Ok(rep) = serde_json::from_value::<ImportAssetsReport>(data) {
                        let prefix = if dry_run {
                            "Dry-run import"
                        } else {
                            "Imported"
                        };
                        let msg = format!(
                            "{prefix} {} asset(s) ({} skipped, {} conflicts)",
                            rep.imported.len(),
                            rep.skipped_existing.len(),
                            rep.conflicts.len()
                        );
                        send_toast(
                            msg_tx,
                            msg,
                            !rep.conflicts.is_empty() || !rep.errors.is_empty(),
                        )
                        .await;
                    } else {
                        send_toast(msg_tx, "Import complete".to_string(), false).await;
                    }
                    Some(RefreshScope::Assets)
                }
                Ok(IpcResponse::Error { code, message }) => {
                    send_toast(msg_tx, format!("{code}: {message}"), true).await;
                    Some(RefreshScope::Assets)
                }
                Err(err) => {
                    send_toast(msg_tx, err, true).await;
                    None
                }
            }
        }
        TuiAction::ToggleAsset { id, enabled } => {
            send_toast_action(
                endpoint,
                &IpcRequest::ToggleAsset {
                    id: id.clone(),
                    enabled,
                },
                format!(
                    "{} asset '{id}'",
                    if enabled { "Enabled" } else { "Disabled" }
                ),
                msg_tx,
                RefreshScope::Assets,
            )
            .await
        }
        TuiAction::UninstallAsset { id } => {
            send_toast_action_timeout(
                endpoint,
                &IpcRequest::UninstallAsset {
                    id: id.clone(),
                    clients: Vec::new(),
                    project: None,
                    dry_run: false,
                },
                IPC_LONG_TIMEOUT,
                format!("Uninstalled asset '{id}' from clients"),
                msg_tx,
                RefreshScope::Assets,
            )
            .await
        }
        TuiAction::RemoveAsset { id, uninstall } => {
            send_toast_action_timeout(
                endpoint,
                &IpcRequest::RemoveAsset {
                    id: id.clone(),
                    uninstall,
                },
                IPC_LONG_TIMEOUT,
                format!("Removed asset '{id}'"),
                msg_tx,
                RefreshScope::Assets,
            )
            .await
        }

        // --- System ---
        TuiAction::StartDaemon => {
            let res = daemon_up_silent(paths).await;
            finish_result(res, msg_tx, RefreshScope::All).await
        }
        TuiAction::StopDaemon => {
            let res = daemon_down_silent(paths).await;
            finish_result(res, msg_tx, RefreshScope::All).await
        }
        TuiAction::ReloadConfig => {
            load_local_data(paths, msg_tx).await;
            match notify_reload_silent(paths).await {
                Ok(true) => {
                    send_toast(msg_tx, "Config reloaded in daemon".to_string(), false).await;
                }
                Ok(false) => {
                    send_toast(
                        msg_tx,
                        "Reloaded local config (daemon offline)".to_string(),
                        false,
                    )
                    .await;
                }
                Err(err) => {
                    send_toast(msg_tx, format!("Reload failed: {err}"), true).await;
                }
            }
            Some(RefreshScope::All)
        }
        TuiAction::RunDoctor => {
            let paths_clone = paths.clone();
            let tx_clone = msg_tx.clone();
            tokio::spawn(async move {
                let report = run_doctor(&paths_clone).await;
                let _ = tx_clone.send(BackendMessage::DoctorReport(report)).await;
            });
            None
        }

        // --- Hub / Discover ---
        TuiAction::RefreshHub => {
            let paths_clone = paths.clone();
            let tx_clone = msg_tx.clone();
            tokio::spawn(async move {
                match refresh_hub_cache(&paths_clone).await {
                    Ok(cache) => {
                        let reg_count = cache.entries.len();
                        let entries = merge_catalogs(load_curated_catalog(), cache.entries);
                        let _ = tx_clone
                            .send(BackendMessage::HubRefreshFinished {
                                message: format!(
                                    "Hub refreshed: {reg_count} registry entries ({} total)",
                                    entries.len()
                                ),
                                entries,
                                is_error: false,
                            })
                            .await;
                    }
                    Err(err) => {
                        let _ = tx_clone
                            .send(BackendMessage::HubRefreshFinished {
                                entries: Vec::new(),
                                message: format!("Registry refresh failed: {err}"),
                                is_error: true,
                            })
                            .await;
                    }
                }
            });
            None
        }
        TuiAction::InstallHub {
            entry_id,
            name,
            profile,
            npx,
            env_values,
            secret_env_values,
            header_values,
            secret_header_values,
        } => {
            let entries = load_local_catalog(paths);
            let Some(entry) = entries.into_iter().find(|e| e.id == entry_id) else {
                send_toast(
                    msg_tx,
                    format!("Unknown hub entry '{entry_id}' (press [r] to refresh)"),
                    true,
                )
                .await;
                return None;
            };
            let res = install_hub_entry_silent(
                paths,
                &entry,
                HubInstallOptions {
                    name,
                    profile,
                    npx,
                    disabled: false,
                    env_values,
                    secret_env_values,
                    header_values,
                    secret_header_values,
                },
                false,
            )
            .await;
            finish_result(res, msg_tx, RefreshScope::All).await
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
    send_toast_action_timeout(endpoint, req, IPC_TIMEOUT, ok_message, msg_tx, refresh).await
}

async fn send_toast_action_timeout(
    endpoint: &str,
    req: &IpcRequest,
    timeout: Duration,
    ok_message: String,
    msg_tx: &mpsc::Sender<BackendMessage>,
    refresh: RefreshScope,
) -> Option<RefreshScope> {
    match ipc_request_with_timeout(endpoint, req, timeout).await {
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
    ipc_request_with_timeout(endpoint, req, IPC_TIMEOUT).await
}

async fn ipc_request_with_timeout(
    endpoint: &str,
    req: &IpcRequest,
    timeout: Duration,
) -> Result<IpcResponse, String> {
    tokio::time::timeout(timeout, IpcClient::request(endpoint, req))
        .await
        .map_err(|_| "IPC request timed out".to_string())?
        .map_err(|err| format!("Daemon unreachable: {err}"))
}

async fn refresh_scope(
    endpoint: &str,
    paths: &VaultyPaths,
    scope: RefreshScope,
    msg_tx: &mpsc::Sender<BackendMessage>,
) -> bool {
    match scope {
        RefreshScope::LocalOnly => {
            load_local_data(paths, msg_tx).await;
            true
        }
        RefreshScope::All => {
            load_local_data(paths, msg_tx).await;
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
            fetch_assets(endpoint, msg_tx).await;
            true
        }
        RefreshScope::Servers => fetch_servers(endpoint, msg_tx).await,
        RefreshScope::Clients => fetch_cloud_clients(endpoint, msg_tx).await,
        RefreshScope::Secrets => fetch_secrets(endpoint, msg_tx).await,
        RefreshScope::Approvals => fetch_pending_approvals(endpoint, msg_tx).await,
        RefreshScope::Logs => fetch_audit_logs(endpoint, msg_tx).await,
        RefreshScope::Assets => fetch_assets(endpoint, msg_tx).await,
    }
}

async fn fetch_assets(endpoint: &str, msg_tx: &mpsc::Sender<BackendMessage>) -> bool {
    let list_req = IpcRequest::ListAssets {
        kind: None,
        scope: None,
        client: None,
    };
    let Ok(IpcResponse::Ok { data }) = ipc_request(endpoint, &list_req).await else {
        return false;
    };
    let items: Vec<AssetListItem> = serde_json::from_value(data).unwrap_or_default();

    let status_req = IpcRequest::AssetStatus {
        id: None,
        kind: None,
        client: None,
        project: None,
    };
    let statuses: Vec<AssetTargetStatus> = match ipc_request(endpoint, &status_req).await {
        Ok(IpcResponse::Ok { data }) => serde_json::from_value(data).unwrap_or_default(),
        _ => Vec::new(),
    };

    let _ = msg_tx
        .send(BackendMessage::Assets { items, statuses })
        .await;
    true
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
    use vaulty_core::config::{ApprovalMode, ManagedNpmConfig, ServerConfig, TransportKind};
    use vaulty_core::ipc::{
        ApprovalDecision, DaemonEvent, LogEntryDto, ServerRuntimeState, TunnelStatusSnapshot,
    };
    use vaulty_mcp::secret_proxy::AuditOutcome;

    use crate::daemon::UserSecretMetadata;
    use crate::doctor::{CheckStatus, DoctorCheck, DoctorReport};
    use crate::tui::app::{ActiveModal, ClientsFocus, LogFilter, LogRow, TuiTab};
    use crate::tui::forms::{ConfirmKind, FormKind};

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new_with_kind(code, KeyModifiers::NONE, KeyEventKind::Press)
    }

    fn press_ctrl(c: char) -> KeyEvent {
        KeyEvent::new_with_kind(KeyCode::Char(c), KeyModifiers::CONTROL, KeyEventKind::Press)
    }

    fn key_with_kind(code: KeyCode, kind: KeyEventKind) -> KeyEvent {
        KeyEvent::new_with_kind(code, KeyModifiers::NONE, kind)
    }

    fn type_text(app: &mut AppState, text: &str) {
        for c in text.chars() {
            app.handle_key(press(KeyCode::Char(c)));
        }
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
                command: Some("node".to_string()),
                args: vec!["/state/github/index.js".to_string()],
                env: Default::default(),
                url: None,
                headers: Default::default(),
                lifecycle: Default::default(),
                idle_timeout_secs: 300,
                managed_npm: Some(ManagedNpmConfig {
                    package: "@modelcontextprotocol/server-github".to_string(),
                    package_name: "@modelcontextprotocol/server-github".to_string(),
                    installed_version: "2.0.0".to_string(),
                    bin_name: "mcp-server-github".to_string(),
                    bin_path: "/state/github/index.js".to_string(),
                    run_with_node: true,
                    explicit_bin: None,
                    server_args: Vec::new(),
                }),
            },
        );
        let mut cloud_profile = ProfileConfig {
            servers: vec!["github".to_string()],
            expose_user_secrets: false,
            tools: Default::default(),
            assets: Vec::new(),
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
                approval: ApprovalMode::Always,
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

        app.apply_message(BackendMessage::Assets {
            items: vec![AssetListItem {
                id: "rust-pro".to_string(),
                kind: vaulty_core::config::AssetKind::Skill,
                scope: vaulty_core::config::AssetScope::Global,
                enabled: true,
                sensitive: false,
                description: "Rust coding skill".to_string(),
                tags: vec!["rust".to_string()],
                bundle_sha256: "abcdef1234567890".to_string(),
                clients: vec!["claude_code".to_string(), "cursor".to_string()],
                targets: Vec::new(),
                projects: Vec::new(),
            }],
            statuses: vec![AssetTargetStatus {
                asset_id: "rust-pro".to_string(),
                kind: vaulty_core::config::AssetKind::Skill,
                target_key: "global::claude_code".to_string(),
                client_id: "claude_code".to_string(),
                display_name: "Claude Code".to_string(),
                scope: vaulty_core::config::AssetScope::Global,
                project_root: None,
                path: std::path::PathBuf::from("/Users/alice/.claude/skills/rust-pro"),
                strategy: vaulty_clients::InstallStrategy::DirectoryTree,
                drift: vaulty_assets::DriftStatus::LocalModified,
                vault_sha256: "abcdef1234567890".to_string(),
                state_sha256: Some("abcdef1234567890".to_string()),
                disk_sha256: Some("9999999999999999".to_string()),
            }],
        });

        app.apply_message(BackendMessage::DoctorReport(DoctorReport::from_checks(
            vec![DoctorCheck {
                name: "Vault & Keyring".to_string(),
                status: CheckStatus::Ok,
                message: "ready".to_string(),
                hint: None,
            }],
        )));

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
    fn renders_all_seven_tabs_at_standard_and_compact_sizes() {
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
                        TuiTab::Assets => assert!(rendered.contains("rust-pro")),
                        TuiTab::Logs => {
                            assert!(rendered.contains("APPROVED") || rendered.contains("daemon"));
                        }
                        TuiTab::System => {
                            assert!(rendered.contains("RUNNING") || rendered.contains("Vault"))
                        }
                        TuiTab::Hub => {
                            assert!(rendered.contains("MCP Hub") || rendered.contains("Filesystem"))
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn hub_tab_filters_searches_and_supports_one_click_and_secret_install() {
        let mut app = sample_app();
        app.handle_key(press(KeyCode::Char('8')));
        assert_eq!(app.active_tab, TuiTab::Hub);

        // Search for "filesystem" (no required secrets) -> immediate 1-click install!
        app.handle_key(press(KeyCode::Char('/')));
        type_text(&mut app, "filesystem");
        app.handle_key(press(KeyCode::Enter));
        assert!(!app.hub_search_active);
        let action = app.handle_key(press(KeyCode::Enter)).unwrap();
        assert!(matches!(
            action,
            TuiAction::InstallHub { ref entry_id, npx: false, .. } if entry_id == "filesystem"
        ));

        // Clear search with Esc inside search mode
        app.handle_key(press(KeyCode::Char('/')));
        app.handle_key(press(KeyCode::Esc));
        assert!(app.hub_search.is_empty());

        // Search for "brave-search" (requires secret BRAVE_API_KEY) -> opens masked FormModal!
        app.handle_key(press(KeyCode::Char('/')));
        type_text(&mut app, "brave-search");
        app.handle_key(press(KeyCode::Enter));
        assert!(app.handle_key(press(KeyCode::Char('i'))).is_none());
        assert!(matches!(
            app.modal,
            Some(ActiveModal::Form(ref m))
                if matches!(m.kind, FormKind::InstallHub { ref entry_id } if entry_id == "brave-search")
        ));

        // Fill secret (index 3: alias=0, profile=1, npx=2, BRAVE_API_KEY=3)
        app.handle_key(press(KeyCode::Tab));
        app.handle_key(press(KeyCode::Tab));
        app.handle_key(press(KeyCode::Tab));
        type_text(&mut app, "BSA-secret-123");
        assert!(!format!("{app:?}").contains("BSA-secret-123"));

        let action = app.handle_key(press(KeyCode::Enter)).unwrap();
        assert!(!format!("{action:?}").contains("BSA-secret-123"));
        match action {
            TuiAction::InstallHub {
                entry_id,
                secret_env_values,
                ..
            } => {
                assert_eq!(entry_id, "brave-search");
                assert_eq!(
                    secret_env_values.get("BRAVE_API_KEY").unwrap().as_str(),
                    "BSA-secret-123"
                );
            }
            other => panic!("expected InstallHub, got {other:?}"),
        }

        // Toggle category & featured filters + refresh
        app.handle_key(press(KeyCode::Char('c')));
        assert!(app.hub_category.is_some());
        app.handle_key(press(KeyCode::Char('t')));
        assert!(app.hub_featured_only);
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('r'))),
            Some(TuiAction::RefreshHub)
        ));
    }

    #[test]
    fn servers_tab_supports_add_with_npx_edit_remove_import_and_npm_actions() {
        let mut app = sample_app();
        app.active_tab = TuiTab::Servers;

        // Open AddServer form and submit an npx server with --npx toggled on.
        assert!(app.handle_key(press(KeyCode::Char('a'))).is_none());
        assert!(matches!(
            app.modal,
            Some(ActiveModal::Form(ref m)) if m.kind == FormKind::AddServer
        ));
        type_text(&mut app, "my-mcp");
        app.handle_key(press(KeyCode::Tab)); // transport (stdio)
        app.handle_key(press(KeyCode::Tab)); // target
        type_text(&mut app, "npx");
        app.handle_key(press(KeyCode::Tab)); // args
        type_text(&mut app, "-y @acme/mcp");
        // Advance to npx toggle (last field: index 10)
        for _ in 0..7 {
            app.handle_key(press(KeyCode::Tab));
        }
        app.handle_key(press(KeyCode::Char(' '))); // toggle Keep npx -> true
        let action = app.handle_key(press(KeyCode::Enter)).unwrap();
        match action {
            TuiAction::AddServer(a) => {
                assert_eq!(a.name, "my-mcp");
                assert_eq!(a.command.as_deref(), Some("npx"));
                assert_eq!(a.args, vec!["-y", "@acme/mcp"]);
                assert!(a.npx);
            }
            other => panic!("expected AddServer, got {other:?}"),
        }

        // npm migrate / update shortcuts
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('m'))),
            Some(TuiAction::NpmMigrate { name: Some(ref n) }) if n == "github"
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('M'))),
            Some(TuiAction::NpmMigrate { name: None })
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('u'))),
            Some(TuiAction::NpmUpdate { name: Some(ref n) }) if n == "github"
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('U'))),
            Some(TuiAction::NpmUpdate { name: None })
        ));

        // Remove server confirm modal
        assert!(app.handle_key(press(KeyCode::Char('d'))).is_none());
        assert!(matches!(
            app.modal,
            Some(ActiveModal::Confirm(ref c)) if matches!(c.kind, ConfirmKind::RemoveServer { .. })
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('y'))),
            Some(TuiAction::RemoveServer { ref name }) if name == "github"
        ));

        // Import modal
        assert!(app.handle_key(press(KeyCode::Char('i'))).is_none());
        assert!(matches!(
            app.modal,
            Some(ActiveModal::Form(ref m)) if m.kind == FormKind::ImportServers
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Enter)),
            Some(TuiAction::ImportServers {
                dry_run: false,
                npx: false,
                ..
            })
        ));
    }

    #[test]
    fn clients_profiles_logs_system_and_help_actions_work() {
        let mut app = sample_app();

        // Clients: local connect & disconnect, focus switch, cloud pair & revoke
        app.handle_key(press(KeyCode::Char('2')));
        assert_eq!(app.active_tab, TuiTab::Clients);
        assert_eq!(app.clients_focus, ClientsFocus::Local);

        assert!(app.handle_key(press(KeyCode::Char('c'))).is_none());
        assert!(matches!(
            app.handle_key(press(KeyCode::Enter)),
            Some(TuiAction::ConnectClient(ref a)) if a.client == "claude_code"
        ));
        assert!(app.handle_key(press(KeyCode::Char('d'))).is_none());
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('y'))),
            Some(TuiAction::DisconnectClient { ref client_id }) if client_id == "claude_code"
        ));

        app.handle_key(press(KeyCode::Char('f')));
        assert_eq!(app.clients_focus, ClientsFocus::Cloud);
        assert!(app.handle_key(press(KeyCode::Char('p'))).is_none());
        assert!(matches!(
            app.handle_key(press(KeyCode::Enter)),
            Some(TuiAction::StartPairing { ref profile, ttl_secs: 300 }) if profile == "cloud-safe"
        ));
        assert!(app.handle_key(press(KeyCode::Char('x'))).is_none());
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('y'))),
            Some(TuiAction::RevokeCloudClient { ref client_id }) if client_id == "cloud-1"
        ));

        // Profiles: toggle secrets, create profile, toggle server, set tool rule
        app.handle_key(press(KeyCode::Char('4')));
        assert_eq!(app.active_tab, TuiTab::Profiles);
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('x'))),
            Some(TuiAction::SetProfileExposeSecrets { ref name, expose: true }) if name == "cloud-safe"
        ));
        assert!(app.handle_key(press(KeyCode::Char('s'))).is_none());
        assert!(matches!(
            app.handle_key(press(KeyCode::Enter)),
            Some(TuiAction::ToggleProfileServer { ref profile, ref server }) if profile == "cloud-safe" && server == "github"
        ));
        app.handle_key(press(KeyCode::Esc));

        // Logs: filter & follow
        app.handle_key(press(KeyCode::Char('6')));
        assert_eq!(app.active_tab, TuiTab::Logs);
        assert_eq!(app.log_filter, LogFilter::All);
        app.handle_key(press(KeyCode::Char('l')));
        assert_eq!(app.log_filter, LogFilter::Audit);
        app.handle_key(press(KeyCode::Char('f')));
        assert!(!app.log_follow);
        app.logs.push_back(LogRow {
            timestamp_unix: 1_800_000_001,
            level: "audit".to_string(),
            source: "audit/default".to_string(),
            message: "extra".to_string(),
        });
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('r'))),
            Some(TuiAction::RefreshLogs)
        ));

        // System: start, stop (confirm), reload, doctor
        app.handle_key(press(KeyCode::Char('7')));
        assert_eq!(app.active_tab, TuiTab::System);
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('s'))),
            Some(TuiAction::StartDaemon)
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('c'))),
            Some(TuiAction::ReloadConfig)
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('d'))),
            Some(TuiAction::RunDoctor)
        ));
        assert!(app.handle_key(press(KeyCode::Char('x'))).is_none());
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('y'))),
            Some(TuiAction::StopDaemon)
        ));

        // Help overlay renders and closes
        app.handle_key(press(KeyCode::Char('?')));
        assert!(matches!(app.modal, Some(ActiveModal::Help(_))));
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| ui::render(f, &app)).unwrap();
        assert!(buffer_to_string(&terminal).contains("Vaulty TUI Help"));
        app.handle_key(press(KeyCode::Esc));
        assert!(app.modal.is_none());
    }

    #[test]
    fn masked_secret_input_never_renders_or_leaks_plaintext() {
        let secret = "4111222233334444";
        let mut app = sample_app();
        app.active_tab = TuiTab::Secrets;
        assert!(app.handle_key(press(KeyCode::Char('a'))).is_none());

        type_text(&mut app, "CARD_TEST");
        app.handle_key(press(KeyCode::Tab)); // kind
        app.handle_key(press(KeyCode::Char(' '))); // -> infra
        app.handle_key(press(KeyCode::Tab)); // value
        type_text(&mut app, secret);

        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| ui::render(f, &app)).unwrap();
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains("****************"));
        assert!(!rendered.contains(secret));

        let dbg = format!("{app:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("[REDACTED]"));

        let action = app.handle_key(press(KeyCode::Enter)).unwrap();
        assert!(app.modal.is_none());
        assert!(!format!("{action:?}").contains(secret));
        match action {
            TuiAction::SetSecret {
                namespace,
                key,
                value,
                ..
            } => {
                assert_eq!(namespace, "infra");
                assert_eq!(key, "CARD_TEST");
                assert_eq!(value.unwrap().as_str(), secret);
            }
            other => panic!("expected SetSecret action, got {other:?}"),
        }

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
    fn masked_unlock_passphrase_never_renders_or_leaks_plaintext() {
        let pass = "super-secret-passphrase-xyz";
        let mut app = sample_app();
        app.active_tab = TuiTab::Secrets;
        app.handle_key(press(KeyCode::Char('u')));
        type_text(&mut app, pass);

        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| ui::render(f, &app)).unwrap();
        let rendered = buffer_to_string(&terminal);
        assert!(rendered.contains(&"*".repeat(pass.len())));
        assert!(!rendered.contains(pass));

        let action = app.handle_key(press(KeyCode::Enter)).unwrap();
        assert!(!format!("{action:?}").contains(pass));
        match action {
            TuiAction::UnlockVault { passphrase } => {
                assert_eq!(passphrase.unwrap().as_str(), pass);
            }
            other => panic!("expected UnlockVault action, got {other:?}"),
        }
    }

    #[test]
    fn global_approval_modal_overrides_forms_and_all_tabs() {
        let mut app = sample_app();
        app.active_tab = TuiTab::Secrets;
        app.handle_key(press(KeyCode::Char('a')));
        app.handle_key(press(KeyCode::Tab));
        app.handle_key(press(KeyCode::Tab));
        type_text(&mut app, "secret-val");

        app.apply_event(DaemonEvent::ApprovalRequested(sample_approval()));
        assert!(!format!("{app:?}").contains("secret-one-time-tok"));
        assert!(!format!("{app:?}").contains("secret-val"));

        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        for tab in TuiTab::ALL {
            app.active_tab = tab;
            terminal.draw(|f| ui::render(f, &app)).unwrap();
            let rendered = buffer_to_string(&terminal);
            assert!(rendered.contains("APPROVAL REQUIRED"));
            assert!(!rendered.contains("secret-val"));
        }

        // Release & repeat ignored
        assert!(app
            .handle_key(key_with_kind(KeyCode::Char('y'), KeyEventKind::Release))
            .is_none());

        let a1 = app.handle_key(press(KeyCode::Char('y'))).unwrap();
        assert!(matches!(
            a1,
            TuiAction::ResolveApproval {
                decision: ApprovalDecision::ApproveOnce,
                ..
            }
        ));
        // Underlying form modal is preserved after approval resolves!
        assert!(matches!(
            app.modal,
            Some(ActiveModal::Form(ref m)) if m.kind == FormKind::AddSecret
        ));
    }

    #[test]
    fn assets_tab_full_actions_and_remove_uninstall_option_work() {
        let mut app = sample_app();
        app.handle_key(press(KeyCode::Char('5')));
        assert_eq!(app.active_tab, TuiTab::Assets);

        assert!(matches!(
            app.handle_key(press(KeyCode::Char('s'))),
            Some(TuiAction::SyncAssets { id: Some(ref id), .. }) if id == "rust-pro"
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('S'))),
            Some(TuiAction::SyncAssets { id: None, .. })
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('p'))),
            Some(TuiAction::PullAsset { ref id, ref from }) if id == "rust-pro" && from == "claude_code"
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('e'))),
            Some(TuiAction::ToggleAsset { ref id, enabled: false }) if id == "rust-pro"
        ));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('r'))),
            Some(TuiAction::RefreshAssets)
        ));

        // Inspect modal
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('v'))),
            Some(TuiAction::InspectAsset { ref id, cat_file: None, .. }) if id == "rust-pro"
        ));
        assert!(matches!(app.modal, Some(ActiveModal::AssetInspect(_))));
        app.handle_key(press(KeyCode::Esc));

        // Remove with uninstall toggle checked
        app.handle_key(press(KeyCode::Char('d')));
        app.handle_key(press(KeyCode::Char(' '))); // check "Also uninstall"
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('y'))),
            Some(TuiAction::RemoveAsset { ref id, uninstall: true }) if id == "rust-pro"
        ));

        // Uninstall confirm
        app.handle_key(press(KeyCode::Char('u')));
        assert!(matches!(
            app.handle_key(press(KeyCode::Char('y'))),
            Some(TuiAction::UninstallAsset { ref id }) if id == "rust-pro"
        ));
    }
}
