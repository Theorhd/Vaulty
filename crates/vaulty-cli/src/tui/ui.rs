use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState,
    Tabs, Wrap,
};
use ratatui::Frame;
use vaulty_assets::DriftStatus;
use vaulty_core::config::TransportKind;
use vaulty_core::ipc::{ApprovalRequestDto, ServerRuntimeState};

use crate::doctor::CheckStatus;
use crate::npm_installer::is_npx_command;

use super::app::{
    help_lines_for, ActiveModal, AppState, ClientsFocus, PairingModal, TuiTab, UnlockModal,
};
use super::forms::{AssetInspectModal, ConfirmModal, FormModal, HelpModal, SelectModal};

const BORDER_STYLE: Style = Style::new().fg(Color::DarkGray);
const FOCUSED_BORDER_STYLE: Style = Style::new().fg(Color::Cyan);
const HEADER_STYLE: Style = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);
const SELECTED_STYLE: Style = Style::new()
    .add_modifier(Modifier::REVERSED)
    .add_modifier(Modifier::BOLD);

/// Renders the entire Vaulty TUI frame without mutating application state.
pub fn render(frame: &mut Frame<'_>, app: &AppState) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let header_height = if area.height >= 8 { 3 } else { 1 };
    let footer_height = if area.height >= 10 {
        3
    } else if area.height >= 5 {
        2
    } else {
        1
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_height),
            Constraint::Min(1),
            Constraint::Length(footer_height),
        ])
        .split(area);

    render_header(frame, app, chunks[0], header_height >= 3);
    render_body(frame, app, chunks[1]);
    render_footer(frame, app, chunks[2]);

    if let Some(ref modal) = app.modal {
        match modal {
            ActiveModal::Form(m) => render_form_modal(frame, m, area),
            ActiveModal::Confirm(m) => render_confirm_modal(frame, m, area),
            ActiveModal::Select(m) => render_select_modal(frame, m, area),
            ActiveModal::Unlock(m) => render_unlock_modal(frame, m, area),
            ActiveModal::Pairing(m) => render_pairing_modal(frame, m, app.now_unix, area),
            ActiveModal::AssetInspect(m) => render_asset_inspect_modal(frame, m, area),
            ActiveModal::Help(m) => render_help_modal(frame, m, app.active_tab, area),
        }
    }

    // Global priority Approval Modal ALWAYS renders on top when any approval is pending.
    if let Some(req) = app.pending_approvals.first() {
        render_approval_modal(frame, req, app.pending_approvals.len(), app.now_unix, area);
    }
}

fn render_header(frame: &mut Frame<'_>, app: &AppState, area: Rect, bordered: bool) {
    let compact = area.width < 78;
    let titles: Vec<Line<'_>> = TuiTab::ALL
        .iter()
        .enumerate()
        .map(|(idx, tab)| {
            if compact {
                Line::from(format!("{} ", idx + 1))
            } else {
                Line::from(format!(" {} {} ", idx + 1, tab.label()))
            }
        })
        .collect();

    let status_tag = if app.connected {
        Span::styled(
            " CONNECTED ",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " OFFLINE ",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )
    };

    let mut tabs = Tabs::new(titles)
        .select(app.active_tab.index())
        .style(Style::default())
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
        )
        .divider(Span::styled("|", Style::default().fg(Color::DarkGray)));

    if bordered {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(BORDER_STYLE)
            .title(Line::from(vec![
                Span::styled(
                    " Vaulty ",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                status_tag,
                Span::styled("  [?] Help ", Style::default().fg(Color::DarkGray)),
            ]));
        tabs = tabs.block(block);
    }

    frame.render_widget(tabs, area);
}

fn render_body(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    match app.active_tab {
        TuiTab::Servers => render_servers_tab(frame, app, area),
        TuiTab::Clients => render_clients_tab(frame, app, area),
        TuiTab::Secrets => render_secrets_tab(frame, app, area),
        TuiTab::Profiles => render_profiles_tab(frame, app, area),
        TuiTab::Assets => render_assets_tab(frame, app, area),
        TuiTab::Logs => render_logs_tab(frame, app, area),
        TuiTab::System => render_system_tab(frame, app, area),
        TuiTab::Hub => render_hub_tab(frame, app, area),
    }
}

fn render_hub_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(4)])
        .split(area);

    let trend_label = if app.hub_featured_only {
        "Top Trends"
    } else {
        "All"
    };
    let refresh_label = if app.hub_refreshing {
        " | syncing..."
    } else {
        ""
    };
    let search_display = if app.hub_search_active {
        format!("{}_", app.hub_search)
    } else if app.hub_search.is_empty() {
        "(press / to search)".to_string()
    } else {
        app.hub_search.clone()
    };
    let skills_count = app
        .hub_entries
        .iter()
        .filter(|e| e.category == crate::hub_catalog::HubCategory::Skills)
        .count();
    let filter_line = Line::from(vec![
        Span::styled(" Search: ", HEADER_STYLE),
        Span::styled(
            search_display,
            if app.hub_search_active {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default().fg(Color::Reset)
            },
        ),
        Span::raw(format!(
            "   |   View: {trend_label}{refresh_label}   |   [s] Skills ({skills_count})"
        )),
    ]);

    let mut cat_spans: Vec<Span<'_>> = vec![Span::styled(" Categories: ", HEADER_STYLE)];
    let all_style = if app.hub_category.is_none() {
        SELECTED_STYLE
    } else {
        Style::default().fg(Color::DarkGray)
    };
    cat_spans.push(Span::styled(" All ", all_style));
    cat_spans.push(Span::raw(" "));
    for cat in crate::hub_catalog::HubCategory::ALL {
        let style = if app.hub_category == Some(cat) {
            SELECTED_STYLE
        } else if cat == crate::hub_catalog::HubCategory::Skills {
            Style::default().fg(Color::Magenta)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        cat_spans.push(Span::styled(format!(" {} ", cat.label()), style));
        cat_spans.push(Span::raw(" "));
    }
    let category_line = Line::from(cat_spans);

    let filter_block = Block::default()
        .borders(Borders::ALL)
        .border_style(if app.hub_search_active {
            FOCUSED_BORDER_STYLE
        } else {
            BORDER_STYLE
        })
        .title(" MCP & Skills Hub ");
    frame.render_widget(
        Paragraph::new(vec![filter_line, category_line]).block(filter_block),
        outer[0],
    );

    let direction = if area.width < 74 {
        Direction::Vertical
    } else {
        Direction::Horizontal
    };
    let panes = Layout::default()
        .direction(direction)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(outer[1]);

    let filtered = app.filtered_hub_entries();
    let list_block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(format!(" Catalog ({}) ", filtered.len()));

    if filtered.is_empty() {
        frame.render_widget(
            Paragraph::new("No matching MCP servers. Press [/] to change search, [c] category, or [r] to refresh registry.")
                .style(Style::default().fg(Color::DarkGray))
                .wrap(Wrap { trim: true })
                .block(list_block),
            panes[0],
        );
    } else {
        let header = Row::new(["", "Name", "Category", "Mode", "Status"])
            .style(HEADER_STYLE)
            .height(1);
        let rows: Vec<Row<'_>> = filtered
            .iter()
            .map(|entry| {
                let star = if entry.featured { "★" } else { " " };
                let installed = app.config.servers.contains_key(&entry.id);
                let (status_label, status_color) = if entry.install.is_skill() {
                    ("SKILL", Color::Magenta)
                } else if installed {
                    ("INSTALLED", Color::Green)
                } else if entry.has_required_inputs() {
                    ("KEYS REQ", Color::Yellow)
                } else {
                    ("1-CLICK", Color::Cyan)
                };
                Row::new([
                    Cell::from(Span::styled(star, Style::default().fg(Color::Yellow))),
                    Cell::from(truncate_chars(&entry.name, 22)),
                    Cell::from(entry.category.label()),
                    Cell::from(entry.install.mode_label()),
                    Cell::from(Span::styled(
                        status_label,
                        Style::default().fg(status_color),
                    )),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(2),
                Constraint::Percentage(38),
                Constraint::Length(12),
                Constraint::Length(6),
                Constraint::Length(10),
            ],
        )
        .header(header)
        .block(list_block)
        .row_highlight_style(SELECTED_STYLE)
        .highlight_symbol("> ");

        let mut state = TableState::default()
            .with_selected(Some(app.selected_hub.min(filtered.len().saturating_sub(1))));
        frame.render_stateful_widget(table, panes[0], &mut state);
    }

    let detail_block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(" Details & 1-Click Install ");

    if let Some(entry) = filtered.get(app.selected_hub.min(filtered.len().saturating_sub(1))) {
        let mut lines = vec![
            Line::from(vec![
                Span::styled(&entry.name, HEADER_STYLE),
                Span::raw(format!("  ({})", entry.id)),
            ]),
            Line::from(vec![
                Span::styled("Category: ", HEADER_STYLE),
                Span::raw(entry.category.label()),
                Span::raw("  |  "),
                Span::styled("Source: ", HEADER_STYLE),
                Span::raw(entry.source.label()),
            ]),
            Line::from(vec![
                Span::styled("Author:   ", HEADER_STYLE),
                Span::raw(if entry.publisher.is_empty() {
                    "-"
                } else {
                    entry.publisher.as_str()
                }),
            ]),
        ];
        if let Some(ref ver) = entry.version {
            lines.push(Line::from(vec![
                Span::styled("Version:  ", HEADER_STYLE),
                Span::raw(ver.as_str()),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(entry.description.as_str()));
        lines.push(Line::from(""));

        let spec_summary = match &entry.install {
            crate::hub_catalog::HubInstallSpec::Npm { package, args } => {
                if args.is_empty() {
                    format!("npm: {package} (local install)")
                } else {
                    format!("npm: {package} {}", args.join(" "))
                }
            }
            crate::hub_catalog::HubInstallSpec::Command { command, args } => {
                format!("{command} {}", args.join(" "))
            }
            crate::hub_catalog::HubInstallSpec::RemoteHttp { url } => format!("http: {url}"),
            crate::hub_catalog::HubInstallSpec::RemoteSse { url } => format!("sse: {url}"),
            crate::hub_catalog::HubInstallSpec::Skill { repo, skill } => match skill {
                Some(s) if !s.trim().is_empty() => format!("npx skills add {repo} --skill {s}"),
                _ => format!("npx skills add {repo}"),
            },
        };
        lines.push(Line::from(vec![
            Span::styled("Install:  ", HEADER_STYLE),
            Span::raw(spec_summary),
        ]));

        if !entry.env_vars.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Env vars:", HEADER_STYLE)));
            for v in &entry.env_vars {
                let tag = match (v.required, v.is_secret) {
                    (true, true) => "[req, secret]",
                    (true, false) => "[req]",
                    (false, true) => "[opt, secret]",
                    (false, false) => "[opt]",
                };
                lines.push(Line::from(format!("  {} {}", v.name, tag)));
            }
        }
        if !entry.headers.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Headers:", HEADER_STYLE)));
            for h in &entry.headers {
                let tag = if h.is_secret { "[secret]" } else { "[header]" };
                lines.push(Line::from(format!("  {} {}", h.name, tag)));
            }
        }
        if !entry.tags.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled("Tags: ", HEADER_STYLE),
                Span::raw(entry.tags.join(", ")),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            if entry.install.is_skill() {
                "[Enter/i] Install Skill (via npx skills add)"
            } else if entry.has_inputs() {
                "[Enter/i] Configure & Install (secrets stored encrypted)"
            } else {
                "[Enter/i] 1-Click Install (local npm by default)"
            },
            Style::default().fg(Color::Green),
        )));

        frame.render_widget(
            Paragraph::new(lines)
                .block(detail_block)
                .wrap(Wrap { trim: true }),
            panes[1],
        );
    } else {
        frame.render_widget(
            Paragraph::new("Select an MCP server to view details.")
                .style(Style::default().fg(Color::DarkGray))
                .block(detail_block),
            panes[1],
        );
    }
}

fn render_servers_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let names = app.server_names();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(format!(" MCP Servers ({}) ", names.len()));

    if names.is_empty() {
        let msg = "No MCP servers configured. Press [a] to add a server or [i] to import from local clients.";
        let empty = Paragraph::new(msg).block(block).wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }

    let compact = area.width < 72;
    let header = if compact {
        Row::new(vec!["Name", "State", "On"])
            .style(HEADER_STYLE)
            .height(1)
    } else {
        Row::new(vec![
            "Name", "State", "On", "Mode", "Tools", "Latency", "Info",
        ])
        .style(HEADER_STYLE)
        .height(1)
    };

    let rows: Vec<Row<'_>> = names
        .iter()
        .map(|name| {
            let cfg = app.config.servers.get(name);
            let status = app.server_status(name);
            let enabled = cfg
                .map(|c| c.enabled)
                .or_else(|| status.map(|s| s.enabled))
                .unwrap_or(false);
            let (state_text, state_style) = match status.map(|s| s.state) {
                Some(ServerRuntimeState::Ready) => ("READY", Style::default().fg(Color::Green)),
                Some(ServerRuntimeState::Starting) => {
                    ("STARTING", Style::default().fg(Color::Yellow))
                }
                Some(ServerRuntimeState::Degraded) => {
                    ("DEGRADED", Style::default().fg(Color::Yellow))
                }
                Some(ServerRuntimeState::Failed) => ("FAILED", Style::default().fg(Color::Red)),
                Some(ServerRuntimeState::Stopping) => {
                    ("STOPPING", Style::default().fg(Color::DarkGray))
                }
                Some(ServerRuntimeState::Stopped) => {
                    ("STOPPED", Style::default().fg(Color::DarkGray))
                }
                None => ("OFFLINE", Style::default().fg(Color::DarkGray)),
            };
            let enabled_text = if enabled { "yes" } else { "no" };

            if compact {
                Row::new(vec![
                    Cell::from(name.as_str()),
                    Cell::from(Span::styled(state_text, state_style)),
                    Cell::from(enabled_text),
                ])
            } else {
                let mode_text = match cfg {
                    Some(c) if c.managed_npm.is_some() => {
                        let npm = c.managed_npm.as_ref();
                        npm.map(|n| format!("local {}@{}", n.package_name, n.installed_version))
                            .unwrap_or_else(|| "local npm".to_string())
                    }
                    Some(c)
                        if c.transport == TransportKind::Stdio
                            && c.command.as_deref().is_some_and(is_npx_command) =>
                    {
                        "npx".to_string()
                    }
                    Some(c) => format!("{:?}", c.transport).to_ascii_lowercase(),
                    None => "-".to_string(),
                };
                let tools = status
                    .map(|s| s.tool_count.to_string())
                    .unwrap_or_else(|| "-".to_string());
                let latency = status
                    .and_then(|s| s.avg_latency_ms)
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "-".to_string());
                let info = status
                    .and_then(|s| s.last_error.as_deref())
                    .or_else(|| cfg.and_then(|c| c.url.as_deref().or(c.command.as_deref())))
                    .unwrap_or("-");

                Row::new(vec![
                    Cell::from(name.as_str()),
                    Cell::from(Span::styled(state_text, state_style)),
                    Cell::from(enabled_text),
                    Cell::from(truncate_chars(&mode_text, 22)),
                    Cell::from(tools),
                    Cell::from(latency),
                    Cell::from(truncate_chars(info, 28)),
                ])
            }
        })
        .collect();

    let widths: Vec<Constraint> = if compact {
        vec![
            Constraint::Min(10),
            Constraint::Length(10),
            Constraint::Length(4),
        ]
    } else {
        vec![
            Constraint::Percentage(18),
            Constraint::Length(10),
            Constraint::Length(4),
            Constraint::Length(22),
            Constraint::Length(6),
            Constraint::Length(8),
            Constraint::Min(10),
        ]
    };

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(SELECTED_STYLE)
        .highlight_symbol("> ");

    let mut state = TableState::default();
    state.select(Some(app.selected_server.min(names.len().saturating_sub(1))));
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_clients_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(area);

    let compact = area.width < 65;
    let local_focused = app.clients_focus == ClientsFocus::Local;

    let local_block = Block::default()
        .borders(Borders::ALL)
        .border_style(if local_focused {
            FOCUSED_BORDER_STYLE
        } else {
            BORDER_STYLE
        })
        .title(if local_focused {
            " Local MCP Clients [FOCUSED] "
        } else {
            " Local MCP Clients "
        });

    if app.local_clients.is_empty() {
        frame.render_widget(
            Paragraph::new("No local clients scanned yet.").block(local_block),
            chunks[0],
        );
    } else {
        let header = if compact {
            Row::new(vec!["Client", "Inst", "Conn"])
                .style(HEADER_STYLE)
                .height(1)
        } else {
            Row::new(vec!["Client", "Installed", "Connected", "Profile", "Path"])
                .style(HEADER_STYLE)
                .height(1)
        };
        let rows: Vec<Row<'_>> = app
            .local_clients
            .iter()
            .map(|c| {
                let installed = if c.installed { "yes" } else { "no" };
                let connected = if c.connected { "yes" } else { "no" };
                let connected_style = if c.connected {
                    Style::default().fg(Color::Green)
                } else {
                    Style::default().fg(Color::DarkGray)
                };
                if compact {
                    Row::new(vec![
                        Cell::from(c.display_name.as_str()),
                        Cell::from(installed),
                        Cell::from(Span::styled(connected, connected_style)),
                    ])
                } else {
                    Row::new(vec![
                        Cell::from(c.display_name.as_str()),
                        Cell::from(installed),
                        Cell::from(Span::styled(connected, connected_style)),
                        Cell::from(c.profile.as_deref().unwrap_or("-")),
                        Cell::from(c.config_path.as_str()),
                    ])
                }
            })
            .collect();
        let widths: Vec<Constraint> = if compact {
            vec![
                Constraint::Min(12),
                Constraint::Length(5),
                Constraint::Length(5),
            ]
        } else {
            vec![
                Constraint::Percentage(22),
                Constraint::Length(10),
                Constraint::Length(10),
                Constraint::Length(12),
                Constraint::Min(10),
            ]
        };
        let mut table = Table::new(rows, widths).header(header).block(local_block);
        if local_focused {
            table = table
                .row_highlight_style(SELECTED_STYLE)
                .highlight_symbol("> ");
        }
        let mut state = TableState::default();
        state.select(Some(
            app.selected_local_client
                .min(app.local_clients.len().saturating_sub(1)),
        ));
        frame.render_stateful_widget(table, chunks[0], &mut state);
    }

    let cloud_focused = app.clients_focus == ClientsFocus::Cloud;
    let cloud_block = Block::default()
        .borders(Borders::ALL)
        .border_style(if cloud_focused {
            FOCUSED_BORDER_STYLE
        } else {
            BORDER_STYLE
        })
        .title(if cloud_focused {
            " Cloud Clients (OAuth) [FOCUSED] "
        } else {
            " Cloud Clients (OAuth) "
        });

    if app.cloud_clients.is_empty() {
        let msg = if app.connected {
            "No paired cloud clients. Press [p] to start a 6-digit pairing PIN session."
        } else {
            "Daemon offline — cloud clients unavailable."
        };
        frame.render_widget(
            Paragraph::new(msg)
                .block(cloud_block)
                .wrap(Wrap { trim: true }),
            chunks[1],
        );
    } else {
        let header = if compact {
            Row::new(vec!["Name", "Profile"])
                .style(HEADER_STYLE)
                .height(1)
        } else {
            Row::new(vec!["ID", "Name", "Profile", "Created", "Last Used"])
                .style(HEADER_STYLE)
                .height(1)
        };
        let rows: Vec<Row<'_>> = app
            .cloud_clients
            .iter()
            .map(|c| {
                if compact {
                    Row::new(vec![
                        Cell::from(c.client_name.as_str()),
                        Cell::from(c.profile.as_str()),
                    ])
                } else {
                    let last_used = c
                        .last_used_unix
                        .map(|ts| ts.to_string())
                        .unwrap_or_else(|| "never".to_string());
                    Row::new(vec![
                        Cell::from(c.client_id.as_str()),
                        Cell::from(c.client_name.as_str()),
                        Cell::from(c.profile.as_str()),
                        Cell::from(c.created_at_unix.to_string()),
                        Cell::from(last_used),
                    ])
                }
            })
            .collect();
        let widths: Vec<Constraint> = if compact {
            vec![Constraint::Min(12), Constraint::Length(12)]
        } else {
            vec![
                Constraint::Percentage(24),
                Constraint::Percentage(26),
                Constraint::Length(14),
                Constraint::Length(12),
                Constraint::Min(10),
            ]
        };
        let mut table = Table::new(rows, widths).header(header).block(cloud_block);
        if cloud_focused {
            table = table
                .row_highlight_style(SELECTED_STYLE)
                .highlight_symbol("> ");
        }

        let mut state = TableState::default();
        state.select(Some(
            app.selected_cloud_client
                .min(app.cloud_clients.len().saturating_sub(1)),
        ));
        frame.render_stateful_widget(table, chunks[1], &mut state);
    }
}

fn render_secrets_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let lock_label = if app.vault_unlocked {
        " UNLOCKED "
    } else {
        " LOCKED "
    };
    let lock_style = if app.vault_unlocked {
        Style::default().fg(Color::Green)
    } else {
        Style::default().fg(Color::Yellow)
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(Line::from(vec![
            Span::raw(" Secrets (metadata only) "),
            Span::styled(lock_label, lock_style),
        ]));

    if app.secrets.is_empty() {
        let msg = if !app.connected {
            "Daemon offline — secret metadata unavailable."
        } else if !app.vault_unlocked {
            "Vault is locked. Press [u] to unlock or [a] to add after unlocking."
        } else {
            "No secrets stored yet. Press [a] to add a secret."
        };
        frame.render_widget(
            Paragraph::new(msg).block(block).wrap(Wrap { trim: true }),
            area,
        );
        return;
    }

    let compact = area.width < 65;
    let header = if compact {
        Row::new(vec!["Key", "Kind", "Stored"])
            .style(HEADER_STYLE)
            .height(1)
    } else {
        Row::new(vec![
            "Key",
            "Kind",
            "Label",
            "Allowed Tools",
            "Approval",
            "Stored",
        ])
        .style(HEADER_STYLE)
        .height(1)
    };

    let rows: Vec<Row<'_>> = app
        .secrets
        .iter()
        .map(|row| {
            let stored = if row.has_value { "yes" } else { "no" };
            if compact {
                Row::new(vec![
                    Cell::from(row.key.as_str()),
                    Cell::from(row.namespace.label()),
                    Cell::from(stored),
                ])
            } else {
                let tools = if row.allowed_tools.is_empty() {
                    "-".to_string()
                } else {
                    row.allowed_tools.join(", ")
                };
                let approval = format!("{:?}", row.approval).to_ascii_lowercase();
                Row::new(vec![
                    Cell::from(row.key.as_str()),
                    Cell::from(row.namespace.label()),
                    Cell::from(row.label.as_str()),
                    Cell::from(truncate_chars(&tools, 26)),
                    Cell::from(approval),
                    Cell::from(stored),
                ])
            }
        })
        .collect();

    let widths: Vec<Constraint> = if compact {
        vec![
            Constraint::Min(12),
            Constraint::Length(6),
            Constraint::Length(6),
        ]
    } else {
        vec![
            Constraint::Percentage(22),
            Constraint::Length(7),
            Constraint::Percentage(22),
            Constraint::Min(12),
            Constraint::Length(9),
            Constraint::Length(7),
        ]
    };

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(SELECTED_STYLE)
        .highlight_symbol("> ");

    let mut state = TableState::default();
    state.select(Some(
        app.selected_secret.min(app.secrets.len().saturating_sub(1)),
    ));
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_profiles_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let direction = if area.width < 70 {
        Direction::Vertical
    } else {
        Direction::Horizontal
    };
    let constraints = if area.width < 70 {
        [Constraint::Percentage(40), Constraint::Percentage(60)]
    } else {
        [Constraint::Percentage(32), Constraint::Percentage(68)]
    };
    let chunks = Layout::default()
        .direction(direction)
        .constraints(constraints)
        .split(area);

    let names = app.profile_names();
    let list_block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(" Profiles ");

    if names.is_empty() {
        frame.render_widget(
            Paragraph::new("No profiles configured. Press [a] to create one.").block(list_block),
            chunks[0],
        );
        frame.render_widget(
            Paragraph::new("-").block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(BORDER_STYLE)
                    .title(" Profile Details "),
            ),
            chunks[1],
        );
        return;
    }

    let items: Vec<ListItem<'_>> = names
        .iter()
        .map(|name| ListItem::new(name.to_string()))
        .collect();
    let list = List::new(items)
        .block(list_block)
        .highlight_style(SELECTED_STYLE)
        .highlight_symbol("> ");

    let selected = app.selected_profile.min(names.len().saturating_sub(1));
    let mut state = ListState::default();
    state.select(Some(selected));
    frame.render_stateful_widget(list, chunks[0], &mut state);

    let detail_block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(format!(" Profile: {} ", names[selected]));

    let mut lines = Vec::new();
    if let Some(profile) = app.config.profiles.get(names[selected]) {
        let expose_span = if profile.expose_user_secrets {
            Span::styled("enabled", Style::default().fg(Color::Green))
        } else {
            Span::styled("disabled", Style::default().fg(Color::DarkGray))
        };
        lines.push(Line::from(vec![
            Span::styled("Expose user secrets: ", Style::default().fg(Color::Cyan)),
            expose_span,
        ]));
        let servers = if profile.servers.is_empty() {
            "(none)".to_string()
        } else {
            profile.servers.join(", ")
        };
        lines.push(Line::from(vec![
            Span::styled("Servers: ", Style::default().fg(Color::Cyan)),
            Span::raw(servers),
        ]));
        let assets = if profile.assets.is_empty() {
            "(none)".to_string()
        } else {
            profile.assets.join(", ")
        };
        lines.push(Line::from(vec![
            Span::styled("Assets:  ", Style::default().fg(Color::Cyan)),
            Span::raw(assets),
        ]));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("Tool rules:", HEADER_STYLE)));
        if profile.tools.is_empty() {
            lines.push(Line::from("  (all tools allowed by default)"));
        } else {
            for (srv, filter) in &profile.tools {
                let allow = if filter.allow.is_empty() {
                    "*".to_string()
                } else {
                    filter.allow.join(", ")
                };
                let deny = if filter.deny.is_empty() {
                    "-".to_string()
                } else {
                    filter.deny.join(", ")
                };
                lines.push(Line::from(format!(
                    "  {srv}: allow=[{allow}] deny=[{deny}]"
                )));
            }
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(detail_block)
            .wrap(Wrap { trim: true }),
        chunks[1],
    );
}

fn render_assets_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let direction = if area.width < 70 {
        Direction::Vertical
    } else {
        Direction::Horizontal
    };
    let panes = Layout::default()
        .direction(direction)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    let left_block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(format!(
            " Encrypted Assets & Skills ({}) ",
            app.assets.len()
        ));

    if app.assets.is_empty() {
        let empty = Paragraph::new(
            "No assets stored yet.\nPress [a] to add one or [i] to import from local clients.",
        )
        .style(Style::default().fg(Color::DarkGray))
        .wrap(Wrap { trim: true })
        .block(left_block);
        frame.render_widget(empty, panes[0]);
    } else {
        let header = Row::new(["ID", "Type", "Scope", "Status", "Targets"])
            .style(HEADER_STYLE)
            .bottom_margin(1);
        let rows: Vec<Row<'_>> = app
            .assets
            .iter()
            .map(|asset| {
                let target_rows = app.statuses_for_asset(&asset.id);
                let (status_label, status_color) = if !asset.enabled {
                    ("Disabled", Color::DarkGray)
                } else {
                    match app.drift_for_asset(&asset.id) {
                        DriftStatus::InSync => ("InSync", Color::Green),
                        DriftStatus::Outdated => ("Outdated", Color::Yellow),
                        DriftStatus::NotInstalled => ("Pending", Color::Yellow),
                        DriftStatus::LocalModified => ("LocalMod", Color::Cyan),
                        DriftStatus::Conflict => ("Conflict", Color::Red),
                    }
                };
                Row::new([
                    Cell::from(truncate_chars(&asset.id, 24)),
                    Cell::from(asset.kind.as_str()),
                    Cell::from(asset.scope.as_str()),
                    Cell::from(Span::styled(
                        status_label,
                        Style::default().fg(status_color),
                    )),
                    Cell::from(target_rows.len().to_string()),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Percentage(34),
                Constraint::Length(9),
                Constraint::Length(9),
                Constraint::Length(10),
                Constraint::Length(8),
            ],
        )
        .header(header)
        .block(left_block)
        .row_highlight_style(SELECTED_STYLE);

        let mut table_state = TableState::default().with_selected(Some(app.selected_asset));
        frame.render_stateful_widget(table, panes[0], &mut table_state);
    }

    let right_block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(" Asset Details & Destinations ");

    if let Some(asset) = app.assets.get(app.selected_asset) {
        let short_sha = &asset.bundle_sha256[..12.min(asset.bundle_sha256.len())];
        let mut lines = vec![
            Line::from(vec![
                Span::styled("ID: ", HEADER_STYLE),
                Span::raw(asset.id.as_str()),
            ]),
            Line::from(vec![
                Span::styled("Kind: ", HEADER_STYLE),
                Span::raw(asset.kind.as_str()),
                Span::raw("  |  "),
                Span::styled("Scope: ", HEADER_STYLE),
                Span::raw(asset.scope.as_str()),
            ]),
            Line::from(vec![
                Span::styled("SHA-256: ", HEADER_STYLE),
                Span::raw(short_sha),
                Span::raw(if asset.sensitive {
                    "  [SENSITIVE 0600]"
                } else {
                    ""
                }),
            ]),
        ];
        if !asset.description.is_empty() {
            lines.push(Line::from(vec![
                Span::styled("Desc: ", HEADER_STYLE),
                Span::raw(asset.description.as_str()),
            ]));
        }
        if !asset.tags.is_empty() {
            lines.push(Line::from(vec![
                Span::styled("Tags: ", HEADER_STYLE),
                Span::raw(asset.tags.join(", ")),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Client Destinations:",
            HEADER_STYLE,
        )));

        let targets = app.statuses_for_asset(&asset.id);
        if targets.is_empty() {
            lines.push(Line::from(Span::styled(
                "  (no active targets detected)",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            for t in targets {
                let color = match t.drift {
                    DriftStatus::InSync => Color::Green,
                    DriftStatus::Outdated | DriftStatus::NotInstalled => Color::Yellow,
                    DriftStatus::LocalModified => Color::Cyan,
                    DriftStatus::Conflict => Color::Red,
                };
                lines.push(Line::from(vec![
                    Span::raw(format!("  {} ", t.client_id)),
                    Span::styled(
                        format!("[{}]", t.drift.as_str()),
                        Style::default().fg(color),
                    ),
                ]));
                lines.push(Line::from(Span::styled(
                    format!("    {}", truncate_chars(&t.path.display().to_string(), 42)),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }

        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: true })
                .block(right_block),
            panes[1],
        );
    } else {
        let empty = Paragraph::new("Select an asset to inspect its client sync destinations.")
            .style(Style::default().fg(Color::DarkGray))
            .wrap(Wrap { trim: true })
            .block(right_block);
        frame.render_widget(empty, panes[1]);
    }
}

fn render_logs_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let filtered = app.filtered_logs();
    let follow_tag = if app.log_follow { "follow" } else { "paused" };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(format!(
            " Logs & Audit ({}/{}) [filter={} | {follow_tag}] ",
            filtered.len(),
            app.logs.len(),
            app.log_filter.label()
        ));

    if filtered.is_empty() {
        frame.render_widget(
            Paragraph::new("No matching log or audit entries.").block(block),
            area,
        );
        return;
    }

    let inner_height = area.height.saturating_sub(2) as usize;
    let max_scroll = filtered.len().saturating_sub(1);
    let start = app.log_scroll.min(max_scroll);
    let end = if inner_height == 0 {
        start
    } else {
        start.saturating_add(inner_height).min(filtered.len())
    };

    let items: Vec<ListItem<'_>> = filtered
        .into_iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .map(|row| {
            let level_style = match row.level.as_str() {
                "error" | "ERROR" => Style::default().fg(Color::Red),
                "warn" | "WARN" => Style::default().fg(Color::Yellow),
                "audit" => Style::default().fg(Color::Cyan),
                _ => Style::default().fg(Color::DarkGray),
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{} ", row.timestamp_unix),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(format!("[{}] ", row.level), level_style),
                Span::styled(
                    format!("{}: ", row.source),
                    Style::default().fg(Color::Cyan),
                ),
                Span::raw(&row.message),
            ]))
        })
        .collect();

    frame.render_widget(List::new(items).block(block), area);
}

fn render_system_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(9), Constraint::Min(4)])
        .split(area);

    let daemon_block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(" Daemon & Tunnel Runtime ");

    let daemon_lines = if let Some(ref st) = app.daemon_status {
        let vault = if st.vault_unlocked {
            Span::styled("UNLOCKED", Style::default().fg(Color::Green))
        } else {
            Span::styled("LOCKED", Style::default().fg(Color::Yellow))
        };
        let tunnel_state = if st.tunnel.active {
            Span::styled(
                st.tunnel.public_url.as_deref().unwrap_or("active"),
                Style::default().fg(Color::Green),
            )
        } else {
            Span::styled("inactive", Style::default().fg(Color::DarkGray))
        };
        vec![
            Line::from(vec![
                Span::styled("Status:   ", HEADER_STYLE),
                Span::styled("RUNNING", Style::default().fg(Color::Green)),
                Span::raw(format!(" (PID {})", st.pid)),
            ]),
            Line::from(vec![
                Span::styled("HTTP:     ", HEADER_STYLE),
                Span::raw(&st.http_bind),
                Span::raw("   "),
                Span::styled("Vault: ", HEADER_STYLE),
                vault,
            ]),
            Line::from(vec![
                Span::styled("Tunnel:   ", HEADER_STYLE),
                Span::raw(format!("{} (", st.tunnel.driver)),
                tunnel_state,
                Span::raw(format!(", profile={})", st.tunnel.profile)),
            ]),
            Line::from(vec![
                Span::styled("Pending:  ", HEADER_STYLE),
                Span::raw(format!("{} approval(s)", st.pending_approvals)),
            ]),
            Line::from(vec![
                Span::styled("Actions:  ", HEADER_STYLE),
                Span::raw(
                    "[s] Start  [x] Stop  [c] Reload Config  [d] Run Doctor  [l/u] Lock/Unlock",
                ),
            ]),
        ]
    } else {
        vec![
            Line::from(vec![
                Span::styled("Status:   ", HEADER_STYLE),
                Span::styled("OFFLINE", Style::default().fg(Color::Red)),
            ]),
            Line::from(""),
            Line::from("Vaulty daemon is not running."),
            Line::from("Press [s] to start the detached daemon or [d] to run diagnostics."),
        ]
    };
    frame.render_widget(
        Paragraph::new(daemon_lines)
            .block(daemon_block)
            .wrap(Wrap { trim: true }),
        chunks[0],
    );

    let doctor_block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(if app.doctor_running {
            " Doctor Diagnostics (running...) "
        } else {
            " Doctor Diagnostics "
        });

    if let Some(ref report) = app.doctor_report {
        let mut lines = Vec::new();
        for check in &report.checks {
            let (tag, color) = match check.status {
                CheckStatus::Ok => ("[OK]   ", Color::Green),
                CheckStatus::Warn => ("[WARN] ", Color::Yellow),
                CheckStatus::Error => ("[ERR]  ", Color::Red),
            };
            lines.push(Line::from(vec![
                Span::styled(tag, Style::default().fg(color).add_modifier(Modifier::BOLD)),
                Span::styled(format!("{}: ", check.name), HEADER_STYLE),
                Span::raw(&check.message),
            ]));
            if let Some(ref hint) = check.hint {
                lines.push(Line::from(Span::styled(
                    format!("        Hint: {hint}"),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
        frame.render_widget(
            Paragraph::new(lines)
                .block(doctor_block)
                .wrap(Wrap { trim: true }),
            chunks[1],
        );
    } else {
        frame.render_widget(
            Paragraph::new("No doctor report yet. Press [d] to run all diagnostic checks.")
                .style(Style::default().fg(Color::DarkGray))
                .block(doctor_block),
            chunks[1],
        );
    }
}

fn render_footer(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let vault_span = if app.vault_unlocked {
        Span::styled("UNLOCKED", Style::default().fg(Color::Green))
    } else {
        Span::styled("LOCKED", Style::default().fg(Color::Yellow))
    };

    let tunnel_text = app
        .daemon_status
        .as_ref()
        .and_then(|s| {
            if s.tunnel.active {
                s.tunnel.public_url.as_deref()
            } else {
                None
            }
        })
        .unwrap_or("Local only");

    let approvals_count = app.pending_approvals.len();
    let approval_span = if approvals_count > 0 {
        Span::styled(
            format!("Approvals: {approvals_count}"),
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled("Approvals: 0", Style::default().fg(Color::DarkGray))
    };

    let daemon_span = if app.connected {
        Span::styled("CONNECTED", Style::default().fg(Color::Green))
    } else {
        Span::styled("OFFLINE", Style::default().fg(Color::Red))
    };

    let status_line = Line::from(vec![
        Span::raw(" Daemon: "),
        daemon_span,
        Span::raw(" | Vault: "),
        vault_span,
        Span::raw(format!(" | Tunnel: {tunnel_text} | ")),
        approval_span,
    ]);

    let hint_text = if !app.pending_approvals.is_empty() {
        " [y] Approve Once  [s] Approve Session  [n] Deny  [Ctrl+C] Quit"
    } else {
        match app.active_tab {
            TuiTab::Servers => {
                " [a] Add [e] Edit [d] Del [i] Import [m/M] Migrate [u/U] Update [Space] Toggle [r] Restart [?] Help"
            }
            TuiTab::Clients => {
                " [h/l] Panel [c] Connect [d] Disconnect [p] Pair [x] Revoke [?] Help"
            }
            TuiTab::Secrets => {
                " [a] Add [e] Edit [d] Del [l] Lock [u] Unlock [?] Help"
            }
            TuiTab::Profiles => {
                " [a] New [d] Del [x] Secrets [s] Servers [A] Assets [t] Tool Rule [?] Help"
            }
            TuiTab::Assets => {
                " [a] Add [v] View [s/S/o] Sync [p] Pull [i] Import [e] Toggle [u] Uninstall [d] Del [?] Help"
            }
            TuiTab::Logs => {
                " [j/k] Scroll [PgUp/PgDn] Page [g/G] Top/End [f] Follow [l] Filter [r] Reload [?] Help"
            }
            TuiTab::System => {
                " [s] Start [x] Stop [c] Reload [d] Doctor [l/u] Lock/Unlock [?] Help"
            }
            TuiTab::Hub => {
                " [Enter/i] Install [j/k] Select [/] Search [s] Skills [c] Category [t] Trends [r] Refresh [?] Help"
            }
        }
    };

    let mut lines = vec![status_line];
    if area.height >= 2 {
        if let Some(ref toast) = app.toast {
            let style = if toast.is_error {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Green)
            };
            lines.push(Line::from(Span::styled(
                format!(" {}", toast.message),
                style,
            )));
        } else {
            lines.push(Line::from(Span::styled(
                hint_text,
                Style::default().fg(Color::DarkGray),
            )));
        }
    }

    let footer_block = if area.height >= 3 {
        Block::default()
            .borders(Borders::TOP)
            .border_style(BORDER_STYLE)
    } else {
        Block::default()
    };

    frame.render_widget(Paragraph::new(lines).block(footer_block), area);
}

fn render_form_modal(frame: &mut Frame<'_>, modal: &FormModal, area: Rect) {
    let desired_height = (modal.fields.len() as u16).saturating_add(5);
    let height = desired_height.min(area.height.max(3));
    let popup = centered_rect(80, height, area);
    frame.render_widget(Clear, popup);

    let inner_h = popup.height.saturating_sub(4) as usize;
    let start = if inner_h > 0 && modal.focus >= inner_h {
        modal.focus + 1 - inner_h
    } else {
        0
    };

    let mut lines = Vec::new();
    for (idx, field) in modal
        .fields
        .iter()
        .enumerate()
        .skip(start)
        .take(inner_h.max(1))
    {
        let focused = idx == modal.focus;
        let label = format!("{:<22} ", field.label);
        let value = field.kind.display_value();
        let req_mark = if field.required { "*" } else { " " };
        let mut spans = vec![
            Span::styled(req_mark, Style::default().fg(Color::Yellow)),
            Span::styled(
                label,
                if focused {
                    HEADER_STYLE
                } else {
                    Style::default()
                },
            ),
            Span::styled(format!(" {value} "), field_style(focused)),
        ];
        if !field.hint.is_empty() && popup.width >= 60 {
            spans.push(Span::styled(
                format!("  ({})", field.hint),
                Style::default().fg(Color::DarkGray),
            ));
        }
        lines.push(Line::from(spans));
    }

    if let Some(ref err) = modal.error {
        lines.push(Line::from(Span::styled(
            err.as_str(),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        "[Tab/Up/Down] Field  [Space/Arrows] Toggle/Cycle  [Enter] Submit  [Esc] Cancel",
        Style::default().fg(Color::DarkGray),
    )));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(FOCUSED_BORDER_STYLE)
        .title(format!(" {} ", modal.title));
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn render_confirm_modal(frame: &mut Frame<'_>, modal: &ConfirmModal, area: Rect) {
    let height = if modal.option_label.is_some() { 9 } else { 7 };
    let popup = centered_rect(64, height, area);
    frame.render_widget(Clear, popup);

    let mut lines = vec![Line::from(""), Line::from(modal.message.as_str())];
    if let Some(ref label) = modal.option_label {
        let check = if modal.option_checked { "[x]" } else { "[ ]" };
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled(format!("{check} {label}"), HEADER_STYLE),
            Span::styled("  (Space to toggle)", Style::default().fg(Color::DarkGray)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "[y/Enter] Confirm   [n/Esc] Cancel",
        Style::default().fg(Color::DarkGray),
    )));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Red))
        .title(format!(" {} ", modal.title));
    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        popup,
    );
}

fn render_select_modal(frame: &mut Frame<'_>, modal: &SelectModal, area: Rect) {
    let height = (modal.options.len() as u16 + 5).clamp(7, 16);
    let popup = centered_rect(62, height, area);
    frame.render_widget(Clear, popup);

    let items: Vec<ListItem<'_>> = modal
        .options
        .iter()
        .map(|opt| {
            let prefix = if matches!(
                modal.kind,
                super::forms::SelectKind::ToggleProfileServer { .. }
                    | super::forms::SelectKind::ToggleProfileAsset { .. }
            ) {
                if opt.checked {
                    "[x] "
                } else {
                    "[ ] "
                }
            } else {
                "  "
            };
            ListItem::new(format!("{prefix}{}", opt.label))
        })
        .collect();

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(FOCUSED_BORDER_STYLE)
        .title(format!(" {} ", modal.title));
    let list = List::new(items)
        .block(block)
        .highlight_style(SELECTED_STYLE);
    let mut state = ListState::default().with_selected(Some(modal.selected));
    frame.render_stateful_widget(list, popup, &mut state);
}

fn render_asset_inspect_modal(frame: &mut Frame<'_>, modal: &AssetInspectModal, area: Rect) {
    let popup = centered_rect(82, area.height.saturating_sub(4).max(8), area);
    frame.render_widget(Clear, popup);

    let title = if let Some(ref rel) = modal.preview_rel_path {
        format!(" Asset '{}' — {} ", modal.asset_id, rel)
    } else {
        format!(" Inspect Asset '{}' ", modal.asset_id)
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(FOCUSED_BORDER_STYLE)
        .title(title);

    if modal.loading {
        frame.render_widget(Paragraph::new("Loading...").block(block), popup);
        return;
    }

    if let Some(ref content) = modal.preview_content {
        let lines: Vec<Line<'_>> = content
            .lines()
            .skip(modal.preview_scroll)
            .map(|l| Line::from(l.to_string()))
            .collect();
        frame.render_widget(
            Paragraph::new(lines)
                .block(block)
                .wrap(Wrap { trim: false }),
            popup,
        );
        return;
    }

    let mut lines = Vec::new();
    if let Some(ref err) = modal.error {
        lines.push(Line::from(Span::styled(
            err.as_str(),
            Style::default().fg(Color::Red),
        )));
    }
    if modal.sensitive {
        let state = if modal.reveal_sensitive {
            "ALLOWED"
        } else {
            "HIDDEN"
        };
        lines.push(Line::from(Span::styled(
            format!("Sensitive asset — preview {state} (press [r] to toggle)"),
            Style::default().fg(Color::Yellow),
        )));
    }
    if modal.files.is_empty() {
        lines.push(Line::from("No files found in bundle."));
    } else {
        for (idx, f) in modal.files.iter().enumerate() {
            let style = if idx == modal.selected {
                SELECTED_STYLE
            } else {
                Style::default()
            };
            let exec = if f.executable { "x" } else { "-" };
            lines.push(Line::from(Span::styled(
                format!("[{exec}] {:<36} {} B", f.rel_path, f.size_bytes),
                style,
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "[j/k] Select  [Enter] Preview  [Backspace] Back  [r] Reveal sensitive  [Esc] Close",
        Style::default().fg(Color::DarkGray),
    )));

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        popup,
    );
}

fn render_help_modal(frame: &mut Frame<'_>, modal: &HelpModal, tab: TuiTab, area: Rect) {
    let popup = centered_rect(76, area.height.saturating_sub(4).max(8), area);
    frame.render_widget(Clear, popup);

    let all_lines = help_lines_for(tab);
    let visible: Vec<Line<'_>> = all_lines
        .into_iter()
        .skip(modal.scroll)
        .map(Line::from)
        .collect();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(FOCUSED_BORDER_STYLE)
        .title(" Vaulty TUI Help ([Esc/?] Close) ");
    frame.render_widget(
        Paragraph::new(visible)
            .block(block)
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn render_unlock_modal(frame: &mut Frame<'_>, modal: &UnlockModal, area: Rect) {
    let popup = centered_rect(64, 8, area);
    frame.render_widget(Clear, popup);

    let masked = modal.masked_passphrase();
    let mut lines = vec![
        Line::from(vec![
            Span::styled("Passphrase: ", HEADER_STYLE),
            Span::styled(format!(" {} ", masked), field_style(true)),
        ]),
        Line::from(Span::styled(
            "Leave empty and press Enter to try OS keyring unlock.",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    if let Some(ref err) = modal.error {
        lines.push(Line::from(Span::styled(
            err.as_str(),
            Style::default().fg(Color::Red),
        )));
    }

    lines.push(Line::from(Span::styled(
        "[Enter] Unlock  [Esc] Cancel",
        Style::default().fg(Color::DarkGray),
    )));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow))
        .title(" Unlock Vault ");
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn render_pairing_modal(frame: &mut Frame<'_>, modal: &PairingModal, now_unix: u64, area: Rect) {
    let popup = centered_rect(68, 9, area);
    frame.render_widget(Clear, popup);

    let remaining = modal.remaining_secs(now_unix);
    let countdown = if remaining == 0 {
        Span::styled(
            "EXPIRED",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!("{remaining}s remaining"),
            Style::default().fg(Color::Green),
        )
    };

    let url = modal
        .public_mcp_url
        .as_deref()
        .unwrap_or("(no active public tunnel URL)");

    let lines = vec![
        Line::from(vec![
            Span::styled("PIN:     ", HEADER_STYLE),
            Span::styled(
                modal.pin.as_str(),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Profile: ", HEADER_STYLE),
            Span::raw(&modal.profile),
        ]),
        Line::from(vec![
            Span::styled("URL:     ", HEADER_STYLE),
            Span::raw(url),
        ]),
        Line::from(vec![Span::styled("Expires: ", HEADER_STYLE), countdown]),
        Line::from(""),
        Line::from(Span::styled(
            "[Esc / Enter] Close (clears PIN from memory)",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(FOCUSED_BORDER_STYLE)
        .title(" Cloud Pairing PIN ");
    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        popup,
    );
}

fn render_approval_modal(
    frame: &mut Frame<'_>,
    req: &ApprovalRequestDto,
    total_pending: usize,
    now_unix: u64,
    area: Rect,
) {
    let popup = centered_rect(82, 16, area);
    frame.render_widget(Clear, popup);

    let remaining = req.expires_at_unix.saturating_sub(now_unix);
    let countdown_style = if remaining <= 15 {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    };

    let secret_keys = if req.secret_keys.is_empty() {
        "(none)".to_string()
    } else {
        crate::notify::sanitize_notification_text(&req.secret_keys.join(", "))
    };

    let args_preview =
        serde_json::to_string(&req.arguments_preview).unwrap_or_else(|_| "{}".to_string());
    let sanitized_args = crate::notify::sanitize_notification_text(&args_preview);
    let max_args_chars = (popup.width as usize).saturating_mul(3).max(40);
    let truncated_args = truncate_chars(&sanitized_args, max_args_chars);

    let title = if total_pending > 1 {
        format!(" APPROVAL REQUIRED (1 of {total_pending}) ")
    } else {
        " APPROVAL REQUIRED ".to_string()
    };

    let lines = vec![
        Line::from(vec![
            Span::styled("Request: ", HEADER_STYLE),
            Span::raw(&req.request_id),
            Span::raw("  |  "),
            Span::styled(format!("{remaining}s remaining"), countdown_style),
        ]),
        Line::from(vec![
            Span::styled("Client:  ", HEADER_STYLE),
            Span::raw(&req.client_name),
            Span::raw("  (profile: "),
            Span::raw(&req.profile),
            Span::raw(")"),
        ]),
        Line::from(vec![
            Span::styled("Target:  ", HEADER_STYLE),
            Span::raw(format!("{}:{}", req.server_id, req.tool_name)),
        ]),
        Line::from(vec![
            Span::styled("Secrets: ", HEADER_STYLE),
            Span::styled(
                secret_keys,
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(Span::styled("Arguments preview:", HEADER_STYLE)),
        Line::from(truncated_args),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "[y] Approve Once",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled(
                "[s] Approve Session",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled(
                "[n] Deny",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
        .title(title);

    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn field_style(focused: bool) -> Style {
    if focused {
        Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
    } else {
        Style::default().fg(Color::Reset)
    }
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let w = area
        .width
        .saturating_mul(percent_x.min(100))
        .saturating_div(100)
        .max(area.width.min(32))
        .min(area.width);
    let h = height.min(area.height).max(area.height.min(3));
    let x = area.x.saturating_add(area.width.saturating_sub(w) / 2);
    let y = area.y.saturating_add(area.height.saturating_sub(h) / 2);
    Rect::new(x, y, w, h)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}
