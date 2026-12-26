use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState,
    Tabs, Wrap,
};
use ratatui::Frame;
use vaulty_core::ipc::{ApprovalRequestDto, ServerRuntimeState};

use super::app::{
    ActiveModal, AddSecretField, AddSecretModal, AppState, PairingModal, TuiTab, UnlockModal,
};

const BORDER_STYLE: Style = Style::new().fg(Color::DarkGray);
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

    // Render non-critical modal if open.
    if let Some(ref modal) = app.modal {
        match modal {
            ActiveModal::AddSecret(m) => render_add_secret_modal(frame, m, area),
            ActiveModal::Unlock(m) => render_unlock_modal(frame, m, area),
            ActiveModal::Pairing(m) => render_pairing_modal(frame, m, app.now_unix, area),
        }
    }

    // Global priority Approval Modal ALWAYS renders on top when any approval is pending.
    if let Some(req) = app.pending_approvals.first() {
        render_approval_modal(frame, req, app.pending_approvals.len(), app.now_unix, area);
    }
}

fn render_header(frame: &mut Frame<'_>, app: &AppState, area: Rect, bordered: bool) {
    let titles: Vec<Line<'_>> = TuiTab::ALL
        .iter()
        .enumerate()
        .map(|(idx, tab)| Line::from(format!(" {} {} ", idx + 1, tab.label())))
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
        TuiTab::Logs => render_logs_tab(frame, app, area),
    }
}

fn render_servers_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(" MCP Servers ");

    if app.servers.is_empty() {
        let msg = if app.connected {
            "No MCP servers configured. Add one with `vaulty add` or `vaulty import`."
        } else {
            "Daemon is offline. Start it with `vaulty up` (retrying automatically...)."
        };
        let empty = Paragraph::new(msg).block(block).wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }

    let compact = area.width < 65;
    let header = if compact {
        Row::new(vec!["Name", "State", "On"])
            .style(HEADER_STYLE)
            .height(1)
    } else {
        Row::new(vec![
            "Name", "State", "Enabled", "Tools", "Latency", "Error",
        ])
        .style(HEADER_STYLE)
        .height(1)
    };

    let rows: Vec<Row<'_>> = app
        .servers
        .iter()
        .map(|srv| {
            let (state_text, state_style) = match srv.state {
                ServerRuntimeState::Ready => ("READY", Style::default().fg(Color::Green)),
                ServerRuntimeState::Starting => ("STARTING", Style::default().fg(Color::Yellow)),
                ServerRuntimeState::Degraded => ("DEGRADED", Style::default().fg(Color::Yellow)),
                ServerRuntimeState::Failed => ("FAILED", Style::default().fg(Color::Red)),
                ServerRuntimeState::Stopping => ("STOPPING", Style::default().fg(Color::DarkGray)),
                ServerRuntimeState::Stopped => ("STOPPED", Style::default().fg(Color::DarkGray)),
            };
            let enabled_text = if srv.enabled { "yes" } else { "no" };
            if compact {
                Row::new(vec![
                    Cell::from(srv.name.as_str()),
                    Cell::from(Span::styled(state_text, state_style)),
                    Cell::from(enabled_text),
                ])
            } else {
                let latency_text = srv
                    .avg_latency_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "-".to_string());
                let err_text = srv.last_error.as_deref().unwrap_or("-");

                Row::new(vec![
                    Cell::from(srv.name.as_str()),
                    Cell::from(Span::styled(state_text, state_style)),
                    Cell::from(enabled_text),
                    Cell::from(srv.tool_count.to_string()),
                    Cell::from(latency_text),
                    Cell::from(err_text),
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
            Constraint::Percentage(22),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(9),
            Constraint::Min(10),
        ]
    };

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(SELECTED_STYLE)
        .highlight_symbol("> ");

    let mut state = TableState::default();
    state.select(Some(
        app.selected_server.min(app.servers.len().saturating_sub(1)),
    ));
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_clients_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(area);

    let compact = area.width < 65;

    // Local detected clients
    let local_block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(" Local MCP Clients ");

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
                Constraint::Percentage(24),
                Constraint::Length(10),
                Constraint::Length(10),
                Constraint::Length(12),
                Constraint::Min(10),
            ]
        };
        let table = Table::new(rows, widths).header(header).block(local_block);
        frame.render_widget(table, chunks[0]);
    }

    // Cloud OAuth clients
    let cloud_block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(" Cloud Clients (OAuth) ");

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
        let table = Table::new(rows, widths)
            .header(header)
            .block(cloud_block)
            .row_highlight_style(SELECTED_STYLE)
            .highlight_symbol("> ");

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
        Row::new(vec!["Key", "Kind", "Label", "Allowed Tools", "Stored"])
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
                Row::new(vec![
                    Cell::from(row.key.as_str()),
                    Cell::from(row.namespace.label()),
                    Cell::from(row.label.as_str()),
                    Cell::from(tools),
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
            Constraint::Percentage(24),
            Constraint::Length(7),
            Constraint::Percentage(24),
            Constraint::Min(12),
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
            Paragraph::new("No profiles configured.").block(list_block),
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

fn render_logs_tab(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(BORDER_STYLE)
        .title(format!(" Logs & Audit ({}) ", app.logs.len()));

    if app.logs.is_empty() {
        frame.render_widget(
            Paragraph::new("No log or audit entries yet.").block(block),
            area,
        );
        return;
    }

    let inner_height = area.height.saturating_sub(2) as usize;
    let max_scroll = app.logs.len().saturating_sub(1);
    let start = app.log_scroll.min(max_scroll);
    let end = if inner_height == 0 {
        start
    } else {
        start.saturating_add(inner_height).min(app.logs.len())
    };

    let items: Vec<ListItem<'_>> = app
        .logs
        .iter()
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
                " [1-5/Tab] Tabs  [j/k] Select  [Space] Toggle  [r] Restart  [q] Quit"
            }
            TuiTab::Clients => " [1-5/Tab] Tabs  [j/k] Select  [p] Pair PIN  [x] Revoke  [q] Quit",
            TuiTab::Secrets => {
                " [1-5/Tab] Tabs  [j/k] Select  [a] Add  [d] Del  [l] Lock  [u] Unlock  [q] Quit"
            }
            TuiTab::Profiles => " [1-5/Tab] Tabs  [j/k] Select Profile  [R] Refresh  [q] Quit",
            TuiTab::Logs => {
                " [1-5/Tab] Tabs  [j/k] Scroll  [PgUp/PgDn] Page  [g/G] Top/End  [q] Quit"
            }
        }
    };

    let mut lines = Vec::new();
    lines.push(status_line);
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

fn render_add_secret_modal(frame: &mut Frame<'_>, modal: &AddSecretModal, area: Rect) {
    let popup = centered_rect(72, 11, area);
    frame.render_widget(Clear, popup);

    let key_style = field_style(modal.focus == AddSecretField::Key);
    let kind_style = field_style(modal.focus == AddSecretField::Kind);
    let value_style = field_style(modal.focus == AddSecretField::Value);

    let masked = modal.masked_value();
    let mut lines = vec![
        Line::from(vec![
            Span::styled("Key:   ", HEADER_STYLE),
            Span::styled(format!(" {} ", modal.key), key_style),
        ]),
        Line::from(vec![
            Span::styled("Kind:  ", HEADER_STYLE),
            Span::styled(format!(" [{}] ", modal.kind.label()), kind_style),
            Span::styled(" (Space to toggle)", Style::default().fg(Color::DarkGray)),
        ]),
        Line::from(vec![
            Span::styled("Value: ", HEADER_STYLE),
            Span::styled(format!(" {} ", masked), value_style),
        ]),
        Line::from(""),
    ];

    if let Some(ref err) = modal.error {
        lines.push(Line::from(Span::styled(
            err.as_str(),
            Style::default().fg(Color::Red),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Input is masked and zeroized on submit or cancel.",
            Style::default().fg(Color::DarkGray),
        )));
    }

    lines.push(Line::from(Span::styled(
        "[Tab] Next  [Space] Toggle Kind  [Enter] Save  [Esc] Cancel",
        Style::default().fg(Color::DarkGray),
    )));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(" Add Secret ");
    frame.render_widget(
        Paragraph::new(lines)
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
        .border_style(Style::default().fg(Color::Cyan))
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
        req.secret_keys.join(", ")
    };

    let args_preview =
        serde_json::to_string(&req.arguments_preview).unwrap_or_else(|_| "{}".to_string());
    let max_args_chars = (popup.width as usize).saturating_mul(3).max(40);
    let truncated_args = truncate_chars(&args_preview, max_args_chars);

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
