use crate::model::Snapshot;
use crate::tuning::ethtool_ctrl::ETHTOOL_GROUPS;
use crate::tuning::sysctl_catalog::SYSCTL_GROUPS;
use crate::tuning::{TuningDomain, TuningItem, TuningManager};
use crate::ui::theme;
use crate::ui::widgets::render_scrollbar;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::Frame;

const MODIFIED_GROUP_LABEL: &str = "★ Modified / Persisted";
const ALL_GROUP_LABEL: &str = "All Parameters";

#[derive(Debug, Clone)]
pub enum TuningModal {
    None,
    Edit {
        item_id: String,
        input: String,
        error: Option<String>,
    },
    Search,
    ConfirmRevertAll,
}

#[derive(Debug, Clone)]
pub struct TuningUiState {
    pub domain: TuningDomain,
    pub group_idx: usize,
    pub param_idx: usize,
    pub group_table_state: TableState,
    pub param_table_state: TableState,
    pub sysctl_items: Vec<TuningItem>,
    pub ethtool_items: Vec<TuningItem>,
    pub ethtool_iface: String,
    pub ethtool_note: Option<String>,
    pub loaded_once: bool,
    pub search_query: String,
    pub modal: TuningModal,
    pub status_banner: Option<(String, bool)>,
}

impl Default for TuningUiState {
    fn default() -> Self {
        let mut group_table_state = TableState::default();
        group_table_state.select(Some(0));
        let mut param_table_state = TableState::default();
        param_table_state.select(Some(0));
        Self {
            domain: TuningDomain::Sysctl,
            group_idx: 0,
            param_idx: 0,
            group_table_state,
            param_table_state,
            sysctl_items: Vec::new(),
            ethtool_items: Vec::new(),
            ethtool_iface: String::new(),
            ethtool_note: None,
            loaded_once: false,
            search_query: String::new(),
            modal: TuningModal::None,
            status_banner: None,
        }
    }
}

impl TuningUiState {
    pub fn is_modal_open(&self) -> bool {
        !matches!(self.modal, TuningModal::None)
    }

    pub fn set_status(&mut self, msg: impl Into<String>, is_error: bool) {
        self.status_banner = Some((msg.into(), is_error));
    }

    pub fn active_items(&self) -> &[TuningItem] {
        match self.domain {
            TuningDomain::Sysctl => &self.sysctl_items,
            TuningDomain::Ethtool => &self.ethtool_items,
        }
    }

    pub fn ensure_loaded(&mut self, mgr: &TuningManager, iface_name: &str) {
        if !self.loaded_once {
            self.sysctl_items = mgr.load_sysctl_items();
            self.loaded_once = true;
        }
        if self.domain == TuningDomain::Ethtool && self.ethtool_iface != iface_name {
            self.refresh_ethtool(mgr, iface_name);
        }
    }

    pub fn refresh_all(&mut self, mgr: &mut TuningManager, iface_name: &str) {
        mgr.reload_stores();
        self.sysctl_items = mgr.load_sysctl_items();
        self.loaded_once = true;
        self.refresh_ethtool(mgr, iface_name);
        self.clamp();
    }

    pub fn refresh_ethtool(&mut self, mgr: &TuningManager, iface_name: &str) {
        let (items, note) = mgr.load_ethtool_items(iface_name);
        self.ethtool_items = items;
        self.ethtool_note = note;
        self.ethtool_iface = iface_name.to_string();
        self.clamp();
    }

    pub fn group_list(&self) -> Vec<(String, usize, usize)> {
        let items = self.active_items();
        let mut out = Vec::new();

        let total_mod = items.iter().filter(|i| i.modified || i.persisted).count();
        out.push((ALL_GROUP_LABEL.to_string(), items.len(), total_mod));
        if total_mod > 0 {
            out.push((MODIFIED_GROUP_LABEL.to_string(), total_mod, total_mod));
        }

        let ordered_groups: Vec<&str> = match self.domain {
            TuningDomain::Sysctl => SYSCTL_GROUPS.to_vec(),
            TuningDomain::Ethtool => ETHTOOL_GROUPS.iter().map(|g| g.label()).collect(),
        };

        for g in ordered_groups {
            let count = items.iter().filter(|i| i.group == g).count();
            if count > 0 || self.domain == TuningDomain::Sysctl {
                let mod_cnt = items
                    .iter()
                    .filter(|i| i.group == g && (i.modified || i.persisted))
                    .count();
                out.push((g.to_string(), count, mod_cnt));
            }
        }
        out
    }

    pub fn filtered_indices(&self) -> Vec<usize> {
        let items = self.active_items();
        let groups = self.group_list();
        let selected_group = groups
            .get(self.group_idx.min(groups.len().saturating_sub(1)))
            .map(|(name, _, _)| name.as_str())
            .unwrap_or(ALL_GROUP_LABEL);
        let q = self.search_query.trim().to_ascii_lowercase();

        items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                let group_ok = match selected_group {
                    ALL_GROUP_LABEL => true,
                    MODIFIED_GROUP_LABEL => item.modified || item.persisted,
                    g => item.group == g,
                };
                if !group_ok {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                item.name.to_ascii_lowercase().contains(&q)
                    || item.description.to_ascii_lowercase().contains(&q)
                    || item.group.to_ascii_lowercase().contains(&q)
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    pub fn selected_item(&self) -> Option<&TuningItem> {
        let indices = self.filtered_indices();
        if indices.is_empty() {
            return None;
        }
        let pos = self.param_idx.min(indices.len() - 1);
        self.active_items().get(indices[pos])
    }

    pub fn find_item_by_id(&self, id: &str) -> Option<&TuningItem> {
        self.sysctl_items
            .iter()
            .chain(self.ethtool_items.iter())
            .find(|i| i.id == id)
    }

    pub fn switch_domain(&mut self, mgr: &TuningManager, iface_name: &str) {
        self.domain = self.domain.toggle();
        self.group_idx = 0;
        self.param_idx = 0;
        self.group_table_state.select(Some(0));
        *self.group_table_state.offset_mut() = 0;
        self.param_table_state.select(Some(0));
        *self.param_table_state.offset_mut() = 0;
        self.ensure_loaded(mgr, iface_name);
        self.clamp();
    }

    pub fn next_group(&mut self) {
        let len = self.group_list().len();
        if len > 0 {
            self.group_idx = (self.group_idx + 1) % len;
            self.param_idx = 0;
            self.group_table_state.select(Some(self.group_idx));
            self.param_table_state.select(Some(0));
            *self.param_table_state.offset_mut() = 0;
        }
        self.clamp();
    }

    pub fn prev_group(&mut self) {
        let len = self.group_list().len();
        if len > 0 {
            self.group_idx = (self.group_idx + len - 1) % len;
            self.param_idx = 0;
            self.group_table_state.select(Some(self.group_idx));
            self.param_table_state.select(Some(0));
            *self.param_table_state.offset_mut() = 0;
        }
        self.clamp();
    }

    pub fn scroll_down(&mut self, step: usize) {
        let len = self.filtered_indices().len();
        if len > 0 {
            let max_idx = len - 1;
            self.param_idx = self.param_idx.min(max_idx).saturating_add(step).min(max_idx);
            self.param_table_state.select(Some(self.param_idx));
        } else {
            self.param_idx = 0;
            self.param_table_state.select(None);
        }
    }

    pub fn scroll_up(&mut self, step: usize) {
        let len = self.filtered_indices().len();
        if len > 0 {
            self.param_idx = self.param_idx.min(len - 1).saturating_sub(step);
            self.param_table_state.select(Some(self.param_idx));
        } else {
            self.param_idx = 0;
            self.param_table_state.select(None);
        }
    }

    pub fn scroll_top(&mut self) {
        self.param_idx = 0;
        self.param_table_state.select(Some(0));
        *self.param_table_state.offset_mut() = 0;
    }

    pub fn scroll_bottom(&mut self) {
        let len = self.filtered_indices().len();
        if len > 0 {
            self.param_idx = len - 1;
            self.param_table_state.select(Some(self.param_idx));
        }
    }

    pub fn clamp(&mut self) {
        let glen = self.group_list().len();
        if glen == 0 {
            self.group_idx = 0;
            self.group_table_state.select(None);
        } else {
            self.group_idx = self.group_idx.min(glen - 1);
            self.group_table_state.select(Some(self.group_idx));
        }

        let plen = self.filtered_indices().len();
        if plen == 0 {
            self.param_idx = 0;
            self.param_table_state.select(None);
            *self.param_table_state.offset_mut() = 0;
        } else {
            self.param_idx = self.param_idx.min(plen - 1);
            self.param_table_state.select(Some(self.param_idx));
        }
    }

    pub fn open_edit_modal(&mut self) {
        let Some(item) = self.selected_item().cloned() else {
            return;
        };
        if item.read_only || !item.available {
            self.set_status(
                format!("'{}' is read-only or unavailable on this system.", item.name),
                true,
            );
            return;
        }
        self.modal = TuningModal::Edit {
            item_id: item.id,
            input: item.current,
            error: None,
        };
    }
}

pub fn render(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    selected_iface_idx: usize,
    ui_state: &mut TuningUiState,
) {
    ui_state.clamp();

    let iface_name = snap
        .interfaces
        .get(selected_iface_idx)
        .map(|i| i.link.name.as_str())
        .unwrap_or("-");

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(8),
            Constraint::Length(6),
        ])
        .split(area);

    render_top_bar(f, chunks[0], snap, iface_name, ui_state);

    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(29), Constraint::Percentage(71)])
        .split(chunks[1]);

    render_groups_panel(f, mid[0], ui_state);
    render_params_panel(f, mid[1], ui_state, iface_name);
    render_inspector(f, chunks[2], ui_state);

    match &ui_state.modal {
        TuningModal::None => {}
        TuningModal::Edit {
            item_id,
            input,
            error,
        } => {
            if let Some(item) = ui_state.find_item_by_id(item_id).cloned() {
                render_edit_modal(f, area, &item, input, error.as_deref());
            }
        }
        TuningModal::Search => render_search_modal(f, area, &ui_state.search_query),
        TuningModal::ConfirmRevertAll => render_confirm_revert_modal(f, area, ui_state),
    }
}

fn render_top_bar(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    iface_name: &str,
    ui_state: &TuningUiState,
) {
    let sys_mod = ui_state.sysctl_items.iter().filter(|i| i.modified).count();
    let eth_mod = ui_state.ethtool_items.iter().filter(|i| i.modified).count();
    let total_pers = ui_state
        .sysctl_items
        .iter()
        .chain(ui_state.ethtool_items.iter())
        .filter(|i| i.persisted)
        .count();

    let sys_style = if ui_state.domain == TuningDomain::Sysctl {
        theme::tab_active_style()
    } else {
        theme::tab_inactive_style()
    };
    let eth_style = if ui_state.domain == TuningDomain::Ethtool {
        theme::tab_active_style()
    } else {
        theme::tab_inactive_style()
    };

    let root_badge = if snap.is_root {
        Span::styled("● ROOT RW", theme::ok_style())
    } else {
        Span::styled("● READ-ONLY (sudo to apply)", theme::warn_style())
    };

    let line1 = Line::from(vec![
        Span::styled(" Domain [m]: ", theme::muted_style()),
        Span::styled(" Sysctl ", sys_style),
        Span::styled(" ", theme::muted_style()),
        Span::styled(format!(" Ethtool ({iface_name}) "), eth_style),
        Span::styled("  │  ", theme::muted_style()),
        Span::styled(
            format!("Modified: {} ", sys_mod + eth_mod),
            if sys_mod + eth_mod > 0 {
                theme::warn_style()
            } else {
                theme::muted_style()
            },
        ),
        Span::styled(
            format!("Persisted: {total_pers}  │  "),
            if total_pers > 0 {
                theme::title_style()
            } else {
                theme::muted_style()
            },
        ),
        root_badge,
    ]);

    let line2 = if let Some((ref msg, is_err)) = ui_state.status_banner {
        Line::from(vec![
            Span::styled(
                if is_err { " ⚠ " } else { " ✓ " },
                if is_err {
                    theme::err_style()
                } else {
                    theme::ok_style()
                },
            ),
            Span::styled(
                msg.clone(),
                if is_err {
                    theme::err_style()
                } else {
                    theme::ok_style()
                },
            ),
        ])
    } else if ui_state.domain == TuningDomain::Ethtool && ui_state.ethtool_note.is_some() {
        Line::from(Span::styled(
            format!(" {}", ui_state.ethtool_note.as_deref().unwrap_or("")),
            theme::warn_style(),
        ))
    } else {
        Line::from(Span::styled(
            " [Enter/e] Edit  [Space] Toggle  [x] Revert Item  [P] Persist  [R] Revert All  [/] Search  [r] Refresh",
            theme::muted_style(),
        ))
    };

    f.render_widget(
        Paragraph::new(vec![line1, line2]).block(theme::rounded_block(
            " Network & NIC Tuning (sysctl + ethtool) ",
            false,
        )),
        area,
    );
}

fn render_groups_panel(f: &mut Frame, area: Rect, ui_state: &mut TuningUiState) {
    let groups = ui_state.group_list();
    let header = Row::new(["Category", "#"])
        .style(theme::header_style())
        .height(1);

    let rows: Vec<Row> = groups
        .iter()
        .enumerate()
        .map(|(i, (name, count, mod_cnt))| {
            let label = if *mod_cnt > 0 && name != MODIFIED_GROUP_LABEL {
                format!("{name} *")
            } else {
                name.clone()
            };
            let style = if *mod_cnt > 0 {
                theme::warn_style()
            } else {
                theme::text_style()
            };
            Row::new(vec![
                Cell::from(label).style(style),
                Cell::from(count.to_string()).style(theme::muted_style()),
            ])
            .style(theme::zebra_row_style(i))
        })
        .collect();

    let widths = [Constraint::Min(14), Constraint::Length(4)];
    let title = format!(" Groups ({})  [h/l] ", groups.len());
    let table = Table::new(rows, widths)
        .header(header)
        .block(theme::rounded_block(title, false))
        .highlight_symbol("▸ ")
        .row_highlight_style(theme::selected_row_style());

    f.render_stateful_widget(table, area, &mut ui_state.group_table_state);
}

fn render_params_panel(f: &mut Frame, area: Rect, ui_state: &mut TuningUiState, iface_name: &str) {
    let indices = ui_state.filtered_indices();
    let items = ui_state.active_items();

    let header = Row::new(["Parameter", "Current", "Original", "State", "Summary"])
        .style(theme::header_style())
        .height(1);

    let rows: Vec<Row> = if indices.is_empty() {
        vec![Row::new(vec![
            Cell::from(if !ui_state.search_query.is_empty() {
                "No parameters match search filter"
            } else if ui_state.domain == TuningDomain::Ethtool {
                "No tunable ethtool settings exposed"
            } else {
                "No parameters in this group"
            })
            .style(theme::muted_style()),
            Cell::from(""),
            Cell::from(""),
            Cell::from(""),
            Cell::from("Press '/' to clear search or 'm' to switch domain.").style(theme::muted_style()),
        ])]
    } else {
        indices
            .iter()
            .enumerate()
            .map(|(row_i, &item_idx)| {
                let item = &items[item_idx];
                let (state_txt, state_style) = if !item.available {
                    ("N/A", theme::muted_style())
                } else if item.read_only {
                    ("fixed", theme::muted_style())
                } else if item.persisted && item.current != item.original {
                    ("MOD+P", theme::title_style())
                } else if item.persisted {
                    ("PERS", theme::ok_style())
                } else if item.modified {
                    ("MOD", theme::warn_style())
                } else {
                    ("orig", theme::muted_style())
                };
                let cur_style = if item.modified {
                    theme::warn_style()
                } else if item.read_only || !item.available {
                    theme::muted_style()
                } else {
                    theme::text_style()
                };
                Row::new(vec![
                    Cell::from(item.name.clone()).style(theme::text_style()),
                    Cell::from(item.current.clone()).style(cur_style),
                    Cell::from(item.original.clone()).style(theme::muted_style()),
                    Cell::from(state_txt).style(state_style),
                    Cell::from(item.description.clone()).style(theme::muted_style()),
                ])
                .style(theme::zebra_row_style(row_i))
            })
            .collect()
    };

    let widths = [
        Constraint::Length(30),
        Constraint::Length(14),
        Constraint::Length(14),
        Constraint::Length(7),
        Constraint::Min(18),
    ];

    let search_badge = if ui_state.search_query.is_empty() {
        String::new()
    } else {
        format!(" │ Filter: '{}' ", ui_state.search_query)
    };
    let domain_lbl = match ui_state.domain {
        TuningDomain::Sysctl => "Sysctl Parameters".to_string(),
        TuningDomain::Ethtool => format!("Ethtool — {iface_name}"),
    };
    let title = format!(" {domain_lbl} ({} items){search_badge} ", indices.len());

    let table = Table::new(rows, widths)
        .header(header)
        .block(theme::rounded_block(title, true))
        .highlight_symbol("▸ ")
        .row_highlight_style(theme::selected_row_style());

    f.render_stateful_widget(table, area, &mut ui_state.param_table_state);
    render_scrollbar(
        f,
        area,
        indices.len(),
        ui_state.param_table_state.selected().unwrap_or(0),
    );
}

fn render_inspector(f: &mut Frame, area: Rect, ui_state: &TuningUiState) {
    let lines = if let Some(item) = ui_state.selected_item() {
        let mut out = vec![
            Line::from(vec![
                Span::styled("Param: ", theme::muted_style()),
                Span::styled(item.name.clone(), theme::title_style()),
                Span::styled("   Group: ", theme::muted_style()),
                Span::styled(item.group.clone(), theme::text_style()),
                Span::styled("   Type: ", theme::muted_style()),
                Span::styled(item.kind.format_spec(), theme::muted_style()),
            ]),
            Line::from(vec![
                Span::styled("Current: ", theme::muted_style()),
                Span::styled(
                    item.current.clone(),
                    if item.modified {
                        theme::warn_style()
                    } else {
                        theme::ok_style()
                    },
                ),
                Span::styled("   Original: ", theme::muted_style()),
                Span::styled(item.original.clone(), theme::text_style()),
                Span::styled("   Persisted: ", theme::muted_style()),
                Span::styled(
                    if item.persisted { "YES" } else { "NO" },
                    if item.persisted {
                        theme::ok_style()
                    } else {
                        theme::muted_style()
                    },
                ),
                if item.read_only {
                    Span::styled("   [READ-ONLY]", theme::warn_style())
                } else {
                    Span::raw("")
                },
            ]),
            Line::from(vec![
                Span::styled("Meaning: ", theme::title_style()),
                Span::styled(item.description.clone(), theme::text_style()),
            ]),
            Line::from(vec![
                Span::styled("Guide:   ", theme::ok_style()),
                Span::styled(item.hint.clone(), theme::text_style()),
            ]),
        ];
        if let Some(ref warn) = item.warning {
            out.push(Line::from(vec![
                Span::styled("Warning: ", theme::err_style()),
                Span::styled(warn.clone(), theme::warn_style()),
            ]));
        }
        out
    } else {
        vec![Line::from(Span::styled(
            "Select a parameter to inspect its meaning, valid range, and tuning advice.",
            theme::muted_style(),
        ))]
    };

    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(theme::rounded_block(" Parameter Guide & Inspector ", false)),
        area,
    );
}

fn centered_rect(percent_x: u16, height: u16, r: Rect) -> Rect {
    let w = (r.width as u32 * percent_x as u32 / 100) as u16;
    let w = w.clamp(40.min(r.width), r.width.saturating_sub(2).max(20));
    let h = height.min(r.height.saturating_sub(2).max(5));
    let x = r.x + r.width.saturating_sub(w) / 2;
    let y = r.y + r.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

fn render_edit_modal(
    f: &mut Frame,
    area: Rect,
    item: &TuningItem,
    input: &str,
    error: Option<&str>,
) {
    let popup = centered_rect(68, 11, area);
    f.render_widget(Clear, popup);

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Parameter: ", theme::muted_style()),
            Span::styled(item.name.clone(), theme::title_style()),
        ]),
        Line::from(vec![
            Span::styled("Valid:     ", theme::muted_style()),
            Span::styled(item.kind.format_spec(), theme::text_style()),
        ]),
        Line::from(vec![
            Span::styled("Current:   ", theme::muted_style()),
            Span::styled(item.current.clone(), theme::warn_style()),
            Span::styled("   Original: ", theme::muted_style()),
            Span::styled(item.original.clone(), theme::muted_style()),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("New Value: ", theme::ok_style()),
            Span::styled(
                format!("{input}▏"),
                Style::default()
                    .fg(Color::Rgb(248, 250, 252))
                    .bg(Color::Rgb(30, 41, 59))
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(item.hint.clone(), theme::muted_style())),
    ];
    if let Some(err) = error {
        lines.push(Line::from(Span::styled(
            format!("Error: {err}"),
            theme::err_style(),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "[Enter] Apply Live   [Esc] Cancel",
            theme::title_style(),
        )));
    }

    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(theme::active_border_style())
                .style(Style::default().bg(Color::Rgb(15, 23, 36)))
                .title(Span::styled(" Edit Parameter ", theme::title_style())),
        ),
        popup,
    );
}

fn render_search_modal(f: &mut Frame, area: Rect, query: &str) {
    let popup = centered_rect(54, 5, area);
    f.render_widget(Clear, popup);

    let lines = vec![
        Line::from(vec![
            Span::styled("Filter: ", theme::title_style()),
            Span::styled(
                format!("{query}▏"),
                Style::default()
                    .fg(Color::Rgb(248, 250, 252))
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(Span::styled(
            "[Enter] Keep Filter   [Esc] Clear & Close",
            theme::muted_style(),
        )),
    ];
    f.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(theme::active_border_style())
                .style(Style::default().bg(Color::Rgb(15, 23, 36)))
                .title(Span::styled(" Search Parameters ", theme::title_style())),
        ),
        popup,
    );
}

fn render_confirm_revert_modal(f: &mut Frame, area: Rect, ui_state: &TuningUiState) {
    let popup = centered_rect(64, 9, area);
    f.render_widget(Clear, popup);

    let lines = vec![
        Line::from(Span::styled(
            "Revert ALL modified & persisted tuning to original defaults?",
            theme::err_style(),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "This will restore baseline sysctl and ethtool values live AND delete:",
            theme::text_style(),
        )),
        Line::from(Span::styled(
            "  • /etc/sysctl.d/99-bettermon.conf",
            theme::muted_style(),
        )),
        Line::from(Span::styled(
            "  • /etc/systemd/system/bettermon-tuning.service",
            theme::muted_style(),
        )),
        Line::from(Span::styled(
            format!("  • /var/lib/bettermon/persisted.json (domain: {})", ui_state.domain.label()),
            theme::muted_style(),
        )),
        Line::from(Span::styled(
            "[y] Confirm Revert All    [n / Esc] Cancel",
            theme::warn_style(),
        )),
    ];
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(theme::ERR_COLOR))
                .style(Style::default().bg(Color::Rgb(24, 15, 22)))
                .title(Span::styled(" Confirm Revert All ", theme::err_style())),
        ),
        popup,
    );
}
