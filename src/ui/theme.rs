use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::{Block, BorderType, Borders};

pub const BG_PANEL: Color = Color::Reset;
pub const BG_HEADER: Color = Color::Rgb(24, 34, 48);
pub const BG_SELECTED: Color = Color::Rgb(30, 58, 78);
pub const BG_ZEBRA: Color = Color::Rgb(18, 24, 34);
pub const BG_FOOTER: Color = Color::Rgb(20, 26, 36);

pub const FG_TEXT: Color = Color::Rgb(226, 232, 240);
pub const FG_MUTED: Color = Color::Rgb(138, 152, 174);

pub const ACCENT: Color = Color::Rgb(56, 189, 248);
pub const ACCENT_SECONDARY: Color = Color::Rgb(167, 139, 250);
pub const RX_COLOR: Color = Color::Rgb(52, 211, 153);
pub const TX_COLOR: Color = Color::Rgb(96, 165, 250);
pub const WARN_COLOR: Color = Color::Rgb(251, 191, 36);
pub const ERR_COLOR: Color = Color::Rgb(248, 113, 113);
pub const OK_COLOR: Color = Color::Rgb(74, 222, 128);

pub const BORDER_COLOR: Color = Color::Rgb(62, 76, 98);
pub const BORDER_ACTIVE: Color = Color::Rgb(56, 189, 248);

pub fn title_style() -> Style {
    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
}

pub fn secondary_title_style() -> Style {
    Style::default()
        .fg(ACCENT_SECONDARY)
        .add_modifier(Modifier::BOLD)
}

pub fn text_style() -> Style {
    Style::default().fg(FG_TEXT)
}

pub fn header_style() -> Style {
    Style::default()
        .fg(ACCENT)
        .bg(BG_HEADER)
        .add_modifier(Modifier::BOLD)
}

pub fn selected_row_style() -> Style {
    Style::default()
        .bg(BG_SELECTED)
        .fg(Color::White)
        .add_modifier(Modifier::BOLD)
}

pub fn zebra_row_style(idx: usize) -> Style {
    if idx % 2 == 1 {
        Style::default().bg(BG_ZEBRA)
    } else {
        Style::default()
    }
}

pub fn tab_active_style() -> Style {
    Style::default()
        .fg(Color::Rgb(15, 23, 42))
        .bg(ACCENT)
        .add_modifier(Modifier::BOLD)
}

pub fn tab_inactive_style() -> Style {
    Style::default().fg(FG_MUTED)
}

pub fn ok_style() -> Style {
    Style::default().fg(OK_COLOR).add_modifier(Modifier::BOLD)
}

pub fn warn_style() -> Style {
    Style::default().fg(WARN_COLOR).add_modifier(Modifier::BOLD)
}

pub fn err_style() -> Style {
    Style::default().fg(ERR_COLOR).add_modifier(Modifier::BOLD)
}

pub fn muted_style() -> Style {
    Style::default().fg(FG_MUTED)
}

pub fn border_style() -> Style {
    Style::default().fg(BORDER_COLOR)
}

pub fn active_border_style() -> Style {
    Style::default().fg(BORDER_ACTIVE)
}

pub fn rounded_block(title: impl Into<String>, active: bool) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(if active {
            active_border_style()
        } else {
            border_style()
        })
        .title(Span::styled(title.into(), title_style()))
}
