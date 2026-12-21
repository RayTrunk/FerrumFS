use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Local};
use iced::widget::{
    Space, button, column, container, mouse_area, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Font, Length};

use super::i18n::Language;
use super::icons;
use super::theme::{self, FerrumPalette, ListFontSize};
use crate::core::vfs::{Entry, FileSystem, Protocol, SessionId, VfsPath};

/// Left or right file manager pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PaneId {
    Left,
    Right,
}

impl PaneId {
    pub fn other(self) -> Self {
        match self {
            PaneId::Left => PaneId::Right,
            PaneId::Right => PaneId::Left,
        }
    }
}

/// Optional remote SSH metadata used by "Open Terminal Here".
#[derive(Debug, Clone)]
pub struct ConnectionLabel {
    pub title: String,
    pub protocol: Protocol,
    pub host: Option<String>,
    pub port: u16,
    pub username: String,
}

/// State of a single pane.
pub struct PaneState {
    pub id: PaneId,
    pub label: ConnectionLabel,
    pub session_id: Option<SessionId>,
    pub fs: Arc<dyn FileSystem>,
    pub current_path: VfsPath,
    pub path_input: String,
    pub roots: Vec<VfsPath>,
    pub entries: Vec<Entry>,
    pub selected: HashSet<usize>,
    pub loading: bool,
    pub error: Option<String>,
    pub last_click: Option<(usize, std::time::Instant)>,
}

impl PaneState {
    pub fn new(
        id: PaneId,
        label: ConnectionLabel,
        fs: Arc<dyn FileSystem>,
        initial_path: VfsPath,
    ) -> Self {
        let path_input = initial_path.as_str().to_string();
        Self {
            id,
            label,
            session_id: None,
            fs,
            current_path: initial_path,
            path_input,
            roots: Vec::new(),
            entries: Vec::new(),
            selected: HashSet::new(),
            loading: false,
            error: None,
            last_click: None,
        }
    }

    pub fn selected_entries(&self) -> Vec<Entry> {
        let mut out: Vec<Entry> = self
            .selected
            .iter()
            .filter_map(|&idx| self.entries.get(idx).cloned())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn breadcrumb_segments(&self) -> Vec<(String, VfsPath)> {
        let mut segs = Vec::new();
        let mut cur = Some(self.current_path.clone());
        while let Some(p) = cur {
            let label = p
                .file_name()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| p.as_str().to_string());
            let parent = p.parent();
            segs.push((label, p));
            cur = parent;
        }
        segs.reverse();
        segs
    }
}

/// Messages emitted by a pane view.
#[derive(Debug, Clone)]
pub enum PaneMessage {
    Focus(PaneId),
    Navigate(PaneId, VfsPath),
    NavigateUp(PaneId),
    Refresh(PaneId),
    PathInputChanged(PaneId, String),
    PathInputSubmit(PaneId),
    EntryClicked(PaneId, usize),
    EntryRightClicked(PaneId, usize),
    OpenTerminal(PaneId),
    PromptNewFolder(PaneId),
    DeleteSelected(PaneId),
}

/// Format byte size cleanly with tabular alignment.
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut idx = 0;
    while size >= 1024.0 && idx < UNITS.len() - 1 {
        size /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[idx])
    }
}

/// Format modification time for table display.
pub fn format_mtime(mtime: Option<SystemTime>) -> String {
    let Some(t) = mtime else {
        return "—".into();
    };
    let secs = t
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64;
    match DateTime::from_timestamp(secs, 0) {
        Some(utc) => utc
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M")
            .to_string(),
        None => "—".into(),
    }
}

/// Render a single file manager pane with header, breadcrumbs, toolbar, and entry list.
pub fn view_pane<'a>(
    pane: &'a PaneState,
    active: bool,
    palette: FerrumPalette,
    lang: Language,
    zebra_rows: bool,
    font_size: ListFontSize,
) -> Element<'a, PaneMessage> {
    let id = pane.id;

    // Header row: connection pill + action icons
    let proto_badge = container(
        text(format!("{:?}", pane.label.protocol).to_uppercase())
            .size(10)
            .color(palette.accent),
    )
    .padding([2, 6])
    .style(move |_| container::Style {
        background: Some(iced::Background::Color(palette.accent_soft)),
        border: iced::Border {
            radius: 4.0.into(),
            ..Default::default()
        },
        ..Default::default()
    });

    let header_row = row![
        icons::server(14.0, palette.accent),
        text(&pane.label.title).size(13).color(palette.text_primary),
        proto_badge,
        Space::with_width(Length::Fill),
        button(icons::arrow_up(14.0, palette.text_secondary))
            .padding([4, 6])
            .style(theme::ghost_button(palette, false))
            .on_press(PaneMessage::NavigateUp(id)),
        button(icons::refresh(14.0, palette.text_secondary))
            .padding([4, 6])
            .style(theme::ghost_button(palette, false))
            .on_press(PaneMessage::Refresh(id)),
        button(icons::folder_plus(14.0, palette.text_secondary))
            .padding([4, 6])
            .style(theme::ghost_button(palette, false))
            .on_press(PaneMessage::PromptNewFolder(id)),
        button(icons::trash(14.0, palette.text_secondary))
            .padding([4, 6])
            .style(theme::ghost_button(palette, false))
            .on_press(PaneMessage::DeleteSelected(id)),
        button(
            row![
                icons::terminal(13.0, palette.text_secondary),
                text("FerrumTerm").size(11).color(palette.text_secondary),
            ]
            .spacing(4)
            .align_y(Alignment::Center)
        )
        .padding([4, 8])
        .style(theme::ghost_button(palette, false))
        .on_press(PaneMessage::OpenTerminal(id)),
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    // Roots / quick drive switcher
    let has_roots = pane.roots.len() > 1;
    let mut root_strip = row![].spacing(4).align_y(Alignment::Center);
    if has_roots {
        for r in &pane.roots {
            let active_root = pane.current_path.as_str().starts_with(r.as_str());
            root_strip = root_strip.push(
                button(text(r.as_str()).size(10).font(Font::MONOSPACE))
                    .padding([2, 6])
                    .style(theme::ghost_button(palette, active_root))
                    .on_press(PaneMessage::Navigate(id, r.clone())),
            );
        }
    }

    // Breadcrumbs strip (skip the root segment when the drive switcher already shows it)
    let segments = pane.breadcrumb_segments();
    let skip_root = usize::from(has_roots);
    let sub_segments: Vec<_> = segments.into_iter().skip(skip_root).collect();
    let has_sub_crumbs = !sub_segments.is_empty();
    let mut crumbs = row![].spacing(2).align_y(Alignment::Center);
    for (i, (label, path)) in sub_segments.into_iter().enumerate() {
        if i > 0 {
            crumbs = crumbs.push(text("›").size(12).color(palette.text_muted));
        }
        let btn = button(text(label).size(11))
            .padding([2, 5])
            .style(theme::ghost_button(palette, false))
            .on_press(PaneMessage::Navigate(id, path));
        crumbs = crumbs.push(btn);
    }

    // Editable path input
    let path_bar = text_input(lang.t("Enter path…", "Pfad eingeben…"), &pane.path_input)
        .on_input(move |s| PaneMessage::PathInputChanged(id, s))
        .on_submit(PaneMessage::PathInputSubmit(id))
        .size(12)
        .padding([5, 8])
        .font(Font::MONOSPACE)
        .style(theme::subtle_input(palette));

    // Column headers
    let col_header = container(
        row![
            text("Name")
                .size(11)
                .color(palette.text_muted)
                .width(Length::Fill),
            text(lang.t("Size", "Größe"))
                .size(font_size.meta_px())
                .color(palette.text_muted)
                .width(Length::Fixed(font_size.size_col_w())),
            text(lang.t("Modified", "Geändert"))
                .size(font_size.meta_px())
                .color(palette.text_muted)
                .width(Length::Fixed(font_size.mtime_col_w())),
        ]
        .spacing(8)
        .padding([4, 10]),
    )
    .style(move |_| theme::toolbar_bg(palette));

    // File list
    let list_body: Element<'a, PaneMessage> = if let Some(ref err) = pane.error {
        container(
            text(format!("{}: {err}", lang.t("Error", "Fehler")))
                .size(12)
                .color(palette.danger),
        )
        .padding(16)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    } else if pane.loading {
        container(
            text(lang.t("Loading directory…", "Lade Verzeichnis…"))
                .size(12)
                .color(palette.text_muted),
        )
        .padding(16)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    } else if pane.entries.is_empty() {
        container(
            text(lang.t("Empty directory", "Leeres Verzeichnis"))
                .size(12)
                .color(palette.text_muted),
        )
        .padding(16)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    } else {
        let mut items = column![].spacing(1).padding([4, 6]);
        for (idx, entry) in pane.entries.iter().enumerate() {
            let is_selected = pane.selected.contains(&idx);
            let text_color = if is_selected && active {
                palette.accent_text
            } else if entry.is_dir() {
                palette.folder_text
            } else {
                palette.text_primary
            };
            let meta_color = if is_selected && active {
                palette.accent_text
            } else {
                palette.text_secondary
            };
            let icon_color = if is_selected && active {
                palette.accent_text
            } else if entry.is_dir() {
                palette.folder_icon
            } else {
                palette.file_icon
            };

            let icon = if entry.is_dir() {
                icons::folder(font_size.icon_px(), icon_color)
            } else {
                icons::file(font_size.icon_px(), icon_color)
            };

            let size_str = if entry.is_dir() {
                "—".to_string()
            } else {
                format_size(entry.size)
            };
            let mtime_str = format_mtime(entry.modified);

            let line = row![
                icon,
                text(&entry.name)
                    .size(font_size.name_px())
                    .color(text_color)
                    .width(Length::Fill),
                text(size_str)
                    .size(font_size.meta_px())
                    .font(Font::MONOSPACE)
                    .color(meta_color)
                    .width(Length::Fixed(font_size.size_col_w())),
                text(mtime_str)
                    .size(font_size.meta_px())
                    .font(Font::MONOSPACE)
                    .color(meta_color)
                    .width(Length::Fixed(font_size.mtime_col_w())),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            let row_btn = button(line)
                .width(Length::Fill)
                .padding([font_size.row_pad_v(), 6])
                .style(theme::row_button(
                    palette,
                    is_selected,
                    active,
                    zebra_rows && idx % 2 == 1,
                ))
                .on_press(PaneMessage::EntryClicked(id, idx));

            items = items
                .push(mouse_area(row_btn).on_right_press(PaneMessage::EntryRightClicked(id, idx)));
        }
        scrollable(items)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    };

    // Status footer
    let footer = container(
        row![
            text(format!(
                "{} {} · {} {}",
                pane.entries.len(),
                lang.t("items", "Elemente"),
                pane.selected.len(),
                lang.t("selected", "ausgewählt")
            ))
            .size(11)
            .font(Font::MONOSPACE)
            .color(palette.text_muted),
            Space::with_width(Length::Fill),
            if active {
                text(lang.t("Active", "Aktiv"))
                    .size(11)
                    .color(palette.accent)
            } else {
                text("").size(11)
            },
        ]
        .padding([4, 10]),
    )
    .style(move |_| theme::toolbar_bg(palette));

    let divider = || {
        container(Space::with_height(Length::Fixed(1.0)))
            .width(Length::Fill)
            .style(move |_| theme::hairline(palette))
    };

    let nav_strip = if has_roots && has_sub_crumbs {
        row![
            root_strip,
            container(Space::new(Length::Fixed(1.0), Length::Fixed(14.0)))
                .style(move |_| theme::hairline(palette)),
            crumbs,
        ]
        .spacing(8)
        .align_y(Alignment::Center)
    } else if has_roots {
        row![root_strip].align_y(Alignment::Center)
    } else {
        row![crumbs].align_y(Alignment::Center)
    };

    let content = column![
        container(column![header_row, nav_strip, path_bar].spacing(6))
            .padding([8, 10])
            .style(move |_| theme::toolbar_bg(palette)),
        divider(),
        col_header,
        divider(),
        list_body,
        divider(),
        footer,
    ]
    .width(Length::Fill)
    .height(Length::Fill);

    container(content)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |_| theme::pane_card(palette, active))
        .into()
}
