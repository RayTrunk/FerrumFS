use iced::widget::{
    Space, button, checkbox, column, container, progress_bar, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Font, Length};

use super::i18n::Language;
use super::icons;
use super::panes::format_size;
use super::theme::{self, FerrumPalette};
use crate::core::transfer::{ConflictAction, TransferId, TransferSnapshot, TransferStatus};

/// Messages emitted by the collapsible Transfer-Drawer.
#[derive(Debug, Clone)]
pub enum DrawerMessage {
    ToggleExpanded,
    Pause(TransferId),
    Resume(TransferId),
    Retry(TransferId),
    Cancel(TransferId),
    ClearFinished,
}

/// Render the minimalist bottom Transfer-Drawer.
pub fn view_drawer<'a>(
    expanded: bool,
    jobs: &'a [TransferSnapshot],
    palette: FerrumPalette,
    lang: Language,
) -> Element<'a, DrawerMessage> {
    let active_count = jobs
        .iter()
        .filter(|j| {
            matches!(
                j.status,
                TransferStatus::Queued
                    | TransferStatus::Running
                    | TransferStatus::Paused
                    | TransferStatus::WaitingConflict
            )
        })
        .count();

    let total_bps: u64 = jobs
        .iter()
        .filter(|j| j.status == TransferStatus::Running)
        .map(|j| j.bytes_per_sec)
        .sum();

    let status_summary = if active_count > 0 {
        format!(
            "Transfers: {active_count} {} · {}/s",
            lang.t("active", "aktiv"),
            format_size(total_bps)
        )
    } else if jobs.is_empty() {
        lang.t("Transfers: ready", "Transfers: bereit").into()
    } else {
        format!(
            "Transfers: {} {}",
            jobs.len(),
            lang.t("completed", "abgeschlossen")
        )
    };

    let chevron = if expanded {
        icons::chevron_down(14.0, palette.text_secondary)
    } else {
        icons::chevron_up(14.0, palette.text_secondary)
    };

    let bar = row![
        button(
            row![
                chevron,
                text(status_summary)
                    .size(12)
                    .font(Font::MONOSPACE)
                    .color(palette.text_primary),
            ]
            .spacing(6)
            .align_y(Alignment::Center)
        )
        .padding([4, 8])
        .style(theme::ghost_button(palette, false))
        .on_press(DrawerMessage::ToggleExpanded),
        Space::with_width(Length::Fill),
        if !jobs.is_empty() {
            Element::from(
                button(
                    text(lang.t("Clear finished", "Fertige leeren"))
                        .size(11)
                        .color(palette.text_secondary),
                )
                .padding([3, 8])
                .style(theme::ghost_button(palette, false))
                .on_press(DrawerMessage::ClearFinished),
            )
        } else {
            Space::with_width(0).into()
        },
    ]
    .align_y(Alignment::Center)
    .padding([4, 10]);

    if !expanded {
        return container(bar)
            .width(Length::Fill)
            .style(move |_| theme::drawer_bg(palette))
            .into();
    }

    let body: Element<'a, DrawerMessage> = if jobs.is_empty() {
        container(
            text(lang.t(
                "No transfers in queue.",
                "Keine Transfers in der Warteschlange.",
            ))
            .size(12)
            .color(palette.text_muted),
        )
        .padding([12, 16])
        .into()
    } else {
        let mut list = column![].spacing(6).padding([6, 12]);
        for job in jobs {
            let pct = if job.total_bytes > 0 {
                (job.transferred_bytes as f32 / job.total_bytes as f32).clamp(0.0, 1.0)
            } else if job.status == TransferStatus::Completed {
                1.0
            } else {
                0.0
            };

            let name = job
                .source_path
                .file_name()
                .unwrap_or_else(|| job.source_path.as_str());
            let eta = match job.eta_seconds {
                Some(s) if job.status == TransferStatus::Running => format!("{s}s"),
                _ => "—".into(),
            };
            let status_label = match &job.status {
                TransferStatus::Queued => lang.t("Queued", "Wartet").to_string(),
                TransferStatus::Running => {
                    format!("{}/s · ETA {eta}", format_size(job.bytes_per_sec))
                }
                TransferStatus::Paused => lang.t("Paused", "Pausiert").to_string(),
                TransferStatus::WaitingConflict => lang.t("Conflict", "Konflikt").to_string(),
                TransferStatus::Completed => lang.t("Done", "Fertig").to_string(),
                TransferStatus::Skipped => lang.t("Skipped", "Übersprungen").to_string(),
                TransferStatus::Cancelled => lang.t("Cancelled", "Abgebrochen").to_string(),
                TransferStatus::Failed(e) => format!("{}: {e}", lang.t("Error", "Fehler")),
            };

            let controls: Element<'a, DrawerMessage> = match job.status {
                TransferStatus::Running => row![
                    button(text("Pause").size(11))
                        .padding([2, 6])
                        .style(theme::ghost_button(palette, false))
                        .on_press(DrawerMessage::Pause(job.id)),
                    button(text("Cancel").size(11).color(palette.danger))
                        .padding([2, 6])
                        .style(theme::ghost_button(palette, false))
                        .on_press(DrawerMessage::Cancel(job.id)),
                ]
                .spacing(4)
                .into(),
                TransferStatus::Paused => row![
                    button(text("Resume").size(11).color(palette.accent))
                        .padding([2, 6])
                        .style(theme::ghost_button(palette, false))
                        .on_press(DrawerMessage::Resume(job.id)),
                    button(text("Cancel").size(11).color(palette.danger))
                        .padding([2, 6])
                        .style(theme::ghost_button(palette, false))
                        .on_press(DrawerMessage::Cancel(job.id)),
                ]
                .spacing(4)
                .into(),
                TransferStatus::Failed(_) | TransferStatus::Cancelled => {
                    button(text("Retry").size(11).color(palette.accent))
                        .padding([2, 6])
                        .style(theme::ghost_button(palette, false))
                        .on_press(DrawerMessage::Retry(job.id))
                        .into()
                }
                _ => Space::with_width(0).into(),
            };

            list = list.push(
                row![
                    text(name)
                        .size(12)
                        .color(palette.text_primary)
                        .width(Length::FillPortion(2)),
                    container(progress_bar(0.0..=1.0, pct).height(Length::Fixed(6.0)))
                        .width(Length::FillPortion(2)),
                    text(status_label)
                        .size(11)
                        .font(Font::MONOSPACE)
                        .color(palette.text_secondary)
                        .width(Length::Fixed(180.0)),
                    controls,
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            );
        }
        scrollable(list).height(Length::Fixed(140.0)).into()
    };

    let divider = container(Space::with_height(Length::Fixed(1.0)))
        .width(Length::Fill)
        .style(move |_| theme::hairline(palette));

    container(column![bar, divider, body])
        .width(Length::Fill)
        .style(move |_| theme::drawer_bg(palette))
        .into()
}

/// Interactive state for the Conflict-Dialog modal.
#[derive(Debug, Clone)]
pub struct ConflictDialogState {
    pub source_name: String,
    pub source_size: u64,
    pub dest_name: String,
    pub dest_size: u64,
    pub rename_input: String,
    pub apply_to_all: bool,
}

#[derive(Debug, Clone)]
pub enum ConflictDialogMessage {
    RenameChanged(String),
    ToggleApplyToAll(bool),
    Choose(ConflictAction),
}

/// Render the clean Conflict-Dialog modal (Overwrite / Skip / Rename / Keep Newer / Apply to all).
pub fn view_conflict_dialog<'a>(
    state: &'a ConflictDialogState,
    palette: FerrumPalette,
    lang: Language,
) -> Element<'a, ConflictDialogMessage> {
    let card = container(
        column![
            text(lang.t("File Conflict", "Dateikonflikt"))
                .size(16)
                .color(palette.text_primary),
            text(match lang {
                Language::En =>
                    format!("\"{}\" already exists in the destination.", state.dest_name),
                Language::De => format!("„{}“ existiert bereits im Zielordner.", state.dest_name),
            })
            .size(12)
            .color(palette.text_secondary),
            row![
                text(format!(
                    "{}: {}",
                    lang.t("Source", "Quelle"),
                    format_size(state.source_size)
                ))
                .size(11)
                .font(Font::MONOSPACE)
                .color(palette.text_secondary),
                Space::with_width(Length::Fill),
                text(format!(
                    "{}: {}",
                    lang.t("Destination", "Ziel"),
                    format_size(state.dest_size)
                ))
                .size(11)
                .font(Font::MONOSPACE)
                .color(palette.text_secondary),
            ],
            text_input(
                lang.t("New filename…", "Neuer Dateiname…"),
                &state.rename_input
            )
            .on_input(ConflictDialogMessage::RenameChanged)
            .size(12)
            .padding([6, 8])
            .style(theme::subtle_input(palette)),
            checkbox(
                lang.t(
                    "Apply to all remaining conflicts",
                    "Auf alle weiteren Konflikte anwenden"
                ),
                state.apply_to_all
            )
            .on_toggle(ConflictDialogMessage::ToggleApplyToAll)
            .size(14)
            .text_size(12),
            row![
                button(text(lang.t("Skip", "Überspringen")).size(12))
                    .padding([6, 12])
                    .style(theme::ghost_button(palette, false))
                    .on_press(ConflictDialogMessage::Choose(ConflictAction::Skip)),
                button(text(lang.t("Keep newer", "Neuere behalten")).size(12))
                    .padding([6, 12])
                    .style(theme::ghost_button(palette, false))
                    .on_press(ConflictDialogMessage::Choose(ConflictAction::KeepNewer)),
                button(text(lang.t("Rename", "Umbenennen")).size(12))
                    .padding([6, 12])
                    .style(theme::ghost_button(palette, false))
                    .on_press(ConflictDialogMessage::Choose(ConflictAction::Rename(Some(
                        state.rename_input.clone(),
                    )))),
                Space::with_width(Length::Fill),
                button(text(lang.t("Overwrite", "Überschreiben")).size(12))
                    .padding([6, 14])
                    .style(theme::primary_button(palette))
                    .on_press(ConflictDialogMessage::Choose(ConflictAction::Overwrite)),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
    .padding(20)
    .width(Length::Fixed(520.0))
    .style(move |_| theme::modal_card(palette));

    container(card)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(move |_| container::Style {
            background: Some(iced::Background::Color(iced::Color::from_rgba(
                0.0, 0.0, 0.0, 0.35,
            ))),
            ..Default::default()
        })
        .into()
}
