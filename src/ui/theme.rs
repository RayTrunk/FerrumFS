use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Shadow, Theme, theme};
use serde::{Deserialize, Serialize};

/// Extensible theme registry following Apple Human Interface Guidelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeMode {
    #[default]
    Auto,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn next_toggle(self, system_dark: bool) -> Self {
        match self {
            ThemeMode::Auto => {
                if system_dark {
                    ThemeMode::Light
                } else {
                    ThemeMode::Dark
                }
            }
            ThemeMode::Light => ThemeMode::Dark,
            ThemeMode::Dark => ThemeMode::Light,
        }
    }

    pub fn is_dark(self, system_dark: bool) -> bool {
        match self {
            ThemeMode::Auto => system_dark,
            ThemeMode::Light => false,
            ThemeMode::Dark => true,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ThemeMode::Auto => "Auto",
            ThemeMode::Light => "Light",
            ThemeMode::Dark => "Dark",
        }
    }
}

/// Fixed font-size steps for the file list (keeps column widths aligned).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ListFontSize {
    Small,
    #[default]
    Medium,
    Large,
}

impl ListFontSize {
    pub const ALL: [ListFontSize; 3] = [
        ListFontSize::Small,
        ListFontSize::Medium,
        ListFontSize::Large,
    ];

    pub fn name_px(self) -> f32 {
        match self {
            ListFontSize::Small => 11.0,
            ListFontSize::Medium => 12.0,
            ListFontSize::Large => 14.0,
        }
    }

    pub fn meta_px(self) -> f32 {
        match self {
            ListFontSize::Small => 10.0,
            ListFontSize::Medium => 11.0,
            ListFontSize::Large => 12.5,
        }
    }

    pub fn icon_px(self) -> f32 {
        match self {
            ListFontSize::Small => 13.0,
            ListFontSize::Medium => 14.0,
            ListFontSize::Large => 16.0,
        }
    }

    pub fn size_col_w(self) -> f32 {
        match self {
            ListFontSize::Small => 78.0,
            ListFontSize::Medium => 86.0,
            ListFontSize::Large => 98.0,
        }
    }

    pub fn mtime_col_w(self) -> f32 {
        match self {
            ListFontSize::Small => 118.0,
            ListFontSize::Medium => 128.0,
            ListFontSize::Large => 148.0,
        }
    }

    pub fn row_pad_v(self) -> u16 {
        match self {
            ListFontSize::Small => 3,
            ListFontSize::Medium => 5,
            ListFontSize::Large => 6,
        }
    }

    pub fn label(self, lang: super::i18n::Language) -> &'static str {
        match self {
            ListFontSize::Small => lang.t("Small", "Klein"),
            ListFontSize::Medium => lang.t("Medium", "Standard"),
            ListFontSize::Large => lang.t("Large", "Groß"),
        }
    }
}

/// Design tokens for FerrumFS surfaces, typography, hairline dividers, and Ferrum-Blau accent.
#[derive(Debug, Clone, Copy)]
pub struct FerrumPalette {
    pub is_dark: bool,
    pub bg_window: Color,
    pub bg_surface: Color,
    pub row_alt: Color,
    pub bg_header: Color,
    pub bg_hover: Color,
    pub bg_selected: Color,
    pub bg_selected_inactive: Color,
    pub border: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub folder_icon: Color,
    pub folder_text: Color,
    pub file_icon: Color,
    pub accent: Color,
    pub accent_soft: Color,
    pub accent_text: Color,
    pub danger: Color,
    pub success: Color,
    pub warning: Color,
}

impl FerrumPalette {
    /// Apple HIG Light Mode with restrained steel-blue (`Ferrum-Blau`).
    pub const LIGHT: Self = Self {
        is_dark: false,
        bg_window: Color::from_rgb(0.953, 0.957, 0.965), // #F3F4F6
        bg_surface: Color::from_rgb(1.0, 1.0, 1.0),      // #FFFFFF
        row_alt: Color::from_rgb(0.969, 0.976, 0.984),   // #F7F9FB subtle zebra
        bg_header: Color::from_rgb(0.976, 0.980, 0.984), // #F9FAFB
        bg_hover: Color::from_rgb(0.941, 0.953, 0.969),  // #F0F3F7
        bg_selected: Color::from_rgb(0.231, 0.431, 0.612), // #3B6E9C Ferrum-Blau
        bg_selected_inactive: Color::from_rgb(0.902, 0.922, 0.945),
        border: Color::from_rgb(0.863, 0.878, 0.902), // #DCE0E6 1px hairline
        text_primary: Color::from_rgb(0.114, 0.125, 0.145), // #1D2025
        text_secondary: Color::from_rgb(0.369, 0.400, 0.447), // #5E6672
        text_muted: Color::from_rgb(0.541, 0.569, 0.616), // #8A919D
        folder_icon: Color::from_rgb(0.114, 0.373, 0.655), // #1D5FA7 distinct Ferrum-Blue
        folder_text: Color::from_rgb(0.063, 0.231, 0.420), // #103B6B crisp ink-blue
        file_icon: Color::from_rgb(0.451, 0.486, 0.541), // #737C8A neutral slate
        accent: Color::from_rgb(0.231, 0.431, 0.612), // #3B6E9C Ferrum-Blau
        accent_soft: Color::from_rgb(0.906, 0.941, 0.973), // #E7F0F8
        accent_text: Color::WHITE,
        danger: Color::from_rgb(0.761, 0.227, 0.227), // #C23A3A
        success: Color::from_rgb(0.180, 0.545, 0.341), // #2E8B57
        warning: Color::from_rgb(0.749, 0.494, 0.106), // #BF7E1B
    };

    /// Apple HIG Dark Mode with cool steel-blue (`Ferrum-Blau`).
    pub const DARK: Self = Self {
        is_dark: true,
        bg_window: Color::from_rgb(0.102, 0.110, 0.125), // #1A1C20
        bg_surface: Color::from_rgb(0.133, 0.145, 0.165), // #22252A
        row_alt: Color::from_rgb(0.153, 0.165, 0.188),   // #272A30 subtle zebra
        bg_header: Color::from_rgb(0.118, 0.129, 0.149), // #1E2126
        bg_hover: Color::from_rgb(0.173, 0.188, 0.216),  // #2C3037
        bg_selected: Color::from_rgb(0.251, 0.471, 0.675), // #4078AC Ferrum-Blau
        bg_selected_inactive: Color::from_rgb(0.196, 0.216, 0.247),
        border: Color::from_rgb(0.216, 0.231, 0.263), // #373B43 1px hairline
        text_primary: Color::from_rgb(0.925, 0.933, 0.949), // #ECEEF2
        text_secondary: Color::from_rgb(0.659, 0.686, 0.729), // #A8AFBA
        text_muted: Color::from_rgb(0.478, 0.506, 0.553), // #7A818D
        folder_icon: Color::from_rgb(0.420, 0.659, 0.898), // #6BA8E5 sky steel-blue
        folder_text: Color::from_rgb(0.812, 0.894, 0.980), // #CFE4FA soft ice-blue
        file_icon: Color::from_rgb(0.541, 0.580, 0.639), // #8A94A3 muted slate
        accent: Color::from_rgb(0.357, 0.580, 0.784), // #5B94C8 Ferrum-Blau
        accent_soft: Color::from_rgb(0.145, 0.220, 0.294), // #25384B
        accent_text: Color::WHITE,
        danger: Color::from_rgb(0.878, 0.384, 0.384),
        success: Color::from_rgb(0.314, 0.741, 0.514),
        warning: Color::from_rgb(0.898, 0.667, 0.267),
    };

    pub fn from_dark(is_dark: bool) -> Self {
        if is_dark { Self::DARK } else { Self::LIGHT }
    }

    pub fn to_iced_theme(self) -> Theme {
        let name = if self.is_dark {
            "FerrumFS Dark"
        } else {
            "FerrumFS Light"
        };
        Theme::custom(
            name.to_string(),
            theme::Palette {
                background: self.bg_window,
                text: self.text_primary,
                primary: self.accent,
                success: self.success,
                danger: self.danger,
            },
        )
    }
}

pub fn window_bg(p: FerrumPalette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.bg_window)),
        text_color: Some(p.text_primary),
        ..Default::default()
    }
}

pub fn toolbar_bg(p: FerrumPalette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.bg_header)),
        border: Border {
            color: p.border,
            width: 0.0,
            radius: 0.0.into(),
        },
        text_color: Some(p.text_primary),
        ..Default::default()
    }
}

pub fn pane_card(p: FerrumPalette, active: bool) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.bg_surface)),
        border: Border {
            color: if active { p.accent } else { p.border },
            width: 1.0,
            radius: 8.0.into(),
        },
        shadow: Shadow::default(),
        text_color: Some(p.text_primary),
    }
}

pub fn modal_card(p: FerrumPalette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.bg_surface)),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: 10.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, if p.is_dark { 0.45 } else { 0.16 }),
            offset: iced::Vector::new(0.0, 8.0),
            blur_radius: 24.0,
        },
        text_color: Some(p.text_primary),
    }
}

pub fn hairline(p: FerrumPalette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.border)),
        ..Default::default()
    }
}

pub fn drawer_bg(p: FerrumPalette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.bg_header)),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: 0.0.into(),
        },
        text_color: Some(p.text_primary),
        ..Default::default()
    }
}

pub fn ghost_button(
    p: FerrumPalette,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = if active {
            p.accent_soft
        } else {
            match status {
                button::Status::Hovered | button::Status::Pressed => p.bg_hover,
                _ => Color::TRANSPARENT,
            }
        };
        let text = if active { p.accent } else { p.text_primary };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text,
            border: Border {
                color: if active { p.accent } else { Color::TRANSPARENT },
                width: if active { 1.0 } else { 0.0 },
                radius: 6.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn primary_button(p: FerrumPalette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = match status {
            button::Status::Hovered => Color {
                r: (p.accent.r * 0.92).min(1.0),
                g: (p.accent.g * 0.92).min(1.0),
                b: (p.accent.b * 0.92).min(1.0),
                a: 1.0,
            },
            button::Status::Disabled => p.bg_hover,
            _ => p.accent,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if matches!(status, button::Status::Disabled) {
                p.text_muted
            } else {
                p.accent_text
            },
            border: Border {
                radius: 6.0.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

pub fn row_button(
    p: FerrumPalette,
    selected: bool,
    pane_active: bool,
    striped: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = if selected {
            if pane_active {
                p.bg_selected
            } else {
                p.bg_selected_inactive
            }
        } else {
            match status {
                button::Status::Hovered => p.bg_hover,
                _ if striped => p.row_alt,
                _ => Color::TRANSPARENT,
            }
        };
        let text = if selected && pane_active {
            p.accent_text
        } else {
            p.text_primary
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text,
            border: Border {
                radius: 4.0.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

pub fn subtle_input(p: FerrumPalette) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_theme, status| {
        let border_color = match status {
            text_input::Status::Focused => p.accent,
            _ => p.border,
        };
        text_input::Style {
            background: Background::Color(p.bg_surface),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 6.0.into(),
            },
            icon: p.text_muted,
            placeholder: p.text_muted,
            value: p.text_primary,
            selection: p.accent_soft,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_theme_mode_toggle_and_auto() {
        assert!(ThemeMode::Auto.is_dark(true));
        assert!(!ThemeMode::Auto.is_dark(false));
        assert_eq!(ThemeMode::Auto.next_toggle(true), ThemeMode::Light);
        assert_eq!(ThemeMode::Light.next_toggle(false), ThemeMode::Dark);
        assert_eq!(ThemeMode::Dark.next_toggle(true), ThemeMode::Light);
    }
}
